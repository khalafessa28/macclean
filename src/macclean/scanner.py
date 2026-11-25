"""Read-only scan of the Mac. Produces a plain dict that is saved by store.py and shown by
browser.py (terminal, English) and report.py (browser, Arabic).

Nothing in this module deletes or modifies files.
"""

from __future__ import annotations

import fnmatch
import os
import platform
import re
import socket
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

from macclean import __version__, rules, system
from macclean.rules import GB, KEEP, MB, REVIEW, SAFE
from macclean.util import (DATA_VOLUME, HOME, DuTree, allocated_size, du, is_under, run, to_data_path,
                           unique_ids)

SCHEMA_VERSION = 2  # 2: English texts (*_en) and the 'items' mode
DEFAULT_MIN = 20 * MB

# Folders whose contents are personal/system data and must not appear as "large files".
LARGE_FILE_SKIP = [f"{HOME}/.Trash", f"{HOME}/Library/Mobile Documents", f"{HOME}/Library/Mail",
                   f"{HOME}/Library/Messages", f"{HOME}/Library/Containers/com.apple.mail"]

RECORDING_PATTERNS = ("Screen Recording*", "تسجيل الشاشة*", "Screen Shot*.mov")

NOT_INSTALLED_EN = "I couldn't find {} installed on your Mac, so this is probably left over and can be deleted."

HOME_FOLDER_NAMES = {
    "Desktop": "سطح المكتب", "Documents": "المستندات", "Downloads": "التنزيلات",
    "Library": "مكتبة التطبيقات (Library)", "Pictures": "الصور", "Movies": "الأفلام",
    "Music": "الموسيقى", "Applications": "تطبيقاتك الخاصة",
}


@dataclass
class Settings:
    large_file_min: int = 1 * GB
    downloads_min_age_days: int = 90
    app_data_min: int = 300 * MB
    hidden_folder_min: int = 50 * MB
    large_file_roots: list[str] = field(default_factory=lambda: [HOME, "/Users/Shared"])
    home_depth: int = 4


@dataclass
class Finding:
    id: str
    title: str
    path: str
    size: int | None
    level: str
    category: str
    why: str
    effect: str
    mode: str = "contents"
    command: str | None = None
    app: str | None = None
    admin: bool = False
    partial: bool = False
    note: str | None = None
    min_size: int = DEFAULT_MIN
    items: list[dict] = field(default_factory=list)
    excluded: list[str] = field(default_factory=list)
    claims: list[list] = field(default_factory=list)  # [path, bytes] parts of the disk this finding accounts for
    # Plain English for the terminal (the fields above are Arabic, for the report).
    title_en: str = ""
    why_en: str = ""
    effect_en: str = ""
    note_en: str | None = None
    app_path: str | None = None  # the app that uses these files, to warn when it is open


class NullReporter:
    def step(self, key: str) -> None: ...
    def done(self, key: str) -> None: ...


def _expand(path: str) -> str:
    return HOME + path[1:] if path.startswith("~") else path


def protected_app(path: str) -> str | None:
    for app, globs in rules.PROTECTED_APPS.items():
        for g in globs:
            g = _expand(g)
            if fnmatch.fnmatchcase(path, g) or fnmatch.fnmatchcase(path, g + "/*"):
                return app
    return None


def _quote(path: str) -> str:
    return '"' + path.replace('"', '\\"') + '"'


def display_command(f: Finding) -> str | None:
    """The command that does what the cleanup does, shown to advanced users."""
    if f.command:
        return f.command
    q = _quote(f.path)
    if f.admin:
        if f.mode == "contents":
            return f"sudo find {q} -mindepth 1 -maxdepth 1 -exec rm -rf {{}} +"
        if f.mode == "item":
            return f"sudo rm -rf {q}"
    if f.mode == "contents":
        return f"find {q} -mindepth 1 -maxdepth 1 -exec trash {{}} +"
    if f.mode == "item":
        return f"trash {q}"
    if f.mode == "items" and f.items:
        return "trash " + " ".join(_quote(i["path"]) for i in f.items)
    return None


class Scanner:
    def __init__(self, settings: Settings | None = None, use_admin: bool = False, reporter=None):
        self.settings = settings or Settings()
        self.admin = use_admin
        self.rep = reporter or NullReporter()
        self.tree = DuTree()
        self.findings: list[Finding] = []
        self.unreadable: list[str] = []
        self._measured: dict[str, tuple[int, bool]] = {}

    # --- measuring ----------------------------------------------------------

    def _size(self, path: str, admin: bool = False) -> tuple[int | None, bool]:
        """Size in bytes and whether it is understated (some content was unreadable)."""
        for key in (path, to_data_path(path)):
            if key in self.tree.sizes:
                return self.tree.sizes[key], self.tree.is_partial(key)
        if path in self._measured:
            return self._measured[path]
        if not os.path.lexists(path):
            return None, False
        if os.path.isfile(path):
            result = (allocated_size(path), False)
        else:
            t = du(path, 0, sudo=admin and self.admin)
            if not t.sizes and admin and self.admin:
                t = du(path, 0)
            size = next(iter(t.sizes.values()), None)
            result = (size if size is not None else 0, bool(t.denied) or size is None)
        self._measured[path] = result
        return result

    def _measure_areas(self, users: dict) -> tuple[list[dict], DuTree]:
        """Size of every top-level folder on the Data volume (except home folders, done separately)."""
        depth = {"Library": 2, "private": 2, "System": 3, "Applications": 1}
        skip = {"Users", "home", "mnt", "Volumes"}
        jobs = []
        for entry in sorted(os.listdir(DATA_VOLUME)):
            path = f"{DATA_VOLUME}/{entry}"
            if entry in skip or not os.path.isdir(path) or os.path.islink(path):
                continue
            name = rules.AREA_NAMES.get(entry, f"مجلد آخر: {entry.lstrip('.')}")
            jobs.append((entry, name, path, depth.get(entry, 0)))
        for path in users["others"]:
            jobs.append((path, f"مجلد المستخدم «{Path(path).name}»", path, 0))
        for path in users["orphaned"]:
            jobs.append((path, f"مجلد مستخدم محذوف «{Path(path).name}»", path, 0))
        for path in users["special"]:
            label = {"Shared": "المجلد المشترك", "Deleted Users": "نسخ مستخدمين محذوفين"}.get(Path(path).name, path)
            jobs.append((path, label, path, 0))

        merged, areas = DuTree(), []
        with ThreadPoolExecutor(max_workers=3) as pool:
            futures = {pool.submit(du, path, d, self.admin): (key, name, path) for key, name, path, d in jobs}
            for fut in as_completed(futures):
                key, name, path = futures[fut]
                tree = fut.result()
                merged.merge(tree)
                size = tree.sizes.get(path)
                areas.append({"key": key, "name": name, "path": path, "size": size or 0,
                              "partial": size is None or tree.is_partial(path)})
        return areas, merged

    def _find_large_files(self) -> list[dict]:
        threshold = self.settings.large_file_min
        kb = threshold // 1024
        found = []
        for root in self.settings.large_file_roots:
            if not os.path.isdir(root):
                continue
            # ~/Library and hidden folders are reported folder by folder elsewhere; skipping them
            # here makes this step several times faster.
            args = ["find", root, "-xdev", "(", "-name", "*.photoslibrary", "-o", "-name", "*.app",
                    "-o", "-path", f"{HOME}/Library", "-o", "-path", f"{HOME}/.*", ")",
                    "-prune", "-o", "-type", "f", "-size", f"+{kb}k", "-print0"]
            out = run(args, timeout=1800).out
            for path in filter(None, out.split("\0")):
                size = allocated_size(path)
                if size >= threshold and not any(is_under(path, s) for s in LARGE_FILE_SKIP):
                    try:
                        mtime = os.lstat(path).st_mtime
                    except OSError:
                        continue
                    found.append({"path": path, "size": size, "mtime": mtime})
        return found

    def _dev_facts(self) -> dict:
        return {
            "brew": system.homebrew_cleanup_estimate(),
            "runtimes": system.simulator_runtimes(),
            "unavailable_sims": system.unavailable_simulators(),
            "node": system.current_node_version(),
        }

    # --- main ---------------------------------------------------------------

    def run(self) -> dict:
        started = time.time()
        s = self.settings
        rep = self.rep

        rep.step("disk")
        disk = system.disk_overview()
        snapshots = system.local_snapshots()
        fda = system.has_full_disk_access()
        users = system.user_folders()
        apps = system.installed_apps()
        rep.done("disk")

        results = {}
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = {
                "home": lambda: du(HOME, s.home_depth),
                "system": lambda: self._measure_areas(users),
                "large": self._find_large_files,
                "dev": self._dev_facts,
            }
            futures = {}
            for key, fn in jobs.items():
                rep.step(key)
                futures[pool.submit(fn)] = key
            for fut in as_completed(futures):
                key = futures[fut]
                results[key] = fut.result()
                rep.done(key)

        rep.step("analyze")
        home_tree: DuTree = results["home"]
        areas, system_tree = results["system"]
        self.tree.merge(home_tree)
        self.tree.merge(system_tree)
        home_size = home_tree.sizes.get(HOME, 0)
        areas.append({"key": "home", "name": "مجلدك الشخصي", "path": HOME, "size": home_size,
                      "partial": home_tree.is_partial(HOME)})

        self._rule_findings(apps)
        self._electron_caches(apps)
        self._jetbrains_old_versions()
        self._developer_findings(results["dev"])
        self._hidden_folders(apps)
        self._app_data(apps)
        self._downloads()
        self._screen_recordings()
        self._user_folders(users)
        self._snapshots(snapshots)
        self._large_files(results["large"])

        self._apply_protection()
        self.findings = [f for f in self.findings if f.size is None or f.size >= f.min_size]
        self._dedupe()
        self.findings = [f for f in self.findings if f.size is None or f.size >= f.min_size]
        for f, unique in zip(self.findings, unique_ids([f.id for f in self.findings])):
            f.id = unique  # the list, the history and the report all tell items apart by id
            f.command = display_command(f)
        self.findings.sort(key=lambda f: -(f.size or 0))
        rep.done("analyze")

        data_used = next((v["used"] for v in disk["volumes"] if v["role"] == "Data"), 0)
        measured = sum(a["size"] for a in areas)
        totals = {lvl: sum(f.size or 0 for f in self.findings if f.level == lvl) for lvl in (SAFE, REVIEW, KEEP)}

        warnings = []
        if not fda:
            warnings.append({"kind": "fda", "app": system.terminal_app_name()})
        if not self.admin and any(a["partial"] for a in areas):
            warnings.append({"kind": "admin"})
        if self.unreadable:
            warnings.append({"kind": "unreadable", "items": sorted(set(self.unreadable))})

        return {
            "schema": SCHEMA_VERSION,
            "version": __version__,
            "created": datetime.now().astimezone().isoformat(timespec="seconds"),
            "duration": round(time.time() - started),
            "host": socket.gethostname(),
            "macos": platform.mac_ver()[0],
            "access": {"full_disk": fda, "admin": self.admin, "terminal": system.terminal_app_name()},
            "disk": disk,
            "snapshots": snapshots,
            "areas": sorted(areas, key=lambda a: -a["size"]),
            "home_breakdown": self._home_breakdown(home_tree),
            "unexplained": max(data_used - measured, 0),
            "findings": [asdict(f) for f in self.findings],
            "totals": totals,
            "warnings": warnings,
            "settings": asdict(s),
        }

    # --- finding builders -----------------------------------------------------

    def _add(self, **kw) -> Finding:
        f = Finding(**kw)
        if "claims" not in kw and f.size is not None:
            f.claims = [[i["path"], i["size"]] for i in f.items] or [[f.path, f.size]]
        self.findings.append(f)
        return f

    def _rule_findings(self, apps: list[dict]) -> None:
        for r in rules.RULES:
            path = _expand(r.path)
            if not os.path.lexists(path):
                continue
            size, partial = self._size(path, r.admin)
            if size is None:
                continue
            if partial and size < r.min_size:
                self.unreadable.append(r.title)
                continue
            title_en, why_en, effect_en = r.en
            effect, mode, note, note_en = r.effect, r.mode, None, None
            if r.tool and system.tool_installed(apps, r.tool[1], r.tool[2]) is False:
                effect = f"لم أجد {r.tool[0]} مثبتاً على جهازك، فغالباً هذه بقايا يمكن حذفها."
                effect_en = NOT_INSTALLED_EN.format(r.tool[0])
                mode, note, note_en = "item", "غير مثبت", "Not installed"
            self._add(id=r.id, title=r.title, path=path, size=size, level=r.level, category=r.category,
                      why=r.why, effect=effect, mode=mode, command=r.command, admin=r.admin,
                      partial=partial, min_size=r.min_size, note=note,
                      title_en=title_en, why_en=why_en, effect_en=effect_en, note_en=note_en)

    def _rule_paths(self) -> set[str]:
        return {_expand(r.path) for r in rules.RULES}

    def _electron_caches(self, apps: list[dict]) -> None:
        support = f"{HOME}/Library/Application Support"
        for app_dir in self.tree.children(support):
            items = []
            for sub in rules.ELECTRON_CACHE_DIRS:
                p = f"{app_dir}/{sub}"
                if p in self.tree.sizes and self.tree.sizes[p] > 0:
                    items.append({"path": p, "size": self.tree.sizes[p]})
            if not items:
                continue
            folder = Path(app_dir).name
            app = system.find_app(folder, apps)
            name = app["name"] if app else folder
            self._add(id=f"app-cache:{folder}", title=f"ذاكرة {name} المؤقتة", path=app_dir,
                      size=sum(i["size"] for i in items), level=SAFE, category="caches",
                      why=f"ملفات مؤقتة يحفظها تطبيق {name} لتسريع عمله.",
                      effect="يعيد التطبيق إنشاءها تلقائياً. أغلق التطبيق قبل الحذف.",
                      mode="items", items=items, app_path=app["path"] if app else None,
                      title_en=f"{name} cache", why_en=f"Temporary files the {name} app keeps to work faster.",
                      effect_en="The app rebuilds them automatically. Quit the app before deleting.")

    def _jetbrains_old_versions(self) -> None:
        base = f"{HOME}/Library/Application Support/JetBrains"
        versions: dict[str, list[tuple[tuple[int, ...], str]]] = {}
        for p in self.tree.children(base):
            m = re.match(r"^([A-Za-z]+)(\d{4}(?:\.\d+)*)$", Path(p).name)
            if m:
                key = tuple(int(x) for x in m.group(2).split("."))
                versions.setdefault(m.group(1), []).append((key, p))
        for product, entries in versions.items():
            entries.sort()
            for _, p in entries[:-1]:
                name = Path(p).name
                self._add(id=f"jetbrains-old:{name}", title=f"إعدادات نسخة قديمة: {name}", path=p,
                          size=self.tree.sizes.get(p, 0), level=REVIEW, category="developer",
                          why="إعدادات نسخة سابقة من البرنامج بقيت بعد التحديث.",
                          effect="النسخة الحالية لا تستخدمها. احذفها إذا لم تعد تستخدم النسخة القديمة.",
                          mode="item", title_en=f"Settings of an old version: {name}",
                          why_en="Settings from an earlier version that stayed after an update.",
                          effect_en="The current version doesn't use them. "
                                    "Delete them if you no longer use the old version.")

    def _developer_findings(self, dev: dict) -> None:
        same = Counter((rt["platform"], rt["version"], rt["variant"]) for rt in dev["runtimes"])
        for rt in dev["runtimes"]:
            # Systems with the same version are told apart by device model, then by build number.
            key = (rt["platform"], rt["version"], rt["variant"])
            extra = [rt["variant"]] if rt["variant"] else []
            extra_ar, extra_en = list(extra), list(extra)
            if same[key] > 1 and rt["build"]:
                extra.append(rt["build"])
                extra_ar.append(f"الإصدار الداخلي {rt['build']}")
                extra_en.append(f"build {rt['build']}")
            rt_id = "-".join(["sim-runtime:" + rt["platform"], rt["version"], *extra])
            label_ar = f" ({'، '.join(extra_ar)})" if extra else ""
            label_en = f" ({', '.join(extra_en)})" if extra else ""
            last = rt["last_used"]
            note = f"آخر استخدام: {last[:10]}" if last else "لم يُستخدم على هذا الجهاز بعد"
            note_en = f"Last used: {last[:10]}" if last else "Not used on this Mac yet"
            self._add(id=rt_id, title=f"نظام محاكاة {rt['platform']} {rt['version']}{label_ar}", path=rt["path"], size=rt["size"],
                      level=REVIEW, category="developer", app="Xcode",
                      why=f"نظام تشغيل كامل يستخدمه Xcode لتشغيل أجهزة المحاكاة بإصدار {rt['version']}.",
                      effect=f"لن تستطيع تشغيل المحاكي بإصدار {rt['version']} حتى تنزّله من Xcode من جديد.",
                      mode="info", command=f"xcrun simctl runtime delete {rt['id']}", note=note, note_en=note_en,
                      title_en=f"{rt['platform']} {rt['version']} simulator system{label_en}",
                      why_en=f"A full operating system Xcode uses to run {rt['version']} simulators.",
                      effect_en=f"You can't run the {rt['version']} simulator until you download it again in Xcode.")

        for f in self.findings:
            if f.id == "sim-devices" and dev["unavailable_sims"]:
                f.note = f"منها {dev['unavailable_sims']} أجهزة لم تعد صالحة للاستخدام ويمكن حذفها بأمان."
                f.note_en = f"{dev['unavailable_sims']} of them no longer work and can be deleted safely."
            if f.id == "swift-toolchains":
                f.items = [{"path": p, "size": sz} for p, sz in self.tree.children(f.path).items()]

        if dev["brew"]:
            size, cache = dev["brew"]
            if size:
                cache_size = self.tree.sizes.get(cache)
                self._add(id="homebrew", title="ملفات Homebrew القديمة", path=cache, size=size, level=SAFE,
                          category="caches", why="نسخ قديمة من البرامج وملفات تنزيل احتفظ بها Homebrew.",
                          effect="البرامج المثبتة حالياً لا تتأثر.", mode="info",
                          command="brew cleanup --prune=all", title_en="Old Homebrew files",
                          why_en="Old versions of programs and download files that Homebrew kept.",
                          effect_en="Programs installed now are not affected.",
                          claims=[[cache, cache_size]] if cache_size else [])

        node = dev["node"]
        base = f"{HOME}/.nvm/versions/node"
        old = [{"path": p, "size": sz} for p, sz in self.tree.children(base).items() if Path(p).name != node]
        if node and old:
            self._add(id="nvm-old", title="نسخ Node.js غير المستخدمة", path=base,
                      size=sum(i["size"] for i in old), level=REVIEW, category="developer",
                      why=f"نسخ من Node.js ثبّتها عبر nvm. النسخة التي تستخدمها الآن هي {node}.",
                      effect="المشاريع التي تحتاج نسخة محذوفة ستطلب تثبيتها من جديد.",
                      mode="items", items=old, title_en="Unused Node.js versions",
                      why_en=f"Node.js versions installed with nvm. The one you use now is {node}.",
                      effect_en="Projects that need a removed version will ask you to install it again.")

    def _hidden_folders(self, apps: list[dict]) -> None:
        rule_paths = self._rule_paths()
        for path, size in self.tree.children(HOME).items():
            name = Path(path).name
            if not name.startswith(".") or name in rules.DOT_KEEP or path in rule_paths:
                continue
            if size < self.settings.hidden_folder_min:
                continue
            display, category, app_names, clis = rules.DOT_TOOLS.get(name, (name, "developer", (), ()))
            installed = system.tool_installed(apps, app_names, clis)
            if installed is False:
                effect = f"لم أجد {display} مثبتاً على جهازك، فغالباً هذه بقايا يمكن حذفها."
                effect_en = NOT_INSTALLED_EN.format(display)
            elif installed:
                effect = f"{display} مثبت ويستخدم هذا المجلد. احذفه فقط إذا لم تعد تستخدمه."
                effect_en = f"{display} is installed and uses this folder. Delete it only if you no longer use it."
            else:
                effect = "إذا لم تعد تستخدم هذه الأداة يمكنك حذفه، لكنك ستفقد إعداداتها."
                effect_en = "If you no longer use this tool you can delete it, but you will lose its settings."
            why = f"مجلد مخفي تحفظ فيه أداة {display} إعداداتها وملفاتها."
            why_en = f"A hidden folder where {display} keeps its settings and files."
            if name == ".lmstudio":
                why = "LM Studio يحفظ هنا نماذج الذكاء الاصطناعي التي نزّلتها، وحجمها كبير عادة."
                why_en = "LM Studio keeps the AI models you downloaded here. They are usually large."
            self._add(id=f"hidden:{name}", title=f"بيانات {display}", path=path, size=size, level=REVIEW,
                      category=category, why=why, effect=effect, mode="item",
                      partial=self.tree.is_partial(path),
                      note=None if installed is None else ("مثبت" if installed else "غير مثبت"),
                      note_en=None if installed is None else ("Installed" if installed else "Not installed"),
                      title_en=f"{display} data", why_en=why_en, effect_en=effect_en)

        # LM Studio may keep its models outside the home folder.
        pointer = Path(HOME, ".lmstudio-home-pointer")
        if pointer.exists():
            target = pointer.read_text(errors="replace").strip()
            if target and not is_under(target, HOME) and os.path.isdir(target):
                size, partial = self._size(target)
                self._add(id="lmstudio-external", title="نماذج LM Studio", path=target, size=size, level=REVIEW,
                          category="ai", why="LM Studio يحفظ هنا نماذج الذكاء الاصطناعي التي نزّلتها.",
                          effect="ستحتاج لتنزيل النماذج من جديد إذا أردتها.", mode="item", partial=partial,
                          title_en="LM Studio models", why_en="LM Studio keeps the AI models you downloaded here.",
                          effect_en="You will need to download the models again if you want them.")

    def _app_data(self, apps: list[dict]) -> None:
        rule_paths = self._rule_paths()
        bases = [f"{HOME}/Library/Application Support", f"{HOME}/Library/Containers",
                 f"{HOME}/Library/Group Containers"]
        for base in bases:
            for path, size in self.tree.children(base).items():
                if size < self.settings.app_data_min or path in rule_paths:
                    continue
                folder = Path(path).name
                key = re.sub(r"^(group\.|[A-Z0-9]{10}\.)", "", folder)
                if key.startswith("com.apple."):
                    self._add(id=f"apple-data:{folder}", title=f"بيانات النظام ({folder})", path=path, size=size,
                              level=KEEP, category="system", why="ملفات تستخدمها خدمات أو تطبيقات Apple.",
                              effect="قد تتعطل الخدمة المرتبطة بها. النظام يديرها بنفسه.", mode="info",
                              min_size=500 * MB, partial=self.tree.is_partial(path),
                              title_en=f"System data ({folder})", why_en="Files used by Apple services or apps.",
                              effect_en="The service that uses them may break. macOS manages them by itself.")
                    continue
                app = system.find_app(key, apps)
                if app:
                    self._add(id=f"app-data:{folder}", title=f"بيانات تطبيق {app['name']}", path=path, size=size,
                              level=KEEP, category="apps",
                              why=f"إعدادات وملفات تطبيق {app['name']} المثبت على جهازك.",
                              effect="يعود التطبيق لحالة أول تثبيت وقد تفقد بياناته. نظّفها من داخل التطبيق إن أمكن.",
                              mode="info", partial=self.tree.is_partial(path), app_path=app["path"],
                              title_en=f"{app['name']} app data",
                              why_en=f"Settings and files of the {app['name']} app installed on your Mac.",
                              effect_en="The app goes back to how it was on first install and may lose its data. "
                                        "Clean it from inside the app if you can.")
                else:
                    self._add(id=f"app-data:{folder}", title=f"بيانات: {folder}", path=path, size=size,
                              level=REVIEW, category="apps",
                              why="ملفات تطبيق لم أجده مثبتاً على جهازك.",
                              effect="غالباً بقايا تطبيق حذفته. تأكد من الاسم قبل الحذف.",
                              mode="item", partial=self.tree.is_partial(path), title_en=f"Data: {folder}",
                              why_en="Files of an app I couldn't find on your Mac.",
                              effect_en="Probably left over from an app you deleted. Check the name before deleting.")

    def _downloads(self) -> None:
        base = f"{HOME}/Downloads"
        if not os.path.isdir(base):
            return
        now = time.time()
        min_age = self.settings.downloads_min_age_days
        entries = []
        try:
            listing = list(os.scandir(base))
        except OSError:
            self.unreadable.append("مجلد التنزيلات")
            return
        for e in listing:
            if e.name in (".DS_Store", ".localized") or any(fnmatch.fnmatch(e.name, p) for p in RECORDING_PATTERNS):
                continue
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            born = getattr(st, "st_birthtime", st.st_mtime)
            age = int((now - max(born, st.st_mtime)) / 86400)
            installer = e.name.lower().endswith(rules.INSTALLER_EXTS)
            if age < min_age and not installer:
                continue
            size = self.tree.sizes.get(e.path) if e.is_dir(follow_symlinks=False) else allocated_size(e.path)
            if size is None:
                size, _ = self._size(e.path)
            if (size or 0) < 10 * MB:
                continue
            entries.append((size, e.path, age, installer))
        entries.sort(reverse=True)
        for size, path, age, installer in entries[:25]:
            if installer:
                why = f"ملف تثبيت نزّلته قبل {age} يوماً. بعد تثبيت البرنامج لا تحتاجه عادة."
                why_en = f"An installer you downloaded {age} days ago. You usually don't need it after installing."
            else:
                why = f"ملف نزّلته ولم يتغير منذ {age} يوماً."
                why_en = f"A file you downloaded that hasn't changed in {age} days."
            self._add(id=f"download:{path}", title=Path(path).name, path=path, size=size, level=REVIEW,
                      category="downloads", why=why, effect="تأكد أنك لا تحتاجه، أو انقله لقرص خارجي.",
                      mode="item", min_size=10 * MB, title_en=Path(path).name, why_en=why_en,
                      effect_en="Make sure you don't need it, or move it to an external drive.")

    def _screen_recordings(self) -> None:
        items = []
        leftovers = f"{HOME}/Library/ScreenRecordings"
        if os.path.isdir(leftovers):
            for e in os.scandir(leftovers):
                if e.is_file(follow_symlinks=False):
                    items.append({"path": e.path, "size": allocated_size(e.path)})
        for folder in ("Desktop", "Documents", "Downloads", "Movies"):
            base = Path(HOME, folder)
            if not base.is_dir():
                continue
            for pattern in RECORDING_PATTERNS:
                for p in base.glob(pattern):
                    items.append({"path": str(p), "size": allocated_size(str(p))})
        items = [i for i in items if i["size"] > 0]
        if items:
            self._add(id="screen-recordings", title=f"تسجيلات الشاشة ({len(items)})", path=leftovers,
                      size=sum(i["size"] for i in items), level=REVIEW, category="media",
                      why="فيديوهات سجّلتها للشاشة، ومنها تسجيلات قديمة بقيت في مكتبة النظام بعد تسجيل لم يكتمل.",
                      effect="تأكد أنك لا تحتاجها، أو انقلها لقرص خارجي.", mode="items", items=items,
                      title_en=f"Screen recordings ({len(items)})",
                      why_en="Screen videos you recorded, including old ones left in a system folder "
                             "after a recording that didn't finish.",
                      effect_en="Make sure you don't need them, or move them to an external drive.")

    def _user_folders(self, users: dict) -> None:
        for path in users["orphaned"]:
            name = Path(path).name
            size, partial = self._size(path, admin=True)
            self._add(id=f"orphan:{name}", title=f"مجلد مستخدم محذوف: {name}", path=path, size=size,
                      level=REVIEW, category="users", admin=True, partial=partial,
                      why=f"مجلد شخصي بقي بعد حذف الحساب «{name}» من هذا الجهاز.",
                      effect="ستُحذف كل ملفات ذلك الحساب نهائياً. انسخ ما تحتاجه منه أولاً.",
                      mode="item", title_en=f"Deleted user's folder: {name}",
                      why_en=f'A home folder left behind after the account "{name}" was removed from this Mac.',
                      effect_en="All files of that account are deleted forever. Copy anything you need first.")
        for path in users["special"]:
            if Path(path).name == "Deleted Users":
                size, partial = self._size(path, admin=True)
                self._add(id="deleted-users", title="نسخ مجلدات لمستخدمين محذوفين", path=path, size=size,
                          level=REVIEW, category="users", admin=True, partial=partial,
                          why="عند حذف حساب قد يحفظ النظام مجلده كملف قرص هنا.",
                          effect="ستفقد هذه النسخ نهائياً. افتحها وانسخ ما تحتاجه أولاً.", mode="contents",
                          title_en="Saved folders of deleted users",
                          why_en="When an account is removed, macOS may save its folder here as a disk image.",
                          effect_en="These copies are lost forever. Open them and copy what you need first.")

    def _snapshots(self, snapshots: list[str]) -> None:
        tm = [s for s in snapshots if "TimeMachine" in s]
        if tm:
            self._add(id="tm-snapshots", title=f"لقطات Time Machine المحلية ({len(tm)})", path="/", size=None,
                      level=REVIEW, category="backups",
                      why="نسخ مؤقتة يحفظها Time Machine على القرص الداخلي حتى يتصل قرص النسخ الخارجي.",
                      effect="يحذفها النظام تلقائياً عند الحاجة للمساحة. حذفها يدوياً يحرر المساحة فوراً.",
                      mode="info", command="tmutil thinlocalsnapshots / 999999999999 4",
                      title_en=f"Local Time Machine snapshots ({len(tm)})",
                      why_en="Temporary backups Time Machine keeps on the internal disk until your backup drive connects.",
                      effect_en="macOS removes them by itself when space is needed. "
                                "Removing them now frees the space right away.")

    def _large_files(self, found: list[dict]) -> None:
        covered = [c[0] for f in self.findings for c in f.claims]
        covered += [f.path for f in self.findings if f.level == KEEP]
        now = time.time()
        found = sorted(found, key=lambda x: -x["size"])
        added = 0
        for item in found:
            path = item["path"]
            if any(is_under(path, c) for c in covered):
                continue
            ext = Path(path).suffix.lower()
            kind, kind_en = next(((ar, en) for ar, en, exts in rules.FILE_KINDS if ext in exts), ("ملف", "file"))
            days = int((now - item["mtime"]) / 86400)
            self._add(id=f"large:{path}", title=Path(path).name, path=path, size=item["size"], level=REVIEW,
                      category="large", why=f"{kind} كبير، آخر تعديل عليه قبل {days} يوماً.",
                      effect="تأكد أنك لا تحتاجه، أو انقله لقرص خارجي قبل حذفه.", mode="item",
                      title_en=Path(path).name, why_en=f"A large {kind_en}, last changed {days} days ago.",
                      effect_en="Make sure you don't need it, or move it to an external drive before deleting.")
            added += 1
            if added >= 30:
                break

    # --- safety & accounting ---------------------------------------------------

    def _apply_protection(self) -> None:
        """Protected apps are never 'safe'. Safe folders never include protected sub-folders."""
        for f in self.findings:
            app = f.app or protected_app(f.path)
            if app:
                f.app = app
                if f.level == SAFE:
                    f.level = REVIEW
            if f.level == SAFE and f.mode == "contents":
                f.excluded += [child for child in self.tree.children(f.path) if protected_app(child)]

    def _dedupe(self) -> None:
        """Subtract nested findings (and excluded folders) from their parents so no byte is counted twice."""
        all_claims = [(f, c[0], c[1] or 0) for f in self.findings for c in f.claims]
        for f in self.findings:
            if f.size is None or f.items:
                continue
            nested = {p: s for g, p, s in all_claims if g is not f and p != f.path and is_under(p, f.path)}
            for p in f.excluded:
                nested.setdefault(p, self.tree.sizes.get(p, 0))
            outer = {p: s for p, s in nested.items() if not any(q != p and is_under(p, q) for q in nested)}
            f.excluded = sorted(outer)
            f.size = max(f.size - sum(outer.values()), 0)

    def _home_breakdown(self, tree: DuTree) -> list[dict]:
        rows, hidden, other = [], 0, 0
        for path, size in tree.children(HOME).items():
            name = Path(path).name
            if name.startswith("."):
                hidden += size
            elif name in HOME_FOLDER_NAMES or size >= 500 * MB:
                rows.append({"name": HOME_FOLDER_NAMES.get(name, name), "path": path, "size": size})
            else:
                other += size
        rows.append({"name": "مجلدات مخفية (إعدادات وأدوات)", "path": f"{HOME}/.*", "size": hidden})
        rows.append({"name": "مجلدات أخرى صغيرة", "path": "", "size": other})
        return sorted((r for r in rows if r["size"] > 0), key=lambda r: -r["size"])
