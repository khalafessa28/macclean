"""Knowledge base: known locations, how safe they are, and plain-Arabic explanations.

Every user-facing string lives here or in ui.py, so wording can be improved in one place.
"""

from __future__ import annotations

from dataclasses import dataclass

SAFE, REVIEW, KEEP = "safe", "review", "keep"

LEVELS = {
    SAFE: {"icon": "🟢", "title": "آمن للحذف", "hint": "ملفات مؤقتة يعيد النظام أو التطبيقات إنشاءها تلقائياً."},
    REVIEW: {"icon": "🟡", "title": "يحتاج قرارك", "hint": "يمكن حذفها غالباً، لكن القرار لك حسب استخدامك."},
    KEEP: {"icon": "🔴", "title": "لا تلمسه", "hint": "مهم للنظام أو لتطبيقاتك. معروض فقط لتعرف أين تذهب المساحة."},
}

CATEGORIES = {
    "caches": "ملفات مؤقتة",
    "developer": "أدوات البرمجة",
    "ai": "أدوات الذكاء الاصطناعي",
    "apps": "بيانات التطبيقات",
    "media": "تسجيلات وخلفيات",
    "downloads": "التنزيلات",
    "large": "ملفات كبيرة",
    "backups": "نسخ احتياطية",
    "users": "مجلدات المستخدمين",
    "system": "النظام",
    "personal": "ملفاتك الشخصية",
}

# Apps the owner relies on. Anything under these paths is never classified as "safe":
# it always needs a separate, explicit decision.
PROTECTED_APPS: dict[str, list[str]] = {
    "Xcode": [
        "~/Library/Developer",
        "~/Library/Caches/com.apple.dt.*",
        "~/Library/Logs/CoreSimulator",
        "/Library/Developer",
        "/Applications/Xcode*.app",
    ],
    "Claude": [
        "~/Library/Application Support/Claude",
        "~/Library/Caches/com.anthropic.*",
        "~/Library/Logs/Claude",
        "~/.claude",
        "/Applications/Claude.app",
    ],
    "PyCharm": [
        "~/Library/Application Support/JetBrains",
        "~/Library/Caches/JetBrains",
        "~/Library/Logs/JetBrains",
        "~/PycharmProjects",
        "/Applications/PyCharm*.app",
    ],
}

MB = 1000**2
GB = 1000**3


@dataclass(frozen=True)
class Rule:
    id: str
    path: str
    title: str
    category: str
    level: str
    why: str
    effect: str
    mode: str = "contents"  # contents: empty the folder | item: remove it | info: never offered for deletion
    command: str | None = None  # shown to advanced users; generated from mode when empty
    admin: bool = False
    min_size: int = 20 * MB
    # (display name, app names, command-line names): lets the report say "this tool is not installed".
    tool: tuple[str, tuple[str, ...], tuple[str, ...]] | None = None


def _r(*args, **kwargs) -> Rule:
    return Rule(*args, **kwargs)


RULES: list[Rule] = [
    # --- 🟢 safe ---------------------------------------------------------
    _r("user-caches", "~/Library/Caches", "ذاكرة التطبيقات المؤقتة", "caches", SAFE,
       "تحفظ التطبيقات هنا ملفات مؤقتة لتعمل أسرع.",
       "يعيد كل تطبيق إنشاء ما يحتاجه تلقائياً. قد يكون أول تشغيل أبطأ قليلاً."),
    _r("updater-caches", "~/Library/Application Support/Caches", "ملفات تحديث التطبيقات المؤقتة", "caches", SAFE,
       "تنزّل بعض التطبيقات (مثل Notion) ملفات تحديثاتها هنا، وتبقى بعد تثبيت التحديث.",
       "لا يتأثر أي تطبيق. يُنزَّل التحديث القادم من جديد عند الحاجة."),
    _r("user-logs", "~/Library/Logs", "سجلات التطبيقات", "caches", SAFE,
       "ملفات نصية تسجّل فيها التطبيقات ما يحدث أثناء عملها، وتفيد فقط عند حل المشاكل.",
       "لا يتأثر أي تطبيق. ستفقد سجلات قديمة لن تحتاجها غالباً."),
    _r("dot-cache", "~/.cache", "ذاكرة أدوات البرمجة المؤقتة", "caches", SAFE,
       "أدوات البرمجة وسطر الأوامر تحفظ هنا ملفات مؤقتة.",
       "تُنزَّل أو تُنشأ من جديد عند الحاجة."),
    _r("uv-cache", "~/.cache/uv", "ذاكرة uv المؤقتة (حزم Python)", "caches", SAFE,
       "نسخ من حزم Python التي نزّلها uv لتسريع التثبيت.",
       "ستُنزَّل الحزم من جديد عند تثبيتها مرة أخرى.", mode="item", command="uv cache clean"),
    _r("pip-cache", "~/Library/Caches/pip", "ذاكرة pip المؤقتة (حزم Python)", "caches", SAFE,
       "نسخ من حزم Python التي نزّلها pip.",
       "ستُنزَّل الحزم من جديد عند الحاجة.", mode="item", command="python3 -m pip cache purge"),
    _r("npm-cache", "~/.npm/_cacache", "ذاكرة npm المؤقتة", "caches", SAFE,
       "نسخ من حزم JavaScript التي نزّلها npm.",
       "ستُنزَّل الحزم من جديد عند الحاجة.", mode="item", command="npm cache clean --force"),
    _r("npx-cache", "~/.npm/_npx", "أدوات npx المؤقتة", "caches", SAFE,
       "أدوات شغّلتها عبر npx وبقيت محفوظة.",
       "ستُنزَّل الأداة من جديد إذا شغّلتها مرة أخرى.", mode="item"),
    _r("pnpm-store", "~/Library/pnpm/store", "مخزن حزم pnpm", "caches", SAFE,
       "نسخ مشتركة من حزم JavaScript يستخدمها pnpm.",
       "تُحذف الحزم غير المستخدمة فقط.", mode="item", command="pnpm store prune",
       tool=("pnpm", (), ("pnpm",))),
    _r("gradle-cache", "~/.gradle/caches", "ذاكرة Gradle المؤقتة", "caches", SAFE,
       "ملفات مؤقتة لأداة بناء مشاريع Java و Android.",
       "تُنزَّل من جديد عند بناء المشروع التالي."),
    _r("conda-pkgs", "~/.conda/pkgs", "حزم conda المحفوظة", "caches", SAFE,
       "نسخ من الحزم التي ثبّتها conda.",
       "البيئات المثبتة لا تتأثر.", mode="item", command="conda clean --all",
       tool=("conda", ("Anaconda-Navigator",), ("conda",))),
    _r("mail-downloads", "~/Library/Containers/com.apple.mail/Data/Library/Mail Downloads",
       "مرفقات البريد التي فتحتها", "caches", SAFE,
       "عندما تفتح مرفقاً في تطبيق Mail يحفظ نسخة منه هنا.",
       "المرفق الأصلي يبقى داخل الرسالة ويمكنك فتحه مرة أخرى."),
    _r("trash", "~/.Trash", "سلة المهملات", "caches", SAFE,
       "ملفات حذفتها سابقاً وما زالت تشغل مساحة.",
       "تُحذف نهائياً ولا يمكن استرجاعها. راجع محتوى السلة أولاً.", mode="item",
       command="osascript -e 'tell application \"Finder\" to empty trash'"),

    # --- 🟡 Xcode (protected) ------------------------------------------------
    _r("xcode-derived", "~/Library/Developer/Xcode/DerivedData", "ملفات بناء Xcode المؤقتة (DerivedData)",
       "developer", REVIEW,
       "يحفظ Xcode هنا نتائج بناء مشاريعك لتسريع البناء التالي.",
       "تُعاد تلقائياً، لكن أول بناء لكل مشروع سيكون أبطأ."),
    _r("xcode-archives", "~/Library/Developer/Xcode/Archives", "أرشيفات تطبيقاتك (Archives)", "developer", REVIEW,
       "نسخ من التطبيقات التي صدّرتها أو رفعتها للمتجر.",
       "ستفقد ملفات تحليل الأعطال لتلك النسخ. احذف القديم فقط."),
    _r("xcode-ios-support", "~/Library/Developer/Xcode/iOS DeviceSupport", "ملفات دعم أجهزة iPhone", "developer", REVIEW,
       "ينسخها Xcode عند توصيل iPhone لتشغيل التطبيقات عليه، لكل إصدار iOS.",
       "تُنشأ من جديد عند توصيل الجهاز. الإصدارات القديمة غالباً لا تحتاجها."),
    _r("xcode-watch-support", "~/Library/Developer/Xcode/watchOS DeviceSupport", "ملفات دعم ساعة Apple", "developer", REVIEW,
       "ينسخها Xcode عند تشغيل التطبيقات على الساعة.",
       "تُنشأ من جديد عند الحاجة."),
    _r("xcode-previews", "~/Library/Developer/Xcode/UserData/Previews", "ملفات معاينة SwiftUI", "developer", REVIEW,
       "أجهزة محاكاة صغيرة يستخدمها Xcode لعرض معاينات الواجهات.",
       "تُنشأ من جديد عند فتح المعاينة، وأول مرة ستكون أبطأ."),
    _r("xcode-caches", "~/Library/Caches/com.apple.dt.Xcode", "ذاكرة Xcode المؤقتة", "developer", REVIEW,
       "ملفات مؤقتة يستخدمها Xcode أثناء العمل.",
       "يعيد Xcode إنشاءها. أغلق Xcode قبل الحذف."),
    _r("sim-devices", "~/Library/Developer/CoreSimulator/Devices", "أجهزة المحاكاة وبياناتها", "developer", REVIEW,
       "كل جهاز محاكاة (iPhone أو iPad وهمي) يحفظ تطبيقاته وبياناته هنا.",
       "ستُحذف التطبيقات والبيانات داخل أجهزة المحاكاة. يمكن إنشاؤها من جديد من Xcode.",
       mode="info", command="xcrun simctl delete unavailable"),
    _r("sim-caches", "~/Library/Developer/CoreSimulator/Caches", "ذاكرة المحاكي المؤقتة", "developer", REVIEW,
       "ملفات يجهّزها المحاكي لتسريع التشغيل.",
       "تُعاد عند تشغيل المحاكي، وأول تشغيل سيكون أبطأ."),
    _r("swift-toolchains", "~/Library/Developer/Toolchains", "نسخ إضافية من لغة Swift", "developer", REVIEW,
       "نسخ من Swift ثبّتها بنفسك (غالباً عبر swiftly)، منفصلة عن Swift الموجودة داخل Xcode.",
       "لن تتوفر هذه النسخ. Xcode لا يتأثر.", mode="info", command="swiftly uninstall <version>"),

    # --- 🟡 PyCharm / JetBrains (protected) --------------------------------
    _r("jetbrains-caches", "~/Library/Caches/JetBrains", "ذاكرة PyCharm المؤقتة", "developer", REVIEW,
       "فهارس المشاريع التي يبنيها PyCharm ليعمل البحث والإكمال التلقائي بسرعة.",
       "سيعيد PyCharm فهرسة مشاريعك عند فتحها (يأخذ بعض الوقت). الطريقة الأفضل: من داخل PyCharm اختر File ثم Invalidate Caches."),

    # --- 🟡 Claude (protected) ------------------------------------------------
    _r("claude-vm", "~/Library/Application Support/Claude/vm_bundles", "الآلة الافتراضية لتطبيق Claude", "ai", REVIEW,
       "يستخدمها تطبيق Claude لتشغيل المهام في بيئة معزولة.",
       "سيعيد التطبيق تنزيلها عند الحاجة (عدة GB). أغلق Claude قبل الحذف.", mode="item"),
    _r("claude-caches", "~/Library/Caches/com.anthropic.claudefordesktop", "ذاكرة تطبيق Claude المؤقتة", "ai", REVIEW,
       "ملفات مؤقتة لتطبيق Claude.",
       "يعيد التطبيق إنشاءها. أغلق Claude قبل الحذف."),

    # --- 🟡 other developer data -------------------------------------------
    _r("vscode-extensions", "~/.vscode/extensions", "إضافات VS Code", "developer", REVIEW,
       "الإضافات التي ثبّتها في VS Code، وقد تبقى نسخ قديمة منها.",
       "ستفقد الإضافات. الأفضل حذف غير المستخدم منها من داخل VS Code.", mode="info",
       tool=("VS Code", ("Visual Studio Code",), ("code",))),
    _r("uv-pythons", "~/.local/share/uv/python", "نسخ Python المثبتة عبر uv", "developer", REVIEW,
       "نسخ كاملة من Python نزّلها uv لمشاريعك.",
       "المشاريع التي تحتاج نسخة محذوفة ستنزّلها من جديد تلقائياً.", mode="info",
       command="uv python uninstall <version>"),
    _r("docker-disk", "~/Library/Containers/com.docker.docker/Data/vms", "قرص Docker", "developer", REVIEW,
       "يحفظ Docker هنا كل الصور والحاويات التي نزّلتها.",
       "ستفقد الصور والحاويات. الأفضل التنظيف من داخل Docker لحذف غير المستخدم فقط.", mode="info",
       command="docker system prune -a", tool=("Docker", ("Docker",), ("docker",))),
    _r("android-avd", "~/.android/avd", "أجهزة محاكاة Android", "developer", REVIEW,
       "أجهزة Android وهمية أنشأتها لتجربة التطبيقات.",
       "ستُحذف الأجهزة وبياناتها. يمكن إنشاؤها من Android Studio.",
       tool=("Android Studio", ("Android Studio",), ())),
    _r("android-sdk", "~/Library/Android/sdk", "أدوات Android SDK", "developer", REVIEW,
       "أدوات وأنظمة Android التي يحتاجها Android Studio.",
       "لن تعمل مشاريع Android حتى تنزّلها من جديد.", mode="info",
       tool=("Android Studio", ("Android Studio",), ())),

    # --- 🟡 AI models ---------------------------------------------------------
    _r("ollama-models", "~/.ollama/models", "نماذج Ollama", "ai", REVIEW,
       "نماذج ذكاء اصطناعي نزّلتها لتعمل على جهازك، وحجمها كبير عادة.",
       "ستحتاج لتنزيل النموذج من جديد إذا أردته.", mode="info", command="ollama rm <model>",
       tool=("Ollama", ("Ollama",), ("ollama",))),
    _r("hf-cache", "~/.cache/huggingface", "نماذج Hugging Face", "ai", REVIEW,
       "نماذج وبيانات نزّلتها مكتبات Python من موقع Hugging Face.",
       "ستُنزَّل من جديد عند تشغيل الكود الذي يحتاجها.", mode="item"),

    # --- 🟡 media / backups -------------------------------------------------
    _r("aerials", "~/Library/Application Support/com.apple.wallpaper/aerials", "خلفيات الشاشة المتحركة (Aerial)", "media", REVIEW,
       "فيديوهات خلفيات وشاشات توقف نزّلها النظام.",
       "إذا كانت إحداها خلفيتك الحالية سيعيد النظام تنزيلها فقط."),
    _r("aerials-system", "/Library/Application Support/com.apple.idleassetsd/Customer", "خلفيات متحركة (نسخة النظام)", "media", REVIEW,
       "فيديوهات شاشات توقف نزّلها النظام لكل المستخدمين.",
       "يعيد النظام تنزيل ما تستخدمه فقط.", admin=True),
    _r("ios-backups", "~/Library/Application Support/MobileSync/Backup", "نسخ iPhone و iPad الاحتياطية", "backups", REVIEW,
       "نسخ احتياطية لأجهزتك حفظها Finder على هذا الجهاز.",
       "ستفقد هذه النسخ. احذف القديمة فقط من Finder: اختر الجهاز ثم «إدارة النسخ الاحتياطية».", mode="info"),
    _r("system-caches", "/Library/Caches", "ذاكرة النظام المؤقتة", "caches", REVIEW,
       "ملفات مؤقتة مشتركة بين كل المستخدمين.",
       "يعيد النظام إنشاءها. تحتاج كلمة مرور المدير للحذف.", admin=True),

    # --- 🔴 keep (explanations only) ------------------------------------------
    _r("photos-library", "~/Pictures/Photos Library.photoslibrary", "مكتبة الصور", "personal", KEEP,
       "كل صورك وفيديوهاتك في تطبيق الصور.",
       "ستفقد صورك. لتوفير مساحة فعّل «تحسين تخزين Mac» في إعدادات تطبيق الصور.", mode="info", min_size=500 * MB),
    _r("icloud-drive", "~/Library/Mobile Documents", "ملفات iCloud Drive", "personal", KEEP,
       "ملفاتك المتزامنة مع iCloud.",
       "تُحذف من iCloud ومن كل أجهزتك أيضاً.", mode="info", min_size=500 * MB),
    _r("mail-data", "~/Library/Mail", "رسائل البريد", "personal", KEEP,
       "كل رسائل تطبيق Mail ومرفقاتها.",
       "ستفقد رسائلك. لتوفير مساحة احذف الرسائل الكبيرة من داخل تطبيق Mail.", mode="info", min_size=500 * MB),
    _r("messages-data", "~/Library/Messages", "تطبيق الرسائل", "personal", KEEP,
       "محادثاتك والصور والفيديوهات المرسلة فيها.",
       "ستفقد محادثاتك. لتوفير مساحة: من إعدادات تطبيق الرسائل اختر مدة أقصر في «الاحتفاظ بالرسائل».",
       mode="info", min_size=500 * MB),
    _r("music-library", "~/Music/Music", "مكتبة الموسيقى", "personal", KEEP,
       "ملفات الموسيقى في تطبيق Music.",
       "ستفقد مكتبة الموسيقى. أدرها من داخل تطبيق Music.", mode="info", min_size=500 * MB),
    _r("claude-data", "~/Library/Application Support/Claude", "بيانات تطبيق Claude", "ai", KEEP,
       "إعدادات تطبيق Claude ومحادثاته المحلية وإضافاته.",
       "يعود التطبيق لحالة أول تثبيت.", mode="info", min_size=300 * MB),
    _r("claude-code-data", "~/.claude", "بيانات Claude Code", "ai", KEEP,
       "إعدادات Claude Code وذاكرته وسجل الجلسات.",
       "تُمسح إعداداتك وذاكرة المشاريع.", mode="info", min_size=300 * MB),
    _r("jetbrains-data", "~/Library/Application Support/JetBrains", "إعدادات PyCharm", "developer", KEEP,
       "إعدادات PyCharm وإضافاته للنسخة التي تستخدمها.",
       "يعود PyCharm لحالة أول تثبيت.", mode="info", min_size=300 * MB),
    _r("xcode-app", "/Applications/Xcode.app", "تطبيق Xcode", "developer", KEEP,
       "بيئة تطوير تطبيقات Apple.",
       "لن تستطيع تطوير تطبيقات Apple حتى تثبّته من جديد.", mode="info", min_size=500 * MB),
    _r("clt", "/Library/Developer/CommandLineTools", "أدوات المطوّر الأساسية", "developer", KEEP,
       "أدوات مثل git و python3 يعتمد عليها الترمينال وبرامج كثيرة.",
       "يتعطل git وأدوات البرمجة.", mode="info", min_size=500 * MB),
    _r("var-folders", "/private/var/folders", "ملفات النظام المؤقتة", "system", KEEP,
       "مساحة مؤقتة يديرها النظام لكل مستخدم.",
       "النظام يُنظفها بنفسه، خاصة بعد إعادة التشغيل.", mode="info", admin=True, min_size=500 * MB),
]

# Hidden folders in your home that belong to known tools. Used to tell
# whether a folder is a leftover from something no longer installed.
# folder name -> (display name, category, app names, command-line names)
DOT_TOOLS: dict[str, tuple[str, str, tuple[str, ...], tuple[str, ...]]] = {
    ".lmstudio": ("LM Studio", "ai", ("LM Studio",), ("lms",)),
    ".ollama": ("Ollama", "ai", ("Ollama",), ("ollama",)),
    ".cursor": ("Cursor", "ai", ("Cursor",), ("cursor",)),
    ".antigravity-ide": ("Antigravity", "ai", ("Antigravity",), ()),
    ".antigravity": ("Antigravity", "ai", ("Antigravity",), ()),
    ".blackbox-editor": ("BLACKBOX AI", "ai", ("BLACKBOX",), ()),
    ".gemini": ("Gemini CLI", "ai", (), ("gemini",)),
    ".codex": ("Codex", "ai", ("Codex",), ("codex",)),
    ".cline": ("Cline", "ai", (), ("cline",)),
    ".copilot": ("GitHub Copilot", "ai", (), ("copilot",)),
    ".opencode": ("OpenCode", "ai", (), ("opencode",)),
    ".junie": ("Junie", "ai", ("PyCharm", "IntelliJ"), ("junie",)),
    ".continue": ("Continue", "ai", (), ()),
    ".cagent": ("cagent", "ai", ("Docker",), ("cagent",)),
    ".clawdbot": ("Clawdbot", "ai", (), ("clawdbot",)),
    ".windsurf": ("Windsurf", "ai", ("Windsurf",), ("windsurf",)),
    ".codeium": ("Codeium", "ai", ("Windsurf",), ()),
    ".vscode": ("VS Code", "developer", ("Visual Studio Code",), ("code",)),
    ".vscode-shared": ("VS Code", "developer", ("Visual Studio Code",), ("code",)),
    ".docker": ("Docker", "developer", ("Docker",), ("docker",)),
    ".android": ("Android Studio", "developer", ("Android Studio",), ("adb",)),
    ".gradle": ("Gradle", "developer", ("Android Studio",), ("gradle",)),
    ".expo": ("Expo", "developer", (), ("expo",)),
    ".anaconda": ("Anaconda", "developer", ("Anaconda-Navigator",), ("conda",)),
    ".conda": ("conda", "developer", ("Anaconda-Navigator",), ("conda",)),
    ".knime": ("KNIME", "developer", ("KNIME",), ()),
    ".swiftpm": ("Swift Package Manager", "developer", ("Xcode",), ("swift",)),
    ".swiftly": ("swiftly", "developer", (), ("swiftly",)),
    ".nvm": ("nvm (Node.js)", "developer", (), ("node",)),
    ".npm": ("npm", "developer", (), ("npm",)),
    ".cargo": ("Rust", "developer", (), ("cargo",)),
    ".rustup": ("Rust", "developer", (), ("rustup",)),
    ".thinkorswim": ("thinkorswim", "apps", ("thinkorswim",), ()),
    ".FlashPrint": ("FlashPrint", "apps", ("FlashPrint",), ()),
}

# Hidden folders that must never be suggested for removal.
DOT_KEEP = {".ssh", ".gnupg", ".config", ".local", ".zsh_sessions", ".Trash", ".cache", ".claude"}

# Sub-folders used by Electron apps (VS Code, Cursor, Slack...) for disposable caches.
ELECTRON_CACHE_DIRS = ("Cache", "Code Cache", "GPUCache", "CachedData", "CachedExtensionVSIXs",
                       "DawnGraphiteCache", "DawnWebGPUCache", "Service Worker")

FILE_KINDS = {
    "فيديو": (".mov", ".mp4", ".m4v", ".mkv", ".avi", ".webm"),
    "صورة قرص أو ملف تثبيت": (".dmg", ".iso", ".img", ".pkg", ".xip"),
    "ملف مضغوط": (".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".xz", ".bz2"),
    "قرص آلة افتراضية": (".utm", ".vmdk", ".qcow2", ".vdi", ".pvm", ".vhd", ".vhdx", ".raw", ".sparseimage", ".sparsebundle"),
    "نموذج ذكاء اصطناعي": (".gguf", ".safetensors", ".bin", ".pt", ".pth", ".ckpt", ".onnx", ".mlmodel", ".mlx"),
}

INSTALLER_EXTS = (".dmg", ".pkg", ".iso", ".xip")

# Folders on the Data volume, with a plain name for the "where did the space go" chart.
AREA_NAMES = {
    "Applications": "التطبيقات",
    "Library": "ملفات مشتركة بين التطبيقات (Library)",
    "System": "ملفات يُنزّلها النظام (محاكيات، لغات، Siri)",
    "private": "ملفات النظام الداخلية",
    "opt": "برامج Homebrew",
    "usr": "أدوات إضافية (usr/local)",
    "MobileSoftwareUpdate": "ملفات تحديث النظام",
    ".Spotlight-V100": "فهرس البحث Spotlight",
    ".DocumentRevisions-V100": "نسخ المستندات المحفوظة تلقائياً",
    ".fseventsd": "سجل تغييرات الملفات",
}

# --- Running programs (memory and CPU) ---------------------------------------------
# Levels reuse SAFE/REVIEW/KEEP, with wording that fits closing a program instead of deleting.

PROC_LEVELS = {
    SAFE: {"icon": "🟢", "title": "يمكن إغلاقه",
           "hint": "تطبيقات عادية. الإغلاق مثل الضغط على Cmd+Q: يسألك التطبيق عن حفظ عملك أولاً، ويمكنك فتحه من جديد متى شئت."},
    REVIEW: {"icon": "🟡", "title": "أغلقه بحذر",
             "hint": "برامج تعمل في الخلفية أو تطبيقات محمية. إيقافها قد يقطع عملاً جارياً."},
    KEEP: {"icon": "🔴", "title": "لا تغلقه",
           "hint": "جزء من نظام macOS أو يعمل لحساب النظام. معروض فقط لتفهم أين تذهب الذاكرة والمعالج."},
}

# kind -> (why, effect). {name} is the program's name.
PROC_GENERIC = {
    "app": ("تطبيق {name} المفتوح على جهازك.",
            "الإغلاق مثل الضغط على Cmd+Q: يسألك التطبيق عن حفظ عملك قبل أن يُغلق، ويمكنك فتحه من جديد متى شئت."),
    "background": ("برنامج «{name}» يعمل في الخلفية بدون نافذة، شغّلته أنت أو أحد برامجك.",
                   "يتوقف ما يقوم به الآن، وقد يعود للعمل وحده إن كان مضبوطاً ليبدأ تلقائياً."),
    "system": ("جزء من نظام macOS أو خدمة يديرها النظام.",
               "لا تغلقه. النظام يحتاجه، وغالباً يعيد تشغيله وحده إن توقف."),
    "other": ("يعمل لحساب النظام أو لمستخدم آخر على هذا الجهاز.",
              "لا يمكن إغلاقه من حسابك، والنظام يحتاجه غالباً."),
    "self": ("النافذة التي تستخدمها الآن لتشغيل هذه الأداة.",
             "إغلاقه يغلق هذه الأداة أيضاً، لذلك لا يُعرض للإغلاق من هنا."),
}

PROC_NOTES = {
    "electron": "مبني على تقنية المتصفح (Electron)، لذلك يستهلك ذاكرة أكثر من تطبيق عادي.",
    "terminal": "شغّلته من نافذة ترمينال.",
    "many": "يتكون من {count} عملية تعمل معاً.",
}

LOGIN_ITEMS_TIP = ("إذا عاد البرنامج للعمل بعد كل تشغيل للجهاز: افتح إعدادات النظام ← عام ← "
                   "«عناصر تسجيل الدخول والإضافات» وأوقفه من هناك.")


@dataclass(frozen=True)
class ProcessRule:
    names: tuple[str, ...]  # program names, app names or bundle ids, or paths (with "/"); case-insensitive, * allowed
    title: str  # empty: use the program's own name. A title in English letters also replaces the name.
    why: str
    effect: str
    tip: str = ""
    closable: bool = True  # False: never offered for closing, even when it runs under your account
    app: str | None = None  # protected app it belongs to (see PROTECTED_APPS)


def _p(*args, **kwargs) -> ProcessRule:
    return ProcessRule(*args, **kwargs)


PROCESS_RULES: list[ProcessRule] = [
    _p(("kernel_task",), "نواة النظام (kernel_task)",
       "قلب نظام macOS، يدير الذاكرة والأجهزة وكل البرامج. عندما يسخن الجهاز يحجز وقتاً من المعالج عمداً "
       "ليبرّده، لذلك قد تراه يستهلك المعالج بكثرة.",
       "لا يمكن إغلاقه، فهو النظام نفسه.",
       "إذا استهلك المعالج كثيراً فالجهاز غالباً ساخن: أغلق التطبيقات الثقيلة، ولا تضع الجهاز على سطح "
       "يغطي فتحات التهوية مثل السرير أو الوسادة.", closable=False),
    _p(("WindowServer",), "خادم النوافذ (WindowServer)",
       "يرسم كل ما تراه على الشاشة: النوافذ والمؤشر والحركة. يزيد استهلاكه مع كثرة النوافذ المفتوحة والشاشات الخارجية.",
       "إغلاقه يسجّل خروجك فوراً وتضيع كل الأعمال غير المحفوظة.",
       "أغلق النوافذ التي لا تحتاجها، ومن إعدادات النظام ← تسهيلات الاستخدام ← العرض فعّل «تقليل الحركة» "
       "و«تقليل الشفافية».", closable=False),
    _p(("launchd",), "مُشغّل البرامج (launchd)",
       "أول برنامج يبدأ عند تشغيل الجهاز، ويشغّل كل البرامج والخدمات الأخرى.",
       "لا يمكن إغلاقه.", closable=False),
    _p(("mds", "mds_stores", "mdworker", "mdworker_shared", "mdsync", "corespotlightd", "Spotlight"),
       "فهرسة البحث (Spotlight)",
       "يقرأ ملفاتك ليعمل البحث بسرعة. يعمل بكثافة بعد تحديث النظام أو نسخ ملفات كثيرة.",
       "النظام يعيد تشغيله فوراً، فلا فائدة من إغلاقه.",
       "اتركه حتى ينتهي وسيهدأ وحده. لمنع فهرسة مجلد كبير (مثل مجلد مشاريع أو نسخ احتياطية) أضفه في "
       "إعدادات النظام ← Spotlight ← «خصوصية البحث».", closable=False),
    _p(("photoanalysisd", "mediaanalysisd", "photolibraryd", "cloudphotod"), "تحليل الصور",
       "تطبيق الصور يحلل صورك ليتعرّف على الوجوه والأماكن والنصوص، ويزامنها مع iCloud.",
       "يعيد النظام تشغيله لاحقاً ليكمل عمله.",
       "يعمل غالباً والجهاز متصل بالشاحن وغير مستخدم، وينتهي وحده. اترك الجهاز متصلاً بالشاحن ليلة واحدة.",
       closable=False),
    _p(("backupd", "backupd-helper"), "النسخ الاحتياطي (Time Machine)",
       "Time Machine ينسخ ملفاتك احتياطياً.",
       "إيقافه بالقوة قد يُفسد النسخة الجارية.",
       "انتظر حتى تنتهي النسخة، أو أوقفها بأمان من أيقونة Time Machine في الشريط العلوي.", closable=False),
    _p(("bird", "cloudd", "fileproviderd"), "مزامنة iCloud",
       "ينقل ملفاتك بين الجهاز و iCloud.",
       "يعيد النظام تشغيله فوراً.",
       "يهدأ بعد انتهاء المزامنة. إن بقي مشغولاً طويلاً فتأكد من الاتصال بالإنترنت ومن وجود مساحة كافية في iCloud.",
       closable=False),
    _p(("softwareupdated", "UpdateBrainService", "com.apple.MobileSoftwareUpdate.UpdateBrainService"), "تحديث النظام",
       "يبحث عن تحديثات macOS وينزّلها ويجهّزها.",
       "إيقافه قد يُفسد تحديثاً قيد التجهيز.",
       "اترك التحديث يكتمل، ثم أعد تشغيل الجهاز لتثبيته.", closable=False),
    _p(("XprotectService", "XProtect*", "syspolicyd"), "الحماية من البرامج الضارة",
       "يفحص التطبيقات والملفات الجديدة ليتأكد أنها آمنة.",
       "النظام يحتاجه لحمايتك.",
       "يعمل قليلاً بعد تثبيت تطبيقات أو فتح ملفات جديدة ثم يهدأ.", closable=False),
    _p(("nsurlsessiond",), "التنزيل في الخلفية",
       "ينزّل ملفات في الخلفية للنظام والتطبيقات، مثل iCloud والتحديثات.",
       "يعيد النظام تشغيله فوراً.", closable=False),
    _p(("com.apple.WebKit.*",), "صفحات ويب مفتوحة",
       "كل تبويب مفتوح في Safari (أو تطبيق يعرض صفحات ويب) يعمل كبرنامج منفصل يحمل الصفحة وصورها وفيديوهاتها.",
       "إغلاقه من هنا يُفرغ الصفحة وتظهر رسالة خطأ في التبويب.",
       "أغلق التبويبات التي لا تحتاجها من داخل Safari.", closable=False),
    _p(("Finder", "com.apple.finder"), "Finder",
       "يعرض ملفاتك وسطح المكتب.",
       "يعيد النظام فتحه تلقائياً.",
       "إذا علِق: اضغط Option+Cmd+Esc، اختر Finder، ثم «إعادة التشغيل».", closable=False),
    _p(("Dock", "com.apple.dock"), "شريط التطبيقات (Dock)",
       "شريط التطبيقات وتبديل النوافذ و Mission Control.",
       "يعود تلقائياً بعد ثوانٍ.", closable=False),
    _p(("com.apple.Virtualization.VirtualMachine",), "آلة افتراضية",
       "حاسوب كامل يعمل داخل جهازك، شغّله تطبيق مثل Docker أو UTM أو Claude. يحجز كمية ثابتة من الذاكرة طوال عمله.",
       "إغلاقه بالقوة يشبه فصل الكهرباء عن ذلك الحاسوب.",
       "أغلق التطبيق الذي شغّله، أو أوقف الآلة من داخله.", closable=False),
    _p(("com.apple.CoreSimulator.*", "launchd_sim", "com.apple.iphonesimulator", "Simulator"), "محاكي iPhone",
       "أجهزة iPhone و iPad وهمية يشغّلها Xcode لتجربة التطبيقات.",
       "تتوقف التطبيقات داخل المحاكي.",
       "أغلق تطبيق Simulator، أو اكتب في الترمينال: xcrun simctl shutdown all", closable=False, app="Xcode"),
    _p(("com.google.Chrome", "com.microsoft.edgemac", "com.brave.Browser", "company.thebrowser.Browser",
        "org.mozilla.firefox", "com.operasoftware.Opera", "com.vivaldi.Vivaldi"), "",
       "متصفح. كل تبويب وإضافة فيه تعمل كبرنامج منفصل، لذلك يستهلك ذاكرة أكبر كلما زادت التبويبات.",
       "تُغلق كل التبويبات. معظم المتصفحات تعيد فتحها عند التشغيل التالي.",
       "أغلق التبويبات التي لا تحتاجها، وعطّل الإضافات غير المستخدمة. في Chrome فعّل «توفير الذاكرة» من "
       "الإعدادات ← الأداء."),
    _p(("com.docker.docker", "com.docker.backend", "com.docker.virtualization", "com.docker.hyperkit"), "Docker",
       "Docker يشغّل آلة افتراضية تحجز ذاكرة ثابتة حتى لو لم تكن تستخدم أي حاوية.",
       "تتوقف كل الحاويات التي تعمل الآن.",
       "قلل الذاكرة المخصصة من إعدادات Docker ← Resources، وأغلقه عندما لا تحتاجه."),
    _p(("ollama", "com.electron.ollama"), "Ollama",
       "يشغّل نماذج ذكاء اصطناعي على جهازك. النموذج المحمّل يحجز ذاكرة كبيرة.",
       "تتوقف الإجابة الجارية ويُفرغ النموذج من الذاكرة.",
       "يُفرغ Ollama النموذج وحده بعد دقائق من عدم الاستخدام، أو أغلقه من أيقونته في الشريط العلوي."),
    _p(("ai.elementlabs.lmstudio", "LM Studio"), "LM Studio",
       "يشغّل نماذج ذكاء اصطناعي على جهازك. النموذج المحمّل يحجز ذاكرة كبيرة.",
       "يُفرغ النموذج من الذاكرة.",
       "أفرغ النموذج (Eject) من داخل LM Studio عندما تنتهي."),
    _p(("node", "python*", "java", "ruby", "php", "deno", "bun"), "",
       "برنامج مكتوب بلغة برمجة يعمل في الخلفية، غالباً خادم تطوير أو أداة شغّلتها أنت أو أحد برامجك.",
       "يتوقف ما يقوم به الآن، مثل موقع تجريبي أو عملية بناء.",
       "إن شغّلته من نافذة ترمينال فأوقفه منها بالضغط على Control+C."),
    _p(("com.anthropic.claudefordesktop",), "Claude",
       "تطبيق Claude على سطح المكتب. عندما ينفّذ مهام يشغّل آلة افتراضية تظهر كبرنامج منفصل باسم «آلة افتراضية».",
       "الإغلاق مثل الضغط على Cmd+Q. تتوقف أي مهمة يعمل عليها الآن، ويمكنك فتحه من جديد متى شئت.",
       app="Claude"),
    _p(("claude", "*/claude/versions/*"), "Claude Code",
       "مساعد Claude Code يعمل في نافذة ترمينال.",
       "تتوقف المحادثة أو المهمة الجارية فيه.",
       "أنهِه من نافذته بكتابة /exit أو بالضغط على Control+C.", app="Claude"),
    _p(("com.getdropbox.dropbox", "com.microsoft.OneDrive", "com.google.drivefs"), "",
       "يزامن ملفاتك مع التخزين السحابي، ويستهلك أكثر أثناء رفع أو تنزيل ملفات كثيرة.",
       "تتوقف المزامنة حتى تفتحه من جديد.",
       "يهدأ بعد انتهاء المزامنة، ويمكنك إيقافها مؤقتاً من أيقونته في الشريط العلوي."),
]

# --- Messages shown outside the browser (macOS notifications display Arabic correctly) ---

LOW_SPACE_TITLE = "مساحة القرص منخفضة"
LOW_SPACE_MESSAGE = "بقي {free} فقط. فتحت لك فحصاً في Terminal يعرض ما يمكنك حذفه."
