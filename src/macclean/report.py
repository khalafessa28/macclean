"""Arabic HTML report: what a cleanup did, and the full explanation of every item of the scan.

macOS Terminal cannot display Arabic reliably (letters get dropped or reordered), so all
explanations live here, in a right-to-left page that opens in the browser after each cleanup.
"""

from __future__ import annotations

import re
from datetime import datetime
from html import escape
from pathlib import Path

from macclean import __version__, cleaner
from macclean.rules import GB, KEEP, LEVELS, LOGIN_ITEMS_TIP, MB, PROC_LEVELS, REVIEW, SAFE
from macclean.store import APP_DIR
from macclean.util import human, human_memory, run, tilde

REPORTS_DIR = APP_DIR / "reports"
MONTHS = ["يناير", "فبراير", "مارس", "أبريل", "مايو", "يونيو", "يوليو", "أغسطس", "سبتمبر", "أكتوبر",
          "نوفمبر", "ديسمبر"]


def arabic_date(iso: str) -> str:
    d = datetime.fromisoformat(iso)
    hour = d.hour % 12 or 12
    period = "صباحاً" if d.hour < 12 else "مساءً"
    return f"{d.day} {MONTHS[d.month - 1]} {d.year}، الساعة {hour}:{d.minute:02d} {period}"


def arabic_duration(seconds: int) -> str:
    m, s = divmod(int(seconds), 60)
    return f"{m} دقيقة و{s} ثانية" if m else f"{s} ثانية"


def _size(n: int | None) -> str:
    return f'<span class="num" dir="ltr">{escape(human(n))}</span>'


def _mem(n: int) -> str:
    return f'<span class="num" dir="ltr">{escape(human_memory(n))}</span>'


def _ltr(text: str) -> str:
    return f'<code dir="ltr">{escape(text)}</code>'


def _items(n: int) -> str:
    """'n items' in natural Arabic."""
    if n == 1:
        return "عنصر واحد"
    if n == 2:
        return "عنصران"
    return f"{n} عناصر" if 3 <= n <= 10 else f"{n} عنصراً"


# --- sections -------------------------------------------------------------------

def _disk(scan: dict, diff: dict | None) -> str:
    d = scan["disk"]
    pct = d["used"] / d["total"] if d["total"] else 0
    tone = "ok" if pct < 0.7 else "warn" if pct < 0.85 else "bad"
    change = ""
    if diff:
        delta = diff["free_delta"]
        when = "اليوم" if diff["days"] == 0 else f"قبل {diff['days']} يوماً"
        if abs(delta) < 200 * MB:
            text = "لم تتغير المساحة المتاحة تقريباً"
        elif delta > 0:
            text = f"زادت المساحة المتاحة {_size(delta)}"
        else:
            text = f"نقصت المساحة المتاحة {_size(-delta)}"
        change = f'<p class="change">منذ آخر فحص ({when}): {text}</p>'
    return f"""
<section>
  <h2>حالة القرص</h2>
  <div class="gauge {tone}"><div style="width:{pct * 100:.1f}%"></div></div>
  <p class="gauge-label"><strong>{pct:.0%}</strong> من القرص ممتلئ</p>
  <div class="tiles">
    <div class="tile"><span>المستخدم</span>{_size(d['used'])}</div>
    <div class="tile"><span>المتاح</span>{_size(d['free'])}</div>
    <div class="tile"><span>السعة الكلية</span>{_size(d['total'])}</div>
  </div>
  {change}
  <p class="muted">قد يعرض Finder مساحة متاحة أكبر قليلاً، لأنه يحسب ملفات يستطيع النظام حذفها بنفسه عند الحاجة.</p>
</section>"""


def _summary(scan: dict) -> str:
    counts = {lvl: sum(1 for f in scan["findings"] if f["level"] == lvl) for lvl in (SAFE, REVIEW, KEEP)}
    tiles = []
    for lvl in (SAFE, REVIEW, KEEP):
        meta = LEVELS[lvl]
        value = _size(scan["totals"][lvl]) if lvl != KEEP else f'<span class="num">{counts[lvl]}</span>'
        caption = "يمكنك توفيرها" if lvl != KEEP else "عناصر للمعرفة فقط"
        tiles.append(f'<a class="tile level-{lvl}" href="#{lvl}"><span>{meta["icon"]} {meta["title"]}</span>'
                     f'{value}<small>{caption}</small></a>')
    return f'<section><h2>الخلاصة</h2><div class="tiles">{"".join(tiles)}</div></section>'


def _breakdown(scan: dict) -> str:
    used = scan["disk"]["used"] or 1
    system_size = sum(v["used"] for v in scan["disk"]["volumes"] if v["role"] != "Data")
    rows = [("نظام macOS نفسه (محمي، لا يمكن تقليله)", system_size, False, "")]
    small = 0
    for a in scan["areas"]:
        if a["size"] >= 500 * MB:
            rows.append((a["name"], a["size"], a["partial"], ""))
        else:
            small += a["size"]
    rows.sort(key=lambda r: -r[1])
    if small:
        rows.append(("أشياء أخرى صغيرة", small, False, ""))
    if scan["unexplained"] >= 1000 * MB:
        rows.append(("مساحة لم أستطع قياسها", scan["unexplained"], False, "unknown"))

    def row(name, size, partial, cls):
        note = ' <small class="muted">(قد يكون أكبر)</small>' if partial else ""
        return (f'<div class="bar-row {cls}"><div class="bar-name">{escape(name)}{note}</div>'
                f'<div class="bar"><div style="width:{min(size / used, 1) * 100:.1f}%"></div></div>'
                f'<div class="bar-size">{_size(size)}</div></div>')

    home = "".join(row(r["name"], r["size"], False, "sub") for r in (scan.get("home_breakdown") or [])[:8])
    unknown = ""
    if scan["unexplained"] >= 1000 * MB:
        reasons = []
        if not scan["access"]["full_disk"]:
            reasons.append("مجلدات محمية لم أستطع قراءتها لأن صلاحية «الوصول الكامل إلى القرص» غير مفعّلة.")
        if not scan["access"]["admin"]:
            reasons.append("ملفات نظام تحتاج كلمة مرور المدير لقياسها.")
        if scan["snapshots"]:
            reasons.append(f"لقطات النظام المحلية ({len(scan['snapshots'])}) التي يحفظها macOS مؤقتاً أثناء التحديثات أو النسخ الاحتياطي.")
        reasons.append("ملفات داخلية يستخدمها نظام الملفات نفسه.")
        items = "".join(f"<li>{escape(r)}</li>" for r in reasons)
        unknown = f'<div class="callout"><strong>عن «المساحة التي لم أستطع قياسها»:</strong><ul>{items}</ul></div>'
    return f"""
<section>
  <h2>أين ذهبت المساحة؟</h2>
  <div class="bars">{"".join(row(*r) for r in rows)}</div>
  {unknown}
  <h3>داخل مجلدك الشخصي</h3>
  <div class="bars">{home}</div>
</section>"""


def _changes(diff: dict | None) -> str:
    if not diff or not (diff["grown"] or diff["new"]):
        return ""
    rows = [f'<li>{escape(g["title"])} زاد بمقدار {_size(g["delta"])} (الآن {_size(g["size"])})</li>'
            for g in diff["grown"]]
    rows += [f'<li>{escape(n["title"])}: جديد، حجمه {_size(n["size"])}</li>' for n in diff["new"]]
    return f'<section><h2>ما الذي كبر منذ آخر فحص؟</h2><ul class="changes">{"".join(rows)}</ul></section>'


def _card(f: dict, deleted: bool = False) -> str:
    tags = []
    if deleted:
        tags.append('<span class="tag done">حُذف في هذا التنظيف</span>')
    if f.get("app"):
        tags.append(f'<span class="tag protected">محمي: {escape(f["app"])}</span>')
    if f.get("note"):
        tags.append(f'<span class="tag">{escape(f["note"])}</span>')
    if f.get("admin"):
        tags.append('<span class="tag">يحتاج كلمة مرور المدير</span>')
    if f.get("partial"):
        tags.append('<span class="tag">قد يكون أكبر</span>')
    label = "لماذا لا تحذفه" if f["level"] == KEEP else "عند الحذف"

    details = [f'<p>المكان: {_ltr(tilde(f["path"]))}</p>']
    items = sorted(f.get("items") or [], key=lambda i: -i["size"])
    if items:
        lis = "".join(f'<li>{_size(i["size"])} {_ltr(tilde(i["path"]))}</li>' for i in items[:10])
        more = f"<li>و {len(items) - 10} أخرى</li>" if len(items) > 10 else ""
        details.append(f"<p>يحتوي على:</p><ul>{lis}{more}</ul>")
    if f.get("excluded"):
        lis = "".join(f"<li>{_ltr(tilde(p))}</li>" for p in f["excluded"])
        details.append(f"<p>لا يشمل هذه المجلدات (معروضة في مكان آخر أو محمية):</p><ul>{lis}</ul>")
    if f.get("command"):
        details.append(f'<p>الأمر المستخدم للحذف (للمتقدمين، انقر عليه لتحديده):</p>'
                       f'<pre class="cmd" dir="ltr">{escape(f["command"])}</pre>')

    return f"""
<article class="card">
  <div class="card-size">{_size(f['size'])}</div>
  <div class="card-body">
    <h4>{escape(f['title'])} {''.join(tags)}</h4>
    <p>{escape(f['why'])}</p>
    <p class="effect"><strong>{label}:</strong> {escape(f['effect'])}</p>
    <details><summary>تفاصيل للمتقدمين</summary>{''.join(details)}</details>
  </div>
</article>"""


def _level(scan: dict, level: str, deleted: set[str] = frozenset()) -> str:
    items = [f for f in scan["findings"] if f["level"] == level]
    if not items:
        return ""
    meta = LEVELS[level]
    total = f' <span class="total">المجموع حوالي {_size(scan["totals"][level])}</span>' if level != KEEP else ""
    cards = "".join(_card(f, f["id"] in deleted) for f in items)
    body = f'<p class="muted">{escape(meta["hint"])}</p>{cards}'
    if level == KEEP:
        body = f'<details class="keep"><summary>اعرض {len(items)} عناصر</summary>{body}</details>'
    return f'<section id="{level}" class="level level-{level}"><h2>{meta["icon"]} {meta["title"]}{total}</h2>{body}</section>'


STATES = {
    "in-trash": ("في سلة المهملات، يمكن استرجاعه", "ok"),
    "partly-in-trash": ("جزء منه في سلة المهملات، ويمكن استرجاعه", "ok"),
    "trash-unknown": ("في سلة المهملات، استرجعه منها بنفسك", "ok"),
    "gone": ("فُرّغت السلة، حُذف نهائياً", "muted"),
    "restored": ("استُرجع إلى مكانه", "ok"),
    "deleted": ("حُذف نهائياً", "muted"),
    "command": ("نُظّف بأمر خاص", "muted"),
    "practice": ("تجربة فقط، لم يُحذف", "muted"),
    "failed": ("لم يُحذف", "bad"),
    "skipped": ("تُخطّي", "warn"),
}

REASONS = {
    "gone": "لم يعد موجوداً في مكانه، فلم يكن هناك ما يُحذف.",
    "no-password": "يحتاج كلمة مرور المدير، ولم تُدخل.",
    "refused": "رفضت الأداة حذفه حفاظاً على الأمان.",
    "error": "ظهرت رسالة خطأ من النظام.",
}


def _action(a: dict) -> str:
    state = cleaner.action_state(a)
    label, tone = STATES[state]
    size = cleaner.action_size(a) or a["size"]
    lines = [f"<p>المكان: {_ltr(tilde(a['path']))}</p>"]
    failed = [m for m in a["moves"] if m["status"] == "failed"]
    if a["status"] == "partial":
        lines.append(f"<p>حُذف جزء منه فقط: لم أستطع حذف {len(failed)} من أصل {len(a['moves'])}.</p>")
    if a["status"] in ("failed", "skipped", "partial"):
        error = a["error"] or next((m["error"] for m in a["moves"] if m["error"]), "")
        reason = REASONS.get(a["reason"] or "", "")
        if reason or error:
            lines.append(f"<p>{escape(reason)}</p>" + (f'<pre class="cmd" dir="ltr">{escape(error)}</pre>' if error else ""))
    if cleaner.can_restore(a):
        command = f"macclean restore {a['id']}"
        lines.append(f"<p>لاسترجاعه اكتب في الترمينال: {_ltr(command)} أو اختر 4 من القائمة.</p>")
    return f"""
<article class="card">
  <div class="card-size">{_size(size) if size else ""}<small class="muted">رقم {a['id']}</small></div>
  <div class="card-body">
    <h4>{escape(a['title'] or a['title_en'] or tilde(a['path']))} <span class="tag {tone}">{label}</span></h4>
    {''.join(lines)}
  </div>
</article>"""


def _cleanup(c: dict) -> str:
    t = cleaner.summarize(c)
    tiles = []
    if c["practice"]:
        tiles.append(f'<div class="tile"><span>كان سيُحذف</span>{_size(t["practice_size"])}'
                     f'<small>{_items(t["practice"])}</small></div>')
    if t["trashed"]:
        tiles.append(f'<div class="tile level-safe"><span>نُقل إلى سلة المهملات</span>{_size(t["trashed_size"])}'
                     f'<small>{_items(t["trashed"])}، يمكن استرجاعها</small></div>')
    if t["permanent"]:
        tiles.append(f'<div class="tile level-keep"><span>حُذف نهائياً</span>{_size(t["permanent_size"])}'
                     f'<small>{_items(t["permanent"])}</small></div>')
    if t["commands"]:
        tiles.append(f'<div class="tile"><span>نُظّف بأمر خاص</span><span class="num">{t["commands"]}</span>'
                     f'<small>{_items(t["commands"])}</small></div>')
    if c["free_before"] is not None and c["free_after"] is not None and not c["practice"]:
        tiles.append(f'<div class="tile"><span>المساحة المتاحة</span>{_size(c["free_after"])}'
                     f'<small>كانت <span dir="ltr">{escape(human(c["free_before"]))}</span> قبل التنظيف</small></div>')
    notes = []
    if t["failed"]:
        notes.append(f'<div class="callout warn">لم أستطع حذف {_items(t["failed"])} بالكامل. السبب مكتوب تحت كل عنصر.</div>')
    if t["trashed"] and not t["emptied_trash"]:
        notes.append('<div class="callout">الملفات في سلة المهملات ما زالت تشغل مساحة على القرص حتى تُفرّغ السلة. '
                     'وإلى أن تفرّغها يمكنك استرجاع أي عنصر منها: اختر 4 من قائمة الأداة، أو اكتب في الترمينال '
                     f'{_ltr("macclean restore")} ثم رقم العنصر.</div>')
    cards = "".join(_action(a) for a in c["actions"]) or '<p class="muted">لم توافق على حذف أي عنصر.</p>'
    when = arabic_date(c["started"])
    return f"""
<section id="cleanup">
  <h2>ما تم إنجازه</h2>
  <p class="muted">التنظيف رقم {c['id']} · {escape(when)} · كل عنصر حُذف بموافقتك عليه وحده</p>
  <div class="tiles">{"".join(tiles)}</div>
  {"".join(notes)}
  <h3>العناصر</h3>
  {cards}
  <p class="muted">هذا السجل محفوظ على جهازك. لمراجعته لاحقاً اختر 3 من قائمة الأداة.</p>
</section>"""


def _notes(scan: dict) -> str:
    parts = []
    for w in scan["warnings"]:
        if w["kind"] == "fda":
            app = escape(w["app"])
            parts.append(f"""
<div class="callout warn">
  <h3>صلاحية «الوصول الكامل إلى القرص» غير مفعّلة</h3>
  <p>تطبيق «{app}» الذي شغّلت منه الأداة لا يملك هذه الصلاحية، لذلك لم أستطع قراءة بعض المجلدات (مثل الصور والبريد ونسخ iPhone)، والنتائج ناقصة.</p>
  <ol>
    <li>افتح «إعدادات النظام» (System Settings)</li>
    <li>اختر «الخصوصية والأمان» (Privacy &amp; Security) ثم «الوصول الكامل إلى القرص» (Full Disk Access)</li>
    <li>فعّل المفتاح بجانب «{app}»</li>
    <li>أغلق {app} وافتحه من جديد، ثم أعد الفحص</li>
  </ol>
</div>""")
        elif w["kind"] == "admin":
            parts.append('<div class="callout"><p>بعض ملفات النظام ومجلدات المستخدمين الآخرين لم أقسها بالكامل لأنها تحتاج '
                         'كلمة مرور المدير. في الفحص القادم اختر «نعم» (1) عندما أسألك عنها. الفحص يبقى للقراءة فقط.</p></div>')
        elif w["kind"] == "unreadable":
            names = "، ".join(escape(i) for i in w["items"])
            parts.append(f'<div class="callout"><p>لم أستطع قراءة هذه الأماكن (تحتاج صلاحية «الوصول الكامل إلى القرص»): {names}</p></div>')
    if not parts:
        return ""
    return f'<section id="notes"><h2>ملاحظات مهمة</h2>{"".join(parts)}</section>'


CSS = """
:root{--bg:#f6f7f9;--card:#fff;--text:#1d2129;--muted:#667085;--line:#e4e7ec;--accent:#2563eb;
--safe:#16a34a;--safe-bg:#ecfdf3;--review:#b45309;--review-bg:#fffbeb;--keep:#dc2626;--keep-bg:#fef2f2;
--bar:#3b82f6;--unknown:#f59e0b;--code:#f2f4f7}
@media (prefers-color-scheme:dark){:root{--bg:#111318;--card:#1b1e25;--text:#e6e8ec;--muted:#98a2b3;--line:#2b303b;
--accent:#60a5fa;--safe:#4ade80;--safe-bg:#12261a;--review:#fbbf24;--review-bg:#2a2210;--keep:#f87171;--keep-bg:#2b1414;
--bar:#60a5fa;--unknown:#fbbf24;--code:#252a33}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.7 -apple-system,"SF Arabic","Geeza Pro",system-ui,sans-serif}
main{max-width:920px;margin:0 auto;padding:24px 16px 64px}
header{margin-bottom:8px}
h1{font-size:28px;margin:0}
h2{font-size:21px;margin:0 0 14px}
h3{font-size:17px;margin:18px 0 8px}
h4{font-size:17px;margin:0 0 4px}
section{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px;margin:16px 0}
.muted{color:var(--muted);font-size:14px}
.badge{display:inline-block;background:var(--safe-bg);color:var(--safe);border-radius:999px;padding:4px 12px;font-size:14px;font-weight:600}
.banner{background:var(--review-bg);color:var(--review);border-radius:10px;padding:10px 14px;margin:12px 0;font-weight:600}
.banner a{color:inherit}
.num{font-variant-numeric:tabular-nums;font-weight:700;white-space:nowrap}
.gauge{height:18px;background:var(--line);border-radius:999px;overflow:hidden}
.gauge>div{height:100%;border-radius:999px}
.gauge.ok>div{background:var(--safe)}.gauge.warn>div{background:var(--review)}.gauge.bad>div{background:var(--keep)}
.gauge-label{margin:6px 0 14px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.tile{display:flex;flex-direction:column;gap:2px;background:var(--bg);border:1px solid var(--line);border-radius:12px;
padding:12px 14px;color:inherit;text-decoration:none}
.tile span{color:var(--muted);font-size:14px}.tile .num{font-size:24px}.tile small{color:var(--muted)}
a.tile:hover{border-color:var(--accent)}
.level-safe.tile{border-color:var(--safe)}.level-review.tile{border-color:var(--review)}.level-keep.tile{border-color:var(--keep)}
.change{color:var(--accent);font-weight:600}
.bars{display:flex;flex-direction:column;gap:8px}
.bar-row{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(0,1fr) 90px;gap:12px;align-items:center}
.bar-row.sub .bar-name{font-size:15px}
.bar{height:10px;background:var(--line);border-radius:999px;overflow:hidden}
.bar>div{height:100%;background:var(--bar);border-radius:999px}
.bar-row.unknown .bar>div{background:var(--unknown)}
.bar-size{text-align:left}
.callout{background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:12px 16px;margin-top:14px}
.callout.warn{background:var(--review-bg);border-color:var(--review)}
.callout h3{margin-top:0}
.level h2 .total{font-size:16px;font-weight:600;color:var(--muted);margin-inline-start:8px}
.level-safe h2{color:var(--safe)}.level-review h2{color:var(--review)}.level-keep h2{color:var(--keep)}
.card{display:grid;grid-template-columns:96px minmax(0,1fr);gap:16px;padding:14px 0;border-top:1px solid var(--line)}
.card-size .num{font-size:18px}
.card p{margin:2px 0}
.effect{color:var(--muted)}
.tag{display:inline-block;font-size:12px;font-weight:600;border-radius:999px;padding:1px 9px;margin-inline-start:6px;
background:var(--bg);border:1px solid var(--line);color:var(--muted);vertical-align:middle}
.tag.protected{color:#7c3aed;border-color:#c4b5fd}
.tag.done,.tag.ok{color:var(--safe);border-color:var(--safe)}.tag.bad{color:var(--keep);border-color:var(--keep)}
.tag.warn{color:var(--review);border-color:var(--review)}
details summary{cursor:pointer;color:var(--accent);font-size:14px;margin-top:6px}
details[open] summary{margin-bottom:6px}
details.keep>summary{font-size:15px}
code,pre{font:13px/1.5 ui-monospace,Menlo,monospace;background:var(--code);border-radius:6px;padding:1px 6px;overflow-wrap:anywhere}
pre.cmd{padding:8px 10px;white-space:pre-wrap;user-select:all;-webkit-user-select:all;cursor:text}
ul{margin:6px 0;padding-inline-start:22px}
.changes li{margin:4px 0}
footer{color:var(--muted);font-size:13px;text-align:center;margin-top:24px}
.facts{border-collapse:collapse;width:100%}
.facts th,.facts td{text-align:start;vertical-align:top;padding:6px 0;border-top:1px solid var(--line)}
.facts th{width:30%;color:var(--muted);font-weight:600;padding-inline-end:12px}
.prog-num{display:inline-block;min-width:28px;text-align:center;border-radius:8px;background:var(--accent);color:#fff;
font-weight:700;padding:0 6px;margin-inline-end:6px}
.card-size small{display:block;color:var(--muted)}
.answer p{margin:8px 0}
.tip{background:var(--bg);border-radius:8px;padding:6px 10px;margin-top:6px}
@media (max-width:600px){.card{grid-template-columns:1fr;gap:4px}.bar-row{grid-template-columns:1fr 70px}.bar{grid-column:1/-1;order:3}}
"""


def _page(title: str, header: str, body: str, version: str = __version__) -> str:
    return f"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)}</title>
<style>{CSS}</style>
</head>
<body>
<main>
  <header>
    <h1>{escape(title)}</h1>
    {header}
  </header>
  {body}
  <footer>macclean {escape(version)} · السجل محفوظ في {_ltr('~/Library/Application Support/macclean')}</footer>
</main>
</body>
</html>"""


def render_html(scan: dict, diff: dict | None = None, cleanup: dict | None = None) -> str:
    banner = ""
    if not scan["access"]["full_disk"]:
        banner = ('<div class="banner">⚠ النتائج ناقصة لأن صلاحية «الوصول الكامل إلى القرص» غير مفعّلة. '
                  '<a href="#notes">اعرف كيف تفعّلها</a></div>')
    deleted = set()
    if cleanup:
        deleted = {a["finding_id"] for a in cleanup["actions"] if a["status"] in ("done", "partial")}
    body = "".join([
        _cleanup(cleanup) if cleanup else "",
        _disk(scan, diff),
        _summary(scan),
        _breakdown(scan),
        _changes(diff),
        _level(scan, SAFE, deleted),
        _level(scan, REVIEW, deleted),
        _level(scan, KEEP, deleted),
        _notes(scan),
    ])
    title = "تقرير مساحة القرص"
    badge = "✓ فحص للقراءة فقط. لم يُحذف أي شيء."
    if cleanup:
        title = "تقرير التنظيف"
        badge = ("✓ تجربة فقط. لم يُحذف أي شيء." if cleanup["practice"]
                 else "✓ لم يُحذف إلا ما وافقت عليه، عنصراً عنصراً.")
    header = f"""<p class="muted">فحص {escape(arabic_date(scan['created']))} · استغرق {arabic_duration(scan['duration'])}</p>
    <span class="badge">{badge}</span>
    {banner}"""
    return _page(title, header, body, scan.get("version", __version__))


def write_report(scan: dict, diff: dict | None = None) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.fromisoformat(scan["created"]).strftime("%Y-%m-%d_%H-%M-%S")
    path = REPORTS_DIR / f"report-{stamp}.html"
    path.write_text(render_html(scan, diff), encoding="utf-8")
    return path


def write_cleanup_report(scan: dict, cleanup: dict, diff: dict | None = None) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.fromisoformat(cleanup["started"]).strftime("%Y-%m-%d_%H-%M-%S")
    path = REPORTS_DIR / f"cleanup-{cleanup['id']}-{stamp}.html"
    path.write_text(render_html(scan, diff, cleanup), encoding="utf-8")
    return path


def latest_report() -> Path | None:
    """The newest scan or cleanup report (not the memory or assistant pages saved beside them)."""
    found = [*REPORTS_DIR.glob("report-*.html"), *REPORTS_DIR.glob("cleanup-*.html")]
    reports = sorted(found, key=lambda p: p.stat().st_mtime)
    return reports[-1] if reports else None


def open_report(path: Path) -> None:
    run(["open", str(path)], timeout=30)


# --- memory and CPU page --------------------------------------------------------------

def _count(n: int, one: str, two: str, few: str, many: str) -> str:
    """Arabic counted noun: 1 يوم، 2 يومان، 3-10 أيام، 11+ يوماً."""
    if n == 1:
        return one
    if n == 2:
        return two
    return f"{n} {few}" if 3 <= n % 100 <= 10 else f"{n} {many}"


def arabic_age(seconds: int) -> str:
    if seconds >= 86400:
        return _count(seconds // 86400, "يوم واحد", "يومان", "أيام", "يوماً")
    if seconds >= 3600:
        return _count(seconds // 3600, "ساعة واحدة", "ساعتان", "ساعات", "ساعة")
    return _count(max(seconds // 60, 1), "دقيقة واحدة", "دقيقتان", "دقائق", "دقيقة")


MEMORY_STATUS = {
    "ok": "الذاكرة بحالة جيدة. لا تقلق إن رأيتها شبه ممتلئة: macOS يستخدم الذاكرة الفارغة ليسرّع الجهاز، "
          "ويحرّرها فوراً عندما يحتاجها برنامج.",
    "warn": "الذاكرة تحت ضغط. يضغط النظام البيانات ويستعين بالقرص كذاكرة إضافية، فيصبح الجهاز أبطأ. "
            "أغلق تطبيقات لا تحتاجها من القائمة بالأسفل.",
    "bad": "الذاكرة تحت ضغط شديد، والجهاز غالباً بطيء الآن. أغلق أكبر التطبيقات استهلاكاً، أو احفظ عملك وأعد تشغيل الجهاز.",
}
CPU_STATUS = {
    "ok": "المعالج مرتاح.",
    "warn": "المعالج مشغول. انظر في القائمة بالأسفل أي البرامج تستهلكه.",
    "bad": "المعالج مشغول جداً، وقد تسمع صوت المروحة ويسخن الجهاز. انظر في القائمة بالأسفل أي البرامج تستهلكه.",
}
KIND_AR = {"app": "تطبيق فتحته", "background": "برنامج يعمل في الخلفية", "system": "جزء من نظام macOS",
           "other": "يعمل لحساب النظام أو مستخدم آخر", "simulator": "محاكي iPhone من Xcode",
           "self": "النافذة التي تشغّل هذه الأداة"}


def _memory(m: dict) -> str:
    pct = m["used"] / m["total"] if m["total"] else 0
    swap = ""
    if m["swap_used"] >= GB:
        swap = (f'<p class="callout">يستخدم الجهاز {_mem(m["swap_used"])} من القرص كذاكرة إضافية (swap). '
                "القرص أبطأ بكثير من الذاكرة الحقيقية، لذلك يبطؤ الجهاز عندما يكثر استخدامه.</p>")
    return f"""
<section>
  <h2>الذاكرة (RAM)</h2>
  <div class="gauge {m['status']}"><div style="width:{pct * 100:.1f}%"></div></div>
  <p class="gauge-label">مستخدم {_mem(m['used'])} من {_mem(m['total'])}</p>
  <p><strong>{escape(MEMORY_STATUS[m['status']])}</strong></p>
  <div class="tiles">
    <div class="tile"><span>ذاكرة التطبيقات</span>{_mem(m['app'])}</div>
    <div class="tile"><span>محجوزة للنظام</span>{_mem(m['wired'])}</div>
    <div class="tile"><span>مضغوطة</span>{_mem(m['compressed'])}</div>
    <div class="tile"><span>ملفات مؤقتة تُحرَّر عند الحاجة</span>{_mem(m['cached'])}</div>
  </div>
  {swap}
</section>"""


def _cpu(c: dict, uptime: int | None) -> str:
    busy = c["busy"]
    gauge = ""
    if busy is not None:
        gauge = (f'<div class="gauge {c["status"]}"><div style="width:{min(busy, 100):.1f}%"></div></div>'
                 f'<p class="gauge-label">مشغول الآن بنسبة <strong class="num" dir="ltr">{busy:.0f}%</strong></p>')
    load = ""
    if c["load"]:
        load = (f'<div class="tile"><span>متوسط الحمل آخر دقيقة</span><span class="num" dir="ltr">{c["load"][0]:.1f}</span>'
                f'<small>أقل من {c["cores"]} يعني أن المعالج يلحق بالعمل</small></div>')
    restart = ""
    if uptime is not None:
        when = "اليوم" if uptime == 0 else f"قبل {arabic_age(uptime * 86400)}"
        restart = f"<p>آخر إعادة تشغيل للجهاز: {when}."
        if uptime >= 14:
            restart += " إعادة التشغيل كل أسبوعين تقريباً تحرّر الذاكرة وتنهي برامج عالقة."
        restart += "</p>"
    model = f' <span class="muted" dir="ltr">({escape(c["model"])})</span>' if c["model"] else ""
    return f"""
<section>
  <h2>المعالج (CPU){model}</h2>
  {gauge}
  <p><strong>{escape(CPU_STATUS[c['status']])}</strong></p>
  <div class="tiles">
    <div class="tile"><span>عدد الأنوية</span><span class="num">{c['cores']}</span></div>
    {load}
  </div>
  <p class="muted">نسبة المعالج لكل برنامج: 100% تعني نواة واحدة مشغولة بالكامل، وفي جهازك {c['cores']} نواة،
  لذلك قد ترى أرقاماً أكبر من 100%.</p>
  {restart}
</section>"""


def _program(g: dict) -> str:
    meta = PROC_LEVELS[g["level"]]
    tags = [f'<span class="tag">{meta["icon"]} {escape(meta["title"])}</span>']
    if g["app"]:
        tags.append(f'<span class="tag protected">محمي: {escape(g["app"])}</span>')
    title = escape(g["title"])
    if g["name"] not in g["title"]:
        title += f' <span class="muted" dir="ltr">({escape(g["name"])})</span>'
    notes = "".join(f"<p class=\"muted\">{escape(n)}</p>" for n in g["notes"])
    tip = f'<p class="tip">💡 {escape(g["tip"])}</p>' if g["tip"] else ""
    if g["action"] == "quit":
        how = "اكتب رقمه في الترمينال لإغلاقه بنفس طريقة Cmd+Q."
    elif g["action"] == "stop":
        how = "اكتب رقمه في الترمينال لإيقافه. يُطلب منه التوقف بهدوء أولاً، ولا يُفرض الإيقاف إلا بموافقتك."
    else:
        how = "لا يُعرض للإغلاق من هذه الأداة."
    label = "لماذا لا تغلقه" if g["level"] == KEEP else "عند الإغلاق"
    details = f'<p>المكان: {_ltr(tilde(g["path"]))}</p><p>النوع: {KIND_AR[g["kind"]]}</p>'
    if g["age"]:
        details += f"<p>يعمل منذ {arabic_age(g['age'])}</p>"
    return f"""
<article class="card">
  <div class="card-size">{_mem(g['mem'])}<small>ذاكرة</small><span class="num" dir="ltr">{g['cpu']:.0f}%</span><small>معالج</small></div>
  <div class="card-body">
    <h4><span class="prog-num">{g['number']}</span>{title} {''.join(tags)}</h4>
    <p>{escape(g['why'])}</p>
    {notes}
    <p class="effect"><strong>{label}:</strong> {escape(g['effect'])}</p>
    {tip}
    <p class="muted">{how}</p>
    <details><summary>تفاصيل للمتقدمين</summary>{details}</details>
  </div>
</article>"""


def _how_to_close() -> str:
    steps = [
        "احفظ عملك، ثم أغلق التطبيق بالضغط على Cmd+Q، أو من قائمته اختر «إنهاء».",
        "إذا لم يستجب: اضغط Option+Cmd+Esc واختر التطبيق ثم «فرض الإنهاء». ستضيع الأعمال غير المحفوظة.",
        "البرامج التي ليس لها نافذة: اكتب رقمها في الترمينال في هذه الأداة. يُطلب منها التوقف بهدوء أولاً، "
        "ولا يُفرض الإيقاف إلا بعد سؤالك.",
        LOGIN_ITEMS_TIP,
        "لا تغلق برامج النظام 🔴: معظمها يعود للعمل وحده خلال ثوانٍ، وإغلاق بعضها يجمّد الجهاز.",
    ]
    items = "".join(f"<li>{escape(x)}</li>" for x in steps)
    return (f'<section><h2>كيف تتخلص من برنامج بطريقة آمنة؟</h2><ol>{items}</ol>'
            f'<p class="muted">كل عملية إغلاق تقوم بها الأداة تُسجَّل في {_ltr("~/Library/Logs/macclean/actions.log")}</p>'
            "</section>")


def render_processes_html(snap: dict) -> str:
    cards = "".join(_program(g) for g in snap["top"])
    body = "".join([
        _memory(snap["memory"]),
        _cpu(snap["cpu"], snap["uptime_days"]),
        f"""<section><h2>أكثر البرامج استهلاكاً</h2>
<p class="muted">الرقم بجانب كل برنامج هو نفس الرقم في نافذة الترمينال: اكتبه هناك لإغلاق البرنامج، أو اكتب حرف
<code dir="ltr">a</code> ثم الرقم (مثل <code dir="ltr">a3</code>) لتسأل المساعد الذكي عنه. البرامج التي تتكون من عدة
عمليات (مثل المتصفح وتبويباته) معروضة كبرنامج واحد.</p>{cards}</section>""",
        _how_to_close(),
    ])
    header = (f'<p class="muted">لقطة {escape(arabic_date(snap["created"]))} · {snap["process_count"]} عملية تعمل الآن</p>'
              '<span class="badge">✓ عرض فقط. لم يُغلق أي برنامج.</span>')
    return _page("الذاكرة والمعالج", header, body)


def write_processes_report(snap: dict) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.fromisoformat(snap["created"]).strftime("%Y-%m-%d_%H-%M-%S")
    path = REPORTS_DIR / f"memory-cpu-{stamp}.html"
    path.write_text(render_processes_html(snap), encoding="utf-8")
    return path


# --- assistant answer page -------------------------------------------------------------

HOME_FOLDER_NAMES = {"Desktop": "سطح المكتب", "Documents": "المستندات", "Downloads": "التنزيلات", "Pictures": "الصور",
                     "Movies": "الأفلام", "Music": "الموسيقى"}
FILE_KIND_AR = {"file": "ملف", "folder": "مجلد", "app": "تطبيق", "link": "اختصار يشير إلى مكان آخر"}


def arabic_day(iso: str) -> str:
    d = datetime.fromisoformat(iso)
    return f"{d.day} {MONTHS[d.month - 1]} {d.year}"


def _fact_rows(facts: dict) -> list[tuple[str, str]]:
    rows = []
    if facts["subject"] == "mac":
        if facts.get("total"):
            rows.append(("القرص", f"{_size(facts['free'])} متاحة من {_size(facts['total'])}"))
        counts = facts["counts"]
        least = "" if counts["complete"] else "على الأقل "
        rows.append(("مجلداتك", f"{least}{counts['folders']:,} مجلد و {counts['files']:,} ملف (بدون المجلدات المخفية ومجلدات النظام)"))
        for name, (direct, total) in counts["places"].items():
            rows.append((HOME_FOLDER_NAMES.get(name, name), f"المجلدات مباشرة داخله: {direct:,}، وفي المجموع: {total:,}"))
        if facts.get("scan_date"):
            rows.append(("آخر فحص", escape(arabic_day(facts["scan_date"]))))
            rows.append(("آمن للحذف", _size(facts["totals"][SAFE])))
            rows.append(("يحتاج قرارك", _size(facts["totals"][REVIEW])))
            rows.append(("أكبر النتائج", "، ".join(f"{_ltr(n)} {_size(sz)}" for n, sz, _ in facts["biggest"])))
        return rows
    if facts["subject"] == "program":
        rows.append(("البرنامج", escape(facts["name"]) + (f" ({facts['processes']} عملية)" if facts["processes"] > 1 else "")))
        rows.append(("المكان", _ltr(tilde(facts["path"]))))
        rows.append(("النوع", KIND_AR.get(facts["group_kind"], "")))
        rows.append(("الذاكرة", _mem(facts["memory"])))
        rows.append(("المعالج", f'<span class="num" dir="ltr">{facts["cpu"]:.0f}%</span> من نواة واحدة'))
        if facts.get("running_for"):
            rows.append(("يعمل منذ", arabic_age(facts["running_for"])))
    else:
        rows.append(("المكان", _ltr(tilde(facts["path"]))))
        kind = FILE_KIND_AR[facts["kind"]]
        if facts.get("items") is not None and facts["kind"] == "folder":
            kind += f"، يحتوي {facts['items']} عنصراً"
        if facts.get("hidden"):
            kind += " (مخفي)"
        rows.append(("النوع", escape(kind)))
        if facts.get("type") or facts.get("spotlight_kind"):
            rows.append(("نوع المحتوى", _ltr(facts.get("type") or facts["spotlight_kind"])))
        if facts.get("size") is not None:
            rows.append(("الحجم", _size(facts["size"]) + (" (قد يكون أكبر)" if facts.get("partial") else "")))
        if facts.get("largest"):
            rows.append(("أكبر ما بداخله", "، ".join(f"{_ltr(n)} {_size(sz)}" for n, sz in facts["largest"])))
        for key, label in (("created", "تاريخ الإنشاء"), ("modified", "آخر تعديل"), ("last_opened", "آخر فتح")):
            if facts.get(key):
                rows.append((label, escape(arabic_day(facts[key]))))
        if facts.get("downloaded_from"):
            rows.append(("نُزّل من", _ltr(facts["downloaded_from"])))
        if facts.get("belongs_to"):
            installed = facts.get("belongs_installed")
            note = "" if installed is None or facts["belongs_to"] == "macOS" else (
                " (مثبت على جهازك)" if installed else " (غير مثبت، غالباً بقايا)")
            rows.append(("تابع لـ", escape(facts["belongs_to"] + note)))
        if facts.get("in_use_by"):
            rows.append(("يستخدمه الآن", escape("، ".join(facts["in_use_by"]))))
    if facts.get("protected"):
        rows.append(("تطبيق محمي", escape(facts["protected"])))
    return rows


def _paragraphs(text: str) -> str:
    """Plain text from the assistant: lines starting with "- " become a list, the rest paragraphs."""
    html, items = [], []
    for line in text.splitlines() + [""]:
        line = line.strip()
        bullet = re.match(r"^[-•*]\s+(.*)", line)
        if bullet:
            items.append(f"<li>{escape(bullet.group(1))}</li>")
            continue
        if items:
            html.append(f"<ul>{''.join(items)}</ul>")
            items = []
        if line:
            html.append(f"<p>{escape(line)}</p>")
    return "".join(html)


def render_answer_html(facts: dict, answer: str | None, source: str | None, created: str) -> str:
    rows = "".join(f"<tr><th>{escape(k)}</th><td>{v}</td></tr>" for k, v in _fact_rows(facts))
    body = [f'<section><h2>معلومات</h2><table class="facts">{rows}</table></section>']
    known = facts.get("known")
    if known:
        levels = PROC_LEVELS if facts["subject"] == "program" else LEVELS
        meta = levels[known["level"]]
        label = "عند الإغلاق" if facts["subject"] == "program" else "عند الحذف"
        tip = f'<p class="tip">💡 {escape(known["tip"])}</p>' if known.get("tip") else ""
        body.append(f"""<section><h2>ما تعرفه الأداة عنه</h2>
<h4>{escape(known['title'])} <span class="tag">{meta['icon']} {escape(meta['title'])}</span></h4>
<p>{escape(known['why'])}</p><p class="effect"><strong>{label}:</strong> {escape(known['effect'])}</p>{tip}</section>""")
    if answer:
        body.append(f'<section class="answer"><h2>شرح المساعد الذكي</h2>{_paragraphs(answer)}'
                    f'<p class="muted">الإجابة من {escape(source or "Claude")}. قد يخطئ المساعد أحياناً، فتأكد قبل حذف أي شيء مهم.</p></section>')
    else:
        body.append("""<section><h2>المساعد الذكي غير مفعّل</h2>
<p>لتحصل على شرح كامل، فعّل المساعد بإحدى طريقتين:</p>
<ol><li>ثبّت تطبيق Claude Code وسجّل الدخول فيه مرة واحدة (يستخدم اشتراكك في Claude).</li>
<li>أو أضف مفتاح Claude API الخاص بك: اختر 9 من قائمة الأداة، أو اكتب <code dir="ltr">macclean key set</code>.</li></ol>
<p class="muted">التفاصيل في ملف README.</p></section>""")
    header = (f'<p class="muted">{escape(arabic_date(created))}</p>'
              '<span class="badge">✓ المساعد يرى المعلومات المعروضة هنا فقط، ولا يرى محتوى أي ملف.</span>')
    title = "إجابات عن جهازك" if facts["subject"] == "mac" else f"ما هذا؟ {facts['name']}"
    return _page(title, header, "".join(body))


def write_answer_page(facts: dict, answer: str | None, source: str | None) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    created = datetime.now().astimezone().isoformat(timespec="seconds")
    stamp = datetime.fromisoformat(created).strftime("%Y-%m-%d_%H-%M-%S")
    path = REPORTS_DIR / f"explain-{stamp}.html"
    path.write_text(render_answer_html(facts, answer, source, created), encoding="utf-8")
    return path
