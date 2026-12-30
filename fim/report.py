"""A single-file HTML report you can open in any browser or attach to a ticket.

File names are attacker-controlled, and this page will be opened by a person in a browser:
a file named <script>steal()</script>.php is a cross-site scripting (XSS) attack waiting to
happen. So:
- every piece of text is HTML-escaped, attributes included;
- the page has no scripts at all, and a Content Security Policy that forbids them anyway;
- it loads nothing from the internet (no fonts, no CDNs), so it works offline and opening
  it can't tell anyone anything;
- it's written readable only by you, because it can contain diffs.
"""

from __future__ import annotations

import html
import os
import socket
from datetime import datetime
from pathlib import Path

from . import __version__
from .content import clean
from .severity import LEVELS

CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

COLORS = {"critical": "#b42318", "high": "#c4320a", "medium": "#a15c07", "low": "#475467"}
KIND_LABELS = {"modified": "Modified", "type": "Type changed", "permissions": "Permissions", "owner": "Owner",
               "deleted": "Deleted", "added": "Added"}


def e(text) -> str:
    """Escape for HTML text AND attributes, after turning control characters into visible markers."""
    return html.escape(clean(str(text)), quote=True)


STYLE = """
*{box-sizing:border-box} body{margin:0;background:#f6f7f9;color:#101828;
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 24px 48px}
h1{font-size:26px;margin:0 0 4px} h2{font-size:18px;margin:32px 0 12px}
.meta{color:#475467;margin:0 0 24px} .meta code{font-size:13px}
.status{border-radius:12px;padding:18px 20px;font-weight:600;font-size:17px;margin-bottom:20px}
.status.ok{background:#ecfdf3;color:#05603a;border:1px solid #abefc6}
.status.bad{background:#fef3f2;color:#912018;border:1px solid #fecdca}
.cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.card{background:#fff;border:1px solid #e4e7ec;border-radius:12px;padding:14px 16px}
.card .n{font-size:30px;font-weight:700;line-height:1.1} .card .l{color:#475467;font-size:13px;text-transform:uppercase;letter-spacing:.05em}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e4e7ec;border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:10px 14px;border-bottom:1px solid #eaecf0;vertical-align:top}
th{background:#f9fafb;font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:#475467}
tr:last-child td{border-bottom:0}
.badge{display:inline-block;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:700;color:#fff;
text-transform:uppercase;letter-spacing:.04em;white-space:nowrap}
.path{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13.5px;word-break:break-all}
.detail{color:#475467;font-size:13.5px}
pre{margin:8px 0 0;background:#0d1117;color:#e6edf3;border-radius:8px;padding:10px 12px;font-size:12.5px;
overflow-x:auto;white-space:pre} .add{color:#7ee787} .del{color:#ffa198} .hunk{color:#8b949e}
footer{color:#667085;font-size:13px;margin-top:32px;border-top:1px solid #e4e7ec;padding-top:16px}
@media (max-width:700px){.cards{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media print{body{background:#fff} pre{white-space:pre-wrap}}
"""


def _diff_html(lines: list[str] | None) -> str:
    if not lines:
        return ""
    out = []
    for line in lines:
        cls = "add" if line.startswith("+") else "del" if line.startswith("-") else "hunk" if line.startswith("@@") else ""
        out.append(f'<span class="{cls}">{e(line)}</span>' if cls else e(line))
    return "<pre>" + "\n".join(out) + "</pre>"


def render(report, *, root: str, baseline: str, signature: str = "", tamper: str | None = None,
           generated: datetime | None = None, notes: list[str] | None = None) -> str:
    when = (generated or datetime.now().astimezone()).strftime("%Y-%m-%d %H:%M:%S %Z").strip()
    host = socket.gethostname()
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">',
        '<meta name="referrer" content="no-referrer">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>File integrity report · {e(host)}</title>",
        f"<style>{STYLE}</style></head><body><main>",
        "<h1>File integrity report</h1>",
        f'<p class="meta">{e(host)} · {e(when)} · folder <code>{e(root)}</code> · baseline <code>{e(baseline)}</code>'
        + (f" · signed with {e(signature)}" if signature else "") + "</p>",
    ]
    for note in notes or []:
        parts.append(f'<div class="status bad">{e(note)}</div>')
    if tamper:
        parts += [
            '<div class="status bad">TAMPER WARNING: the baseline failed its signature check, so nothing in it '
            "can be trusted. No comparison was made.</div>",
            f'<table><tr><th>Details</th></tr><tr><td class="detail">{e(tamper)}</td></tr></table>',
        ]
    elif report.clean:
        parts.append(f'<div class="status ok">All {report.checked:,} files match the trusted baseline.</div>')
    else:
        counts = {level: report.count_severity(level) for level in LEVELS}
        parts.append(f'<div class="status bad">{len(report.changes):,} change{"s" if len(report.changes) != 1 else ""} '
                     f"in {report.checked:,} files.</div>")
        parts.append('<div class="cards">' + "".join(
            f'<div class="card"><div class="n" style="color:{COLORS[level]}">{counts[level]}</div>'
            f'<div class="l">{level}</div></div>' for level in reversed(LEVELS)) + "</div>")
        parts.append("<h2>Changes, most severe first</h2>")
        parts.append("<table><tr><th>Severity</th><th>Change</th><th>File</th></tr>")
        for c in report.changes:
            detail = f'<div class="detail">{e(c.detail)}</div>' if c.detail else ""
            parts.append(
                f'<tr><td><span class="badge" style="background:{COLORS.get(c.severity, "#475467")}">'
                f"{e(c.severity)}</span></td><td>{e(KIND_LABELS.get(c.kind, c.kind))}</td>"
                f'<td><div class="path">{e(c.path)}</div>{detail}{_diff_html(c.diff)}</td></tr>')
        parts.append("</table>")
    parts += [
        f"<footer>Generated by file-integrity-monitor {e(__version__)}. File names and contents are shown as text "
        "and never run. Values next to words like password or token are redacted in diffs. This report may still "
        "reveal file names and contents: share it with care.</footer>",
        "</main></body></html>",
    ]
    return "\n".join(parts) + "\n"


def write(text: str, path: Path) -> None:
    """Atomic, owner-only write: no half-written report, and no one else can read it."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)
