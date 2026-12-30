"""Spot file names built to fool a human.

Attackers name files so they slip past someone looking at a listing:
- hidden files (a leading dot): `ls` doesn't show them by default, e.g. uploads/.cache.php
- double extensions: invoice.pdf.php looks like a PDF but runs as PHP
- direction-changing Unicode characters: "shell\u202egnp.php" is displayed as "shellphp.png"
- invisible characters (zero-width spaces), so two names look identical
- trailing dots or spaces: Windows drops them, so "shell.php." is opened as "shell.php"
- control characters (newlines, terminal escape codes) that can hide or rewrite output

Each finding has a level. Disguises (direction tricks, double extensions) are critical and no rule can
lower them, because there's no innocent reason for them. Hidden files are high by default but
can be lowered by your own rules, since some are normal (.htaccess, .well-known/).
"""

from __future__ import annotations

import unicodedata

from .scanner import is_ignored

BIDI = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069",
        "\u200e", "\u200f", "\u061c"}
INVISIBLE = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u180e", "\u00ad"}
# Not html/htm: "index.html.php" is a normal template name in some PHP frameworks
HARMLESS_LOOKING = {"jpg", "jpeg", "png", "gif", "webp", "bmp", "ico", "svg", "pdf", "txt", "doc", "docx",
                    "xls", "xlsx", "csv", "zip", "mp3", "mp4", "mov", "avi", "rar"}
RUNNABLE = ["*.php", "*.php[0-9]", "*.phtml", "*.phar", "*.jsp", "*.jspx", "*.asp", "*.aspx", "*.cgi", "*.pl",
            "*.py", "*.rb", "*.sh", "*.bash", "*.ps1", "*.bat", "*.cmd", "*.vbs", "*.exe", "*.dll", "*.so",
            "*.jar", "*.war", "*.scr", "*.js", "*.hta", "*.lnk"]


def findings(path: str) -> list[tuple[str, str, bool]]:
    """[(level, note, forced)] for one relative path. Empty when nothing looks off.
    forced: no rule may lower it (a deliberate disguise has no innocent explanation)."""
    out: list[tuple[str, str, bool]] = []
    parts = [p for p in path.split("/") if p]
    name = parts[-1] if parts else path

    if any(ch in BIDI for ch in path):
        out.append(("critical", "direction-changing characters (the name displays differently from what it is)", True))
    if any(ch in INVISIBLE for ch in path):
        out.append(("high", "invisible characters in the name", False))
    if any(unicodedata.category(ch) == "Cc" for ch in path):
        out.append(("high", "control characters in the name", False))

    pieces = name.lower().split(".")
    if len(pieces) >= 3 and pieces[-2] in HARMLESS_LOOKING and is_ignored(name.lower(), RUNNABLE):
        out.append(("critical", f"double extension .{pieces[-2]}.{pieces[-1]} (looks like a .{pieces[-2]}, runs as .{pieces[-1]})", True))
    if name != name.rstrip(" .") and name.strip(" ."):
        out.append(("high", "trailing dot or space (Windows ignores it, so the real extension is hidden)", False))

    hidden = [p for p in parts if p.startswith(".") and p not in (".", "..")]
    if hidden:
        where = "a hidden file" if name.startswith(".") else f"inside hidden folder {hidden[0]}/"
        runnable = is_ignored(name.lower().rstrip(" ."), RUNNABLE)
        # a hidden script is how web shells hide; a hidden .htaccess or .gitkeep is usually normal
        out.append(("critical" if runnable else "high", where + (" that can run as code" if runnable else ""), False))
    return out


def note(path: str) -> str:
    found = findings(path)
    return f"  [SUSPICIOUS: {'; '.join(n for _, n, _ in found)}]" if found else ""


def forced_level(path: str) -> str | None:
    """A level no rule may lower (disguises), or None."""
    return "critical" if any(forced for _, _, forced in findings(path)) else None


def floor_level(path: str) -> str | None:
    """The highest level from any finding, used as a minimum for the built-in defaults."""
    levels = [level for level, _, _ in findings(path)]
    for level in ("critical", "high"):
        if level in levels:
            return level
    return None
