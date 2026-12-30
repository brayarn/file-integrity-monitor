"""Severity: not every change matters equally.

A new script in an uploads folder is an emergency; an edited logo usually isn't.
Each change gets a level: critical, high, medium or low.

- Your own rules (`fim init --severity 'critical:added:*.php'`) are checked first,
  in order; the first match wins. Then the built-in defaults below.
- Your rules are stored in the SIGNED baseline, so an attacker can't quietly
  downgrade "new PHP file" to "low" to stay under the alert threshold.
- Risky permission changes (setuid, world-writable) are always critical:
  no rule can lower them, and neither can a tampered baseline.
- So are new files with disguised names (double extensions, direction-changing characters).
"""

from __future__ import annotations

from dataclasses import dataclass

from . import names
from .scanner import is_ignored

LEVELS = ["low", "medium", "high", "critical"]          # lowest first
KINDS = {"added", "deleted", "modified", "permissions", "owner", "type", "any"}

SCRIPTS = ["*.php", "*.php[0-9]", "*.phtml", "*.phar", "*.jsp", "*.jspx", "*.asp", "*.aspx", "*.cgi", "*.pl",
           "*.py", "*.rb", "*.sh", "*.bash", "*.ps1", "*.bat", "*.cmd", "*.vbs", "*.exe", "*.dll", "*.so",
           "*.dylib", "*.jar", "*.war"]
CONFIG = ["*.conf", "*.cfg", "*.ini", "*.yaml", "*.yml", "*.toml", "*.json", "*.xml", "*.env", ".env",
          "*.config", "web.config", "crontab", "*.cron", "sudoers", "hosts", "*.service"]
QUIET = ["*.png", "*.jpg", "*.jpeg", "*.gif", "*.webp", "*.ico", "*.svg", "*.bmp", "*.mp4", "*.mp3",
         "*.woff", "*.woff2", "*.ttf", "*.log", "*.txt", "*.md", "*.pdf", "*.csv"]
# Files attackers love: changing any of these is how people get locked out or let in
CROWN_JEWELS = ["authorized_keys", "authorized_keys2", ".htaccess", ".htpasswd", "sudoers", "shadow", "passwd",
                ".bashrc", ".profile", ".bash_profile", ".zshrc"]
UPLOAD_DIRS = ["uploads/", "upload/", "files/", "media/", "tmp/", "temp/", "cache/", "images/", "img/"]


class SeverityError(Exception):
    pass


@dataclass(frozen=True)
class Rule:
    level: str
    kind: str
    pattern: str

    def matches(self, kind: str, path: str) -> bool:
        return (self.kind == "any" or self.kind == kind) and is_ignored(path, [self.pattern])

    def __str__(self) -> str:
        return f"{self.level}:{self.kind}:{self.pattern}"


def parse_rule(text: str) -> Rule:
    parts = text.split(":", 2)
    if len(parts) != 3 or not parts[2]:
        raise SeverityError(f"Severity rules look like LEVEL:KIND:PATTERN, e.g. critical:added:*.php (got {text!r})")
    level, kind, pattern = parts[0].strip().lower(), parts[1].strip().lower(), parts[2].strip()
    if level not in LEVELS:
        raise SeverityError(f"Unknown level {level!r}: use {', '.join(reversed(LEVELS))}")
    if kind not in KINDS:
        raise SeverityError(f"Unknown change kind {kind!r}: use {', '.join(sorted(KINDS))}")
    return Rule(level, kind, pattern)


def _script_in_upload_dir(path: str) -> bool:
    folders = path.split("/")[:-1]
    return any(f + "/" in UPLOAD_DIRS for f in folders) and is_ignored(path, SCRIPTS)


def default_level(kind: str, path: str, detail: str) -> str:
    if kind == "added" and _script_in_upload_dir(path):
        return "critical"           # the classic web-shell drop
    if kind in ("added", "modified", "type") and is_ignored(path, CROWN_JEWELS):
        return "critical"
    if kind == "type":
        return "high"               # e.g. a file swapped for a symlink to somewhere else
    if kind == "owner":
        return "high"               # e.g. a config handed to the web server's user, so a hacked site can rewrite it
    if kind in ("added", "modified") and is_ignored(path, SCRIPTS):
        return "high"
    if kind == "modified" and is_ignored(path, CONFIG):
        return "high"
    if kind in ("added", "modified", "deleted") and is_ignored(path, QUIET):
        return "low"
    return "medium"


def classify(kind: str, path: str, detail: str = "", rules: list[Rule] | None = None) -> str:
    if kind == "tamper":
        return "critical"
    if kind == "restored":
        return "low"
    if kind == "gap":
        return "high"               # the monitor was down: fixed in code, like tamper
    if kind in ("permissions", "owner") and "RISKY" in detail:
        return "critical"           # never lowered by a rule
    if kind == "added" and names.forced_level(path):
        return "critical"           # a disguised name: never lowered by a rule
    for rule in rules or []:
        if rule.matches(kind, path):
            return rule.level
    level = default_level(kind, path, detail)
    floor = names.floor_level(path) if kind == "added" else None
    return floor if floor and rank(floor) < rank(level) else level


def at_least(level: str, minimum: str) -> bool:
    return LEVELS.index(level) >= LEVELS.index(minimum)


def rank(level: str) -> int:
    """For sorting: most severe first."""
    return -LEVELS.index(level)


def load_rules(texts: list[str] | None) -> list[Rule]:
    return [parse_rule(t) for t in texts or []]
