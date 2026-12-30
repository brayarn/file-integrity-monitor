"""Compare a fresh scan against the trusted baseline."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import names
from .scanner import Entry
from .severity import Rule, classify, rank


def _name(kind: str, ident: int | None) -> str:
    """'root (0)' when the name is known on this machine, otherwise just the number."""
    if ident is None:
        return "?"
    try:
        if kind == "user":
            import pwd
            return f"{pwd.getpwuid(ident).pw_name} ({ident})"
        import grp
        return f"{grp.getgrgid(ident).gr_name} ({ident})"
    except (ImportError, KeyError, OverflowError):
        return str(ident)


def owner_change(before: Entry, after: Entry) -> str:
    """Describe an owner/group change, or ''. Baselines made before v0.10 have no owners: nothing to compare."""
    if before.uid is None or after.uid is None:
        return ""
    parts = []
    if before.uid != after.uid:
        parts.append(f"owner {_name('user', before.uid)} -> {_name('user', after.uid)}")
    if before.gid != after.gid and before.gid is not None and after.gid is not None:
        parts.append(f"group {_name('group', before.gid)} -> {_name('group', after.gid)}")
    if not parts:
        return ""
    try:
        mode = int(after.mode or "0", 8)
    except ValueError:
        mode = 0
    risky = []
    if mode & 0o4000 and before.uid != after.uid:
        risky.append(f"a setuid file now runs as {_name('user', after.uid)}")
    if mode & 0o2000 and before.gid != after.gid:
        risky.append(f"a setgid file now runs with group {_name('group', after.gid)}")
    return ", ".join(parts) + (f"  [RISKY: {'; '.join(risky)}]" if risky else "")


@dataclass
class Change:
    kind: str   # "added", "deleted", "modified", "permissions", "owner", "type"
    path: str
    detail: str = ""
    diff: list[str] | None = None
    severity: str = "medium"


@dataclass
class Report:
    changes: list[Change] = field(default_factory=list)
    checked: int = 0

    @property
    def clean(self) -> bool:
        return not self.changes

    def count(self, kind: str) -> int:
        return sum(1 for c in self.changes if c.kind == kind)

    def count_severity(self, level: str) -> int:
        return sum(1 for c in self.changes if c.severity == level)


def risk(old_mode: str | None, new_mode: str | None) -> str:
    """Point out permission changes attackers like: setuid/setgid (run as the file's owner)
    and world-writable (anyone can change it)."""
    try:
        old, new = int(old_mode or "0", 8), int(new_mode or "0", 8)
    except ValueError:
        return ""
    gained = new & ~old
    notes = []
    if gained & 0o4000:
        notes.append("now setuid")
    if gained & 0o2000:
        notes.append("now setgid")
    if gained & 0o002:
        notes.append("now writable by anyone")
    return f"  [RISKY: {', '.join(notes)}]" if notes else ""


ORDER = {"modified": 0, "type": 1, "permissions": 2, "owner": 3, "deleted": 4, "added": 5}


def compare(old: dict[str, Entry], new: dict[str, Entry], rules: list[Rule] | None = None) -> Report:
    report = Report(checked=len(new))
    for path in sorted(old.keys() | new.keys()):
        before, after = old.get(path), new.get(path)
        if before is None:
            report.changes.append(Change("added", path, after.type + names.note(path)))
        elif after is None:
            report.changes.append(Change("deleted", path, before.type))
        elif before.type != after.type:
            report.changes.append(Change("type", path, f"{before.type} -> {after.type}"))
        else:
            if before.type == "file" and before.sha256 != after.sha256:
                report.changes.append(Change("modified", path, f"{before.size} -> {after.size} bytes"))
            elif before.type == "symlink" and before.target != after.target:
                report.changes.append(Change("modified", path, f"link {before.target} -> {after.target}"))
            if before.mode != after.mode:
                report.changes.append(Change("permissions", path, f"{before.mode} -> {after.mode}{risk(before.mode, after.mode)}"))
            moved = owner_change(before, after)
            if moved:
                report.changes.append(Change("owner", path, moved))
    for c in report.changes:
        c.severity = classify(c.kind, c.path, c.detail, rules)
    report.changes.sort(key=lambda c: (rank(c.severity), ORDER[c.kind], c.path))
    return report
