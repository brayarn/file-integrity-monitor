"""JSON lines for log platforms (Splunk, Elastic, Graylog, Sentinel...): one JSON object per line, per change.

Field names follow the Elastic Common Schema (ECS), which Elastic understands as-is and Splunk, Sentinel and
others parse without extra setup: file.path, file.hash.sha256, event.type, event.severity, host.name...

Security:
- Log injection: file names are chosen by attackers. In a plain-text log, a name containing a newline and a fake
  entry would forge its own log line. Every line here is a single JSON object with all control characters (and
  all non-ASCII) escaped, so one change is always exactly one line.
- The file is opened for appending only, created readable only by you, and never through a symlink: a link
  planted at the log path can't redirect the writes into a system file.
- Diffs are left out: they're for people (see --html), and keeping file contents out of a log platform is safer.
"""

from __future__ import annotations

import json
import os
import socket
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from . import __version__

ECS_VERSION = "8.11.0"
SCORE = {"low": 21, "medium": 47, "high": 73, "critical": 99}     # the 0-100 scale used by Elastic's rules
TYPES = {"added": ["creation"], "deleted": ["deletion"], "modified": ["change"], "permissions": ["change"],
         "owner": ["change"], "type": ["change"], "restored": ["change"]}
FILE_TYPES = {"file": "file", "symlink": "symlink", "other": "file", "unreadable": "file"}


class SiemError(Exception):
    pass


def _time(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _entry(e) -> dict:
    if e is None:
        return {}
    out = {"type": FILE_TYPES.get(e.type, "file")}
    if e.sha256:
        out["hash"] = {"sha256": e.sha256}
    if e.size is not None:
        out["size"] = e.size
    if e.mode:
        out["mode"] = e.mode.replace("0o", "").rjust(4, "0")
    if e.uid is not None:
        out["uid"] = str(e.uid)
    if e.gid is not None:
        out["gid"] = str(e.gid)
    if e.target:
        out["target_path"] = e.target
    return out


def _base(t: float, kind: str, action: str, categories: list[str], types: list[str], message: str,
          host: str, baseline: str, root: str) -> dict:
    return {
        "@timestamp": _time(t),
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": kind, "category": categories, "type": types, "action": action,
                  "module": "fim", "dataset": "fim.change" if kind != "state" else "fim.status"},
        "host": {"name": host},
        "observer": {"product": "file-integrity-monitor", "version": __version__, "type": "file-integrity"},
        "message": message,
        "fim": {"baseline": baseline, "root": root},
    }


def change_record(event, *, root: str, baseline: str, host: str | None = None) -> dict:
    host = host or socket.gethostname()
    level = event.severity or "medium"
    if event.kind in ("tamper", "gap"):
        rec = _base(event.time, "alert", "baseline-tampered" if event.kind == "tamper" else "monitor-gap",
                    ["configuration"], ["change" if event.kind == "tamper" else "info"],
                    f"{'TAMPER WARNING' if event.kind == 'tamper' else 'MONITOR GAP'}: {event.detail}",
                    host, baseline, root)
    else:
        full = str(Path(root) / event.path)
        posix = PurePosixPath(event.path)
        rec = _base(event.time, "event", event.kind, ["file"], TYPES.get(event.kind, ["change"]),
                    f"[{level.upper()}] {event.kind} {event.path}" + (f" ({event.detail})" if event.detail else ""),
                    host, baseline, root)
        after, before = getattr(event, "after", None), getattr(event, "before", None)
        rec["file"] = {"path": full, "name": posix.name, "directory": str(Path(full).parent),
                       **({"extension": posix.suffix[1:]} if posix.suffix else {}),
                       **_entry(after if after is not None else before)}
        if before is not None and after is not None:
            rec["fim"]["previous"] = _entry(before)
        rec["fim"]["path"] = event.path
    rec["event"]["severity"] = SCORE.get(level, 47)
    rec["fim"].update({"severity": level, "kind": event.kind, "detail": event.detail or ""})
    return rec


def status_record(action: str, message: str, *, t: float, root: str, baseline: str, host: str | None = None,
                  **extra) -> dict:
    rec = _base(t, "state", action, ["host"], ["info"], message, host or socket.gethostname(), baseline, root)
    rec["fim"].update(extra)
    return rec


def dumps(rec: dict) -> str:
    # ensure_ascii: newlines, escape codes and Unicode tricks in names all become \\n, \\u001b, \\u202e...
    line = json.dumps(rec, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    assert "\n" not in line and "\r" not in line
    return line


class JsonlSink:
    """Appends records to a file (or stdout for "-"). Reopened for every batch, so log rotation just works."""

    def __init__(self, target: str):
        self.stdout = target == "-"
        self.out = sys.stdout            # kept now: human-readable output is moved to stderr when this is "-"
        self.path = None if self.stdout else Path(target).expanduser().absolute()
        if self.path is not None:
            self._open().close()        # fail now (bad folder, a planted link) rather than on the first change

    def _open(self):
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError as exc:
            if self.path.is_symlink():
                raise SiemError(f"Refusing to write the log through a link: {self.path}") from None
            raise SiemError(f"Can't write the log file {self.path}: {exc.strerror or exc}") from None
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise SiemError(f"The log file {self.path} isn't a regular file.")
        return os.fdopen(fd, "a", encoding="ascii", newline="\n")

    def write(self, records: list[dict]) -> None:
        if not records:
            return
        text = "".join(dumps(r) + "\n" for r in records)
        if self.stdout:
            self.out.write(text)
            self.out.flush()
            return
        try:
            with self._open() as f:
                f.write(text)
        except (OSError, SiemError) as exc:
            print(f"Warning: couldn't write to {self.path}: {exc}", file=sys.stderr)
