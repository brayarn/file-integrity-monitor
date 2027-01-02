"""Live watching: report changes within seconds instead of waiting for `fim check`.

How it works:
- Change notifications from the operating system (via the optional `watchdog`
  package) say WHICH paths might have changed. They are only hints: each one is
  re-checked by hashing the file and comparing it with the SIGNED baseline.
  Editors save files in odd ways (temporary files, renames), so trusting
  events alone would cause false alarms, and events can also be lost.
- Without watchdog, the folder is simply re-scanned every few seconds.
- A full re-scan also runs every few minutes as a safety net, because
  operating systems drop events when they're overwhelmed.
- Each change is reported once. If a file goes back to its trusted state,
  that's reported too ("RESTORED").
- The baseline file itself is watched: if anyone edits it while we run, we
  raise a tamper alert and keep using the trusted copy we loaded at startup.
"""

from __future__ import annotations

import os
import queue
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from .compare import Change, compare
from .scanner import Entry, describe, expand_targets, is_ignored, scan, scan_targets, target_keys, within


@dataclass
class Event:
    """Something worth telling the user about."""
    kind: str          # a Change kind, or "restored", "tamper", "info"
    path: str
    detail: str = ""
    time: float = 0.0
    diff: list[str] | None = None
    severity: str = ""         # critical / high / medium / low
    before: Entry | None = None    # the trusted state, for log records (hashes, sizes)
    after: Entry | None = None     # what's there now


class Watcher:
    """The decision logic, kept free of threads and OS events so it's easy to test."""

    def __init__(self, root: Path, baseline: dict[str, Entry], ignore: list[str],
                 excluded: set[Path], emit: Callable[[Event], None], clock=time.time,
                 differ: Callable[[str, str | None], list[str] | None] | None = None, rules=None,
                 targets: list[str] | None = None, jobs: int | None = None):
        self.jobs = jobs
        self.targets = list(targets or [])      # several folders/files in one baseline (root = their common parent)
        self.root = Path(os.path.abspath(root)) if self.targets else Path(root).resolve()
        self.target_keys = target_keys(self.root, self.targets) if self.targets else None
        self.baseline = baseline
        self.ignore = ignore
        self.excluded = {Path(p).resolve() for p in excluded}
        self.emit = emit
        self.clock = clock
        self.reported: dict[str, tuple] = {}   # path -> changes last reported for it
        self.differ = differ                    # (path, trusted sha256) -> diff lines, or None
        self.rules = rules or []                # severity rules from the signed baseline

    # -- turning OS paths into baseline keys ---------------------------------

    def to_rel(self, path: str | os.PathLike) -> str | None:
        p = Path(path)
        for candidate in (p, Path(os.path.realpath(p.parent)) / p.name):
            try:
                rel = candidate.relative_to(self.root).as_posix()
                return None if rel == "." else rel
            except ValueError:
                continue
        return None

    def _keys_for(self, rel: str) -> set[str]:
        """A path that changed, plus everything the baseline or disk has inside it (for folders)."""
        keys = {rel}
        prefix = rel + "/"
        keys |= {k for k in self.baseline if k.startswith(prefix)}
        keys |= {k for k in self.reported if k.startswith(prefix)}
        full = self.root / rel
        if full.is_dir() and not full.is_symlink():
            keys |= {prefix + k for k in scan(full, [], self.excluded)}
        return keys

    def scan_all(self) -> dict[str, Entry]:
        if self.targets:
            return scan_targets(self.root, self.targets, self.ignore, self.excluded, jobs=self.jobs)
        return scan(self.root, self.ignore, self.excluded, jobs=self.jobs)

    def _skip(self, key: str) -> bool:
        if self.target_keys is not None and not within(key, self.target_keys):
            return True                                # e.g. a file next to a watched single file
        full = self.root / key
        if full in self.excluded or any(parent in self.excluded for parent in full.parents):
            return True
        return is_ignored(key, self.ignore)

    # -- the core decision ----------------------------------------------------

    def _settle(self, key: str, current: Entry | None) -> None:
        before = {key: self.baseline[key]} if key in self.baseline else {}
        after = {key: current} if current is not None else {}
        changes = compare(before, after, self.rules).changes
        signature = tuple((c.kind, c.detail) for c in changes)
        if signature == self.reported.get(key, ()):
            return                                   # nothing new to say about this path
        now = self.clock()
        if changes:
            for c in changes:
                diff = None
                if c.kind == "modified" and self.differ and key in self.baseline:
                    diff = self.differ(key, self.baseline[key].sha256)
                self.emit(Event(c.kind, c.path, c.detail, now, diff, c.severity,
                                before=self.baseline.get(key), after=current))
            self.reported[key] = signature
        else:
            self.emit(Event("restored", key, "back to its trusted state", now, None, "low",
                            before=self.baseline.get(key), after=current))
            self.reported.pop(key, None)

    def check_paths(self, paths: Iterable[str | os.PathLike]) -> None:
        """Re-check specific paths (from OS events)."""
        keys: set[str] = set()
        for p in paths:
            rel = self.to_rel(p)
            if rel:
                keys |= self._keys_for(rel)
        for key in sorted(keys):
            if self._skip(key):
                continue
            full = self.root / key
            current = describe(full) if os.path.lexists(full) and not (full.is_dir() and not full.is_symlink()) else None
            self._settle(key, current)

    def full_rescan(self) -> None:
        if self.targets:
            self.target_keys = target_keys(self.root, self.targets)   # picks up new matches, e.g. a new /home/*/.ssh
        current = self.scan_all()
        for key in sorted(self.baseline.keys() | current.keys() | self.reported.keys()):
            if not self._skip(key):
                self._settle(key, current.get(key))


class BaselineGuard:
    """Notices if the baseline file is edited while we're watching."""

    def __init__(self, path: Path, verify: Callable[[], None]):
        self.path = path
        self.verify = verify
        self.stamp = self._stamp()
        self.alerted = False

    def _stamp(self):
        try:
            st = os.stat(self.path)
            return (st.st_size, st.st_mtime_ns)
        except OSError:
            return None

    def poll(self, emit: Callable[[Event], None], clock=time.time) -> None:
        stamp = self._stamp()
        if stamp == self.stamp:
            return
        self.stamp = stamp
        try:
            self.verify()
            if self.alerted:
                emit(Event("info", str(self.path), "baseline signature is valid again", clock(), None, "low"))
                self.alerted = False
        except Exception as exc:  # noqa: BLE001  any failure here means "can't trust it"
            if not self.alerted:
                reason = str(exc).replace("TAMPER WARNING: ", "", 1)
                emit(Event("tamper", str(self.path),
                           f"{reason} Still watching with the trusted copy loaded at startup.", clock(), None, "critical"))
                self.alerted = True


def watch_points(watcher: Watcher) -> list[tuple[Path, bool]]:
    """Where to ask the OS for change notifications. With several targets, never the whole root (often /):
    folders recursively, and for a single file its folder, non-recursively (other files there are skipped)."""
    if not watcher.targets:
        return [(watcher.root, True)]
    points: list[tuple[Path, bool]] = []
    for p in expand_targets(watcher.targets):
        point = (p, True) if p.is_dir() and not p.is_symlink() else (p.parent, False)
        if point not in points:
            points.append(point)
    return points


def watchdog_available() -> bool:
    try:
        import watchdog  # noqa: F401
        return True
    except ImportError:
        return False


def run(watcher: Watcher, guard: BaselineGuard | None, stop: threading.Event,
        use_watchdog: bool = True, interval: float = 2.0, rescan_every: float = 300.0,
        debounce: float = 0.5, after_full=None) -> str:
    """Watch until `stop` is set. Returns which mode was used.
    after_full() is called after each full re-scan (used for heartbeat check-ins)."""
    watcher.full_rescan()          # report anything that changed before we started
    if after_full:
        after_full()
    events: queue.Queue[str] = queue.Queue()
    observer = None
    mode = "polling"
    if use_watchdog and watchdog_available():
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer

        class Handler(FileSystemEventHandler):
            def on_any_event(self, event):
                if event.event_type in ("opened", "closed_no_write"):
                    return  # reading a file isn't a change
                events.put(event.src_path)
                dest = getattr(event, "dest_path", "")
                if dest:
                    events.put(dest)

        observer = Observer()
        for path, recursive in watch_points(watcher):
            try:
                observer.schedule(Handler(), str(path), recursive=recursive)
            except OSError:
                pass       # unreadable or vanished: the full re-scan still covers it
        observer.start()
        mode = "events"

    last_full = time.monotonic()
    try:
        while not stop.is_set():
            if observer:
                try:
                    first = events.get(timeout=0.2)
                except queue.Empty:
                    first = None
                if first is not None:
                    stop.wait(debounce)            # let a burst of events (an editor's save) finish
                    batch = {first}
                    while True:
                        try:
                            batch.add(events.get_nowait())
                        except queue.Empty:
                            break
                    watcher.check_paths(batch)
                if time.monotonic() - last_full >= rescan_every:
                    watcher.full_rescan()
                    last_full = time.monotonic()
                    if after_full:
                        after_full()
            else:
                stop.wait(interval)
                if not stop.is_set():
                    watcher.full_rescan()
                    if after_full and time.monotonic() - last_full >= rescan_every:
                        after_full()
                        last_full = time.monotonic()
            if guard:
                guard.poll(watcher.emit, watcher.clock)
    finally:
        if observer:
            observer.stop()
            observer.join(timeout=5)
    return mode
