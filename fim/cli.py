"""Command-line interface.

    python -m fim init FOLDER          take a trusted snapshot of FOLDER
    python -m fim check                compare FOLDER against the snapshot
    python -m fim update               accept the current state as the new trusted snapshot
    python -m fim watch                report changes live, as they happen (Ctrl+C to stop)
    python -m fim watch --alert discord   ...and send alerts (desktop, discord, slack, webhook, email)
    python -m fim alert-test --alert desktop   check that alerts reach you

Exit codes (handy for scripts and scheduled jobs):
    0  nothing changed
    1  changes found
    2  error, or the baseline failed its tamper check
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from pathlib import Path

from . import __version__
from .baseline import BaselineError, build, default_key_path, entries, load_key, load_or_create_key, load_verified, save
from .compare import Report, compare
from .scanner import scan
from . import alerts as alerting
from . import content as contents
from . import watch as watching

DEFAULT_BASELINE = "fim-baseline.json"


def plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"

LABELS = {
    "modified": "MODIFIED", "type": "TYPE CHANGED", "permissions": "PERMISSIONS",
    "deleted": "DELETED", "added": "ADDED",
}
EVENT_LABELS = {**LABELS, "restored": "RESTORED", "tamper": "TAMPER WARNING", "info": "INFO"}


def _is_inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _excluded(baseline_path: Path) -> set[Path]:
    """Our own files, never reported as changes: the baseline, its temp file and its copies folder."""
    return {baseline_path, baseline_path.with_name(baseline_path.name + ".tmp"), contents.store_dir_for(baseline_path)}


def _print_diff(diff: list[str] | None, indent: str = "    ") -> None:
    for line in diff or []:
        print(f"{indent}{line}")


def _print_report(report: Report, as_json: bool) -> None:
    if as_json:
        print(json.dumps({
            "clean": report.clean,
            "checked": report.checked,
            "changes": [{"kind": c.kind, "path": c.path, "detail": c.detail,
                         **({"diff": c.diff} if c.diff else {})} for c in report.changes],
        }, indent=2))
        return
    if report.clean:
        print(f"OK: {'the' if report.checked == 1 else 'all'} {plural(report.checked, 'file')} "
              f"{'matches' if report.checked == 1 else 'match'} the trusted baseline.")
        return
    for c in report.changes:
        detail = f"  ({c.detail})" if c.detail else ""
        print(f"{LABELS[c.kind]:<13} {c.path}{detail}")
        _print_diff(c.diff)
    summary = ", ".join(f"{report.count(k)} {k}" for k in LABELS if report.count(k))
    print(f"\n{plural(len(report.changes), 'change')} ({summary}) in {plural(report.checked, 'file')}.")


def cmd_init(args) -> int:
    root = Path(args.folder).resolve()
    if not root.is_dir():
        print(f"{root} is not a folder.")
        return 2
    baseline_path = Path(args.baseline).resolve()
    key_path = Path(args.key).expanduser() if args.key else default_key_path()
    if _is_inside(key_path, root):
        print(f"Refusing: the key {key_path} is inside the watched folder. Anyone who can change the files "
              "could then re-sign the baseline. Keep the key somewhere else (see --key).")
        return 2
    if baseline_path.exists() and not args.force:
        print(f"{baseline_path} already exists. Use 'fim update' to accept changes, or --force to start over.")
        return 2
    key, created = load_or_create_key(key_path)
    files = scan(root, args.ignore, exclude_paths=_excluded(baseline_path))
    save(build(root, files, args.ignore, key, args.diff), baseline_path)
    print(f"Trusted baseline of {plural(len(files), 'file')} saved to {baseline_path}, signed with the key at {key_path}.")
    if args.diff:
        store_dir = contents.store_dir_for(baseline_path)
        n = contents.snapshot(contents.ContentStore(store_dir), root, files, args.diff)
        print(f"Kept trusted copies of {plural(n, 'text file')} for diffs, in {store_dir} (readable only by you). "
              "They may contain secrets: keep that folder private.")
    if created:
        print("A new secret key was created. Keep it private and off the watched machine's shared folders.")
    if _is_inside(baseline_path, root):
        print("Note: the baseline is inside the watched folder. It's excluded from scans and protected by its "
              "signature, but keeping it elsewhere (or on another machine) is even safer.")
    return 0


def _load(args):
    key_path = Path(args.key).expanduser() if args.key else default_key_path()
    baseline_path = Path(args.baseline).resolve()
    data = load_verified(baseline_path, load_key(key_path))
    root = Path(data["root"])
    if not root.is_dir():
        raise BaselineError(f"The watched folder {root} no longer exists.")
    current = scan(root, data["ignore"], exclude_paths=_excluded(baseline_path))
    return data, root, baseline_path, key_path, current


def _differ(data: dict, root: Path, baseline_path: Path):
    """(path, trusted sha256) -> diff lines, or None. Only for files opted in with --diff."""
    patterns = data.get("diff", [])
    store = contents.ContentStore(contents.store_dir_for(baseline_path))
    return lambda rel, sha: contents.diff_lines(store, root, rel, sha, patterns)


def _attach_diffs(report: Report, data: dict, root: Path, baseline_path: Path) -> None:
    differ = _differ(data, root, baseline_path)
    trusted = data["files"]
    for c in report.changes:
        if c.kind == "modified" and c.path in trusted:
            c.diff = differ(c.path, trusted[c.path].get("sha256"))


def _dispatcher(args, root: str):
    """Build the alert dispatcher from --alert options, or None. Raises AlertError if misconfigured."""
    if not getattr(args, "alert", None):
        return None
    sinks = alerting.sinks_from_env(args.alert)
    return alerting.Dispatcher(sinks, root, window=getattr(args, "alert_window", 10.0),
                               include_diffs=getattr(args, "alert_diffs", False))


def cmd_check(args) -> int:
    try:
        dispatcher = _dispatcher(args, "")
    except alerting.AlertError as exc:
        print(exc)
        return 2
    try:
        data, root, baseline_path, _, current = _load(args)
    except BaselineError as exc:
        print(exc)
        if dispatcher and "TAMPER" in str(exc):
            dispatcher.send([watching.Event("tamper", args.baseline, str(exc).replace("TAMPER WARNING: ", "", 1), time.time())])
        return 2
    report = compare(entries(data), current)
    _attach_diffs(report, data, root, baseline_path)
    _print_report(report, args.json)
    if dispatcher and not report.clean:
        dispatcher.root = str(root)
        now = time.time()
        dispatcher.send([watching.Event(c.kind, c.path, c.detail, now, c.diff) for c in report.changes])
    return 0 if report.clean else 1


def cmd_alert_test(args) -> int:
    try:
        dispatcher = _dispatcher(args, "(test)")
    except alerting.AlertError as exc:
        print(exc)
        return 2
    if not dispatcher:
        print("Choose at least one destination, e.g. --alert desktop")
        return 2
    failures = []
    dispatcher.warn = failures.append
    dispatcher.send([watching.Event("info", "alert-test", "If you can read this, alerts work.", time.time())])
    for f in failures:
        print(f"FAILED  {f}")
    ok = [s.name for s in dispatcher.sinks if not any(f.startswith(s.name + ":") for f in failures)]
    if ok:
        print(f"Sent a test alert to: {', '.join(ok)}")
    return 1 if failures else 0


def cmd_update(args) -> int:
    try:
        data, root, baseline_path, key_path, current = _load(args)
    except BaselineError as exc:
        print(exc)
        return 2
    report = compare(entries(data), current)
    if report.clean:
        print("Nothing changed; the baseline is already up to date.")
        return 0
    _attach_diffs(report, data, root, baseline_path)
    _print_report(report, as_json=False)
    if not args.yes:
        answer = input("\nAccept ALL of these changes as the new trusted state? Type 'yes': ").strip().lower()
        if answer != "yes":
            print("Not updated.")
            return 1
    patterns = data.get("diff", [])
    save(build(root, current, data["ignore"], load_key(key_path), patterns), baseline_path)
    if patterns:   # copies of the new trusted versions; old ones (and any old secrets in them) are deleted
        contents.snapshot(contents.ContentStore(contents.store_dir_for(baseline_path)), root, current, patterns)
    print(f"Baseline updated and re-signed ({plural(len(current), 'file')}).")
    return 0


def cmd_watch(args) -> int:
    try:
        data, root, baseline_path, key_path, _ = _load(args)
    except BaselineError as exc:
        print(exc)
        return 2
    key = load_key(key_path)
    try:
        dispatcher = _dispatcher(args, str(root))
    except alerting.AlertError as exc:
        print(exc)
        return 2

    def emit(event: watching.Event) -> None:
        if dispatcher and event.kind != "info":
            dispatcher.add(event)
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(event.time))
        if args.json:
            print(json.dumps({"time": stamp, "kind": event.kind, "path": event.path, "detail": event.detail,
                              **({"diff": event.diff} if event.diff else {})}), flush=True)
        else:
            detail = f"  ({event.detail})" if event.detail else ""
            print(f"{stamp}  {EVENT_LABELS[event.kind]:<14} {event.path}{detail}", flush=True)
            _print_diff(event.diff, indent=" " * 37)

    watcher = watching.Watcher(root, entries(data), data["ignore"], _excluded(baseline_path), emit,
                               differ=_differ(data, root, baseline_path))
    guard = watching.BaselineGuard(baseline_path, lambda: load_verified(baseline_path, key))
    use_events = not args.poll and watching.watchdog_available()
    how = "instant change notifications" if use_events else f"a re-scan every {args.interval:g} s"
    if not args.json:
        print(f"Watching {root} using {how}. Press Ctrl+C to stop.", flush=True)
        if not args.poll and not use_events:
            print("Tip: pip install watchdog for instant detection instead of re-scanning.", flush=True)
    stop = threading.Event()
    alert_thread = dispatcher.start_background(stop) if dispatcher else None
    if dispatcher and not args.json:
        print(f"Alerts: {', '.join(s.name for s in dispatcher.sinks)} (grouped every {dispatcher.window:g} s; "
              "critical ones sent at once)", flush=True)
    try:
        watching.run(watcher, guard, stop, use_watchdog=use_events, interval=args.interval,
                     rescan_every=args.rescan)
    except KeyboardInterrupt:
        if not args.json:
            print("\nStopped watching.")
    finally:
        stop.set()
        if alert_thread:
            alert_thread.join(timeout=30)   # send anything still waiting before exiting
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(prog="fim", description="File integrity monitor: detect unexpected file changes.")
    parser.add_argument("--version", action="version", version=f"fim {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("-b", "--baseline", default=DEFAULT_BASELINE, help=f"baseline file (default: {DEFAULT_BASELINE})")
        p.add_argument("--key", help="secret key file (default: your user config folder, or $FIM_KEY_FILE)")

    p = sub.add_parser("init", help="take a trusted snapshot of a folder")
    p.add_argument("folder")
    p.add_argument("--ignore", action="append", default=[], metavar="PATTERN",
                   help="skip matching files, e.g. '*.log' or 'cache/' (repeatable)")
    p.add_argument("--force", action="store_true", help="overwrite an existing baseline")
    p.add_argument("--diff", action="append", default=[], metavar="PATTERN",
                   help="keep trusted copies of matching small text files, to show WHAT changed, "
                        "e.g. '*.conf' or 'config/' (repeatable; copies may contain secrets)")
    common(p)
    p.set_defaults(func=cmd_init)

    def alert_options(p):
        p.add_argument("--alert", action="append", default=[], metavar="WHERE",
                       choices=["desktop", "discord", "slack", "webhook", "email"],
                       help="send alerts: desktop, discord, slack, webhook or email (repeatable; "
                            "secrets come from environment variables, see README)")
        p.add_argument("--alert-diffs", action="store_true",
                       help="include diffs in alerts (off by default: they reveal file contents)")

    p = sub.add_parser("check", help="compare the folder against the baseline")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    alert_options(p)
    common(p)
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("update", help="accept the current state as trusted")
    p.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    common(p)
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("watch", help="report changes live, as they happen")
    p.add_argument("--poll", action="store_true", help="re-scan on a timer instead of using change notifications")
    p.add_argument("--interval", type=float, default=2.0, help="seconds between re-scans when polling (default 2)")
    p.add_argument("--rescan", type=float, default=300.0,
                   help="seconds between safety-net full re-scans in notification mode (default 300)")
    p.add_argument("--json", action="store_true", help="one JSON object per line, for other tools")
    alert_options(p)
    p.add_argument("--alert-window", type=float, default=10.0,
                   help="group alerts sent within this many seconds into one message (default 10)")
    common(p)
    p.set_defaults(func=cmd_watch)

    p = sub.add_parser("alert-test", help="send a test alert to check your setup")
    alert_options(p)
    p.set_defaults(func=cmd_alert_test)

    args = parser.parse_args(argv)
    if getattr(args, "interval", 1) <= 0 or getattr(args, "rescan", 1) <= 0 or getattr(args, "alert_window", 1) < 0:
        parser.error("--interval and --rescan must be positive, and --alert-window can't be negative")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
