"""Command-line interface.

    python -m fim init FOLDER          take a trusted snapshot of FOLDER
    python -m fim check                compare FOLDER against the snapshot
    python -m fim update               accept the current state as the new trusted snapshot
    python -m fim watch                report changes live, as they happen (Ctrl+C to stop)
    python -m fim watch --alert discord   ...and send alerts (desktop, discord, slack, webhook, email)
    python -m fim alert-test --alert desktop   check that alerts reach you
    python -m fim keygen               create a public-key pair (the watched machine only gets the public key)
    python -m fim sign PROPOSAL        approve a proposed baseline with your private key, on a trusted machine
    python -m fim schedule --every 1h --alert discord --env-file fim.env   run checks automatically

Exit codes (handy for scripts and scheduled jobs):
    0  nothing changed
    1  changes found
    2  error, or the baseline failed its tamper check
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
import threading
import time
from pathlib import Path

from . import __version__
import os

from . import pubkey
from . import schedule as scheduling
from . import severity as sev
from . import report as reporting
from . import heartbeat as beats
from . import profiles as profiling
from . import progress as progressing
from . import siem
from .scanner import common_root, expand_targets, scan_targets
from .scanner import default_jobs as scanner_default_jobs
from .baseline import (FORMAT, BaselineError, build, default_key_path, entries, load_key, load_or_create_key,
                       load_verified, make_body, read_json, save, sign_body, signature_alg)

PROPOSAL_FORMAT = "fim-proposal/1"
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
    "deleted": "DELETED", "added": "ADDED", "owner": "OWNER",
}
EVENT_LABELS = {**LABELS, "restored": "RESTORED", "tamper": "TAMPER WARNING", "info": "INFO", "gap": "MONITOR GAP"}


def _is_inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _excluded(baseline_path: Path) -> set[Path]:
    """Our own files, never reported as changes: the baseline, its temp file and its copies folder."""
    state = beats.state_path(baseline_path)
    return {baseline_path, baseline_path.with_name(baseline_path.name + ".tmp"), contents.store_dir_for(baseline_path),
            state, state.with_name(state.name + ".tmp")}


def _print_diff(diff: list[str] | None, indent: str = "    ") -> None:
    for line in diff or []:
        print(f"{indent}{line}")


def _print_report(report: Report, as_json: bool, gap: str | None = None) -> None:
    if as_json:
        print(json.dumps({
            "clean": report.clean,
            "checked": report.checked,
            **({"monitor_gap": gap} if gap else {}),
            "changes": [{"severity": c.severity, "kind": c.kind, "path": c.path, "detail": c.detail,
                         **({"diff": c.diff} if c.diff else {})} for c in report.changes],
        }, indent=2))
        return
    if report.clean:
        print(f"OK: {'the' if report.checked == 1 else 'all'} {plural(report.checked, 'file')} "
              f"{'matches' if report.checked == 1 else 'match'} the trusted baseline.")
        return
    for c in report.changes:
        # names are attacker-chosen: escape codes and direction tricks are shown, never obeyed
        detail = f"  ({contents.clean(c.detail)})" if c.detail else ""
        print(f"{'[' + c.severity.upper() + ']':<11}{LABELS[c.kind]:<13} {contents.clean(c.path)}{detail}")
        _print_diff(c.diff)
    summary = ", ".join(f"{report.count_severity(level)} {level}" for level in reversed(sev.LEVELS)
                        if report.count_severity(level))
    print(f"\n{plural(len(report.changes), 'change')} ({summary}) in {plural(report.checked, 'file')}.")


def _passphrase() -> bytes | None:
    value = os.environ.get("FIM_SIGNING_PASSPHRASE")
    return value.encode("utf-8") if value else None


def _sign_with_path(args) -> Path | None:
    value = getattr(args, "sign_with", None) or os.environ.get("FIM_SIGNING_KEY_FILE")
    return Path(value).expanduser() if value else None


def _verify_with_path(args) -> Path | None:
    value = getattr(args, "verify_with", None) or os.environ.get("FIM_PUBLIC_KEY_FILE")
    return Path(value).expanduser() if value else None


def _signer(args):
    """Ed25519 signer from --sign-with, or None."""
    path = _sign_with_path(args)
    return pubkey.Ed25519Signer(path, _passphrase()) if path else None


def _verifier(args):
    """What checks the baseline: a public key (--verify-with), the public half of --sign-with,
    or by default the HMAC secret key. Chosen from what YOU provide, never from the file."""
    pub = _verify_with_path(args)
    if pub:
        return pubkey.Ed25519Verifier.from_file(pub)
    signer = _signer(args)
    if signer:
        return signer.verifier()
    key_path = Path(args.key).expanduser() if args.key else default_key_path()
    return load_key(key_path)


def _write_proposal(body: dict, path: Path) -> None:
    path.write_text(json.dumps({"format": PROPOSAL_FORMAT, "baseline": body}, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def _scan(data: dict, root: Path, excluded: set, args=None) -> dict:
    jobs = getattr(args, "jobs", None)
    bar = None
    if args is not None and not getattr(args, "json", False) and not getattr(args, "no_progress", False):
        bar = progressing.for_terminal()
    if data.get("targets"):
        return scan_targets(root, data["targets"], data["ignore"], excluded, jobs=jobs, progress=bar)
    return scan(root, data["ignore"], exclude_paths=excluded, jobs=jobs, progress=bar)


def _jobs(text: str) -> int:
    try:
        n = int(text)
    except ValueError:
        n = 0
    if not 1 <= n <= 64:
        raise argparse.ArgumentTypeError("use a number from 1 to 64")
    return n


def _watched_paths(root: Path, targets: list[str] | None) -> list[Path]:
    return expand_targets(targets) if targets else [root]


def _inside_any(path: Path, places: list[Path]) -> bool:
    return any(path.resolve() == p.resolve() or _is_inside(path, p) for p in places)


def _plan(args):
    """Work out (root, targets or None, ignore, severity, diff, profile) from the targets and --profile."""
    ignore, severity, diff = list(args.ignore), list(args.severity), list(args.diff)
    given = [os.path.expanduser(t) for t in args.targets]
    profile = None
    if args.profile:
        profile = profiling.get(args.profile)
        profiling.check_platform(profile)
        ignore = list(profile.ignore) + ignore
        severity = severity + list(profile.severity)        # your rules first: the first match wins
        diff = list(profile.diff) + diff
        if profile.targets:
            given = [profiling.expand(t) for t in profile.targets] + given
        elif len(given) != 1:
            raise profiling.ProfileError(f"The {profile.name} profile needs the site's folder: "
                                         f"fim init --profile {profile.name} /path/to/site")
    if not given:
        raise profiling.ProfileError("Say what to watch: fim init FOLDER, several folders or files, or --profile NAME "
                                     "(see 'fim profiles').")
    single = len(given) == 1 and os.path.isdir(given[0]) and not set("*?[") & set(given[0]) \
        and not (profile and profile.targets)
    if single:
        return Path(given[0]).resolve(), None, ignore, severity, diff, profile
    targets = [os.path.abspath(t) for t in given]
    try:
        root = common_root(targets)
    except ValueError as exc:
        raise profiling.ProfileError(str(exc)) from None
    if not expand_targets(targets):
        raise profiling.ProfileError("None of those targets exist.")
    return root, targets, ignore, severity, diff, profile


def cmd_init(args) -> int:
    try:
        root, targets, args.ignore, args.severity, args.diff, profile = _plan(args)
    except profiling.ProfileError as exc:
        print(exc)
        return 2
    if not root.is_dir():
        print(f"{root} is not a folder.")
        return 2
    watched = _watched_paths(root, targets)
    baseline_path = Path(args.baseline).resolve()
    sign_path = _sign_with_path(args)
    key_path = sign_path or (Path(args.key).expanduser() if args.key else default_key_path())
    if not args.propose and _inside_any(key_path, watched):
        print(f"Refusing: the key {key_path} is inside the watched folder. Anyone who can change the files "
              "could then re-sign the baseline. Keep the key somewhere else (see --key or --sign-with).")
        return 2
    if baseline_path.exists() and not args.force and not args.propose:
        print(f"{baseline_path} already exists. Use 'fim update' to accept changes, or --force to start over.")
        return 2
    try:
        signer = None if args.propose else _signer(args)
        sev.load_rules(args.severity)            # reject a typo now, not at alert time
    except (pubkey.PublicKeyError, sev.SeverityError) as exc:
        print(exc)
        return 2
    files = _scan({"targets": targets, "ignore": args.ignore}, root, _excluded(baseline_path), args)
    if targets:
        missing = [t for t in targets if not expand_targets([t])]
        print(f"Watching {plural(len(targets) - len(missing), 'target')} under {root}"
              + (f" ({len(missing)} not found, or not readable as this user; watched in case they appear: "
                 f"{', '.join(missing[:5])}{' ...' if len(missing) > 5 else ''})" if missing else "") + ".")
    unreadable = sum(1 for e in files.values() if e.type == "unreadable")
    if unreadable:
        print(f"Warning: {plural(unreadable, 'file')} couldn't be read, so only their existence is recorded. "
              "Run as root/Administrator to fingerprint them.")
    created = False
    if args.propose:
        _write_proposal(make_body(root, files, args.ignore, args.diff, args.severity, targets), Path(args.propose))
        print(f"Proposed baseline of {plural(len(files), 'file')} written to {args.propose}. It is NOT trusted yet: "
              f"copy it to the machine with your private key and run 'fim sign {Path(args.propose).name} "
              f"--sign-with YOUR.key -o {baseline_path.name}', then copy the signed baseline back to {baseline_path}.")
    elif signer:
        save(build(root, files, args.ignore, signer, args.diff, args.severity, targets), baseline_path)
        print(f"Trusted baseline of {plural(len(files), 'file')} saved to {baseline_path}, signed with the "
              f"private key {signer.key_id}. The watched machine only needs the public key (--verify-with).")
    else:
        key, created = load_or_create_key(key_path)
        save(build(root, files, args.ignore, key, args.diff, args.severity, targets), baseline_path)
        print(f"Trusted baseline of {plural(len(files), 'file')} saved to {baseline_path}, signed with the key at {key_path}.")
    if args.diff:
        store_dir = contents.store_dir_for(baseline_path)
        n = contents.snapshot(contents.ContentStore(store_dir), root, files, args.diff, prune=not args.propose)
        print(f"Kept trusted copies of {plural(n, 'text file')} for diffs, in {store_dir} (readable only by you). "
              "They may contain secrets: keep that folder private.")
    if created:
        print("A new secret key was created. Keep it private and off the watched machine's shared folders.")
    if profile:
        for n in profile.notes:
            print(f"Note: {n}")
    if _inside_any(baseline_path, watched):
        print("Note: the baseline is inside the watched folder. It's excluded from scans and protected by its "
              "signature, but keeping it elsewhere (or on another machine) is even safer.")
    return 0


def _load(args, extra_exclude: set | None = None):
    key_path = Path(args.key).expanduser() if args.key else default_key_path()
    baseline_path = Path(args.baseline).resolve()
    def public_key_hint():
        try:
            return signature_alg(read_json(baseline_path)) == "Ed25519"
        except BaselineError:
            return False
    hint = (f"{baseline_path} is signed with a public key. Check it with --verify-with YOUR.pub "
            "(or set FIM_PUBLIC_KEY_FILE).")
    try:
        verifier = _verifier(args)
    except pubkey.PublicKeyError as exc:
        raise BaselineError(str(exc)) from None
    except BaselineError:
        if public_key_hint():
            raise BaselineError(hint) from None
        raise
    try:
        data = load_verified(baseline_path, verifier)
    except BaselineError:
        if isinstance(verifier, (bytes, bytearray)) and public_key_hint():
            raise BaselineError(hint) from None
        raise
    args._verifier = verifier
    root = Path(data["root"])
    if not root.is_dir():
        raise BaselineError(f"The watched folder {root} no longer exists.")
    targets = data.get("targets")
    if targets is not None and not (isinstance(targets, list) and all(isinstance(t, str) for t in targets)):
        raise BaselineError("The baseline's target list is invalid.")
    current = _scan(data, root, _excluded(baseline_path) | (extra_exclude or set()), args)
    return data, root, baseline_path, key_path, current


def _differ(data: dict, root: Path, baseline_path: Path):
    """(path, trusted sha256) -> diff lines, or None. Only for files opted in with --diff."""
    patterns = data.get("diff", [])
    store = contents.ContentStore(contents.store_dir_for(baseline_path))
    return lambda rel, sha: contents.diff_lines(store, root, rel, sha, patterns)


def _rules(data: dict) -> list:
    """Severity rules from the signed baseline. A malformed one means the baseline can't be trusted."""
    try:
        return sev.load_rules(data.get("severity", []))
    except sev.SeverityError as exc:
        raise BaselineError(f"The baseline's severity rules are invalid: {exc}") from None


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
                               include_diffs=getattr(args, "alert_diffs", False),
                               min_level=getattr(args, "alert_min", "low"))


def _html_path(args) -> Path | None:
    return Path(args.html).expanduser().resolve() if getattr(args, "html", None) else None


def _write_html(args, report=None, *, root="", baseline="", signature="", tamper=None, notes=None) -> None:
    path = _html_path(args)
    if not path:
        return
    try:
        reporting.write(reporting.render(report, root=root, baseline=baseline, signature=signature, tamper=tamper,
                                         notes=notes), path)
        if not args.json:
            print(f"HTML report written to {path} (readable only by you).")
    except OSError as exc:
        print(f"Couldn't write the HTML report: {exc}")


def _signature_label(data: dict) -> str:
    sig = data.get("signature") or {}
    return f"{sig.get('alg', '?')}" + (f" (key {sig['key_id']})" if sig.get("key_id") else "")


def _heartbeat(args):
    """Build the heartbeat from --heartbeat, or None. Raises HeartbeatError if misconfigured."""
    return beats.Heartbeat.from_env() if getattr(args, "heartbeat", False) else None


def _beat(hb, ok: bool, summary: str) -> None:
    if not hb:
        return
    try:
        hb.ping(ok, summary)
    except beats.HeartbeatError as exc:
        print(f"Warning: {exc}. Your monitoring service will report missed check-ins.", file=sys.stderr)


def _jsonl(args):
    """The JSON-lines sink from --jsonl, or None. With '-', records go to stdout and everything else to stderr."""
    target = getattr(args, "jsonl", None)
    if not target:
        return None
    if target == "-" and getattr(args, "json", False):
        raise siem.SiemError("--json and --jsonl - both write to stdout: choose one.")
    return siem.JsonlSink(target)


def _jsonl_path(args) -> set:
    target = getattr(args, "jsonl", None)
    return {Path(target).expanduser().absolute().resolve()} if target and target != "-" else set()


def cmd_check(args) -> int:
    try:
        dispatcher = _dispatcher(args, "")
        hb = _heartbeat(args)
        expected = beats.parse_duration(args.expect_every) if args.expect_every else None
        sink = _jsonl(args)
    except (alerting.AlertError, beats.HeartbeatError, siem.SiemError) as exc:
        print(exc)
        return 2
    if sink and sink.stdout:
        with contextlib.redirect_stdout(sys.stderr):
            return _check(args, dispatcher, hb, expected, sink)
    return _check(args, dispatcher, hb, expected, sink)


def _log_check(sink, baseline: str, root: str, started: float, report=None, events=(), outcome="ok") -> None:
    if not sink:
        return
    records = [siem.change_record(e, root=root, baseline=baseline) for e in events]
    if report is not None:
        counts = {level: report.count_severity(level) for level in sev.LEVELS}
        message = (f"check completed: {report.checked} files, {len(report.changes)} changes"
                   + (f" ({', '.join(f'{n} {lvl}' for lvl, n in counts.items() if n)})" if report.changes else ""))
        records.append(siem.status_record("check-completed", message, t=time.time(), root=root, baseline=baseline,
                                          outcome=outcome, files_checked=report.checked,
                                          changes=len(report.changes), by_severity=counts,
                                          duration_s=round(time.time() - started, 3)))
    else:
        records.append(siem.status_record("check-failed", "check failed: " + outcome, t=time.time(), root=root,
                                          baseline=baseline, outcome=outcome))
    sink.write(records)


def _check(args, dispatcher, hb, expected, sink=None) -> int:
    started = time.time()
    html_path = _html_path(args)
    extra = {html_path, html_path.with_name(html_path.name + ".tmp")} if html_path else set()
    extra |= _jsonl_path(args)
    try:
        data, root, baseline_path, _, current = _load(args, extra)
    except BaselineError as exc:
        print(exc)
        if sink:
            where = str(Path(args.baseline).resolve())
            tamper = "TAMPER" in str(exc)
            events = [watching.Event("tamper", where, str(exc).replace("TAMPER WARNING: ", "", 1), time.time(),
                                     None, "critical")] if tamper else []
            _log_check(sink, where, "", started, events=events, outcome="tamper" if tamper else "error")
        if "TAMPER" in str(exc):
            _write_html(args, baseline=str(Path(args.baseline).resolve()), tamper=str(exc))
        if dispatcher and "TAMPER" in str(exc):
            dispatcher.send([watching.Event("tamper", args.baseline, str(exc).replace("TAMPER WARNING: ", "", 1),
                                            time.time(), None, "critical")])
        _beat(hb, False, beats.summary_for(tamper="TAMPER" in str(exc), error="failed"))
        return 2
    try:
        rules = _rules(data)
    except BaselineError as exc:
        print(exc)
        _beat(hb, False, beats.summary_for(error="failed"))
        return 2
    gap = None
    if expected:
        state = beats.state_path(baseline_path)
        gap = beats.find_gap(state, expected, baseline_mtime=baseline_path.stat().st_mtime)
        try:
            beats.record_run(state)
        except OSError as exc:
            print(f"Warning: couldn't record this run for gap detection: {exc}", file=sys.stderr)
    report = compare(entries(data), current, rules)
    _attach_diffs(report, data, root, baseline_path)
    if getattr(args, "stamp", False) and not args.json:
        print(f"== {time.strftime('%Y-%m-%d %H:%M:%S')}  fim check {baseline_path} ==")
    if gap and not args.json:
        print(f"[HIGH]     MONITOR GAP   {gap}\n")
    _print_report(report, args.json, gap)
    if not args.json and _owners_missing(entries(data), current):
        print("\nTip: this baseline doesn't record file owners yet (new in v0.10). Run 'fim update' to add them.")
    _write_html(args, report, root=str(root), baseline=str(baseline_path), signature=_signature_label(data),
                notes=[f"MONITOR GAP: {gap}"] if gap else None)
    now = time.time()
    old = entries(data)
    events = [watching.Event("gap", str(baseline_path), gap, now, None, "high")] if gap else []
    events += [watching.Event(c.kind, c.path, c.detail, now, c.diff, c.severity,
                              before=old.get(c.path), after=current.get(c.path)) for c in report.changes]
    _log_check(sink, str(baseline_path), str(root), started, report, events)
    if dispatcher and events:
        dispatcher.root = str(root)
        dispatcher.send(events)
    _beat(hb, True, beats.summary_for(report) + (" (after a monitor gap)" if gap else ""))
    return 0 if report.clean else 1


def cmd_alert_test(args) -> int:
    try:
        dispatcher = _dispatcher(args, "(test)")
        hb = _heartbeat(args)
    except (alerting.AlertError, beats.HeartbeatError) as exc:
        print(exc)
        return 2
    if not dispatcher and not hb:
        print("Choose at least one destination, e.g. --alert desktop, or --heartbeat")
        return 2
    hb_failed = False
    if hb:
        try:
            hb.ping(True, "test check-in from alert-test")
            print("Heartbeat check-in sent. Your monitoring service should show it now.")
        except beats.HeartbeatError as exc:
            print(f"FAILED  heartbeat: {exc}")
            hb_failed = True
    if not dispatcher:
        return 1 if hb_failed else 0
    failures = []
    dispatcher.warn = failures.append
    dispatcher.send([watching.Event("info", "alert-test", "If you can read this, alerts work.", time.time())])
    for f in failures:
        print(f"FAILED  {f}")
    ok = [s.name for s in dispatcher.sinks if not any(f.startswith(s.name + ":") for f in failures)]
    if ok:
        print(f"Sent a test alert to: {', '.join(ok)}")
    return 1 if failures or hb_failed else 0


def _owners_missing(old: dict, current: dict) -> bool:
    """A baseline from before v0.10 has no owners, so owner changes can't be detected yet."""
    return any(e.uid is None for e in old.values()) and any(e.uid is not None for e in current.values())


def cmd_update(args) -> int:
    try:
        data, root, baseline_path, key_path, current = _load(args)
    except BaselineError as exc:
        print(exc)
        return 2
    old = entries(data)
    report = compare(old, current, _rules(data))
    question = "\nAccept ALL of these changes as the new trusted state? Type 'yes': "
    if report.clean:
        if not _owners_missing(old, current):
            print("Nothing changed; the baseline is already up to date.")
            return 0
        print("No files changed, but this baseline was made before file owners were recorded.\n"
              "Recording them now trusts the CURRENT owners, so check them first (ls -l).")
        question = "\nRecord the current owners as trusted? Type 'yes': "
    else:
        _attach_diffs(report, data, root, baseline_path)
        _print_report(report, as_json=False)
    if not args.yes and not args.propose:   # a proposal approves nothing, so there's nothing to confirm
        answer = input(question).strip().lower()
        if answer != "yes":
            print("Not updated.")
            return 1
    patterns = data.get("diff", [])
    store = contents.ContentStore(contents.store_dir_for(baseline_path))
    if args.propose:
        _write_proposal(make_body(root, current, data["ignore"], patterns, data.get("severity", []), data.get("targets")),
                        Path(args.propose))
        if patterns:
            contents.snapshot(store, root, current, patterns, prune=False)
        print(f"Proposal written to {args.propose}. Nothing is trusted until you sign it with your private key: "
              f"fim sign {Path(args.propose).name} --sign-with YOUR.key --against {baseline_path.name} -o {baseline_path.name}")
        return 0
    if isinstance(args._verifier, (bytes, bytearray)):
        signer = args._verifier                       # HMAC: the same secret signs
    else:
        try:
            signer = _signer(args)
        except pubkey.PublicKeyError as exc:
            print(exc)
            return 2
        if signer is None:
            print("This baseline is signed with a public key, and this machine only has the public half, "
                  "so it can't approve changes. Use --sign-with YOUR.key, or --propose proposal.json and sign it "
                  "on the trusted machine.")
            return 2
    save(build(root, current, data["ignore"], signer, patterns, data.get("severity", []), data.get("targets")),
         baseline_path)
    if patterns:   # copies of the new trusted versions; old ones (and any old secrets in them) are deleted
        contents.snapshot(store, root, current, patterns)
    print(f"Baseline updated and re-signed ({plural(len(current), 'file')}).")
    return 0


def cmd_watch(args) -> int:
    try:
        data, root, baseline_path, key_path, _ = _load(args)
    except BaselineError as exc:
        print(exc)
        return 2
    try:
        dispatcher = _dispatcher(args, str(root))
        hb = _heartbeat(args)
        sink = _jsonl(args)
    except (alerting.AlertError, beats.HeartbeatError, siem.SiemError) as exc:
        print(exc)
        return 2
    if sink and sink.stdout:
        with contextlib.redirect_stdout(sys.stderr):
            return _watch(args, data, root, baseline_path, dispatcher, hb, sink)
    return _watch(args, data, root, baseline_path, dispatcher, hb, sink)


def _watch(args, data, root, baseline_path, dispatcher, hb, sink) -> int:
    verifier = args._verifier

    def log(event: watching.Event) -> None:
        if sink and event.kind != "info":
            sink.write([siem.change_record(event, root=str(root), baseline=str(baseline_path))])

    def status(action: str, message: str) -> None:
        if sink:
            sink.write([siem.status_record(action, message, t=time.time(), root=str(root),
                                           baseline=str(baseline_path))])

    def beat_later(ok: bool, summary: str) -> None:
        # in the background, so a slow monitoring service never delays spotting changes
        threading.Thread(target=_beat, args=(hb, ok, summary), daemon=True).start()

    def emit(event: watching.Event) -> None:
        log(event)
        if hb and event.kind == "tamper":
            beat_later(False, beats.summary_for(tamper=True))
        if dispatcher and event.kind != "info":
            dispatcher.add(event)              # the dispatcher drops anything below --alert-min
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(event.time))
        if args.json:
            print(json.dumps({"time": stamp, "severity": event.severity, "kind": event.kind, "path": event.path,
                              "detail": event.detail,
                              **({"diff": event.diff} if event.diff else {})}), flush=True)
        else:
            detail = f"  ({contents.clean(event.detail)})" if event.detail else ""
            level = f"[{event.severity.upper()}]" if event.severity else ""
            print(f"{stamp}  {level:<11}{EVENT_LABELS[event.kind]:<14} {contents.clean(event.path)}{detail}", flush=True)
            _print_diff(event.diff, indent=" " * 48)

    try:
        rules = _rules(data)
    except BaselineError as exc:
        print(exc)
        return 2
    watcher = watching.Watcher(root, entries(data), data["ignore"], _excluded(baseline_path) | _jsonl_path(args), emit,
                               differ=_differ(data, root, baseline_path), rules=rules, targets=data.get("targets"),
                               jobs=args.jobs)
    guard = watching.BaselineGuard(baseline_path, lambda: load_verified(baseline_path, verifier))
    use_events = not args.poll and watching.watchdog_available()
    how = "instant change notifications" if use_events else f"a re-scan every {args.interval:g} s"
    if not args.json:
        what = f"{plural(len(data['targets']), 'target')} under {root}" if data.get("targets") else str(root)
        print(f"Watching {what} using {how}. Press Ctrl+C to stop.", flush=True)
        if not args.poll and not use_events:
            print("Tip: pip install watchdog for instant detection instead of re-scanning.", flush=True)
    stop = threading.Event()
    alert_thread = dispatcher.start_background(stop) if dispatcher else None
    if dispatcher and not args.json:
        print(f"Alerts: {', '.join(s.name for s in dispatcher.sinks)} (grouped every {dispatcher.window:g} s; "
              "critical ones sent at once)", flush=True)
    if hb and not args.json:
        print(f"Heartbeat: checking in after every full re-scan (every {args.rescan:g} s). Set your monitoring "
              f"service's period to match.", flush=True)
    status("watch-started", f"watching started ({how})")
    stopped = "watching stopped"
    try:
        watching.run(watcher, guard, stop, use_watchdog=use_events, interval=args.interval,
                     rescan_every=args.rescan,
                     after_full=(lambda: beat_later(True, "watching, full re-scan done")) if hb else None)
    except KeyboardInterrupt:
        if not args.json:
            print("\nStopped watching.")
    except Exception as exc:                 # logged so the log platform sees why the monitor went quiet
        stopped = f"watching stopped by an error: {type(exc).__name__}"
        raise
    finally:
        stop.set()
        if alert_thread:
            alert_thread.join(timeout=30)   # send anything still waiting before exiting
        status("watch-stopped", stopped)
    return 0


def cmd_keygen(args) -> int:
    private = Path(args.private).expanduser() if args.private else default_key_path().with_name("signing.key")
    public = Path(args.public).expanduser()
    try:
        kid = pubkey.generate(private, public, _passphrase())
    except pubkey.PublicKeyError as exc:
        print(exc)
        return 2
    print(f"Created key pair {kid}:")
    print(f"  private (signs):  {private}   <- keep on a trusted machine or USB stick, NEVER on the watched machine")
    print(f"  public (checks):  {public}   <- copy to the watched machine and use --verify-with")
    if not _passphrase():
        print("Tip: set FIM_SIGNING_PASSPHRASE before keygen to encrypt the private key with a passphrase.")
    return 0


def _validate_proposal(data: dict) -> dict:
    """A proposal comes from the watched machine, so treat it as untrusted input."""
    body = data.get("baseline") if isinstance(data, dict) and data.get("format") == PROPOSAL_FORMAT else None
    ok = (isinstance(body, dict) and body.get("format") == FORMAT and isinstance(body.get("root"), str)
          and isinstance(body.get("ignore"), list) and isinstance(body.get("diff", []), list)
          and isinstance(body.get("files"), dict)
          and (body.get("targets") is None or (isinstance(body["targets"], list)
                                               and all(isinstance(t, str) for t in body["targets"])))
          and all(isinstance(k, str) and isinstance(v, dict) for k, v in body["files"].items()))
    if not ok:
        raise BaselineError("That isn't a valid proposal file.")
    entries(body)   # raises if any entry is malformed
    return body


def cmd_sign(args) -> int:
    try:
        signer = _signer(args)
        if signer is None:
            print("Use --sign-with YOUR.key (or set FIM_SIGNING_KEY_FILE).")
            return 2
        body = _validate_proposal(read_json(Path(args.proposal)))
    except (pubkey.PublicKeyError, BaselineError, TypeError, KeyError) as exc:
        print(exc if str(exc) else "That isn't a valid proposal file.")
        return 2
    print(f"Proposal for {body['root']}: {plural(len(body['files']), 'file')}, ignoring {body['ignore'] or 'nothing'}, "
          f"diffs for {body.get('diff') or 'nothing'}.")
    if args.against:
        try:
            current = load_verified(Path(args.against), signer.verifier())
        except BaselineError as exc:
            print(f"Refusing: the current baseline doesn't verify with your key, so it can't be compared. {exc}")
            return 2
        for field in ("root", "targets", "ignore", "diff", "severity"):
            if current.get(field) != body.get(field):
                print(f"WARNING: the proposal changes '{field}': {current.get(field)!r} -> {body.get(field)!r}")
        report = compare(entries(current), entries(body), _rules(current))
        if report.clean:
            print("The proposal matches the current baseline: nothing would change.")
        else:
            print("Signing this proposal approves these changes:\n")
            _print_report(report, as_json=False)
    else:
        print("No --against baseline given, so you can't see what changed. Only sign proposals you created yourself.")
    if not args.yes:
        answer = input("\nSign it? Everything above becomes trusted. Type 'yes': ").strip().lower()
        if answer != "yes":
            print("Not signed.")
            return 1
    save(sign_body(body, signer), Path(args.output))
    print(f"Signed baseline written to {args.output} (key {signer.key_id}). Copy it to the watched machine.")
    return 0


def cmd_schedule(args) -> int:
    baseline = Path(args.baseline).expanduser()
    env_file = Path(args.env_file).expanduser() if args.env_file else None
    key = Path(args.key or os.environ.get("FIM_KEY_FILE", "")).expanduser() if (args.key or os.environ.get("FIM_KEY_FILE")) else None
    verify = _verify_with_path(args)
    workdir = Path(__file__).resolve().parent.parent          # the folder that contains the fim package
    log = Path(args.log).expanduser() if args.log else baseline.resolve().with_name("fim-check.log")
    is_windows = sys.platform == "win32"
    try:
        if args.remove:
            if not args.install:
                print("Add --install to actually remove the scheduled check.")
                return 2
            if is_windows:
                scheduling.install_windows(None, baseline)
            else:
                scheduling.install_cron(None, baseline)
            print(f"Removed the scheduled check for {baseline.resolve()}.")
            return 0
        if not baseline.exists():
            print(f"No baseline at {baseline}. Create one first with: fim init <folder>")
            return 2
        amount, unit = scheduling.parse_every(args.every)
        if env_file:
            loaded_env = scheduling.load_env_file(env_file, environ={})   # also checks its permissions
        else:
            loaded_env = {}
        if args.heartbeat:
            beats.urls_from_env({**os.environ, **loaded_env})                       # fail now, not at 3 a.m.
        if args.alert or args.heartbeat:
            if args.alert:
                alerting.sinks_from_env(args.alert, env={**os.environ, **loaded_env})   # fail now, not at 3 a.m.
            secret_vars = [v for v in ("FIM_DISCORD_WEBHOOK", "FIM_SLACK_WEBHOOK", "FIM_WEBHOOK_URL", "FIM_SMTP_PASSWORD",
                                       beats.ENV_URL, beats.ENV_FAIL_URL)
                           if v in os.environ and v not in loaded_env]
            if secret_vars and not env_file:
                print(f"Your alert settings ({', '.join(secret_vars)}) are only in this terminal; scheduled jobs "
                      "won't see them. Put them in an env file (chmod 600) and pass --env-file.")
                return 2
        if args.jsonl == "-":
            raise scheduling.ScheduleError("A scheduled check has no terminal: give --jsonl a file path.")
        run_args = scheduling.check_args(baseline, args.alert, env_file, verify, key, every=args.every,
                                         heartbeat=args.heartbeat, jsonl=args.jsonl)
        if is_windows:
            task = scheduling.windows_task_args(amount, unit, run_args, workdir, log, baseline)
            print("Scheduled task (Windows Task Scheduler):")
            print("  " + " ".join(task))
        else:
            line = scheduling.cron_line(scheduling.cron_timing(amount, unit, str(baseline.resolve())),
                                        run_args, workdir, log, baseline)
            print("Cron line:")
            print("  " + line)
        print(f"Output is appended to {log.resolve()}.")
        if not args.install:
            print("\nNothing was installed. Re-run with --install to add it (only this line is added or replaced).")
            return 0
        if is_windows:
            scheduling.install_windows(task, baseline)
        else:
            scheduling.install_cron(line, baseline)
        print(f"\nInstalled. Remove it any time with: fim schedule -b {baseline} --remove --install")
        return 0
    except (scheduling.ScheduleError, alerting.AlertError, beats.HeartbeatError) as exc:
        print(exc)
        return 2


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
        p.add_argument("--jobs", type=_jobs, metavar="N",
                       help=f"hash N files at once (default {scanner_default_jobs()} on this machine; 1 is best for old spinning disks)")
        p.add_argument("--no-progress", action="store_true", help="never show the progress bar")
        p.add_argument("--verify-with", metavar="PUBLIC_KEY",
                       help="check a public-key-signed baseline with this public key (or $FIM_PUBLIC_KEY_FILE)")
        p.add_argument("--sign-with", metavar="PRIVATE_KEY",
                       help="sign with this Ed25519 private key (or $FIM_SIGNING_KEY_FILE)")

    p = sub.add_parser("init", help="take a trusted snapshot of a folder, several folders/files, or a profile")
    p.add_argument("targets", nargs="*", metavar="TARGET",
                   help="a folder, or several folders and files (wildcards like /home/*/.ssh are allowed)")
    p.add_argument("--profile", metavar="NAME", help=f"a ready-made profile: {', '.join(profiling.PROFILES)} "
                                                     "(see 'fim profiles')")
    p.add_argument("--ignore", action="append", default=[], metavar="PATTERN",
                   help="skip matching files, e.g. '*.log' or 'cache/' (repeatable)")
    p.add_argument("--force", action="store_true", help="overwrite an existing baseline")
    p.add_argument("--propose", metavar="FILE",
                   help="write an UNSIGNED proposal instead, to sign on a trusted machine with 'fim sign'")
    p.add_argument("--severity", action="append", default=[], metavar="RULE",
                   help="your own severity rule, LEVEL:KIND:PATTERN, e.g. critical:added:*.php "
                        "(repeatable; checked before the built-in defaults)")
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
        p.add_argument("--alert-min", choices=sev.LEVELS, default="low", metavar="LEVEL",
                       help="only alert at or above this severity: low, medium, high or critical (default low)")
        p.add_argument("--env-file", metavar="FILE",
                       help="load KEY=VALUE settings (webhook links, passwords) from a file only you can read")
        p.add_argument("--heartbeat", action="store_true",
                       help=f"check in with a monitoring service at ${beats.ENV_URL}, which alerts you if check-ins stop")

    p = sub.add_parser("check", help="compare the folder against the baseline")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--stamp", action="store_true", help="start the output with the date and time (for logs)")
    p.add_argument("--html", metavar="FILE", help="also write a self-contained HTML report you can open or attach")
    p.add_argument("--jsonl", metavar="FILE", help="append one JSON line per change for Splunk/Elastic ('-' for stdout)")
    p.add_argument("--expect-every", metavar="PERIOD",
                   help="report a MONITOR GAP if the previous check was much longer ago than this (e.g. 1h)")
    alert_options(p)
    common(p)
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("update", help="accept the current state as trusted")
    p.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    p.add_argument("--propose", metavar="FILE",
                   help="write an UNSIGNED proposal instead, to sign on a trusted machine with 'fim sign'")
    common(p)
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("watch", help="report changes live, as they happen")
    p.add_argument("--poll", action="store_true", help="re-scan on a timer instead of using change notifications")
    p.add_argument("--interval", type=float, default=2.0, help="seconds between re-scans when polling (default 2)")
    p.add_argument("--rescan", type=float, default=300.0,
                   help="seconds between safety-net full re-scans in notification mode (default 300)")
    p.add_argument("--json", action="store_true", help="one JSON object per line, for other tools")
    p.add_argument("--jsonl", metavar="FILE", help="append one JSON line per change for Splunk/Elastic ('-' for stdout)")
    alert_options(p)
    p.add_argument("--alert-window", type=float, default=10.0,
                   help="group alerts sent within this many seconds into one message (default 10)")
    common(p)
    p.set_defaults(func=cmd_watch)

    p = sub.add_parser("keygen", help="create an Ed25519 key pair for public-key signatures")
    p.add_argument("--private", metavar="FILE", help="where to save the private key (default: your user config folder)")
    p.add_argument("--public", metavar="FILE", default="fim-signing.pub", help="where to save the public key")
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("sign", help="sign a proposal with your private key (run on the trusted machine)")
    p.add_argument("proposal")
    p.add_argument("-o", "--output", required=True, help="where to write the signed baseline")
    p.add_argument("--against", metavar="BASELINE", help="the current baseline, to show exactly what you're approving")
    p.add_argument("--sign-with", metavar="PRIVATE_KEY", help="your Ed25519 private key (or $FIM_SIGNING_KEY_FILE)")
    p.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    p.set_defaults(func=cmd_sign)

    p = sub.add_parser("schedule", help="run 'check' automatically (cron on Linux/macOS, Task Scheduler on Windows)")
    p.add_argument("--every", default="1h", help="how often: e.g. 15m, 2h or 1d (default 1h)")
    alert_options(p)
    p.add_argument("--log", metavar="FILE", help="where to append each run's output (default: next to the baseline)")
    p.add_argument("--jsonl", metavar="FILE", help="also append JSON lines for Splunk/Elastic to this file")
    p.add_argument("--install", action="store_true", help="actually install it (otherwise it's only shown)")
    p.add_argument("--remove", action="store_true", help="remove the scheduled check for this baseline (with --install)")
    common(p)
    p.set_defaults(func=cmd_schedule)

    p = sub.add_parser("profiles", help="list the ready-made profiles and what they watch")
    p.set_defaults(func=lambda args: print(profiling.describe_all(), end="") or 0)

    p = sub.add_parser("alert-test", help="send a test alert to check your setup")
    alert_options(p)
    p.set_defaults(func=cmd_alert_test)

    args = parser.parse_args(argv)
    if getattr(args, "env_file", None) and args.func is not cmd_schedule:
        try:
            scheduling.load_env_file(Path(args.env_file).expanduser())
        except scheduling.ScheduleError as exc:
            print(exc)
            return 2
    if getattr(args, "interval", 1) <= 0 or getattr(args, "rescan", 1) <= 0 or getattr(args, "alert_window", 1) < 0:
        parser.error("--interval and --rescan must be positive, and --alert-window can't be negative")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
