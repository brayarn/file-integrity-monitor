"""Show WHAT changed inside a file, not just that it changed.

To show a diff we need a copy of the trusted version. That raises three problems:

1. Copies can contain secrets (config files often hold passwords). So copying is
   OPT-IN per pattern (`fim init --diff '*.conf'`), only for small text files,
   stored readable only by you, and values next to words like "password" or
   "token" are redacted when a diff is shown.
2. An attacker could edit a stored copy to make a malicious change look harmless.
   So each copy is stored under its own SHA-256 and re-hashed before use: the
   signed baseline says which hash is trusted, and a copy that doesn't match is
   refused.
3. A file can contain hidden terminal control codes that rewrite what your screen
   shows (for example, erasing the line that adds a backdoor). Diff lines are
   cleaned of control characters before they're displayed.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import re
from pathlib import Path

MAX_SIZE = 256 * 1024     # only small files are copied
MAX_DIFF_LINES = 40

SECRET = re.compile(
    r"(?i)((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth|credential)s?"
    r"[\"']?\s*[:=]\s*)(\S.*)"
)


def store_dir_for(baseline_path: Path) -> Path:
    return baseline_path.with_name(baseline_path.name + ".content")


def is_text(data: bytes) -> bool:
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def clean(line: str) -> str:
    """Make a line safe to print: control characters (terminal escape codes, carriage
    returns that hide text) are shown as visible markers instead of being obeyed."""
    out = []
    for ch in line:
        if ch == "\t":
            out.append("    ")
        elif ch.isprintable():
            out.append(ch)
        else:
            out.append(f"\\x{ord(ch):02x}" if ord(ch) < 256 else f"\\u{ord(ch):04x}")
    return "".join(out)


def redact(line: str) -> str:
    return SECRET.sub(lambda m: m.group(1) + "[REDACTED]", line)


class ContentStore:
    """Copies of trusted file versions, each named by its own SHA-256."""

    def __init__(self, directory: Path):
        self.dir = Path(directory)

    def path_for(self, sha256: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", sha256 or ""):
            raise ValueError("not a sha256")
        return self.dir / sha256

    def save(self, source: Path, sha256: str) -> bool:
        """Copy `source` if it's small text whose content really has this hash."""
        try:
            if source.is_symlink() or not source.is_file() or source.stat().st_size > MAX_SIZE:
                return False
            data = source.read_bytes()
        except OSError:
            return False
        if hashlib.sha256(data).hexdigest() != sha256 or not is_text(data):
            return False                       # changed while we read it, or not text
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        target = self.path_for(sha256)
        if not target.exists():
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
        return True

    def load(self, sha256: str) -> bytes | None:
        """Return the trusted content, or None if it's missing OR has been tampered with."""
        try:
            data = self.path_for(sha256).read_bytes()
        except (OSError, ValueError):
            return None
        return data if hashlib.sha256(data).hexdigest() == sha256 else None

    def prune(self, keep: set[str]) -> None:
        """Delete copies no longer referenced by the baseline (old versions may hold old secrets)."""
        if not self.dir.is_dir():
            return
        for f in self.dir.iterdir():
            if f.name not in keep and re.fullmatch(r"[0-9a-f]{64}", f.name):
                try:
                    f.unlink()
                except OSError:
                    pass


def snapshot(store: ContentStore, root: Path, files: dict, patterns: list[str], prune: bool = True) -> int:
    """Save copies of baseline files matching the --diff patterns. Returns how many."""
    from .scanner import is_ignored
    saved, keep = 0, set()
    for rel, entry in files.items():
        if entry.type == "file" and entry.sha256 and patterns and is_ignored(rel, patterns):
            if store.save(root / rel, entry.sha256):
                saved += 1
                keep.add(entry.sha256)
    if prune:
        store.prune(keep)
    return saved


def diff_lines(store: ContentStore, root: Path, rel: str, trusted_sha: str | None,
               patterns: list[str]) -> list[str] | None:
    """Unified diff between the trusted copy and the file now, cleaned and redacted.
    None means "no diff available" (not opted in, no copy, binary, too big...)."""
    from .scanner import is_ignored
    if not trusted_sha or not patterns or not is_ignored(rel, patterns):
        return None
    old = store.load(trusted_sha)
    if old is None:
        return ["(no verified copy of the trusted version: it's missing or was tampered with)"]
    path = root / rel
    try:
        if path.is_symlink() or path.stat().st_size > MAX_SIZE:
            return None
        new = path.read_bytes()
    except OSError:
        return None
    if not is_text(new):
        return ["(the file is no longer text, so no line-by-line diff)"]
    a = old.decode("utf-8").splitlines()
    b = new.decode("utf-8").splitlines()
    out = []
    for line in difflib.unified_diff(a, b, lineterm="", n=1):
        if line.startswith(("---", "+++")):
            continue
        out.append(clean(redact(line)))
    if not out:   # same lines, different bytes: line endings, trailing newline or encoding
        return ["(same text, different invisible bytes: line endings or a trailing newline changed)"]
    if len(out) > MAX_DIFF_LINES:
        out = out[:MAX_DIFF_LINES] + [f"... {len(out) - MAX_DIFF_LINES} more diff lines"]
    return out
