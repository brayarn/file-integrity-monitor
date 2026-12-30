"""Walk a folder and fingerprint every file in it.

Security choices:
- SHA-256, read in 1 MB chunks, so huge files never fill memory.
- Symlinks are recorded (with their target) but never followed. Following
  them would let an attacker point the scan at files outside the folder, or
  into an endless loop.
- Only regular files are read. Reading a named pipe (FIFO) would block
  forever, and reading a device file could be dangerous.
- Content is always hashed. We never skip a file because its size and
  modified time look unchanged: an attacker can reset the modified time
  with a single command (`touch -r`).
"""

from __future__ import annotations

import fnmatch
import glob
import hashlib
import os
import stat
from dataclasses import asdict, dataclass
from pathlib import Path

CHUNK = 1024 * 1024


@dataclass(frozen=True)
class Entry:
    type: str                 # "file", "symlink", "other" or "unreadable"
    sha256: str | None = None
    size: int | None = None
    mode: str | None = None   # permission bits, e.g. "0o644"
    target: str | None = None # where a symlink points
    uid: int | None = None    # owner (Linux/macOS only; Windows has no simple equivalent)
    gid: int | None = None    # group

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None}

    @classmethod
    def from_dict(cls, d: dict) -> "Entry":
        return cls(**{k: d.get(k) for k in ("type", "sha256", "size", "mode", "target", "uid", "gid")})


def hash_file(path: str | os.PathLike) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def is_ignored(rel: str, patterns: list[str]) -> bool:
    """Match a pattern against the whole relative path or just the file/folder name.
    A pattern ending in '/' matches a folder and everything inside it."""
    name = rel.rsplit("/", 1)[-1]
    for pat in patterns:
        if pat.endswith("/"):
            folder = pat.rstrip("/")
            parts = rel.split("/")
            if any(fnmatch.fnmatchcase(p, folder) for p in parts[:-1]) or fnmatch.fnmatchcase(rel, folder):
                return True
        elif fnmatch.fnmatchcase(rel, pat) or fnmatch.fnmatchcase(name, pat):
            return True
    return False


def describe(path: Path) -> Entry:
    try:
        st = os.lstat(path)
    except OSError:
        return Entry(type="unreadable")
    mode = oct(stat.S_IMODE(st.st_mode))
    owner = {} if os.name == "nt" else {"uid": st.st_uid, "gid": st.st_gid}
    if stat.S_ISLNK(st.st_mode):
        try:
            target = os.readlink(path)
        except OSError:
            target = None
        return Entry(type="symlink", mode=mode, target=target, **owner)
    if not stat.S_ISREG(st.st_mode):
        return Entry(type="other", mode=mode, **owner)
    try:
        digest = hash_file(path)
    except OSError:
        return Entry(type="unreadable", size=st.st_size, mode=mode, **owner)
    return Entry(type="file", sha256=digest, size=st.st_size, mode=mode, **owner)


def scan(root: str | os.PathLike, ignore: list[str] | None = None,
         exclude_paths: set[Path] | None = None, prefix: str = "") -> dict[str, Entry]:
    """Return {relative/posix/path: Entry} for everything under root.
    `prefix` is put in front of every key (and ignore patterns see it), for scanning one target of several."""
    root = Path(root).resolve()
    ignore = ignore or []
    excluded = {p.resolve() for p in (exclude_paths or set())}
    results: dict[str, Entry] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        rel_dir = here.relative_to(root).as_posix()
        rel_dir = prefix + ("" if rel_dir == "." else rel_dir + "/")
        # Prune ignored folders, so we never descend into them. Symlinked folders
        # show up in dirnames; record them as links instead of walking into them.
        keep = []
        for d in sorted(dirnames):
            rel = rel_dir + d
            if is_ignored(rel + "/x", ignore) or is_ignored(rel, ignore) or (here / d) in excluded:
                continue
            if (here / d).is_symlink():
                results[rel] = describe(here / d)
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            full = here / name
            rel = rel_dir + name
            if full in excluded or is_ignored(rel, ignore):
                continue
            results[rel] = describe(full)
    return results


# -- several targets in one baseline ------------------------------------------------
#
# A baseline can watch several folders and single files (e.g. /etc, /usr/bin and /root/.ssh/authorized_keys).
# Its root is then their common parent folder (often /), and keys stay relative to it, so everything else
# (rules, diffs, reports) works unchanged. Only the listed targets are scanned, never the whole root.
# A target may contain * ? [ ] wildcards (e.g. /home/*/.ssh): they're expanded on every scan, so a new user's
# folder is picked up and reported as added.

GLOB_CHARS = set("*?[")


def _fixed_part(target: str) -> str:
    """The part of a target before any wildcard: /home/*/.ssh -> /home."""
    parts = Path(target).parts
    fixed = []
    for part in parts:
        if GLOB_CHARS & set(part):
            break
        fixed.append(part)
    return str(Path(*fixed)) if fixed else target


def common_root(targets: list[str]) -> Path:
    fixed = [os.path.abspath(_fixed_part(t)) for t in targets]
    try:
        common = os.path.commonpath(fixed)
    except ValueError:
        raise ValueError("All targets must be on the same drive. Use one baseline per drive.") from None
    if len(targets) == 1 and not (GLOB_CHARS & set(targets[0])) and not os.path.isdir(common):
        common = os.path.dirname(common)   # a single file: its folder is the root
    return Path(common)


def expand_targets(targets: list[str]) -> list[Path]:
    """Existing paths the targets point to right now (wildcards expanded). Missing targets are skipped:
    their files simply appear as added if they're created later."""
    found: list[Path] = []
    for t in targets:
        matches = sorted(glob.glob(t)) if GLOB_CHARS & set(t) else [t]
        for m in matches:
            p = Path(os.path.abspath(m))
            if os.path.lexists(p) and p not in found:
                found.append(p)
    return found


def target_keys(root: Path, targets: list[str]) -> list[str]:
    """Each expanded target as a key relative to root ('' means the root itself)."""
    keys = []
    for p in expand_targets(targets):
        rel = p.relative_to(root).as_posix()
        keys.append("" if rel == "." else rel)
    return keys


def within(key: str, keys: list[str]) -> bool:
    return any(k == "" or key == k or key.startswith(k + "/") for k in keys)


def scan_targets(root: str | os.PathLike, targets: list[str], ignore: list[str] | None = None,
                 exclude_paths: set[Path] | None = None) -> dict[str, Entry]:
    root = Path(os.path.abspath(root))     # not resolve(): on macOS /etc is a link to /private/etc
    ignore = ignore or []
    excluded = {p.resolve() for p in (exclude_paths or set())}
    results: dict[str, Entry] = {}
    for p in expand_targets(targets):
        rel = p.relative_to(root).as_posix()
        rel = "" if rel == "." else rel
        if p.resolve() in excluded or (rel and is_ignored(rel, ignore)):
            continue
        if p.is_dir() and not p.is_symlink():
            results.update(scan(p, ignore, excluded, prefix=rel + "/" if rel else ""))
        elif rel:
            results[rel] = describe(p)
    return results
