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
         exclude_paths: set[Path] | None = None) -> dict[str, Entry]:
    """Return {relative/posix/path: Entry} for everything under root."""
    root = Path(root).resolve()
    ignore = ignore or []
    excluded = {p.resolve() for p in (exclude_paths or set())}
    results: dict[str, Entry] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        rel_dir = here.relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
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
