"""The baseline: a signed record of what every file looked like when it was trusted.

Why sign it? An attacker who can change your files can usually change the
baseline too, and quietly "approve" their own changes. The baseline is
therefore signed with HMAC-SHA256 using a secret key that lives OUTSIDE the
watched folder. Any edit to the baseline (a changed hash, a deleted entry,
a new one) breaks the signature, and the check stops with a tamper warning
instead of reporting "all clear".
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

from .scanner import Entry

FORMAT = "fim-baseline/1"
KEY_BYTES = 32


class BaselineError(Exception):
    """The baseline is missing, unreadable, or fails its signature check."""


# -- the secret key -----------------------------------------------------------

def default_key_path() -> Path:
    if os.environ.get("FIM_KEY_FILE"):
        return Path(os.environ["FIM_KEY_FILE"]).expanduser()
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home()))
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "fim" / "key"


def load_or_create_key(path: Path) -> tuple[bytes, bool]:
    """Return (key, created). New keys are 32 random bytes, readable only by you."""
    if path.exists():
        key = bytes.fromhex(path.read_text(encoding="ascii").strip())
        if len(key) < KEY_BYTES:
            raise BaselineError(f"Key file {path} is too short.")
        return key, False
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(KEY_BYTES)
    # O_EXCL: fail rather than overwrite if the file appeared meanwhile.
    # 0o600: only your user account can read it (on Windows, permissions come from the folder).
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(key.hex() + "\n")
    return key, True


def load_key(path: Path) -> bytes:
    if not path.exists():
        raise BaselineError(f"No key at {path}. The baseline can't be verified without the key it was signed with.")
    return load_or_create_key(path)[0]


# -- signing ------------------------------------------------------------------

def _canonical(body: dict) -> bytes:
    """One exact byte form of the data, so the same content always gives the same signature."""
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sign(body: dict, key: bytes) -> str:
    return hmac.new(key, _canonical(body), hashlib.sha256).hexdigest()


def build(root: Path, files: dict[str, Entry], ignore: list[str], key: bytes, diff: list[str] | None = None) -> dict:
    body = {
        "format": FORMAT,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": str(root),
        "algorithm": "sha256",
        "ignore": list(ignore),
        "diff": list(diff or []),   # which files keep a trusted copy for diffs (signed, so it can't be switched off quietly)
        "files": {path: e.to_dict() for path, e in sorted(files.items())},
    }
    return {**body, "signature": {"alg": "HMAC-SHA256", "value": sign(body, key)}}


def save(data: dict, path: Path) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)  # atomic: a crash never leaves a half-written baseline


def load_verified(path: Path, key: bytes) -> dict:
    """Load a baseline and check its signature. Raises BaselineError if anything is off."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise BaselineError(f"No baseline at {path}. Create one with: fim init <folder>") from None
    except (OSError, ValueError) as exc:
        raise BaselineError(f"Baseline {path} can't be read: {exc}") from None
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise BaselineError(f"{path} isn't a baseline this tool understands.")
    sig = (data.get("signature") or {}).get("value")
    if not isinstance(sig, str):
        raise BaselineError(f"Baseline {path} has no signature. It may have been tampered with.")
    body = {k: v for k, v in data.items() if k != "signature"}
    # compare_digest takes the same time whether the first or last character differs,
    # so timing can't reveal how close a forged signature is.
    if not hmac.compare_digest(sign(body, key), sig):
        raise BaselineError(
            f"TAMPER WARNING: the signature of {path} doesn't match. Someone may have edited the baseline "
            "to hide changes, or it was signed with a different key. Don't trust it."
        )
    return data


def entries(data: dict) -> dict[str, Entry]:
    return {path: Entry.from_dict(d) for path, d in data["files"].items()}
