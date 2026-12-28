"""Public-key signatures (Ed25519): the watched machine can CHECK the baseline but never FORGE one.

With the default HMAC mode, the same secret key both signs and verifies, so it has
to live on the watched machine. An attacker who takes over that machine can read it
and re-sign a baseline that approves their own changes.

With Ed25519 there are two keys:
- a PRIVATE signing key, kept on a trusted machine (or a USB stick). It's the only
  thing that can create a valid baseline.
- a PUBLIC key, put on the watched machine. It can only verify signatures.

Even full control of the watched machine can't produce a baseline the public key accepts.

Requires the optional `cryptography` package (pip install cryptography).
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

PUB_PREFIX = "fim-ed25519-public-key:"


class PublicKeyError(Exception):
    pass


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    except ImportError:
        raise PublicKeyError("Public-key signatures need the 'cryptography' package: pip install cryptography") from None
    return serialization, Ed25519PrivateKey, Ed25519PublicKey, InvalidSignature


def available() -> bool:
    try:
        _crypto()
        return True
    except PublicKeyError:
        return False


def key_id(public_bytes: bytes) -> str:
    """A short fingerprint of a public key, so you can tell keys apart."""
    return hashlib.sha256(public_bytes).hexdigest()[:16]


def _private_write(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # never overwrite, owner-only
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def generate(private_path: Path, public_path: Path, passphrase: bytes | None = None) -> str:
    """Create a key pair. Returns the key id. Refuses to overwrite existing files."""
    serialization, Ed25519PrivateKey, _, _ = _crypto()
    for p in (private_path, public_path):
        if p.exists():
            raise PublicKeyError(f"{p} already exists; refusing to overwrite a key.")
    private = Ed25519PrivateKey.generate()
    encryption = (serialization.BestAvailableEncryption(passphrase) if passphrase
                  else serialization.NoEncryption())
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)
    raw_pub = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    _private_write(private_path, pem)
    public_path.write_text(PUB_PREFIX + raw_pub.hex() + "\n", encoding="ascii")
    return key_id(raw_pub)


class Ed25519Signer:
    alg = "Ed25519"

    def __init__(self, private_path: Path, passphrase: bytes | None = None):
        serialization, Ed25519PrivateKey, _, _ = _crypto()
        try:
            key = serialization.load_pem_private_key(Path(private_path).read_bytes(), password=passphrase)
        except FileNotFoundError:
            raise PublicKeyError(f"No signing key at {private_path}.") from None
        except TypeError:
            raise PublicKeyError("The signing key is protected: set FIM_SIGNING_PASSPHRASE.") from None
        except ValueError:
            raise PublicKeyError("Couldn't read the signing key (wrong passphrase, or not a signing key).") from None
        if not isinstance(key, Ed25519PrivateKey):
            raise PublicKeyError("That isn't an Ed25519 signing key.")
        self._key = key
        self.public_bytes = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.key_id = key_id(self.public_bytes)

    def signature(self, message: bytes) -> dict:
        return {"alg": self.alg, "key_id": self.key_id, "value": self._key.sign(message).hex()}

    def verifier(self) -> "Ed25519Verifier":
        return Ed25519Verifier.from_bytes(self.public_bytes)


class Ed25519Verifier:
    alg = "Ed25519"

    def __init__(self, public_bytes: bytes):
        _, _, Ed25519PublicKey, _ = _crypto()
        try:
            self._key = Ed25519PublicKey.from_public_bytes(public_bytes)
        except ValueError:
            raise PublicKeyError("That isn't a valid Ed25519 public key.") from None
        self.key_id = key_id(public_bytes)

    @classmethod
    def from_bytes(cls, public_bytes: bytes) -> "Ed25519Verifier":
        return cls(public_bytes)

    @classmethod
    def from_file(cls, path: Path) -> "Ed25519Verifier":
        try:
            text = Path(path).read_text(encoding="ascii").strip()
        except FileNotFoundError:
            raise PublicKeyError(f"No public key at {path}.") from None
        except (OSError, UnicodeDecodeError):
            raise PublicKeyError(f"Couldn't read the public key at {path}.") from None
        if not text.startswith(PUB_PREFIX):
            raise PublicKeyError(f"{path} isn't a fim public key (it should start with '{PUB_PREFIX}').")
        try:
            raw = bytes.fromhex(text[len(PUB_PREFIX):])
        except ValueError:
            raise PublicKeyError(f"{path} is damaged.") from None
        return cls(raw)

    def verify(self, message: bytes, signature: dict) -> bool:
        _, _, _, InvalidSignature = _crypto()
        try:
            self._key.verify(bytes.fromhex(signature.get("value", "")), message)
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False
