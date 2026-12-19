"""Ed25519 signed checkpoint anchors to detect SQLite audit tail truncation.

Each anchor binds an audit chain sequence number `seq` to its `entry_hash` via an
Ed25519 signature stored outside the SQLite database file (JSONL with fsync).
"""

from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DEFAULT_ANCHOR_PATH = Path("anchors/audit_anchors.jsonl")


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def generate_ed25519_keypair(out_dir: str | Path) -> tuple[Path, Path]:
    """Generate an Ed25519 signing keypair in out_dir (private key chmod 600)."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    priv_path = target / "anchor_ed25519_private.pem"
    pub_path = target / "anchor_ed25519_public.pem"

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    priv_path.write_bytes(priv_pem)
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass
    pub_path.write_bytes(pub_pem)
    return priv_path, pub_path


class AnchorSigner:
    """Signs audit chain checkpoint records with an Ed25519 private key."""

    def __init__(self, private_key_path: str | Path) -> None:
        raw = Path(private_key_path).read_bytes()
        key = serialization.load_pem_private_key(raw, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError(f"Expected Ed25519 private key at {private_key_path}")
        self._key = key

    def sign_checkpoint(
        self,
        *,
        seq: int,
        head_hash: str,
        policy_version: str = "quantguard_v1.0",
        ts_utc: str | None = None,
    ) -> dict[str, Any]:
        payload = {
            "v": 1,
            "seq": int(seq),
            "head_hash": str(head_hash),
            "ts_utc": ts_utc or _utc_now_iso(),
            "policy_version": str(policy_version),
        }
        sig = self._key.sign(_canonical_bytes(payload))
        record = dict(payload)
        record["sig_b64"] = base64.b64encode(sig).decode("ascii")
        return record


class AnchorVerifier:
    """Verifies Ed25519 signatures on audit chain checkpoint records."""

    def __init__(self, public_key_path: str | Path) -> None:
        raw = Path(public_key_path).read_bytes()
        key = serialization.load_pem_public_key(raw)
        if not isinstance(key, Ed25519PublicKey):
            raise TypeError(f"Expected Ed25519 public key at {public_key_path}")
        self._key = key

    def verify_checkpoint(self, anchor: dict[str, Any]) -> bool:
        if not isinstance(anchor, dict):
            return False
        sig_b64 = anchor.get("sig_b64")
        if not isinstance(sig_b64, str) or not sig_b64:
            return False
        required = ("v", "seq", "head_hash", "ts_utc", "policy_version")
        if any(k not in anchor for k in required):
            return False
        payload = {k: anchor[k] for k in required}
        try:
            sig = base64.b64decode(sig_b64.encode("ascii"), validate=True)
            self._key.verify(sig, _canonical_bytes(payload))
            return True
        except (InvalidSignature, ValueError):
            return False


def append_anchor(anchor_path: str | Path, anchor: dict[str, Any]) -> None:
    """Append a single signed anchor JSON line and fsync to disk."""
    path = Path(anchor_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(anchor, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())


def load_anchors(anchor_path: str | Path) -> list[dict[str, Any]]:
    path = Path(anchor_path)
    if not path.exists():
        return []
    anchors: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parsed = json.loads(line)
        if not isinstance(parsed, dict):
            raise ValueError(f"Invalid anchor entry at {path}:{line_no}: expected JSON object")
        anchors.append(parsed)
    return anchors
