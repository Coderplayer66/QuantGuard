"""SQLite WAL Transactional Store + Keyed HMAC-SHA256 Tamper-Evident Audit Chain.

Provides:
- Atomic HITL trade proposal lifecycle (PENDING -> APPROVED | REJECTED | EXPIRED)
- RFC 6238 TOTP verification for human approvals and kill-switch reset
- Keyed SHA-256 + HMAC-SHA256 tamper-evident audit chain with full verification
- Sliding-window order velocity tracking for runaway agent loop detection
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import secrets
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from quant_guard.audit.anchor import DEFAULT_ANCHOR_PATH, AnchorSigner, AnchorVerifier, append_anchor, load_anchors
from quant_guard.vendor_prism.security.totp_qr import verify_totp

GENESIS_HASH = "0" * 64


def _utc_iso(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


class ProposalStore:
    """Thread-safe SQLite WAL store for QuantGuard HITL proposals, decisions, and HMAC audit chain."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        hmac_key: bytes | str | None = None,
        hmac_key_file: str | Path | None = None,
        dev_ephemeral_key: bool = False,
        anchor_signer: AnchorSigner | None = None,
        anchor_verifier: AnchorVerifier | None = None,
        anchor_path: str | Path | None = None,
        checkpoint_every: int = 50,
        policy_version: str = "quantguard_v1.0",
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._hmac_key, self.audit_key_mode = self._resolve_hmac_key(
            db_path=self.db_path,
            hmac_key=hmac_key,
            hmac_key_file=hmac_key_file,
            dev_ephemeral_key=dev_ephemeral_key,
        )

        self.anchor_signer = anchor_signer
        self.anchor_verifier = anchor_verifier
        self.anchor_path: Path | None = (
            Path(anchor_path)
            if anchor_path is not None
            else (DEFAULT_ANCHOR_PATH if anchor_signer is not None else None)
        )
        self.checkpoint_every = max(1, int(checkpoint_every))
        self.policy_version = str(policy_version)
        self._last_emitted_anchor_seq = 0
        if self.anchor_path is not None and self.anchor_path.exists():
            try:
                existing_anchors = load_anchors(self.anchor_path)
                if existing_anchors:
                    self._last_emitted_anchor_seq = max(int(a.get("seq", 0)) for a in existing_anchors)
            except Exception:
                self._last_emitted_anchor_seq = 0

        self._lock = threading.RLock()
        self._totp_replay_cache: set[tuple[int, str]] = set()
        self._conn = self._open_connection()
        self._init_schema()

    @staticmethod
    def _resolve_hmac_key(
        *,
        db_path: Path,
        hmac_key: bytes | str | None,
        hmac_key_file: str | Path | None,
        dev_ephemeral_key: bool,
    ) -> tuple[bytes, str]:
        if hmac_key is not None:
            raw = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else bytes(hmac_key)
            if not raw:
                raise ValueError("Explicit hmac_key cannot be empty")
            if raw.lower().startswith(b"replace_with_"):
                raise ValueError("Placeholder HMAC key rejected (fail-closed)")
            return raw, "EXPLICIT_ARG"

        env_key = os.environ.get("QUANT_GUARD_HMAC_KEY", "").strip()
        if env_key and hmac_key_file is not None:
            raise RuntimeError(
                "HMAC_KEY_SOURCE_CONFLICT: both QUANT_GUARD_HMAC_KEY and --hmac-key-file are set; configure only one."
            )

        if env_key:
            raw = env_key.encode("utf-8")
            if raw.lower().startswith(b"replace_with_") or len(raw) < 32:
                raise ValueError(
                    "Fail-closed: QUANT_GUARD_HMAC_KEY must be at least 32 bytes and not a placeholder."
                )
            return raw, "ENV"

        if hmac_key_file is not None:
            key_path = Path(hmac_key_file)
            if not key_path.exists():
                raise FileNotFoundError(f"HMAC key file not found: {key_path}")
            raw = key_path.read_bytes().strip()
            if not raw or raw.lower().startswith(b"replace_with_") or len(raw) < 32:
                raise ValueError(
                    f"Fail-closed: HMAC key file ({key_path}) must be at least 32 bytes and not a placeholder."
                )
            try:
                if key_path.resolve().parent == db_path.resolve().parent:
                    print(
                        f"WARNING: HMAC key file ({key_path}) is in the same directory as the database ({db_path}). "
                        "Store the HMAC key on separate storage in production.",
                        file=sys.stderr,
                    )
            except OSError:
                pass
            return raw, "KEY_FILE"

        if dev_ephemeral_key:
            return secrets.token_hex(32).encode("utf-8"), "EPHEMERAL_DEV"

        raise RuntimeError(
            "Fail-closed: no HMAC audit key configured. Provide hmac_key, QUANT_GUARD_HMAC_KEY, "
            "--hmac-key-file <path>, or --dev-ephemeral-key (development only)."
        )

    def emit_checkpoint(
        self,
        *,
        seq: int | None = None,
        head_hash: str | None = None,
        ts_utc: str | None = None,
    ) -> dict[str, Any] | None:
        """Sign and append an Ed25519 checkpoint anchor if anchor_signer is configured."""
        if self.anchor_signer is None or self.anchor_path is None:
            return None
        with self._lock:
            if seq is None or head_hash is None:
                row = self._get_conn().execute(
                    "SELECT seq, entry_hash, ts_utc FROM audit_chain ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                if row is None:
                    return None
                seq = int(row["seq"])
                head_hash = str(row["entry_hash"])
                ts_utc = ts_utc or str(row["ts_utc"])
            if seq <= self._last_emitted_anchor_seq:
                return None
            anchor = self.anchor_signer.sign_checkpoint(
                seq=seq,
                head_hash=head_hash,
                policy_version=self.policy_version,
                ts_utc=ts_utc,
            )
            append_anchor(self.anchor_path, anchor)
            self._last_emitted_anchor_seq = int(seq)
            return anchor

    def _maybe_checkpoint_periodic(self, audit: dict[str, Any]) -> None:
        if self.anchor_signer is None:
            return
        if int(audit["seq"]) % self.checkpoint_every == 0:
            self.emit_checkpoint(
                seq=int(audit["seq"]),
                head_hash=str(audit["entry_hash"]),
                ts_utc=str(audit["ts_utc"]),
            )

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=15.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                if self.anchor_signer is not None:
                    try:
                        self.emit_checkpoint()
                    except Exception:
                        pass
                self._conn.close()
                self._conn = None

    def _get_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = self._open_connection()
        return self._conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._get_conn()
            conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS audit_chain (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts_utc TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL,
                        entry_hmac TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS proposals (
                        proposal_id TEXT PRIMARY KEY,
                        created_at REAL NOT NULL,
                        created_at_utc TEXT NOT NULL,
                        expires_at REAL NOT NULL,
                        expires_at_utc TEXT NOT NULL,
                        status TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        venue TEXT NOT NULL,
                        symbol TEXT NOT NULL,
                        side TEXT NOT NULL,
                        notional_usd REAL NOT NULL,
                        leverage INTEGER NOT NULL,
                        effective_leverage INTEGER NOT NULL,
                        stop_loss_price REAL,
                        intent_json TEXT NOT NULL,
                        decision_json TEXT NOT NULL,
                        decided_at REAL,
                        decided_at_utc TEXT,
                        decided_by TEXT,
                        decision_note TEXT
                    );

                    CREATE TABLE IF NOT EXISTS decisions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts REAL NOT NULL,
                        ts_utc TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        venue TEXT NOT NULL,
                        symbol TEXT NOT NULL,
                        side TEXT NOT NULL,
                        reduce_only INTEGER NOT NULL,
                        notional_usd REAL NOT NULL,
                        action TEXT NOT NULL,
                        reason_code TEXT NOT NULL,
                        latency_ms REAL NOT NULL,
                        decision_json TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_decisions_ts ON decisions(ts);
                    CREATE INDEX IF NOT EXISTS idx_proposals_status ON proposals(status);

                    CREATE TABLE IF NOT EXISTS system_state (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL,
                        updated_at REAL NOT NULL,
                        updated_at_utc TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS totp_used (
                        counter INTEGER NOT NULL,
                        code_sha256 TEXT NOT NULL,
                        used_at REAL NOT NULL,
                        PRIMARY KEY (counter, code_sha256)
                    );

                    CREATE TABLE IF NOT EXISTS totp_failures (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        actor TEXT NOT NULL,
                        ts REAL NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_totp_failures_actor_ts ON totp_failures(actor, ts);
                    """
                )
            cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(proposals)").fetchall()}
            if "executed_at" not in cols:
                conn.execute("ALTER TABLE proposals ADD COLUMN executed_at REAL")
            # Hydrate recent TOTP replay cache from SQLite (survives restarts)
            rows = conn.execute(
                "SELECT counter, code_sha256 FROM totp_used ORDER BY used_at DESC LIMIT 512"
            ).fetchall()
            for r in rows:
                self._totp_replay_cache.add((int(r["counter"]), str(r["code_sha256"])))

    def _verify_and_consume_totp_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        actor: str = "human:unknown",
        totp_secret: str | None,
        totp_code: str | None,
        now: float,
    ) -> tuple[bool, str, tuple[int, str] | None]:
        """Verify RFC 6238 TOTP with persistent rate-limiting and replay protection."""
        if not totp_secret or not str(totp_secret).strip():
            return False, "TOTP_NOT_CONFIGURED", None

        # Rate-limit: max 5 failed attempts per actor in 300s window
        cutoff = float(now) - 300.0
        fail_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM totp_failures WHERE actor = ? AND ts >= ?",
            (actor, cutoff),
        ).fetchone()
        if fail_row is not None and int(fail_row["cnt"]) >= 5:
            return False, "TOTP_RATE_LIMITED", None

        clean_code = "".join(str(totp_code or "").split())
        if not clean_code:
            conn.execute("INSERT INTO totp_failures (actor, ts) VALUES (?, ?)", (actor, float(now)))
            return False, "INVALID_TOTP", None

        try:
            ok_totp, counter = verify_totp(
                str(totp_secret).strip(),
                clean_code,
                timestamp=now,
                replay_cache=None,
            )
        except ValueError:
            conn.execute("INSERT INTO totp_failures (actor, ts) VALUES (?, ?)", (actor, float(now)))
            return False, "INVALID_TOTP", None

        if not ok_totp or counter is None:
            conn.execute("INSERT INTO totp_failures (actor, ts) VALUES (?, ?)", (actor, float(now)))
            conn.execute("DELETE FROM totp_failures WHERE ts < ?", (float(now) - 3600.0,))
            return False, "INVALID_TOTP", None

        code_sha256 = hashlib.sha256(clean_code.encode("utf-8")).hexdigest()
        token = (int(counter), code_sha256)
        if token in self._totp_replay_cache:
            return False, "TOTP_REPLAY", None

        try:
            conn.execute(
                "INSERT INTO totp_used (counter, code_sha256, used_at) VALUES (?, ?, ?)",
                (token[0], token[1], float(now)),
            )
        except sqlite3.IntegrityError:
            self._totp_replay_cache.add(token)
            return False, "TOTP_REPLAY", None

        conn.execute("DELETE FROM totp_used WHERE used_at < ?", (float(now) - 3600.0,))
        return True, "OK", token

    def _compute_entry_hashes(
        self,
        *,
        seq: int,
        ts_utc: str,
        event_type: str,
        actor: str,
        payload_json: str,
        prev_hash: str,
    ) -> tuple[str, str]:
        preimage = f"{seq}|{ts_utc}|{event_type}|{actor}|{payload_json}|{prev_hash}".encode("utf-8")
        entry_hash = hashlib.sha256(preimage).hexdigest()
        entry_hmac = hmac.new(self._hmac_key, entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()
        return entry_hash, entry_hmac

    def _append_audit_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        event_type: str,
        actor: str,
        payload: dict[str, Any],
        now: float | None = None,
    ) -> dict[str, Any]:
        ts_utc = _utc_iso(now)
        payload_json = _canonical_json(payload)
        row = conn.execute("SELECT seq, entry_hash FROM audit_chain ORDER BY seq DESC LIMIT 1").fetchone()
        next_seq = (int(row["seq"]) + 1) if row is not None else 1
        prev_hash = str(row["entry_hash"]) if row is not None else GENESIS_HASH
        entry_hash, entry_hmac = self._compute_entry_hashes(
            seq=next_seq,
            ts_utc=ts_utc,
            event_type=event_type,
            actor=actor,
            payload_json=payload_json,
            prev_hash=prev_hash,
        )
        conn.execute(
            """
            INSERT INTO audit_chain (seq, ts_utc, event_type, actor, payload_json, prev_hash, entry_hash, entry_hmac)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (next_seq, ts_utc, event_type, actor, payload_json, prev_hash, entry_hash, entry_hmac),
        )
        return {
            "seq": next_seq,
            "ts_utc": ts_utc,
            "event_type": event_type,
            "actor": actor,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "entry_hmac": entry_hmac,
        }

    def append_audit(
        self,
        event_type: str,
        actor: str,
        payload: dict[str, Any],
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                res = self._append_audit_in_tx(
                    conn,
                    event_type=event_type,
                    actor=actor,
                    payload=payload,
                    now=now,
                )
                conn.execute("COMMIT")
                self._maybe_checkpoint_periodic(res)
                return res
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def verify_audit_chain(
        self,
        *,
        anchors: list[dict[str, Any]] | None = None,
        verifier: AnchorVerifier | None = None,
        require_anchor: bool = False,
    ) -> dict[str, Any]:
        """Verify every link in the SHA-256 + HMAC-SHA256 audit chain and optional Ed25519 anchors."""
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT seq, ts_utc, event_type, actor, payload_json, prev_hash, entry_hash, entry_hmac "
                "FROM audit_chain ORDER BY seq ASC"
            ).fetchall()

        expected_seq = 1
        expected_prev = GENESIS_HASH
        head_hash = GENESIS_HASH
        seq_to_hash: dict[int, str] = {}

        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                return {
                    "ok": False,
                    "total_entries": len(rows),
                    "head_hash": head_hash,
                    "broken_seq": seq,
                    "last_anchor_seq": 0,
                    "unanchored_entries": len(rows),
                    "reason": f"SEQUENCE_GAP: expected seq {expected_seq}, found {seq}",
                }
            if str(row["prev_hash"]) != expected_prev:
                return {
                    "ok": False,
                    "total_entries": len(rows),
                    "head_hash": head_hash,
                    "broken_seq": seq,
                    "last_anchor_seq": 0,
                    "unanchored_entries": len(rows),
                    "reason": "PREV_HASH_MISMATCH",
                }
            calc_hash, calc_hmac = self._compute_entry_hashes(
                seq=seq,
                ts_utc=str(row["ts_utc"]),
                event_type=str(row["event_type"]),
                actor=str(row["actor"]),
                payload_json=str(row["payload_json"]),
                prev_hash=str(row["prev_hash"]),
            )
            if not hmac.compare_digest(calc_hash, str(row["entry_hash"])):
                return {
                    "ok": False,
                    "total_entries": len(rows),
                    "head_hash": head_hash,
                    "broken_seq": seq,
                    "last_anchor_seq": 0,
                    "unanchored_entries": len(rows),
                    "reason": "ENTRY_HASH_TAMPERED",
                }
            if not hmac.compare_digest(calc_hmac, str(row["entry_hmac"])):
                return {
                    "ok": False,
                    "total_entries": len(rows),
                    "head_hash": head_hash,
                    "broken_seq": seq,
                    "last_anchor_seq": 0,
                    "unanchored_entries": len(rows),
                    "reason": "HMAC_SIGNATURE_INVALID",
                }
            seq_to_hash[seq] = calc_hash
            expected_prev = calc_hash
            head_hash = calc_hash
            expected_seq += 1

        eff_verifier = verifier if verifier is not None else self.anchor_verifier
        eff_anchors = anchors
        if eff_anchors is None and self.anchor_path is not None and self.anchor_path.exists():
            try:
                eff_anchors = load_anchors(self.anchor_path)
            except Exception:
                return {
                    "ok": False,
                    "total_entries": len(rows),
                    "head_hash": head_hash,
                    "broken_seq": None,
                    "last_anchor_seq": 0,
                    "unanchored_entries": len(rows),
                    "reason": "ANCHOR_MALFORMED",
                }

        if require_anchor and not eff_anchors:
            return {
                "ok": False,
                "total_entries": len(rows),
                "head_hash": head_hash,
                "broken_seq": None,
                "last_anchor_seq": 0,
                "unanchored_entries": len(rows),
                "reason": "ANCHOR_REQUIRED_BUT_MISSING",
            }

        last_anchor_seq = 0
        if eff_anchors:
            if eff_verifier is None:
                return {
                    "ok": False,
                    "total_entries": len(rows),
                    "head_hash": head_hash,
                    "broken_seq": None,
                    "last_anchor_seq": 0,
                    "unanchored_entries": len(rows),
                    "reason": "ANCHOR_VERIFIER_REQUIRED",
                }
            prev_anchor_seq = 0
            for anchor in eff_anchors:
                if not eff_verifier.verify_checkpoint(anchor):
                    return {
                        "ok": False,
                        "total_entries": len(rows),
                        "head_hash": head_hash,
                        "broken_seq": int(anchor.get("seq", 0)) if isinstance(anchor, dict) else None,
                        "last_anchor_seq": last_anchor_seq,
                        "unanchored_entries": max(0, len(rows) - last_anchor_seq),
                        "reason": "ANCHOR_SIGNATURE_INVALID",
                    }
                try:
                    a_seq = int(anchor["seq"])
                    a_hash = str(anchor["head_hash"])
                except (KeyError, TypeError, ValueError):
                    return {
                        "ok": False,
                        "total_entries": len(rows),
                        "head_hash": head_hash,
                        "broken_seq": None,
                        "last_anchor_seq": last_anchor_seq,
                        "unanchored_entries": max(0, len(rows) - last_anchor_seq),
                        "reason": "ANCHOR_MALFORMED",
                    }
                if a_seq <= prev_anchor_seq:
                    return {
                        "ok": False,
                        "total_entries": len(rows),
                        "head_hash": head_hash,
                        "broken_seq": a_seq,
                        "last_anchor_seq": last_anchor_seq,
                        "unanchored_entries": max(0, len(rows) - last_anchor_seq),
                        "reason": "ANCHOR_SEQUENCE_NOT_MONOTONIC",
                    }
                prev_anchor_seq = a_seq
                if a_seq > len(rows):
                    return {
                        "ok": False,
                        "total_entries": len(rows),
                        "head_hash": head_hash,
                        "broken_seq": a_seq,
                        "last_anchor_seq": a_seq,
                        "unanchored_entries": 0,
                        "reason": "TAIL_TRUNCATED_BELOW_ANCHOR",
                    }
                if not hmac.compare_digest(seq_to_hash[a_seq], a_hash):
                    return {
                        "ok": False,
                        "total_entries": len(rows),
                        "head_hash": head_hash,
                        "broken_seq": a_seq,
                        "last_anchor_seq": a_seq,
                        "unanchored_entries": max(0, len(rows) - a_seq),
                        "reason": "ANCHOR_HASH_MISMATCH",
                    }
                last_anchor_seq = a_seq

        return {
            "ok": True,
            "total_entries": len(rows),
            "head_hash": head_hash,
            "broken_seq": None,
            "last_anchor_seq": last_anchor_seq,
            "unanchored_entries": max(0, len(rows) - last_anchor_seq),
            "reason": "VERIFIED",
        }

    def get_kill_switch_state(self) -> dict[str, Any]:
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT key, value, updated_at_utc FROM system_state "
                "WHERE key IN ('kill_switch', 'kill_reason', 'kill_actor')"
            ).fetchall()
        state = {str(r["key"]): str(r["value"]) for r in rows}
        updated = {str(r["key"]): str(r["updated_at_utc"]) for r in rows}
        return {
            "active": state.get("kill_switch", "0") == "1",
            "reason": state.get("kill_reason", ""),
            "actor": state.get("kill_actor", ""),
            "updated_at_utc": updated.get("kill_switch", ""),
        }

    def engage_kill_switch(self, *, reason: str, actor: str, now: float | None = None) -> dict[str, Any]:
        ts = now if now is not None else time.time()
        ts_utc = _utc_iso(ts)
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                for key, value in (
                    ("kill_switch", "1"),
                    ("kill_reason", str(reason)),
                    ("kill_actor", str(actor)),
                ):
                    conn.execute(
                        """
                        INSERT INTO system_state (key, value, updated_at, updated_at_utc)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(key) DO UPDATE SET
                            value = excluded.value,
                            updated_at = excluded.updated_at,
                            updated_at_utc = excluded.updated_at_utc
                        """,
                        (key, value, ts, ts_utc),
                    )
                audit = self._append_audit_in_tx(
                    conn,
                    event_type="KILL_SWITCH_ENGAGED",
                    actor=actor,
                    payload={"reason": reason},
                    now=ts,
                )
                conn.execute("COMMIT")
                self.emit_checkpoint(
                    seq=int(audit["seq"]),
                    head_hash=str(audit["entry_hash"]),
                    ts_utc=str(audit["ts_utc"]),
                )
                return {
                    "active": True,
                    "reason": reason,
                    "actor": actor,
                    "updated_at_utc": ts_utc,
                    "audit_hash": audit["entry_hash"],
                }
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def clear_kill_switch(
        self,
        *,
        actor: str,
        totp_code: str | None = None,
        totp_secret: str | None = None,
        require_totp: bool = True,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = now if now is not None else time.time()
        ts_utc = _utc_iso(ts)
        if actor.startswith("agent:"):
            self.append_audit(
                "KILL_SWITCH_CLEAR_DENIED",
                actor,
                {"reason": "AGENT_CANNOT_CLEAR_KILL_SWITCH"},
                now=ts,
            )
            return {"ok": False, "error": "AGENT_CANNOT_CLEAR_KILL_SWITCH"}

        if require_totp and (not totp_secret or not str(totp_secret).strip()):
            self.append_audit(
                "KILL_SWITCH_CLEAR_DENIED",
                actor,
                {"reason": "TOTP_NOT_CONFIGURED"},
                now=ts,
            )
            return {"ok": False, "error": "TOTP_NOT_CONFIGURED"}

        with self._lock:
            conn = self._get_conn()
            cache_token: tuple[int, str] | None = None
            try:
                conn.execute("BEGIN IMMEDIATE")
                if require_totp:
                    ok_totp, totp_err, cache_token = self._verify_and_consume_totp_in_tx(
                        conn,
                        actor=actor,
                        totp_secret=totp_secret,
                        totp_code=totp_code,
                        now=ts,
                    )
                    if not ok_totp:
                        self._append_audit_in_tx(
                            conn,
                            event_type="KILL_SWITCH_CLEAR_DENIED",
                            actor=actor,
                            payload={"reason": totp_err},
                            now=ts,
                        )
                        conn.execute("COMMIT")
                        return {"ok": False, "error": totp_err}

                for key, value in (
                    ("kill_switch", "0"),
                    ("kill_reason", ""),
                    ("kill_actor", str(actor)),
                ):
                    conn.execute(
                        """
                        INSERT INTO system_state (key, value, updated_at, updated_at_utc)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(key) DO UPDATE SET
                            value = excluded.value,
                            updated_at = excluded.updated_at,
                            updated_at_utc = excluded.updated_at_utc
                        """,
                        (key, value, ts, ts_utc),
                    )
                audit = self._append_audit_in_tx(
                    conn,
                    event_type="KILL_SWITCH_CLEARED",
                    actor=actor,
                    payload={"cleared_by": actor},
                    now=ts,
                )
                conn.execute("COMMIT")
                if cache_token is not None:
                    self._totp_replay_cache.add(cache_token)
                self.emit_checkpoint(
                    seq=int(audit["seq"]),
                    head_hash=str(audit["entry_hash"]),
                    ts_utc=str(audit["ts_utc"]),
                )
                return {"ok": True, "active": False, "audit_hash": audit["entry_hash"]}
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def record_decision(
        self,
        *,
        actor: str,
        venue: str,
        symbol: str,
        side: str,
        reduce_only: bool,
        notional_usd: float,
        action: str,
        reason_code: str,
        latency_ms: float,
        decision_dict: dict[str, Any],
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = now if now is not None and math.isfinite(now) else time.time()
        ts_utc = _utc_iso(ts)
        invalid_input_flag = False
        try:
            safe_notional = float(notional_usd)
        except (TypeError, ValueError, OverflowError):
            safe_notional = 0.0
            invalid_input_flag = True
        if not math.isfinite(safe_notional):
            safe_notional = 0.0
            invalid_input_flag = True

        try:
            safe_latency = float(latency_ms)
        except (TypeError, ValueError, OverflowError):
            safe_latency = 0.0
        if not math.isfinite(safe_latency):
            safe_latency = 0.0

        audit_payload: dict[str, Any] = {
            "venue": venue,
            "symbol": symbol,
            "side": side,
            "reduce_only": reduce_only,
            "notional_usd": round(safe_notional, 4),
            "action": action,
            "reason_code": reason_code,
        }
        if invalid_input_flag or decision_dict.get("invalid_input"):
            audit_payload["invalid_input"] = True

        safe_decision_dict = dict(decision_dict)
        if invalid_input_flag:
            safe_decision_dict["invalid_input"] = True

        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO decisions (
                        ts, ts_utc, actor, venue, symbol, side, reduce_only,
                        notional_usd, action, reason_code, latency_ms, decision_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ts,
                        ts_utc,
                        actor,
                        venue,
                        symbol,
                        side,
                        1 if reduce_only else 0,
                        safe_notional,
                        action,
                        reason_code,
                        safe_latency,
                        _canonical_json(safe_decision_dict),
                    ),
                )
                audit = self._append_audit_in_tx(
                    conn,
                    event_type="FIREWALL_DECISION",
                    actor=actor,
                    payload=audit_payload,
                    now=ts,
                )
                conn.execute("COMMIT")
                self._maybe_checkpoint_periodic(audit)
                return audit
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def count_recent_orders(
        self,
        window_sec: float,
        *,
        now: float | None = None,
        actor: str | None = None,
    ) -> int:
        """Count recent non-reduce_only order attempts, excluding lockout/invalid feedback loops."""
        ts = now if now is not None else time.time()
        cutoff = ts - float(window_sec)
        excluded = (
            "KILL_SWITCH_ACTIVE",
            "ACTOR_QUARANTINED",
            "INVALID_INPUT",
            "UNAUTHENTICATED",
        )
        placeholders = ",".join("?" for _ in excluded)
        with self._lock:
            conn = self._get_conn()
            if actor is not None:
                row = conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM decisions "
                    f"WHERE reduce_only = 0 AND ts >= ? AND actor = ? AND reason_code NOT IN ({placeholders})",
                    (cutoff, str(actor), *excluded),
                ).fetchone()
            else:
                row = conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM decisions "
                    f"WHERE reduce_only = 0 AND ts >= ? AND reason_code NOT IN ({placeholders})",
                    (cutoff, *excluded),
                ).fetchone()
            return int(row["cnt"]) if row is not None else 0

    def actor_rolling_notional(
        self,
        actor: str,
        window_sec: float,
        *,
        now: float | None = None,
        exclude_proposal_id: str | None = None,
    ) -> float:
        """Sum ALLOW (reduce_only=0) notional plus unexecuted APPROVED proposal notional in window."""
        ts = now if now is not None else time.time()
        cutoff = ts - float(window_sec)
        with self._lock:
            conn = self._get_conn()
            r1 = conn.execute(
                "SELECT COALESCE(SUM(notional_usd), 0.0) AS s FROM decisions "
                "WHERE actor = ? AND reduce_only = 0 AND action = 'ALLOW' AND ts >= ?",
                (str(actor), cutoff),
            ).fetchone()
            if exclude_proposal_id:
                r2 = conn.execute(
                    "SELECT COALESCE(SUM(notional_usd), 0.0) AS s FROM proposals "
                    "WHERE actor = ? AND status = 'APPROVED' AND executed_at IS NULL "
                    "AND proposal_id != ? AND decided_at >= ?",
                    (str(actor), str(exclude_proposal_id), cutoff),
                ).fetchone()
            else:
                r2 = conn.execute(
                    "SELECT COALESCE(SUM(notional_usd), 0.0) AS s FROM proposals "
                    "WHERE actor = ? AND status = 'APPROVED' AND executed_at IS NULL AND decided_at >= ?",
                    (str(actor), cutoff),
                ).fetchone()
        return float(r1["s"] if r1 else 0.0) + float(r2["s"] if r2 else 0.0)

    def mark_proposal_executed(self, proposal_id: str, *, now: float | None = None) -> None:
        ts = now if now is not None else time.time()
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                "UPDATE proposals SET executed_at = ? WHERE proposal_id = ?",
                (ts, str(proposal_id)),
            )

    def get_actor_quarantine(self, actor: str) -> dict[str, Any]:
        key = f"quarantine:{actor}"
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT value, updated_at_utc FROM system_state WHERE key = ?",
                (key,),
            ).fetchone()
        if row is None:
            return {"active": False, "actor": actor, "reason": "", "quarantined_by": "", "updated_at_utc": ""}
        try:
            data = json.loads(str(row["value"]))
        except Exception:
            return {"active": False, "actor": actor, "reason": "", "quarantined_by": "", "updated_at_utc": ""}
        return {
            "active": bool(data.get("active", False)),
            "actor": actor,
            "reason": str(data.get("reason", "")),
            "quarantined_by": str(data.get("quarantined_by", "")),
            "updated_at_utc": str(row["updated_at_utc"]),
        }

    def quarantine_actor(
        self,
        actor: str,
        *,
        reason: str,
        quarantined_by: str = "system:velocity_breaker",
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = now if now is not None else time.time()
        ts_utc = _utc_iso(ts)
        key = f"quarantine:{actor}"
        value = _canonical_json({"active": True, "reason": reason, "quarantined_by": quarantined_by})
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO system_state (key, value, updated_at, updated_at_utc)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value = excluded.value,
                        updated_at = excluded.updated_at,
                        updated_at_utc = excluded.updated_at_utc
                    """,
                    (key, value, ts, ts_utc),
                )
                audit = self._append_audit_in_tx(
                    conn,
                    event_type="ACTOR_QUARANTINED",
                    actor=quarantined_by,
                    payload={"target_actor": actor, "reason": reason},
                    now=ts,
                )
                conn.execute("COMMIT")
                return {
                    "active": True,
                    "actor": actor,
                    "reason": reason,
                    "quarantined_by": quarantined_by,
                    "updated_at_utc": ts_utc,
                    "audit_hash": audit["entry_hash"],
                }
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def clear_actor_quarantine(
        self,
        actor: str,
        *,
        cleared_by: str,
        totp_code: str | None = None,
        totp_secret: str | None = None,
        require_totp: bool = True,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = now if now is not None else time.time()
        ts_utc = _utc_iso(ts)
        if cleared_by.startswith("agent:"):
            self.append_audit(
                "ACTOR_QUARANTINE_CLEAR_DENIED",
                cleared_by,
                {"target_actor": actor, "reason": "AGENT_CANNOT_CLEAR_QUARANTINE"},
                now=ts,
            )
            return {"ok": False, "error": "AGENT_CANNOT_CLEAR_QUARANTINE"}

        if require_totp and (not totp_secret or not str(totp_secret).strip()):
            self.append_audit(
                "ACTOR_QUARANTINE_CLEAR_DENIED",
                cleared_by,
                {"target_actor": actor, "reason": "TOTP_NOT_CONFIGURED"},
                now=ts,
            )
            return {"ok": False, "error": "TOTP_NOT_CONFIGURED"}

        key = f"quarantine:{actor}"
        value = _canonical_json({"active": False, "reason": "", "quarantined_by": cleared_by})
        with self._lock:
            conn = self._get_conn()
            cache_token: tuple[int, str] | None = None
            try:
                conn.execute("BEGIN IMMEDIATE")
                if require_totp:
                    ok_totp, totp_err, cache_token = self._verify_and_consume_totp_in_tx(
                        conn,
                        actor=cleared_by,
                        totp_secret=totp_secret,
                        totp_code=totp_code,
                        now=ts,
                    )
                    if not ok_totp:
                        self._append_audit_in_tx(
                            conn,
                            event_type="ACTOR_QUARANTINE_CLEAR_DENIED",
                            actor=cleared_by,
                            payload={"target_actor": actor, "reason": totp_err},
                            now=ts,
                        )
                        conn.execute("COMMIT")
                        return {"ok": False, "error": totp_err}

                conn.execute(
                    """
                    INSERT INTO system_state (key, value, updated_at, updated_at_utc)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value = excluded.value,
                        updated_at = excluded.updated_at,
                        updated_at_utc = excluded.updated_at_utc
                    """,
                    (key, value, ts, ts_utc),
                )
                audit = self._append_audit_in_tx(
                    conn,
                    event_type="ACTOR_QUARANTINE_CLEARED",
                    actor=cleared_by,
                    payload={"target_actor": actor, "cleared_by": cleared_by},
                    now=ts,
                )
                conn.execute("COMMIT")
                if cache_token is not None:
                    self._totp_replay_cache.add(cache_token)
                return {"ok": True, "active": False, "actor": actor, "audit_hash": audit["entry_hash"]}
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def create_proposal(
        self,
        *,
        actor: str,
        venue: str,
        symbol: str,
        side: str,
        notional_usd: float,
        leverage: int,
        effective_leverage: int,
        stop_loss_price: float | None,
        intent_dict: dict[str, Any],
        decision_dict: dict[str, Any],
        ttl_sec: int = 300,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = now if now is not None else time.time()
        expires_at = ts + float(ttl_sec)
        proposal_id = f"prop_{int(ts)}_{secrets.token_hex(4)}"
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO proposals (
                        proposal_id, created_at, created_at_utc, expires_at, expires_at_utc,
                        status, actor, venue, symbol, side, notional_usd, leverage,
                        effective_leverage, stop_loss_price, intent_json, decision_json
                    ) VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        proposal_id,
                        ts,
                        _utc_iso(ts),
                        expires_at,
                        _utc_iso(expires_at),
                        actor,
                        venue,
                        symbol,
                        side,
                        float(notional_usd),
                        int(leverage),
                        int(effective_leverage),
                        stop_loss_price,
                        _canonical_json(intent_dict),
                        _canonical_json(decision_dict),
                    ),
                )
                audit = self._append_audit_in_tx(
                    conn,
                    event_type="HITL_PROPOSAL_CREATED",
                    actor=actor,
                    payload={
                        "proposal_id": proposal_id,
                        "venue": venue,
                        "symbol": symbol,
                        "side": side,
                        "notional_usd": round(float(notional_usd), 4),
                        "effective_leverage": int(effective_leverage),
                    },
                    now=ts,
                )
                conn.execute("COMMIT")
                return {
                    "proposal_id": proposal_id,
                    "status": "PENDING",
                    "created_at_utc": _utc_iso(ts),
                    "expires_at_utc": _utc_iso(expires_at),
                    "audit_hash": audit["entry_hash"],
                }
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def expire_stale_proposals(self, *, now: float | None = None) -> int:
        ts = now if now is not None else time.time()
        ts_utc = _utc_iso(ts)
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                rows = conn.execute(
                    "SELECT proposal_id FROM proposals WHERE status = 'PENDING' AND expires_at < ?",
                    (ts,),
                ).fetchall()
                for r in rows:
                    pid = str(r["proposal_id"])
                    conn.execute(
                        "UPDATE proposals SET status = 'EXPIRED', decided_at = ?, decided_at_utc = ?, "
                        "decided_by = 'system:ttl', decision_note = 'TTL_EXPIRED' WHERE proposal_id = ?",
                        (ts, ts_utc, pid),
                    )
                    self._append_audit_in_tx(
                        conn,
                        event_type="HITL_PROPOSAL_EXPIRED",
                        actor="system:ttl",
                        payload={"proposal_id": pid},
                        now=ts,
                    )
                conn.execute("COMMIT")
                return len(rows)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def decide_proposal(
        self,
        *,
        proposal_id: str,
        approve: bool,
        approver: str,
        totp_code: str | None = None,
        totp_secret: str | None = None,
        require_totp: bool = True,
        note: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = now if now is not None else time.time()
        ts_utc = _utc_iso(ts)
        if approver.startswith("agent:"):
            self.append_audit(
                "HITL_APPROVAL_DENIED",
                approver,
                {"proposal_id": proposal_id, "reason": "AGENT_CANNOT_SELF_APPROVE"},
                now=ts,
            )
            return {"ok": False, "error": "AGENT_CANNOT_SELF_APPROVE"}

        self.expire_stale_proposals(now=ts)

        if approve and require_totp and (not totp_secret or not str(totp_secret).strip()):
            self.append_audit(
                "HITL_TOTP_REJECTED",
                approver,
                {"proposal_id": proposal_id, "reason": "TOTP_NOT_CONFIGURED"},
                now=ts,
            )
            return {"ok": False, "error": "TOTP_NOT_CONFIGURED"}

        target_status = "APPROVED" if approve else "REJECTED"
        with self._lock:
            conn = self._get_conn()
            cache_token: tuple[int, str] | None = None
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT status, expires_at FROM proposals WHERE proposal_id = ?",
                    (proposal_id,),
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    return {"ok": False, "error": "PROPOSAL_NOT_FOUND"}
                if str(row["status"]) != "PENDING":
                    conn.execute("ROLLBACK")
                    return {"ok": False, "error": f"PROPOSAL_NOT_PENDING:{row['status']}"}
                if float(row["expires_at"]) < ts:
                    conn.execute(
                        "UPDATE proposals SET status = 'EXPIRED', decided_at = ?, decided_at_utc = ?, "
                        "decided_by = 'system:ttl', decision_note = 'TTL_EXPIRED' WHERE proposal_id = ?",
                        (ts, ts_utc, proposal_id),
                    )
                    conn.execute("COMMIT")
                    return {"ok": False, "error": "PROPOSAL_EXPIRED"}

                if approve and require_totp:
                    ok_totp, totp_err, cache_token = self._verify_and_consume_totp_in_tx(
                        conn,
                        actor=approver,
                        totp_secret=totp_secret,
                        totp_code=totp_code,
                        now=ts,
                    )
                    if not ok_totp:
                        self._append_audit_in_tx(
                            conn,
                            event_type="HITL_TOTP_REJECTED",
                            actor=approver,
                            payload={"proposal_id": proposal_id, "reason": totp_err},
                            now=ts,
                        )
                        conn.execute("COMMIT")
                        return {"ok": False, "error": totp_err}

                conn.execute(
                    """
                    UPDATE proposals
                    SET status = ?, decided_at = ?, decided_at_utc = ?, decided_by = ?, decision_note = ?
                    WHERE proposal_id = ?
                    """,
                    (target_status, ts, ts_utc, approver, note, proposal_id),
                )
                audit = self._append_audit_in_tx(
                    conn,
                    event_type="HITL_PROPOSAL_DECIDED",
                    actor=approver,
                    payload={"proposal_id": proposal_id, "status": target_status, "note": note},
                    now=ts,
                )
                conn.execute("COMMIT")
                if cache_token is not None:
                    self._totp_replay_cache.add(cache_token)
                if approve:
                    self.emit_checkpoint(
                        seq=int(audit["seq"]),
                        head_hash=str(audit["entry_hash"]),
                        ts_utc=str(audit["ts_utc"]),
                    )
                else:
                    self._maybe_checkpoint_periodic(audit)
                return {
                    "ok": True,
                    "proposal_id": proposal_id,
                    "status": target_status,
                    "decided_by": approver,
                    "decided_at_utc": ts_utc,
                    "audit_hash": audit["entry_hash"],
                }
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def get_proposal(self, proposal_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT * FROM proposals WHERE proposal_id = ?", (proposal_id,)).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["intent"] = json.loads(item.pop("intent_json"))
        item["decision"] = json.loads(item.pop("decision_json"))
        return item

    def update_proposal_status(
        self,
        proposal_id: str,
        *,
        status: str,
        note: str = "",
        actor: str = "system:revalidator",
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = now if now is not None else time.time()
        ts_utc = _utc_iso(ts)
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "UPDATE proposals SET status = ?, decision_note = ? WHERE proposal_id = ?",
                    (status, note, proposal_id),
                )
                audit = self._append_audit_in_tx(
                    conn,
                    event_type="HITL_PROPOSAL_STATUS_UPDATED",
                    actor=actor,
                    payload={"proposal_id": proposal_id, "status": status, "note": note},
                    now=ts,
                )
                conn.execute("COMMIT")
                return {"ok": True, "proposal_id": proposal_id, "status": status, "audit_hash": audit["entry_hash"], "updated_at_utc": ts_utc}
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_proposals(self, *, status: str | None = None, limit: int = 50, now: float | None = None) -> list[dict[str, Any]]:
        self.expire_stale_proposals(now=now)
        with self._lock:
            conn = self._get_conn()
            if status:
                rows = conn.execute(
                    "SELECT * FROM proposals WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status.upper(), int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM proposals ORDER BY created_at DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["intent"] = json.loads(item.pop("intent_json"))
            item["decision"] = json.loads(item.pop("decision_json"))
            out.append(item)
        return out

    def list_recent_decisions(self, *, limit: int = 40) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT id, ts_utc, actor, venue, symbol, side, reduce_only, notional_usd, "
                "action, reason_code, latency_ms FROM decisions ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "ts_utc": str(r["ts_utc"]),
                "actor": str(r["actor"]),
                "venue": str(r["venue"]),
                "symbol": str(r["symbol"]),
                "side": str(r["side"]),
                "reduce_only": bool(r["reduce_only"]),
                "notional_usd": float(r["notional_usd"]),
                "action": str(r["action"]),
                "reason_code": str(r["reason_code"]),
                "latency_ms": round(float(r["latency_ms"]), 3),
            }
            for r in rows
        ]

    def summary_stats(self) -> dict[str, Any]:
        with self._lock:
            conn = self._get_conn()
            total_dec = conn.execute("SELECT COUNT(*) AS c FROM decisions").fetchone()["c"]
            by_action = {
                str(r["action"]): int(r["c"])
                for r in conn.execute("SELECT action, COUNT(*) AS c FROM decisions GROUP BY action").fetchall()
            }
            pending_props = conn.execute(
                "SELECT COUNT(*) AS c FROM proposals WHERE status = 'PENDING'"
            ).fetchone()["c"]
        return {
            "total_decisions": int(total_dec),
            "by_action": by_action,
            "pending_proposals": int(pending_props),
        }
