"""P3 tests: externalized HMAC key separation and Ed25519 signed audit checkpoint anchors."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from quant_guard.audit.anchor import (
    AnchorSigner,
    AnchorVerifier,
    generate_ed25519_keypair,
    load_anchors,
)
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.gateway.http_server import build_gateway_context


class AuditAnchorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="qg_p3_")
        self.tmp_dir = Path(self._tmp.name)
        self.db_dir = self.tmp_dir / "db_vol"
        self.key_dir = self.tmp_dir / "key_vol"
        self.anchor_dir = self.tmp_dir / "anchor_vol"
        self.db_dir.mkdir()
        self.key_dir.mkdir()
        self.anchor_dir.mkdir()

        self.db_path = self.db_dir / "audit.db"
        self.anchor_path = self.anchor_dir / "audit_anchors.jsonl"
        self.priv_path, self.pub_path = generate_ed25519_keypair(self.key_dir)
        self.signer = AnchorSigner(self.priv_path)
        self.verifier = AnchorVerifier(self.pub_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_120_entries_emit_2_periodic_anchors_and_verify(self) -> None:
        store = ProposalStore(
            self.db_path,
            hmac_key="p3-hmac-secret",
            anchor_signer=self.signer,
            anchor_verifier=self.verifier,
            anchor_path=self.anchor_path,
            checkpoint_every=50,
        )
        for i in range(120):
            store.append_audit("TEST_EVENT", "agent:test", {"idx": i}, now=1_760_000_000.0 + i)

        anchors = load_anchors(self.anchor_path)
        self.assertEqual([a["seq"] for a in anchors], [50, 100])

        ver = store.verify_audit_chain(anchors=anchors, verifier=self.verifier)
        self.assertTrue(ver["ok"])
        self.assertEqual(ver["total_entries"], 120)
        self.assertEqual(ver["last_anchor_seq"], 100)
        self.assertEqual(ver["unanchored_entries"], 20)
        store.close()

    def test_tail_truncation_below_and_above_anchor(self) -> None:
        store = ProposalStore(
            self.db_path,
            hmac_key="p3-hmac-secret",
            anchor_signer=self.signer,
            anchor_verifier=self.verifier,
            anchor_path=self.anchor_path,
            checkpoint_every=50,
        )
        for i in range(120):
            store.append_audit("TEST_EVENT", "agent:test", {"idx": i}, now=1_760_000_000.0 + i)
        # Do NOT call store.close() before reading anchors so periodic anchors remain [50, 100]
        anchors = load_anchors(self.anchor_path)

        # Truncate last 10 rows (still at seq 110 >= anchor 100): known residual window
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("DELETE FROM audit_chain WHERE seq > 110")
        conn.commit()
        conn.close()

        ver_above = store.verify_audit_chain(anchors=anchors, verifier=self.verifier)
        self.assertTrue(ver_above["ok"])
        self.assertEqual(ver_above["last_anchor_seq"], 100)
        self.assertEqual(ver_above["unanchored_entries"], 10)  # Residual unanchored window

        # Truncate further (total 90 < anchor 100): MUST detect tail truncation!
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("DELETE FROM audit_chain WHERE seq > 90")
        conn.commit()
        conn.close()

        ver_below = store.verify_audit_chain(anchors=anchors, verifier=self.verifier)
        self.assertFalse(ver_below["ok"])
        self.assertEqual(ver_below["reason"], "TAIL_TRUNCATED_BELOW_ANCHOR")
        store.close()

    def test_tampered_anchor_and_wrong_pubkey_fail(self) -> None:
        store = ProposalStore(
            self.db_path,
            hmac_key="p3-hmac-secret",
            anchor_signer=self.signer,
            anchor_verifier=self.verifier,
            anchor_path=self.anchor_path,
            checkpoint_every=5,
        )
        for i in range(6):
            store.append_audit("TEST_EVENT", "agent:test", {"idx": i}, now=1_760_000_000.0 + i)

        anchors = load_anchors(self.anchor_path)
        self.assertTrue(store.verify_audit_chain(anchors=anchors, verifier=self.verifier)["ok"])

        # Tamper head_hash in anchor JSON
        tampered = [dict(anchors[0], head_hash="f" * 64)]
        ver_tampered = store.verify_audit_chain(anchors=tampered, verifier=self.verifier)
        self.assertFalse(ver_tampered["ok"])
        self.assertEqual(ver_tampered["reason"], "ANCHOR_SIGNATURE_INVALID")

        # Verify with a different public key
        other_dir = self.tmp_dir / "other_keys"
        _, other_pub = generate_ed25519_keypair(other_dir)
        wrong_verifier = AnchorVerifier(other_pub)
        ver_wrong_key = store.verify_audit_chain(anchors=anchors, verifier=wrong_verifier)
        self.assertFalse(ver_wrong_key["ok"])
        self.assertEqual(ver_wrong_key["reason"], "ANCHOR_SIGNATURE_INVALID")
        store.close()

    def test_middle_row_deletion_still_reports_sequence_gap(self) -> None:
        store = ProposalStore(self.db_path, hmac_key="p3-hmac-secret")
        for i in range(4):
            store.append_audit("TEST_EVENT", "agent:test", {"idx": i}, now=1_760_000_000.0 + i)
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("DELETE FROM audit_chain WHERE seq = 2")
        conn.commit()
        conn.close()

        ver = store.verify_audit_chain()
        self.assertFalse(ver["ok"])
        self.assertTrue(ver["reason"].startswith("SEQUENCE_GAP"))
        store.close()

    def test_missing_hmac_key_fails_closed_and_dev_ephemeral_flag_works(self) -> None:
        with self.assertRaises(RuntimeError):
            ProposalStore(self.tmp_dir / "nokey.db")

        with self.assertRaises(RuntimeError):
            build_gateway_context(db_path=str(self.tmp_dir / "gw_nokey.db"), read_only=True)

        ctx = build_gateway_context(
            db_path=str(self.tmp_dir / "gw_eph.db"),
            read_only=True,
            dev_ephemeral_key=True,
        )
        try:
            status = ctx.build_status_payload()
            self.assertEqual(status["audit_key_mode"], "EPHEMERAL_DEV")
        finally:
            ctx.firewall.store.close()


if __name__ == "__main__":
    unittest.main()
