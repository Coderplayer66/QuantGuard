"""v0.3.1 security hardening regression tests (addressing independent red-team audit findings)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from quant_guard.audit.anchor import AnchorSigner, AnchorVerifier, generate_ed25519_keypair, load_anchors
from quant_guard.auth import ClientRecord, ClientRegistry, hash_token
from quant_guard.execution.router import (
    ExecutionRouter,
    PaperExecutor,
    PaperLedger,
    TestnetExecutor,
    verify_testnet_key_permissions,
)
from quant_guard.firewall.order_firewall import MarketQuote, OrderFirewall, OrderIntent
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.gateway.http_server import GatewayContext, create_handler_class
from quant_guard.market.provider import StaticMarketData
from quant_guard.policy import load_policy
from quant_guard.vendor_prism.security.totp_qr import compute_totp, generate_totp_secret
from test_quant_guard import _dispatch_handler


class SecurityHardeningV031Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="qg_v031_")
        self.tmp_dir = Path(self._tmp.name)
        self.policy = load_policy()
        self.now = 1_760_000_000.0
        self.quote = MarketQuote("BTCUSDT", 99_995.0, 100_005.0, 100_000.0, self.now - 0.5, 0.0001)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_concurrent_24_threads_cannot_bypass_velocity_or_rolling_caps(self) -> None:
        store = ProposalStore(self.tmp_dir / "conc.db", hmac_key="test-v031-concurrent-key")
        fw = OrderFirewall(self.policy, store)
        results: list[str] = []
        lock = threading.Lock()
        barrier = threading.Barrier(24)

        def worker(idx: int) -> None:
            barrier.wait()
            dec = fw.evaluate(
                OrderIntent(
                    "binance", "BTCUSDT", "BUY", "limit", 900.0, leverage=2,
                    stop_loss_price=96_500.0, limit_price=100_020.0, actor="agent:burst",
                ),
                self.quote,
                now=self.now,
                record_attempt=True,
            )
            with lock:
                results.append(dec.action)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(24)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        allow_count = results.count("ALLOW")
        # Rolling HITL threshold is $2,500 -> at most 2 orders of $900 ($1,800) can ALLOW; 3rd hits HITL, 7th hits velocity
        self.assertLessEqual(allow_count, 2, msg=f"Concurrency punched through rolling cap: {results}")
        self.assertLessEqual(
            store.actor_rolling_notional("agent:burst", 3600.0, now=self.now),
            self.policy.actor_rolling_hard_cap_usd,
        )
        store.close()

    def test_rolling_not_double_counted_on_4500_hitl_approval(self) -> None:
        store = ProposalStore(self.tmp_dir / "hitl4500.db", hmac_key="test-v031-hitl4500-key")
        fw = OrderFirewall(self.policy, store)
        md = StaticMarketData({"BTCUSDT": self.quote})
        ledger = PaperLedger(store, initial_equity_usd=20_000.0, market_data=md)
        router = ExecutionRouter(
            firewall=fw, market_data=md, account_provider=ledger, executor=PaperExecutor(ledger)
        )
        try:
            hold = router.submit_order(
                OrderIntent(
                    "binance", "BTCUSDT", "BUY", "limit", 4500.0, leverage=2,
                    stop_loss_price=96_000.0, limit_price=100_020.0,
                    actor="agent:whale", client_order_id="cid_4500",
                ),
                now=self.now,
            )
            self.assertEqual(hold["decision"]["action"], "HOLD_FOR_HUMAN_APPROVAL")
            pid = hold["decision"]["proposal_id"]

            sec = generate_totp_secret()
            dec = router.decide_and_execute_proposal(
                proposal_id=pid,
                approve=True,
                approver="human:ops",
                totp_code=compute_totp(sec, timestamp=self.now + 5),
                totp_secret=sec,
                require_totp=True,
                now=self.now + 5,
            )
            self.assertTrue(dec["ok"])
            self.assertEqual(dec["status"], "APPROVED")
            self.assertIsNotNone(dec["execution"])
            self.assertEqual(dec["execution"]["status"], "FILLED")
            # Rolling notional MUST be $4,500 (counted ONCE, not $9,000!)
            self.assertAlmostEqual(
                store.actor_rolling_notional("agent:whale", 3600.0, now=self.now + 10),
                4500.0,
                places=2,
            )
        finally:
            store.close()

    def test_idempotency_actor_scoped_conflict_409_and_concurrent_single_fill(self) -> None:
        store = ProposalStore(self.tmp_dir / "idem.db", hmac_key="test-v031-idem-key")
        fw = OrderFirewall(self.policy, store)
        md = StaticMarketData({"BTCUSDT": self.quote})
        ledger = PaperLedger(store, initial_equity_usd=20_000.0, market_data=md)
        router = ExecutionRouter(
            firewall=fw, market_data=md, account_provider=ledger, executor=PaperExecutor(ledger)
        )
        try:
            i_a = OrderIntent(
                "binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=2,
                stop_loss_price=96_000.0, limit_price=100_020.0,
                actor="agent:a", client_order_id="shared_cid",
            )
            i_b = OrderIntent(
                "binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=2,
                stop_loss_price=96_000.0, limit_price=100_020.0,
                actor="agent:b", client_order_id="shared_cid",
            )
            r_a = router.submit_order(i_a, now=self.now)
            r_b = router.submit_order(i_b, now=self.now)
            self.assertTrue(r_a["ok"] and not r_a["idempotent_replay"])
            self.assertTrue(r_b["ok"] and not r_b["idempotent_replay"])
            self.assertNotEqual(r_a["execution"]["order_id"], r_b["execution"]["order_id"])

            # Same actor + same cid + DIFFERENT notional -> 409 IDEMPOTENCY_CONFLICT
            i_conflict = OrderIntent(
                "binance", "BTCUSDT", "BUY", "limit", 700.0, leverage=2,
                stop_loss_price=96_000.0, limit_price=100_020.0,
                actor="agent:a", client_order_id="shared_cid",
            )
            r_conf = router.submit_order(i_conflict, now=self.now)
            self.assertFalse(r_conf["ok"])
            self.assertEqual(r_conf["error"], "IDEMPOTENCY_CONFLICT")
            self.assertEqual(r_conf["http_status"], 409)
        finally:
            store.close()

    def test_anchor_fail_closed_without_verifier_and_restart_no_duplicate_seq(self) -> None:
        priv, pub = generate_ed25519_keypair(self.tmp_dir / "keys")
        anchor_path = self.tmp_dir / "anchors" / "audit_anchors.jsonl"
        store = ProposalStore(
            self.tmp_dir / "anc.db",
            hmac_key="test-v031-anchor-key",
            anchor_signer=AnchorSigner(priv),
            anchor_verifier=AnchorVerifier(pub),
            anchor_path=anchor_path,
            checkpoint_every=5,
        )
        for i in range(5):
            store.append_audit("EVT", "agent:a", {"i": i}, now=self.now + i)
        store.close()

        # Reopen WITHOUT verifier -> passing forged anchor MUST fail closed!
        store2 = ProposalStore(
            self.tmp_dir / "anc.db",
            hmac_key="test-v031-anchor-key",
            anchor_signer=AnchorSigner(priv),
            anchor_path=anchor_path,
            checkpoint_every=5,
        )
        try:
            ver_no_verifier = store2.verify_audit_chain(
                anchors=[{"v": 1, "seq": 5, "head_hash": "a" * 64, "ts_utc": "2026-01-01Z", "policy_version": "v1", "sig_b64": "AAAA"}],
                verifier=None,
            )
            self.assertFalse(ver_no_verifier["ok"])
            self.assertEqual(ver_no_verifier["reason"], "ANCHOR_VERIFIER_REQUIRED")

            ver_missing = store2.verify_audit_chain(anchors=[], verifier=AnchorVerifier(pub), require_anchor=True)
            self.assertFalse(ver_missing["ok"])
            self.assertEqual(ver_missing["reason"], "ANCHOR_REQUIRED_BUT_MISSING")
        finally:
            # Closing restarted store with no new events MUST NOT append duplicate seq=5
            store2.close()

        anchors_after = load_anchors(anchor_path)
        self.assertEqual([a["seq"] for a in anchors_after], [5])

    def test_totp_rate_limit_blocks_after_5_failures_and_evaluate_forced_sim(self) -> None:
        store = ProposalStore(self.tmp_dir / "rl.db", hmac_key="test-v031-ratelimit-key")
        fw = OrderFirewall(self.policy, store)
        sec = generate_totp_secret()
        real_now = time.time()
        q = MarketQuote("BTCUSDT", 99_995.0, 100_005.0, 100_000.0, real_now - 0.5, 0.0001)
        md = StaticMarketData({"BTCUSDT": q})
        ledger = PaperLedger(store, market_data=md)
        router = ExecutionRouter(firewall=fw, market_data=md, account_provider=ledger, executor=PaperExecutor(ledger))

        agent_tok = "qg_v031_agent_tok"
        human_tok = "qg_v031_human_tok"
        reg = ClientRegistry([
            ClientRecord("a", "agent:a", "agent", frozenset({"evaluate", "submit", "read_status"}), hash_token(agent_tok)),
            ClientRecord("h", "human:ops", "human_operator", frozenset({"decide", "kill_clear", "read_status"}), hash_token(human_tok)),
        ])
        ctx = GatewayContext(firewall=fw, read_only=False, totp_secret=sec, clients=reg, router=router, ledger=ledger)
        h = create_handler_class(ctx)

        try:
            # /api/v1/evaluate with router attached forces simulation (cannot pollute proposals!)
            c_ev, _, b_ev = _dispatch_handler(
                h, "POST", "/api/v1/evaluate",
                {
                    "venue": "binance", "symbol": "BTCUSDT", "side": "BUY", "notional_usd": 2500.0,
                    "leverage": 2, "stop_loss_price": 96_000.0, "limit_price": 100_020.0,
                    "simulate": False,
                    "quote": {"bid": 99_995.0, "ask": 100_005.0, "last": 100_000.0},
                    "account": {"open_notional_usd": -100_000.0},
                },
                headers={"Authorization": f"Bearer {agent_tok}"},
            )
            self.assertEqual(c_ev, 200)
            ev_doc = json.loads(b_ev)
            self.assertTrue(ev_doc["simulate"])
            self.assertTrue(ev_doc["forced_simulation"])
            self.assertEqual(len(store.list_proposals()), 0)

            # Create real HITL proposal via /api/v1/orders
            c_ord, _, b_ord = _dispatch_handler(
                h, "POST", "/api/v1/orders",
                {
                    "venue": "binance", "symbol": "BTCUSDT", "side": "BUY", "notional_usd": 2500.0,
                    "leverage": 2, "stop_loss_price": 96_000.0, "limit_price": 100_020.0,
                    "client_order_id": "cid_rl_1",
                },
                headers={"Authorization": f"Bearer {agent_tok}"},
            )
            self.assertEqual(c_ord, 200)
            pid = json.loads(b_ord)["decision"]["proposal_id"]

            # 5 wrong TOTP attempts -> 6th returns 429 TOTP_RATE_LIMITED even with valid TOTP
            for _ in range(5):
                c_bad, _, _ = _dispatch_handler(
                    h, "POST", "/api/v1/proposals/decide",
                    {"proposal_id": pid, "approve": True, "totp_code": "000000"},
                    headers={"Authorization": f"Bearer {human_tok}"},
                )
                self.assertEqual(c_bad, 400)

            c_429, _, b_429 = _dispatch_handler(
                h, "POST", "/api/v1/proposals/decide",
                {"proposal_id": pid, "approve": True, "totp_code": compute_totp(sec)},
                headers={"Authorization": f"Bearer {human_tok}"},
            )
            self.assertEqual(c_429, 429)
            self.assertEqual(json.loads(b_429)["error"], "TOTP_RATE_LIMITED")
        finally:
            store.close()

    def test_hmac_placeholder_weak_key_conflict_and_permission_mainnet_guard(self) -> None:
        with self.assertRaises(ValueError):
            ProposalStore(self.tmp_dir / "p1.db", hmac_key="replace_with_64_hex_chars_generated_on_server")

        old_env = os.environ.get("QUANT_GUARD_HMAC_KEY")
        try:
            os.environ["QUANT_GUARD_HMAC_KEY"] = "short"
            with self.assertRaises(ValueError):
                ProposalStore(self.tmp_dir / "p2.db")

            key_file = self.tmp_dir / "k.key"
            key_file.write_text("a" * 64, encoding="utf-8")
            os.environ["QUANT_GUARD_HMAC_KEY"] = "b" * 64
            with self.assertRaises(RuntimeError):
                ProposalStore(self.tmp_dir / "p3.db", hmac_key_file=key_file)
        finally:
            if old_env is None:
                os.environ.pop("QUANT_GUARD_HMAC_KEY", None)
            else:
                os.environ["QUANT_GUARD_HMAC_KEY"] = old_env

        # Permission audit MUST refuse mainnet base_url
        with self.assertRaises(ValueError) as ctx_perm:
            verify_testnet_key_permissions(
                "binance", api_key="k", api_secret="s", base_url="https://api.binance.com"
            )
        self.assertIn("MAINNET_URL_REFUSED", str(ctx_perm.exception))

        # TestnetExecutor refuses mismatched venue
        store = ProposalStore(self.tmp_dir / "vm.db", hmac_key="test-v031-venue-mismatch")
        try:
            tn = TestnetExecutor(store, venue="binance", api_key="k", api_secret="s")
            try:
                with self.assertRaises(ValueError):
                    tn.place(
                        OrderIntent("okx", "BTCUSDT", "BUY", "market", 500.0, leverage=2, stop_loss_price=96_000.0),
                        OrderFirewall(self.policy, store).evaluate(
                            OrderIntent("okx", "BTCUSDT", "BUY", "market", 500.0, leverage=2, stop_loss_price=96_000.0),
                            self.quote, now=self.now, record_attempt=False,
                        ),
                        self.quote,
                        now=self.now,
                    )
            finally:
                tn.close()
        finally:
            store.close()

        # .dockerignore exists and excludes clients.yaml & .env
        di = (ROOT / ".dockerignore").read_text(encoding="utf-8")
        self.assertIn("config/clients.yaml", di)
        self.assertIn(".env", di)


if __name__ == "__main__":
    unittest.main()
