"""P6 tests: Paper executor/ledger/stops, mainnet guard, auto-flatten, idempotency, revalidation, key audit & redaction."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from quant_guard.execution.router import (
    ExecutionRouter,
    PaperExecutor,
    PaperLedger,
    TestnetExecutor,
    verify_testnet_key_permissions,
)
from quant_guard.firewall.order_firewall import MarketQuote, OrderFirewall, OrderIntent
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.market.provider import StaticMarketData
from quant_guard.policy import load_policy
from quant_guard.vendor_prism.security.totp_qr import compute_totp, generate_totp_secret


class ExecutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="qg_p6_")
        self.tmp_dir = Path(self._tmp.name)
        self.policy = load_policy()
        self.db_path = self.tmp_dir / "p6.db"
        self.store = ProposalStore(self.db_path, hmac_key="test-p6-hmac-key")
        self.fw = OrderFirewall(self.policy, self.store)
        self.now = 1_760_000_000.0
        self.md = StaticMarketData(
            {
                "BTCUSDT": MarketQuote("BTCUSDT", 99_995.0, 100_005.0, 100_000.0, self.now - 0.5, 0.0001),
            }
        )
        self.ledger = PaperLedger(self.store, initial_equity_usd=10_000.0, market_data=self.md)
        self.executor = PaperExecutor(self.ledger, slippage_bps=2.0)
        self.router = ExecutionRouter(
            firewall=self.fw,
            market_data=self.md,
            account_provider=self.ledger,
            executor=self.executor,
        )

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_paper_fill_stop_trigger_updates_pnl_and_exposure(self) -> None:
        intent = OrderIntent(
            "binance", "BTCUSDT", "BUY", "limit", 800.0, leverage=2,
            margin_mode="isolated", stop_loss_price=96_000.0, limit_price=100_020.0,
            actor="agent:paper", client_order_id="cid_fill_1",
        )
        res = self.router.submit_order(intent, now=self.now)
        self.assertTrue(res["ok"])
        self.assertEqual(res["execution"]["status"], "FILLED")
        self.assertIsNotNone(res["execution"]["stop_order_id"])

        acct_open = self.ledger.get_account("binance", now=self.now)
        self.assertGreater(acct_open.open_notional_usd, 790.0)
        self.assertEqual(len(self.ledger.list_positions()), 1)
        self.assertEqual(len(self.ledger.list_stops(status="OPEN")), 1)

        # Price crashes through stop 96,000 -> auto reduce_only close
        crash_q = MarketQuote("BTCUSDT", 95_800.0, 95_810.0, 95_805.0, self.now + 10)
        triggered = self.ledger.evaluate_stops(crash_q, venue="binance", now=self.now + 10)
        self.assertEqual(len(triggered), 1)
        self.assertTrue(triggered[0].reduce_only)
        self.assertEqual(len(self.ledger.list_positions()), 0)

        acct_closed = self.ledger.get_account("binance", now=self.now + 10)
        self.assertEqual(acct_closed.open_notional_usd, 0.0)
        self.assertLess(acct_closed.daily_pnl_pct, 0.0)

    def test_forged_caller_quote_ignored(self) -> None:
        forged_q = MarketQuote("BTCUSDT", 1.0, 1.0, 1.0, self.now, 0.0)
        intent = OrderIntent(
            "binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=2,
            margin_mode="isolated", stop_loss_price=96_000.0, limit_price=100_020.0,
            actor="agent:forger", client_order_id="cid_forge_1",
        )
        # If forged bid=1 were trusted, limit_price=100020 would be rejected as FAT_FINGER!
        res = self.router.submit_order(intent, caller_quote=forged_q, now=self.now)
        self.assertTrue(res["ok"])
        self.assertEqual(res["decision"]["action"], "ALLOW")
        self.assertEqual(res["execution"]["status"], "FILLED")
        self.assertGreater(res["execution"]["fill_price"], 99_000.0)

    def test_idempotency_prevents_double_fill(self) -> None:
        intent = OrderIntent(
            "binance", "BTCUSDT", "BUY", "market", 500.0, leverage=2,
            margin_mode="isolated", stop_loss_price=96_000.0,
            actor="agent:idem", client_order_id="cid_once_123",
        )
        r1 = self.router.submit_order(intent, now=self.now)
        r2 = self.router.submit_order(intent, now=self.now + 1)
        self.assertFalse(r1["idempotent_replay"])
        self.assertTrue(r2["idempotent_replay"])
        self.assertEqual(r1["execution"]["order_id"], r2["execution"]["order_id"])
        self.assertAlmostEqual(self.ledger.get_account("binance", now=self.now + 1).open_notional_usd, 500.0, delta=2.0)

    def test_approved_but_stale_revalidation_blocks_execution(self) -> None:
        intent = OrderIntent(
            "binance", "BTCUSDT", "BUY", "limit", 2500.0, leverage=2,
            margin_mode="isolated", stop_loss_price=96_000.0, limit_price=100_020.0,
            actor="agent:hitl", client_order_id="cid_hitl_stale",
        )
        r_hold = self.router.submit_order(intent, now=self.now)
        self.assertEqual(r_hold["decision"]["action"], "HOLD_FOR_HUMAN_APPROVAL")
        prop_id = r_hold["decision"]["proposal_id"]

        # Market turns dirty before human approves
        self.md.set_quote(
            "BTCUSDT",
            MarketQuote("BTCUSDT", 99_995.0, 100_005.0, 108_000.0, self.now + 15, 0.0001),
        )
        sec = generate_totp_secret()
        r_dec = self.router.decide_and_execute_proposal(
            proposal_id=prop_id,
            approve=True,
            approver="human:ops",
            totp_code=compute_totp(sec, timestamp=self.now + 20),
            totp_secret=sec,
            require_totp=True,
            now=self.now + 20,
        )
        self.assertEqual(r_dec["status"], "APPROVED_BUT_REVALIDATION_FAILED")
        self.assertEqual(r_dec["revalidation_error"], "DIRTY_QUOTE_CONFLICT")
        self.assertIsNone(r_dec["execution"])
        self.assertEqual(len(self.ledger.list_positions()), 0)

    def test_mainnet_url_refused_and_okx_requires_simulated_header(self) -> None:
        for venue, bad_url in (
            ("binance", "https://fapi.binance.com"),
            ("bybit", "https://api.bybit.com"),
            ("binance", "https://api.binance.com"),
            ("kraken", "https://api.kraken.com"),
        ):
            with self.subTest(venue=venue, url=bad_url):
                with self.assertRaises(ValueError) as ctx:
                    TestnetExecutor(
                        self.store,
                        venue=venue,
                        api_key="k",
                        api_secret="s",
                        base_url=bad_url,
                    )
                self.assertIn("MAINNET_URL_REFUSED", str(ctx.exception))

        # OKX without x-simulated-trading: 1 MUST be refused
        with self.assertRaises(ValueError) as ctx_okx:
            TestnetExecutor(
                self.store,
                venue="okx",
                api_key="k",
                api_secret="s",
                passphrase="p",
                extra_headers={},
            )
        self.assertIn("OKX_SIMULATED_HEADER_REQUIRED", str(ctx_okx.exception))

    def test_stop_placement_failure_auto_flattens_and_redacts_secrets(self) -> None:
        secret_key = "SUPER_SECRET_TESTNET_KEY_99999"
        secret_val = "SUPER_SECRET_TESTNET_VAL_88888"
        call_log: list[str] = []

        def mock_binance(request: httpx.Request) -> httpx.Response:
            qs = request.url.query.decode("utf-8")
            call_log.append(qs)
            if "type=STOP_MARKET" in qs:
                # Echo secret deliberately to ensure redaction catches it!
                return httpx.Response(400, text=f"stop rejected for {secret_key} / {secret_val}")
            if "reduceOnly=true" in qs:
                return httpx.Response(200, json={"orderId": 9002})
            return httpx.Response(200, json={"orderId": 9001})

        tn = TestnetExecutor(
            self.store,
            venue="binance",
            api_key=secret_key,
            api_secret=secret_val,
            transport=httpx.MockTransport(mock_binance),
        )
        try:
            q = self.md.get_quote("binance", "BTCUSDT")
            intent = OrderIntent(
                "binance", "BTCUSDT", "BUY", "market", 500.0, leverage=2,
                stop_loss_price=96_000.0, actor="agent:tn", client_order_id="cid_tn_flat",
            )
            dec = self.fw.evaluate(intent, q, now=self.now)
            rep = tn.place(intent, dec, q, now=self.now)
        finally:
            tn.close()

        self.assertFalse(rep.ok)
        self.assertEqual(rep.status, "STOP_PLACEMENT_FAILED_FLATTENED")
        self.assertEqual(len(call_log), 3)  # main order, failed stop, auto-flatten
        self.assertIn("reduceOnly=true", call_log[2])

        # Verify secrets NEVER appear in report OR any SQLite audit row
        rep_json = json.dumps(rep.to_dict())
        self.assertNotIn(secret_key, rep_json)
        self.assertNotIn(secret_val, rep_json)
        conn = sqlite3.connect(str(self.db_path))
        dump = "\n".join(str(r) for r in conn.execute("SELECT payload_json FROM audit_chain").fetchall())
        conn.close()
        self.assertNotIn(secret_key, dump)
        self.assertNotIn(secret_val, dump)

    def test_api_permission_audit_blocks_withdrawal_keys(self) -> None:
        def bad_tx(method: str, url: str, headers: dict, body: bytes | None, timeout: float):
            return {"enableWithdrawals": True, "enableFutures": True}

        def good_tx(method: str, url: str, headers: dict, body: bytes | None, timeout: float):
            return {"enableWithdrawals": False, "enableInternalTransfer": False, "enableFutures": True}

        with self.assertRaises(PermissionError):
            verify_testnet_key_permissions("binance", api_key="k", api_secret="s", transport=bad_tx)

        res = verify_testnet_key_permissions("binance", api_key="k", api_secret="s", transport=good_tx)
        self.assertTrue(res["safe_for_live"])


if __name__ == "__main__":
    unittest.main()
