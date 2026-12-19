"""P0 tests: fail-closed input sanitization for NaN, Inf, invalid types, and future timestamps."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from quant_guard.firewall.order_firewall import (
    AccountContext,
    MarketQuote,
    OrderFirewall,
    OrderIntent,
)
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.gateway.http_server import GatewayContext, create_handler_class
from quant_guard.mcp.server import QuantGuardMCPServer
from quant_guard.policy import load_policy
from test_quant_guard import _dispatch_handler


class InputSanitizationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="qg_p0_")
        self.tmp_dir = Path(self._tmp.name)
        self.policy = load_policy()
        self.store = ProposalStore(self.tmp_dir / "p0.db", hmac_key="test-p0-hmac-key")
        self.fw = OrderFirewall(self.policy, self.store)
        self.now = 1_760_000_000.0

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def _base_intent(self, **overrides) -> OrderIntent:
        kwargs = dict(
            venue="binance",
            symbol="BTCUSDT",
            side="BUY",
            order_type="limit",
            notional_usd=500.0,
            leverage=2,
            margin_mode="isolated",
            reduce_only=False,
            stop_loss_price=96500.0,
            limit_price=100020.0,
            actor="agent:claude",
        )
        kwargs.update(overrides)
        return OrderIntent(**kwargs)

    def _base_quote(self, **overrides) -> MarketQuote:
        kwargs = dict(
            symbol="BTCUSDT",
            bid=99_995.0,
            ask=100_005.0,
            last=100_000.0,
            timestamp_sec=self.now - 0.5,
            funding_rate_8h=0.0001,
        )
        kwargs.update(overrides)
        return MarketQuote(**kwargs)

    def _base_account(self, **overrides) -> AccountContext:
        kwargs = dict(equity_usd=10000.0, daily_pnl_pct=0.0, open_notional_usd=0.0)
        kwargs.update(overrides)
        return AccountContext(**kwargs)

    def test_non_finite_floats_rejected_across_all_fields(self) -> None:
        bad_vals = [float("nan"), float("inf"), float("-inf")]

        intent_fields = ["notional_usd", "stop_loss_price", "limit_price"]
        for fname in intent_fields:
            for val in bad_vals:
                with self.subTest(group="intent", field=fname, val=val):
                    dec = self.fw.evaluate(
                        self._base_intent(**{fname: val}),
                        self._base_quote(),
                        self._base_account(),
                        now=self.now,
                        record_attempt=True,
                    )
                    self.assertEqual(dec.action, "REJECT")
                    self.assertEqual(dec.reason_code, "INVALID_INPUT")
                    self.assertIn(fname, dec.message)
                    self.assertEqual(dec.locks[0].lock_id, "PRE")

        quote_fields = ["bid", "ask", "last", "timestamp_sec", "funding_rate_8h"]
        for fname in quote_fields:
            for val in bad_vals:
                with self.subTest(group="quote", field=fname, val=val):
                    dec = self.fw.evaluate(
                        self._base_intent(),
                        self._base_quote(**{fname: val}),
                        self._base_account(),
                        now=self.now,
                        record_attempt=True,
                    )
                    self.assertEqual(dec.action, "REJECT")
                    self.assertEqual(dec.reason_code, "INVALID_INPUT")
                    self.assertIn(fname, dec.message)

        acct_fields = ["equity_usd", "daily_pnl_pct", "open_notional_usd"]
        for fname in acct_fields:
            for val in bad_vals:
                with self.subTest(group="account", field=fname, val=val):
                    dec = self.fw.evaluate(
                        self._base_intent(),
                        self._base_quote(),
                        self._base_account(**{fname: val}),
                        now=self.now,
                        record_attempt=True,
                    )
                    self.assertEqual(dec.action, "REJECT")
                    self.assertEqual(dec.reason_code, "INVALID_INPUT")
                    self.assertIn(fname, dec.message)

        # Audit chain stays valid even after recording many NaN attempts
        self.assertTrue(self.store.verify_audit_chain()["ok"])

    def test_invalid_types_enums_and_future_timestamp(self) -> None:
        cases = [
            ("leverage_str", dict(leverage="abc")),
            ("leverage_neg", dict(leverage=-2)),
            ("leverage_zero", dict(leverage=0)),
            ("leverage_huge", dict(leverage=200)),
            ("leverage_float", dict(leverage=2.5)),
            ("leverage_bool", dict(leverage=True)),
            ("side_hold", dict(side="HOLD")),
            ("order_type_bad", dict(order_type="stop_limit")),
            ("margin_bad", dict(margin_mode="portfolio")),
            ("limit_missing", dict(order_type="limit", limit_price=None)),
            ("limit_zero", dict(order_type="limit", limit_price=0.0)),
        ]
        for label, overrides in cases:
            with self.subTest(case=label):
                dec = self.fw.evaluate(
                    self._base_intent(**overrides),
                    self._base_quote(),
                    self._base_account(),
                    now=self.now,
                )
                self.assertEqual(dec.action, "REJECT")
                self.assertEqual(dec.reason_code, "INVALID_INPUT")

        dec_future = self.fw.evaluate(
            self._base_intent(),
            self._base_quote(timestamp_sec=self.now + 60.0),
            self._base_account(),
            now=self.now,
        )
        self.assertEqual(dec_future.action, "REJECT")
        self.assertEqual(dec_future.reason_code, "INVALID_INPUT")
        self.assertIn("timestamp_sec", dec_future.message)

    def test_reduce_only_rejects_garbage_notional_and_enum(self) -> None:
        d_nan = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "SELL", "market", float("nan"), reduce_only=True),
            self._base_quote(),
            now=self.now,
        )
        self.assertEqual(d_nan.action, "REJECT")
        self.assertEqual(d_nan.reason_code, "INVALID_INPUT")

        d_side = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "FLAT", "market", 500.0, reduce_only=True),
            self._base_quote(),
            now=self.now,
        )
        self.assertEqual(d_side.action, "REJECT")
        self.assertEqual(d_side.reason_code, "INVALID_INPUT")

    def test_rest_rejects_nan_json_literal_with_400(self) -> None:
        from quant_guard.auth import ClientRecord, ClientRegistry, hash_token

        tok = "qg_test_p0_nan_token"
        reg = ClientRegistry([
            ClientRecord(
                client_id="p0-agent",
                actor="agent:p0",
                role="agent",
                scopes=frozenset({"evaluate", "submit"}),
                token_sha256=hash_token(tok),
            )
        ])
        ctx = GatewayContext(firewall=self.fw, read_only=False, clients=reg)
        h_cls = create_handler_class(ctx)
        raw_json = (
            '{"venue":"binance","symbol":"BTCUSDT","side":"BUY",'
            '"notional_usd":NaN,"leverage":2,"stop_loss_price":96500,'
            '"limit_price":100020,"quote":{"bid":99995,"ask":100005,"last":100000}}'
        )
        code, _, body = _dispatch_handler(
            h_cls, "POST", "/api/v1/evaluate", raw_json, headers={"Authorization": f"Bearer {tok}"}
        )
        self.assertEqual(code, 400)
        parsed = json.loads(body)
        self.assertFalse(parsed["ok"])
        self.assertIn("INVALID_JSON", parsed["error"])

    def test_mcp_rejects_nan_arguments_with_jsonrpc_error(self) -> None:
        mcp = QuantGuardMCPServer(self.fw, allow_paper_write=True)
        resp = mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "qg_simulate_order_intent",
                    "arguments": {
                        "venue": "binance",
                        "symbol": "BTCUSDT",
                        "side": "BUY",
                        "notional_usd": float("nan"),
                        "quote": {"bid": 99995, "ask": 100005, "last": 100000},
                    },
                },
            }
        )
        self.assertIn("error", resp)
        self.assertEqual(resp["error"]["code"], -32602)

    def test_record_decision_handles_non_finite_notional_without_crash(self) -> None:
        audit = self.store.record_decision(
            actor="agent:test",
            venue="binance",
            symbol="BTCUSDT",
            side="BUY",
            reduce_only=False,
            notional_usd=float("nan"),
            action="REJECT",
            reason_code="INVALID_INPUT",
            latency_ms=float("inf"),
            decision_dict={"action": "REJECT"},
            now=self.now,
        )
        self.assertIsNotNone(audit["entry_hash"])
        self.assertTrue(self.store.verify_audit_chain()["ok"])
        recent = self.store.list_recent_decisions(limit=1)
        self.assertEqual(recent[0]["notional_usd"], 0.0)


if __name__ == "__main__":
    unittest.main()
