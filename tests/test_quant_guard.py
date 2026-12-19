"""Comprehensive hermetic unit test suite for QuantGuard."""

from __future__ import annotations

import io
import json
import sqlite3
import sys
import tempfile
import unittest
from email.message import Message
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from quant_guard.auth import ClientRecord, ClientRegistry, hash_token
from quant_guard.firewall.order_firewall import (
    AccountContext,
    MarketQuote,
    OrderFirewall,
    OrderIntent,
)
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.gateway.http_server import GatewayContext, create_handler_class
from quant_guard.mcp.server import MCP_PROTOCOL_VERSION, QuantGuardMCPServer
from quant_guard.policy import load_policy
from quant_guard.vendor_prism.security.api_scope_auditor import (
    _audit_binance_payload,
    _audit_bybit_payload,
    _audit_okx_payload,
)
from quant_guard.vendor_prism.security.totp_qr import compute_totp, generate_totp_secret


def _dispatch_handler(
    handler_cls: type,
    method: str,
    path: str,
    body: dict | bytes | str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Hermetic, socket-free dispatch against BaseHTTPRequestHandler."""
    handler = object.__new__(handler_cls)
    handler.path = path
    handler.command = method
    handler.request_version = "HTTP/1.1"
    handler.client_address = ("127.0.0.1", 0)
    handler.close_connection = True

    if body is None:
        raw_body = b""
    elif isinstance(body, bytes):
        raw_body = body
    elif isinstance(body, str):
        raw_body = body.encode("utf-8")
    else:
        raw_body = json.dumps(body).encode("utf-8")

    hdrs = Message()
    if body is not None:
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(raw_body))
    if headers:
        for k, v in headers.items():
            hdrs[k] = v
    handler.headers = hdrs
    handler.rfile = io.BytesIO(raw_body)
    handler.wfile = io.BytesIO()

    status_box = [0]
    resp_headers: dict[str, str] = {}

    def _send_response(code: int, message: str | None = None) -> None:
        status_box[0] = int(code)

    def _send_header(key: str, value: str) -> None:
        resp_headers[key.lower()] = value

    def _end_headers() -> None:
        return

    handler.send_response = _send_response
    handler.send_header = _send_header
    handler.end_headers = _end_headers

    if method == "GET":
        handler.do_GET()
    elif method == "POST":
        handler.do_POST()
    else:
        raise ValueError(f"Unsupported test method {method}")

    return status_box[0], resp_headers, handler.wfile.getvalue()


class QuantGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="qg_test_")
        self.tmp_dir = Path(self._tmp.name)
        self.policy = load_policy()
        self.store = ProposalStore(self.tmp_dir / "test.db", hmac_key="unit-test-hmac-secret")
        self.fw = OrderFirewall(self.policy, self.store)
        self.now = 1_760_000_000.0
        self.quote = MarketQuote(
            symbol="BTCUSDT",
            bid=99_995.0,
            ask=100_005.0,
            last=100_000.0,
            timestamp_sec=self.now - 0.5,
            funding_rate_8h=0.0001,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_valid_order_passes_all_8_locks(self) -> None:
        dec = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 650.0, leverage=2, margin_mode="isolated", stop_loss_price=96500.0, limit_price=100020.0),
            self.quote, now=self.now,
        )
        self.assertEqual(dec.action, "ALLOW")
        self.assertEqual(dec.reason_code, "ALL_LOCKS_PASSED")
        self.assertEqual(len(dec.locks), 8)
        self.assertTrue(self.store.verify_audit_chain()["ok"])

    def test_02_cross_margin_and_high_leverage_blocked(self) -> None:
        dec1 = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 650.0, leverage=2, margin_mode="cross", stop_loss_price=96500.0, limit_price=100020.0),
            self.quote, now=self.now,
        )
        self.assertEqual(dec1.action, "REJECT")
        self.assertEqual(dec1.reason_code, "CROSS_MARGIN_FORBIDDEN")

        dec2 = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 650.0, leverage=20, margin_mode="isolated", stop_loss_price=96500.0, limit_price=100020.0),
            self.quote, now=self.now,
        )
        self.assertEqual(dec2.action, "REJECT")
        self.assertEqual(dec2.reason_code, "LEVERAGE_CAP_EXCEEDED")

    def test_03_scope_notional_and_daily_loss_caps(self) -> None:
        d_sym = self.fw.evaluate(
            OrderIntent("binance", "SHIB999USDT", "BUY", "limit", 500.0, leverage=2, stop_loss_price=96000.0, limit_price=100000.0),
            self.quote, now=self.now,
        )
        self.assertEqual(d_sym.reason_code, "SYMBOL_NOT_WHITELISTED")

        d_notional = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 9500.0, leverage=2, stop_loss_price=96000.0, limit_price=100000.0),
            self.quote, now=self.now,
        )
        self.assertEqual(d_notional.reason_code, "MAX_NOTIONAL_EXCEEDED")

        d_loss = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=2, stop_loss_price=96000.0, limit_price=100000.0),
            self.quote, AccountContext(equity_usd=10000.0, daily_pnl_pct=-4.2), now=self.now,
        )
        self.assertEqual(d_loss.reason_code, "DAILY_LOSS_LIMIT_BREACHED")

    def test_04_quote_stale_spread_and_dirty_conflict(self) -> None:
        stale_q = MarketQuote("BTCUSDT", 99995.0, 100005.0, 100000.0, self.now - 25.0)
        d_stale = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=2, stop_loss_price=96500.0, limit_price=100000.0),
            stale_q, now=self.now,
        )
        self.assertEqual(d_stale.reason_code, "STALE_QUOTE")

        dirty_q = MarketQuote("BTCUSDT", 99995.0, 100005.0, 104500.0, self.now - 0.5)
        d_dirty = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=2, stop_loss_price=96500.0, limit_price=100000.0),
            dirty_q, now=self.now,
        )
        self.assertEqual(d_dirty.reason_code, "DIRTY_QUOTE_CONFLICT")

    def test_05_stop_loss_mandatory_and_liq_auto_stepdown(self) -> None:
        d_no_sl = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=2, stop_loss_price=None, limit_price=100000.0),
            self.quote, now=self.now,
        )
        self.assertEqual(d_no_sl.reason_code, "STOP_LOSS_REQUIRED")

        # 15.5% stop at 3x has liq/stop = 32.83 / 15.5 = 2.12x < 2.2x -> auto-steps down to 2x (3.19x)
        d_step = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 700.0, leverage=3, stop_loss_price=84500.0, limit_price=100000.0),
            self.quote, now=self.now,
        )
        self.assertEqual(d_step.action, "ALLOW")
        self.assertEqual(d_step.effective_leverage, 2)
        self.assertEqual(d_step.reason_code, "ALLOW_WITH_LEVERAGE_STEPDOWN")

    def test_06_funding_bleed_and_fat_finger_blocked(self) -> None:
        hot_q = MarketQuote("BTCUSDT", 99995.0, 100005.0, 100000.0, self.now - 0.5, funding_rate_8h=0.0025)
        d_fund = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=2, stop_loss_price=96500.0, limit_price=100000.0),
            hot_q, now=self.now,
        )
        self.assertEqual(d_fund.reason_code, "EXTREME_FUNDING_BLEED")

        d_fat = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=2, stop_loss_price=114000.0, limit_price=118000.0),
            self.quote, now=self.now,
        )
        self.assertEqual(d_fat.reason_code, "FAT_FINGER_PRICE_DEVIATION")

    def test_07_velocity_breaker_auto_engages_kill_switch_and_allows_escape_hatch(self) -> None:
        # P2 semantic change: per-actor burst quarantines only the runaway actor;
        # global KILL_SWITCH is reserved for global multi-actor storms.
        intent = OrderIntent("binance", "BTCUSDT", "BUY", "limit", 400.0, leverage=2, stop_loss_price=96500.0, limit_price=100010.0, actor="agent:claude")
        for i in range(6):
            d = self.fw.evaluate(intent, self.quote, now=self.now + i)
            self.assertEqual(d.action, "ALLOW")

        # 7th order in 60s trips per-actor velocity breaker and quarantines agent:claude
        d7 = self.fw.evaluate(intent, self.quote, now=self.now + 6)
        self.assertEqual(d7.action, "REJECT")
        self.assertEqual(d7.reason_code, "VELOCITY_BREAKER_TRIPPED")
        self.assertFalse(d7.kill_switch_triggered)
        self.assertFalse(self.store.get_kill_switch_state()["active"])
        self.assertTrue(self.store.get_actor_quarantine("agent:claude")["active"])

        # Subsequent open order from quarantined actor blocked at Lock 0
        d8 = self.fw.evaluate(intent, self.quote, now=self.now + 7)
        self.assertEqual(d8.reason_code, "ACTOR_QUARANTINED")

        # Protective reduceOnly exit ALWAYS passes even during quarantine + dirty quote
        dirty_q = MarketQuote("BTCUSDT", 99995.0, 100005.0, 112000.0, self.now - 99.0)
        d_exit = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "SELL", "market", 2000.0, reduce_only=True, actor="agent:claude"),
            dirty_q, now=self.now + 8,
        )
        self.assertEqual(d_exit.action, "ALLOW_REDUCE_ONLY_ESCAPE")
        self.assertEqual(d_exit.reason_code, "ESCAPE_HATCH_REDUCE_ONLY")

    def test_08_hitl_totp_approval_agent_denial_and_expiry(self) -> None:
        dec = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 2500.0, leverage=2, stop_loss_price=96500.0, limit_price=100010.0, actor="agent:claude"),
            self.quote, now=self.now,
        )
        self.assertEqual(dec.action, "HOLD_FOR_HUMAN_APPROVAL")
        self.assertIsNotNone(dec.proposal_id)

        secret = generate_totp_secret()
        code = compute_totp(secret, timestamp=self.now)

        # Agent cannot self-approve
        r_agent = self.store.decide_proposal(
            proposal_id=str(dec.proposal_id), approve=True, approver="agent:claude",
            totp_code=code, totp_secret=secret, require_totp=True, now=self.now,
        )
        self.assertFalse(r_agent["ok"])
        self.assertEqual(r_agent["error"], "AGENT_CANNOT_SELF_APPROVE")

        # Wrong TOTP rejected
        r_bad = self.store.decide_proposal(
            proposal_id=str(dec.proposal_id), approve=True, approver="human:ops",
            totp_code="000000", totp_secret=secret, require_totp=True, now=self.now,
        )
        self.assertFalse(r_bad["ok"])
        self.assertEqual(r_bad["error"], "INVALID_TOTP")

        # Valid human TOTP approves
        r_ok = self.store.decide_proposal(
            proposal_id=str(dec.proposal_id), approve=True, approver="human:ops",
            totp_code=code, totp_secret=secret, require_totp=True, now=self.now,
        )
        self.assertTrue(r_ok["ok"])
        self.assertEqual(r_ok["status"], "APPROVED")

        # Second proposal expires after TTL
        dec2 = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 2200.0, leverage=2, stop_loss_price=96500.0, limit_price=100010.0, actor="agent:claude"),
            self.quote, now=self.now + 1,
        )
        r_exp = self.store.decide_proposal(
            proposal_id=str(dec2.proposal_id), approve=True, approver="human:ops",
            totp_code=compute_totp(secret, timestamp=self.now + 600), totp_secret=secret, require_totp=True, now=self.now + 600,
        )
        self.assertFalse(r_exp["ok"])
        self.assertIn("EXPIRED", r_exp["error"])

    def test_09_hmac_audit_chain_detects_sqlite_tampering(self) -> None:
        intent = OrderIntent("binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=2, stop_loss_price=96500.0, limit_price=100010.0)
        self.fw.evaluate(intent, self.quote, now=self.now)
        self.fw.evaluate(intent, self.quote, now=self.now + 1)
        self.assertTrue(self.store.verify_audit_chain()["ok"])

        conn = sqlite3.connect(str(self.store.db_path))
        conn.execute("UPDATE audit_chain SET payload_json = '{\"hacked\":true}' WHERE seq = 1")
        conn.commit()
        conn.close()

        check = self.store.verify_audit_chain()
        self.assertFalse(check["ok"])
        self.assertEqual(check["broken_seq"], 1)
        self.assertEqual(check["reason"], "ENTRY_HASH_TAMPERED")

    def test_10_mcp_jsonrpc_protocol_and_tier_enforcement(self) -> None:
        mcp_ro = QuantGuardMCPServer(self.fw, allow_paper_write=False)
        init_resp = mcp_ro.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)

        list_resp = mcp_ro.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertIn("qg_simulate_order_intent", tool_names)
        self.assertIn("qg_emergency_kill", tool_names)

        # Tier-1 submit rejected when allow_paper_write=False
        call_denied = mcp_ro.handle_message({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "qg_submit_order_intent",
                "arguments": {
                    "venue": "binance", "symbol": "BTCUSDT", "side": "BUY", "notional_usd": 500,
                    "quote": {"bid": 99995, "ask": 100005, "last": 100000},
                },
            },
        })
        body_denied = json.loads(call_denied["result"]["content"][0]["text"])
        self.assertEqual(body_denied["error"], "TIER1_WRITE_DISABLED")

        # Tier-2 emergency kill works one-way
        call_kill = mcp_ro.handle_message({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "qg_emergency_kill", "arguments": {"confirm": "KILL", "reason": "ANOMALY"}},
        })
        body_kill = json.loads(call_kill["result"]["content"][0]["text"])
        self.assertTrue(body_kill["ok"])
        self.assertTrue(self.store.get_kill_switch_state()["active"])

        # Agent cannot clear kill switch
        clear_agent = self.store.clear_kill_switch(actor="agent:mcp", require_totp=False)
        self.assertFalse(clear_agent["ok"])
        self.assertEqual(clear_agent["error"], "AGENT_CANNOT_CLEAR_KILL_SWITCH")

    def test_11_gateway_http_endpoints_and_readonly_403(self) -> None:
        # Read-only public mode blocks POST with 403 and includes security headers
        ctx_ro = GatewayContext(firewall=self.fw, read_only=True)
        h_ro = create_handler_class(ctx_ro)
        code, hdrs, raw = _dispatch_handler(h_ro, "GET", "/api/status")
        self.assertEqual(code, 200)
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")
        self.assertTrue(json.loads(raw)["read_only"])

        code_post, _, raw_post = _dispatch_handler(h_ro, "POST", "/api/v1/kill", {"confirm": "KILL"})
        self.assertEqual(code_post, 403)
        self.assertEqual(json.loads(raw_post)["error"], "READ_ONLY_PUBLIC_MODE")

        # Local sidecar mode requires Bearer token auth for POST /api/v1/evaluate
        agent_tok = "qg_test_agent_token_11"
        reg = ClientRegistry([
            ClientRecord(
                client_id="test-agent",
                actor="agent:test",
                role="agent",
                scopes=frozenset({"evaluate", "submit", "propose", "kill", "read_status"}),
                token_sha256=hash_token(agent_tok),
            )
        ])
        ctx_rw = GatewayContext(firewall=self.fw, read_only=False, clients=reg)
        h_rw = create_handler_class(ctx_rw)
        code_eval, _, raw_eval = _dispatch_handler(
            h_rw, "POST", "/api/v1/evaluate",
            {
                "venue": "binance", "symbol": "BTCUSDT", "side": "BUY", "notional_usd": 650,
                "leverage": 2, "margin_mode": "isolated", "stop_loss_price": 96500, "limit_price": 100020,
                "quote": {"bid": 99995, "ask": 100005, "last": 100000},
            },
            headers={"Authorization": f"Bearer {agent_tok}"},
        )
        self.assertEqual(code_eval, 200)
        self.assertEqual(json.loads(raw_eval)["decision"]["action"], "ALLOW")

    def test_12_api_withdrawal_scope_auditor_and_zero_bloat(self) -> None:
        self.assertFalse(_audit_binance_payload({"enableWithdrawals": True, "enableFutures": True})["safe_for_live"])
        self.assertTrue(_audit_binance_payload({"enableWithdrawals": False, "enableInternalTransfer": False, "enableFutures": True})["safe_for_live"])
        self.assertFalse(_audit_bybit_payload({"permissions": {"Wallet": ["AccountTransfer"]}})["safe_for_live"])
        self.assertFalse(_audit_okx_payload({"perm": "read_only,trade,withdraw"})["safe_for_live"])
        self.assertTrue(_audit_okx_payload({"perm": "read_only,trade"})["safe_for_live"])

        forbidden = [m for m in sys.modules if m.startswith(("quant_system", "sklearn", "numpy", "pandas"))]
        self.assertEqual(forbidden, [])


if __name__ == "__main__":
    unittest.main()
