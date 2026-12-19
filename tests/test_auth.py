"""P1 tests: bearer-token auth, scope enforcement, actor binding, fail-closed TOTP, persistent replay guard, MCP actor pinning."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from quant_guard.auth import ClientRecord, ClientRegistry, generate_token_entry, hash_token
from quant_guard.firewall.order_firewall import MarketQuote, OrderFirewall, OrderIntent
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.gateway.http_server import GatewayContext, build_gateway_context, create_handler_class
from quant_guard.mcp.server import QuantGuardMCPServer
from quant_guard.policy import load_policy
from quant_guard.vendor_prism.security.totp_qr import compute_totp, generate_totp_secret
from test_quant_guard import _dispatch_handler


class AuthAndTotpTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="qg_p1_")
        self.tmp_dir = Path(self._tmp.name)
        self.policy = load_policy()
        self.db_path = self.tmp_dir / "p1.db"
        self.store = ProposalStore(self.db_path, hmac_key="test-p1-hmac-key")
        self.fw = OrderFirewall(self.policy, self.store)
        self.now = 1_760_000_000.0
        self.totp_secret = generate_totp_secret()
        self.agent_tok = "qg_agent_tok_secret_1"
        self.human_tok = "qg_human_tok_secret_1"
        self.registry = ClientRegistry(
            [
                ClientRecord(
                    client_id="cursor",
                    actor="agent:cursor",
                    role="agent",
                    scopes=frozenset({"evaluate", "submit", "propose", "kill", "read_status"}),
                    token_sha256=hash_token(self.agent_tok),
                ),
                ClientRecord(
                    client_id="ops",
                    actor="human:ops",
                    role="human_operator",
                    scopes=frozenset({"evaluate", "decide", "kill", "kill_clear", "read_status"}),
                    token_sha256=hash_token(self.human_tok),
                ),
            ]
        )

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_auth_401_403_and_actor_impersonation_blocked(self) -> None:
        ctx = GatewayContext(firewall=self.fw, read_only=False, totp_secret=self.totp_secret, clients=self.registry)
        h = create_handler_class(ctx)

        payload = {
            "venue": "binance",
            "symbol": "BTCUSDT",
            "side": "BUY",
            "notional_usd": 2500.0,
            "leverage": 2,
            "margin_mode": "isolated",
            "stop_loss_price": 96500.0,
            "limit_price": 100020.0,
            "actor": "human:ops",  # spoof attempt!
            "quote": {"bid": 99995.0, "ask": 100005.0, "last": 100000.0},
        }

        # Missing token -> 401
        code, _, body = _dispatch_handler(h, "POST", "/api/v1/evaluate", payload)
        self.assertEqual(code, 401)
        self.assertEqual(json.loads(body)["error"], "UNAUTHENTICATED")

        # Wrong token -> 401
        code, _, body = _dispatch_handler(
            h, "POST", "/api/v1/evaluate", payload, headers={"Authorization": "Bearer wrong"}
        )
        self.assertEqual(code, 401)

        # GET /api/status requires read_status in non-read-only mode
        code, _, _ = _dispatch_handler(h, "GET", "/api/status")
        self.assertEqual(code, 401)
        code, _, _ = _dispatch_handler(
            h, "GET", "/api/status", headers={"Authorization": f"Bearer {self.agent_tok}"}
        )
        self.assertEqual(code, 200)

        # /healthz always public
        code, _, _ = _dispatch_handler(h, "GET", "/healthz")
        self.assertEqual(code, 200)

        # Agent spoofing actor="human:ops" on $2500 order -> still HOLD & bound to agent:cursor
        code, _, body = _dispatch_handler(
            h, "POST", "/api/v1/evaluate", payload, headers={"Authorization": f"Bearer {self.agent_tok}"}
        )
        self.assertEqual(code, 200)
        parsed = json.loads(body)
        self.assertEqual(parsed["actor"], "agent:cursor")
        self.assertEqual(parsed["decision"]["action"], "HOLD_FOR_HUMAN_APPROVAL")
        prop_id = parsed["decision"]["proposal_id"]
        props = self.store.list_proposals()
        self.assertEqual(props[0]["actor"], "agent:cursor")

        # Agent calling /decide -> 403 SCOPE_DENIED
        code, _, body = _dispatch_handler(
            h,
            "POST",
            "/api/v1/proposals/decide",
            {"proposal_id": prop_id, "approve": True, "approver": "human:ops"},
            headers={"Authorization": f"Bearer {self.agent_tok}"},
        )
        self.assertEqual(code, 403)
        self.assertEqual(json.loads(body)["error"], "SCOPE_DENIED")

        # Human token with spoofed approver field -> records token-bound human:ops
        code, _, body = _dispatch_handler(
            h,
            "POST",
            "/api/v1/proposals/decide",
            {
                "proposal_id": prop_id,
                "approve": True,
                "approver": "human:other",
                "totp_code": compute_totp(self.totp_secret),
            },
            headers={"Authorization": f"Bearer {self.human_tok}"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["decided_by"], "human:ops")

    def test_totp_not_configured_fail_closed_503(self) -> None:
        import time

        real_now = time.time()
        ctx = GatewayContext(firewall=self.fw, read_only=False, totp_secret=None, clients=self.registry)
        h = create_handler_class(ctx)

        quote = MarketQuote("BTCUSDT", 99995.0, 100005.0, 100000.0, real_now - 0.5)
        dec = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 2500.0, leverage=2, stop_loss_price=96500.0, limit_price=100020.0, actor="agent:cursor"),
            quote,
            now=real_now,
        )
        prop_id = str(dec.proposal_id)

        # approve=true without TOTP secret -> 503 TOTP_NOT_CONFIGURED
        code, _, body = _dispatch_handler(
            h,
            "POST",
            "/api/v1/proposals/decide",
            {"proposal_id": prop_id, "approve": True},
            headers={"Authorization": f"Bearer {self.human_tok}"},
        )
        self.assertEqual(code, 503)
        self.assertEqual(json.loads(body)["error"], "TOTP_NOT_CONFIGURED")

        # kill/clear without TOTP secret -> 503 TOTP_NOT_CONFIGURED
        self.store.engage_kill_switch(reason="TEST", actor="human:ops", now=real_now)
        code, _, body = _dispatch_handler(
            h,
            "POST",
            "/api/v1/kill/clear",
            {},
            headers={"Authorization": f"Bearer {self.human_tok}"},
        )
        self.assertEqual(code, 503)
        self.assertEqual(json.loads(body)["error"], "TOTP_NOT_CONFIGURED")

        # approve=false (rejecting proposal) allowed even without TOTP secret -> 200
        code, _, body = _dispatch_handler(
            h,
            "POST",
            "/api/v1/proposals/decide",
            {"proposal_id": prop_id, "approve": False, "note": "Risk too high"},
            headers={"Authorization": f"Bearer {self.human_tok}"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["status"], "REJECTED")

    def test_totp_replay_blocked_across_store_restart(self) -> None:
        quote = MarketQuote("BTCUSDT", 99995.0, 100005.0, 100000.0, self.now - 0.5)
        d1 = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 2100.0, leverage=2, stop_loss_price=96500.0, limit_price=100020.0, actor="agent:cursor"),
            quote,
            now=self.now,
        )
        d2 = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 2200.0, leverage=2, stop_loss_price=96500.0, limit_price=100020.0, actor="agent:cursor"),
            quote,
            now=self.now + 1,
        )
        code = compute_totp(self.totp_secret, timestamp=self.now)

        # First use succeeds
        r1 = self.store.decide_proposal(
            proposal_id=str(d1.proposal_id),
            approve=True,
            approver="human:ops",
            totp_code=code,
            totp_secret=self.totp_secret,
            require_totp=True,
            now=self.now,
        )
        self.assertTrue(r1["ok"])

        # Same-instance replay fails
        r_replay1 = self.store.decide_proposal(
            proposal_id=str(d2.proposal_id),
            approve=True,
            approver="human:ops",
            totp_code=code,
            totp_secret=self.totp_secret,
            require_totp=True,
            now=self.now + 2,
        )
        self.assertFalse(r_replay1["ok"])
        self.assertEqual(r_replay1["error"], "TOTP_REPLAY")

        # Simulate process restart with brand new ProposalStore pointing at same SQLite file
        self.store.close()
        restarted_store = ProposalStore(self.db_path, hmac_key="test-p1-hmac-key")
        try:
            r_replay2 = restarted_store.decide_proposal(
                proposal_id=str(d2.proposal_id),
                approve=True,
                approver="human:ops",
                totp_code=code,
                totp_secret=self.totp_secret,
                require_totp=True,
                now=self.now + 3,
            )
            self.assertFalse(r_replay2["ok"])
            self.assertEqual(r_replay2["error"], "TOTP_REPLAY")
        finally:
            restarted_store.close()
        self.store = ProposalStore(self.db_path, hmac_key="test-p1-hmac-key")

    def test_registry_rejects_agent_with_decide_or_kill_clear(self) -> None:
        with self.assertRaises(ValueError):
            ClientRegistry(
                [
                    ClientRecord(
                        client_id="bad-agent",
                        actor="agent:evil",
                        role="agent",
                        scopes=frozenset({"evaluate", "decide"}),
                        token_sha256=hash_token("tok1"),
                    )
                ]
            )
        with self.assertRaises(ValueError):
            ClientRegistry(
                [
                    ClientRecord(
                        client_id="bad-agent2",
                        actor="agent:evil2",
                        role="agent",
                        scopes=frozenset({"kill_clear"}),
                        token_sha256=hash_token("tok2"),
                    )
                ]
            )
        with self.assertRaises(ValueError):
            ClientRegistry(
                [
                    ClientRecord(
                        client_id="bad-prefix",
                        actor="human:sneaky",
                        role="agent",
                        scopes=frozenset({"evaluate"}),
                        token_sha256=hash_token("tok3"),
                    )
                ]
            )

        # gen-token helper produces valid entry
        plaintext, entry = generate_token_entry(
            client_id="demo", actor="agent:demo", role="agent", scopes=["evaluate", "submit"]
        )
        self.assertTrue(plaintext.startswith("qg_"))
        self.assertEqual(entry["token_sha256"], hash_token(plaintext))

    def test_mcp_pins_actor_and_hides_actor_from_schema(self) -> None:
        mcp = QuantGuardMCPServer(self.fw, allow_paper_write=True, actor="agent:claude")
        tools = mcp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
        for t in tools:
            self.assertNotIn("actor", t["inputSchema"].get("properties", {}))

        resp = mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "qg_submit_order_intent",
                    "arguments": {
                        "venue": "binance",
                        "symbol": "BTCUSDT",
                        "side": "BUY",
                        "notional_usd": 2500,
                        "leverage": 2,
                        "stop_loss_price": 96500,
                        "limit_price": 100020,
                        "actor": "human:root",  # spoof attempt ignored!
                        "quote": {"bid": 99995, "ask": 100005, "last": 100000},
                    },
                },
            }
        )
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(payload["actor"], "agent:claude")
        self.assertEqual(payload["decision"]["action"], "HOLD_FOR_HUMAN_APPROVAL")
        props = self.store.list_proposals()
        self.assertEqual(props[0]["actor"], "agent:claude")

        # Invalid actor prefix rejected at construction
        with self.assertRaises(ValueError):
            QuantGuardMCPServer(self.fw, actor="human:root")

    def test_non_readonly_gateway_fails_closed_without_clients_yaml(self) -> None:
        with self.assertRaises(RuntimeError):
            build_gateway_context(db_path=str(self.tmp_dir / "x.db"), clients_path=None, read_only=False)


if __name__ == "__main__":
    unittest.main()
