"""P6 tests: REST /api/v1/orders and /api/v1/positions via socket-free _dispatch_handler."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from quant_guard.auth import ClientRecord, ClientRegistry, hash_token
from quant_guard.execution.router import ExecutionRouter, PaperExecutor, PaperLedger
from quant_guard.firewall.order_firewall import MarketQuote, OrderFirewall
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.gateway.http_server import GatewayContext, create_handler_class
from quant_guard.market.provider import StaticMarketData
from quant_guard.policy import load_policy
from test_quant_guard import _dispatch_handler


class GatewayOrdersTests(unittest.TestCase):
    def setUp(self) -> None:
        import time

        self._tmp = tempfile.TemporaryDirectory(prefix="qg_gw_ord_")
        self.tmp_dir = Path(self._tmp.name)
        self.store = ProposalStore(self.tmp_dir / "ord.db", hmac_key="test-gw-ord-key")
        self.fw = OrderFirewall(load_policy(), self.store)
        now = time.time()
        self.md = StaticMarketData(
            {"BTCUSDT": MarketQuote("BTCUSDT", 99_995.0, 100_005.0, 100_000.0, now - 0.5, 0.0001)}
        )
        self.ledger = PaperLedger(self.store, initial_equity_usd=10_000.0, market_data=self.md)
        self.router = ExecutionRouter(
            firewall=self.fw,
            market_data=self.md,
            account_provider=self.ledger,
            executor=PaperExecutor(self.ledger),
        )
        self.submit_tok = "qg_submit_tok_p6"
        self.ro_tok = "qg_ro_tok_p6"
        self.registry = ClientRegistry(
            [
                ClientRecord(
                    client_id="bot",
                    actor="agent:bot",
                    role="agent",
                    scopes=frozenset({"submit", "read_status"}),
                    token_sha256=hash_token(self.submit_tok),
                ),
                ClientRecord(
                    client_id="viewer",
                    actor="agent:viewer",
                    role="agent",
                    scopes=frozenset({"read_status"}),
                    token_sha256=hash_token(self.ro_tok),
                ),
            ]
        )
        self.ctx = GatewayContext(
            firewall=self.fw,
            read_only=False,
            clients=self.registry,
            router=self.router,
            ledger=self.ledger,
            executor_mode="PAPER",
            market_data_mode="STATIC",
        )
        self.h = create_handler_class(self.ctx)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_orders_endpoint_401_403_200_and_positions(self) -> None:
        order_body = {
            "venue": "binance",
            "symbol": "BTCUSDT",
            "side": "BUY",
            "order_type": "limit",
            "notional_usd": 600.0,
            "leverage": 2,
            "margin_mode": "isolated",
            "stop_loss_price": 96_000.0,
            "limit_price": 100_020.0,
            "client_order_id": "gw_cid_1",
            "quote": {"bid": 1.0, "ask": 1.0, "last": 1.0},  # forged quote MUST be ignored
        }

        # 401 without token
        c401, _, _ = _dispatch_handler(self.h, "POST", "/api/v1/orders", order_body)
        self.assertEqual(c401, 401)

        # 403 without submit scope
        c403, _, _ = _dispatch_handler(
            self.h, "POST", "/api/v1/orders", order_body, headers={"Authorization": f"Bearer {self.ro_tok}"}
        )
        self.assertEqual(c403, 403)

        # 200 with submit token -> uses server quote, fills order
        c200, _, raw = _dispatch_handler(
            self.h, "POST", "/api/v1/orders", order_body, headers={"Authorization": f"Bearer {self.submit_tok}"}
        )
        self.assertEqual(c200, 200)
        parsed = json.loads(raw)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["actor"], "agent:bot")
        self.assertEqual(parsed["execution"]["status"], "FILLED")
        self.assertGreater(parsed["execution"]["fill_price"], 99_000.0)

        # GET /api/v1/positions shows open position & stop
        cp, _, raw_p = _dispatch_handler(
            self.h, "GET", "/api/v1/positions", headers={"Authorization": f"Bearer {self.ro_tok}"}
        )
        self.assertEqual(cp, 200)
        pos_doc = json.loads(raw_p)
        self.assertEqual(len(pos_doc["positions"]), 1)
        self.assertEqual(len(pos_doc["open_stops"]), 1)

    def test_proposals_endpoint_auth_lookup_and_filtering(self) -> None:
        # Submit an order above the $1,500 HITL threshold to create a PENDING proposal
        hold_body = {
            "venue": "binance",
            "symbol": "BTCUSDT",
            "side": "BUY",
            "order_type": "limit",
            "notional_usd": 2500.0,
            "leverage": 2,
            "margin_mode": "isolated",
            "stop_loss_price": 96_000.0,
            "limit_price": 100_020.0,
            "client_order_id": "gw_cid_hold_1",
        }
        c_hold, _, raw_hold = _dispatch_handler(
            self.h, "POST", "/api/v1/orders", hold_body, headers={"Authorization": f"Bearer {self.submit_tok}"}
        )
        self.assertEqual(c_hold, 200)
        hold_doc = json.loads(raw_hold)
        self.assertEqual(hold_doc["decision"]["action"], "HOLD_FOR_HUMAN_APPROVAL")
        pid = hold_doc["decision"]["proposal_id"]
        self.assertTrue(pid)

        # 401 without token
        c401, _, _ = _dispatch_handler(self.h, "GET", "/api/v1/proposals")
        self.assertEqual(c401, 401)

        # 200 list with status filter using read_status token
        c_list, _, raw_list = _dispatch_handler(
            self.h,
            "GET",
            "/api/v1/proposals?status=PENDING&limit=10",
            headers={"Authorization": f"Bearer {self.ro_tok}"},
        )
        self.assertEqual(c_list, 200)
        list_doc = json.loads(raw_list)
        self.assertTrue(list_doc["ok"])
        self.assertTrue(any(p["proposal_id"] == pid for p in list_doc["proposals"]))

        # 200 single lookup by proposal_id
        c_one, _, raw_one = _dispatch_handler(
            self.h,
            "GET",
            f"/api/v1/proposals?proposal_id={pid}",
            headers={"Authorization": f"Bearer {self.ro_tok}"},
        )
        self.assertEqual(c_one, 200)
        one_doc = json.loads(raw_one)
        self.assertTrue(one_doc["ok"])
        self.assertEqual(one_doc["proposal"]["proposal_id"], pid)
        self.assertEqual(one_doc["proposal"]["status"], "PENDING")

        # 404 for unknown proposal_id
        c_404, _, raw_404 = _dispatch_handler(
            self.h,
            "GET",
            "/api/v1/proposals?proposal_id=prop_does_not_exist",
            headers={"Authorization": f"Bearer {self.ro_tok}"},
        )
        self.assertEqual(c_404, 404)
        self.assertEqual(json.loads(raw_404)["error"], "PROPOSAL_NOT_FOUND")

    def test_hold_proposal_idempotency_prevents_duplicate_on_retry_and_upgrades_on_approve(self) -> None:
        hold_body = {
            "venue": "binance",
            "symbol": "BTCUSDT",
            "side": "BUY",
            "order_type": "limit",
            "notional_usd": 2500.0,
            "leverage": 2,
            "margin_mode": "isolated",
            "stop_loss_price": 96_000.0,
            "limit_price": 100_020.0,
            "client_order_id": "gw_cid_hold_idem_1",
        }
        headers = {"Authorization": f"Bearer {self.submit_tok}"}

        # 1. First submit creates a single PENDING proposal
        c1, _, r1 = _dispatch_handler(self.h, "POST", "/api/v1/orders", hold_body, headers=headers)
        self.assertEqual(c1, 200)
        d1 = json.loads(r1)
        self.assertFalse(d1["idempotent_replay"])
        self.assertEqual(d1["decision"]["action"], "HOLD_FOR_HUMAN_APPROVAL")
        pid1 = d1["decision"]["proposal_id"]

        # 2. Client timeout retry with identical cid + intent replays the SAME proposal_id (no duplicate!)
        c2, _, r2 = _dispatch_handler(self.h, "POST", "/api/v1/orders", hold_body, headers=headers)
        self.assertEqual(c2, 200)
        d2 = json.loads(r2)
        self.assertTrue(d2["idempotent_replay"])
        self.assertEqual(d2["decision"]["action"], "HOLD_FOR_HUMAN_APPROVAL")
        self.assertEqual(d2["decision"]["proposal_id"], pid1)
        self.assertIsNone(d2["execution"])

        # Only 1 PENDING proposal exists in store
        pending = self.store.list_proposals(status="PENDING")
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["proposal_id"], pid1)

        # 3. Same cid with different intent -> 409 IDEMPOTENCY_CONFLICT
        mutated = {**hold_body, "notional_usd": 2600.0}
        c_conf, _, r_conf = _dispatch_handler(self.h, "POST", "/api/v1/orders", mutated, headers=headers)
        self.assertEqual(c_conf, 409)
        self.assertEqual(json.loads(r_conf)["error"], "IDEMPOTENCY_CONFLICT")

        # 4. Operator approves proposal -> executes & upgrades executions row to FILLED
        app_res = self.router.decide_and_execute_proposal(
            proposal_id=pid1,
            approve=True,
            approver="human:operator",
            require_totp=False,
            note="approve hold idem test",
        )
        self.assertTrue(app_res["ok"])
        self.assertEqual(app_res["execution"]["status"], "FILLED")

        # 5. Late retry after approval/fill replays FILLED execution without double-filling
        c3, _, r3 = _dispatch_handler(self.h, "POST", "/api/v1/orders", hold_body, headers=headers)
        self.assertEqual(c3, 200)
        d3 = json.loads(r3)
        self.assertTrue(d3["idempotent_replay"])
        self.assertEqual(d3["execution"]["status"], "FILLED")
        self.assertEqual(len(self.ledger.list_positions()), 1)


if __name__ == "__main__":
    unittest.main()
