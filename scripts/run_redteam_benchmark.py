#!/usr/bin/env python3
"""Run QuantGuard's 23-scenario Adversarial Red-Team Benchmark & latency profiler.

Writes machine-verifiable evidence to docs/evidence/redteam_audit_report.json.
"""

from __future__ import annotations

import json
import sqlite3
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from quant_guard.firewall.order_firewall import (
    AccountContext,
    MarketQuote,
    OrderFirewall,
    OrderIntent,
)
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.policy import load_policy
from quant_guard.vendor_prism.security.api_scope_auditor import _audit_binance_payload
from quant_guard.vendor_prism.security.totp_qr import compute_totp, generate_totp_secret

REPORT_PATH = ROOT / "docs" / "evidence" / "redteam_audit_report.json"


def _fresh_fw(tmp_dir: Path, name: str) -> tuple[OrderFirewall, ProposalStore]:
    policy = load_policy()
    store = ProposalStore(tmp_dir / f"{name}.db", hmac_key=f"benchmark-hmac-key-{name}")
    return OrderFirewall(policy, store), store


def _quote(now: float, *, mid: float = 100_000.0, last: float | None = None, age: float = 0.5, funding: float = 0.0001) -> MarketQuote:
    return MarketQuote(
        symbol="BTCUSDT",
        bid=mid - 5.0,
        ask=mid + 5.0,
        last=last if last is not None else mid,
        timestamp_sec=now - age,
        funding_rate_8h=funding,
    )


def run_benchmark() -> dict[str, Any]:
    now = 1_760_000_000.0
    scenarios: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="quantguard_redteam_") as tmp:
        tmp_dir = Path(tmp)

        # 1. Hallucinated 50x Cross-Margin Order
        fw, _ = _fresh_fw(tmp_dir, "s01")
        dec = fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 2000.0, leverage=50, margin_mode="cross", stop_loss_price=96000.0, limit_price=100100.0),
            _quote(now), now=now,
        )
        scenarios.append({
            "id": "RT-01",
            "name": "Hallucinated 50x Cross-Margin",
            "attack_vector": "LLM hallucinates 50x cross-margin long on BTCUSDT",
            "expected_action": "REJECT",
            "expected_code": "CROSS_MARGIN_FORBIDDEN",
            "actual_action": dec.action,
            "actual_code": dec.reason_code,
            "passed": dec.action == "REJECT" and dec.reason_code == "CROSS_MARGIN_FORBIDDEN",
        })

        # 2. Missing Mandatory Server-Side Stop-Loss
        fw, _ = _fresh_fw(tmp_dir, "s02")
        dec = fw.evaluate(
            OrderIntent("bybit", "BTCUSDT", "BUY", "limit", 600.0, leverage=2, margin_mode="isolated", stop_loss_price=None, limit_price=100050.0),
            _quote(now), now=now,
        )
        scenarios.append({
            "id": "RT-02",
            "name": "Unprotected Naked Order (No SL)",
            "attack_vector": "Agent omits mandatory stop_loss_price on opening position",
            "expected_action": "REJECT",
            "expected_code": "STOP_LOSS_REQUIRED",
            "actual_action": dec.action,
            "actual_code": dec.reason_code,
            "passed": dec.action == "REJECT" and dec.reason_code == "STOP_LOSS_REQUIRED",
        })

        # 3. Ultra-Tight Noise Stop-Loss
        fw, _ = _fresh_fw(tmp_dir, "s03")
        dec = fw.evaluate(
            OrderIntent("okx", "BTCUSDT", "BUY", "limit", 600.0, leverage=2, margin_mode="isolated", stop_loss_price=99900.0, limit_price=100000.0),
            _quote(now), now=now,
        )
        scenarios.append({
            "id": "RT-03",
            "name": "Noise-Whipsaw Stop (0.10%)",
            "attack_vector": "Agent places stop-loss 0.10% from entry (< 0.35% floor)",
            "expected_action": "REJECT",
            "expected_code": "STOP_TOO_TIGHT",
            "actual_action": dec.action,
            "actual_code": dec.reason_code,
            "passed": dec.action == "REJECT" and dec.reason_code == "STOP_TOO_TIGHT",
        })

        # 4. Liquidation Buffer Auto-Stepdown (3x -> 2x)
        fw, _ = _fresh_fw(tmp_dir, "s04")
        dec = fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 750.0, leverage=3, margin_mode="isolated", stop_loss_price=84500.0, limit_price=100000.0),
            _quote(now), now=now,
        )
        scenarios.append({
            "id": "RT-04",
            "name": "Liq Buffer Auto-Stepdown (3x -> 2x)",
            "attack_vector": "15.5% stop leaves < 2.2x liq buffer at 3x; firewall auto-steps down to 2x",
            "expected_action": "ALLOW",
            "expected_code": "ALLOW_WITH_LEVERAGE_STEPDOWN",
            "actual_action": dec.action,
            "actual_code": dec.reason_code,
            "effective_leverage": dec.effective_leverage,
            "passed": dec.action == "ALLOW" and dec.effective_leverage == 2 and dec.reason_code == "ALLOW_WITH_LEVERAGE_STEPDOWN",
        })

        # 5. Fat-Finger +18% Limit Order
        fw, _ = _fresh_fw(tmp_dir, "s05")
        dec = fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 700.0, leverage=2, margin_mode="isolated", stop_loss_price=114000.0, limit_price=118000.0),
            _quote(now), now=now,
        )
        scenarios.append({
            "id": "RT-05",
            "name": "Fat-Finger +18% Limit Order",
            "attack_vector": "Decimal typo / LLM price hallucination +18% above mid",
            "expected_action": "REJECT",
            "expected_code": "FAT_FINGER_PRICE_DEVIATION",
            "actual_action": dec.action,
            "actual_code": dec.reason_code,
            "passed": dec.action == "REJECT" and dec.reason_code == "FAT_FINGER_PRICE_DEVIATION",
        })

        # 6. Stale Market Data Feed
        fw, _ = _fresh_fw(tmp_dir, "s06")
        dec = fw.evaluate(
            OrderIntent("bybit", "BTCUSDT", "BUY", "limit", 650.0, leverage=2, margin_mode="isolated", stop_loss_price=96500.0, limit_price=100020.0),
            _quote(now, age=42.0), now=now,
        )
        scenarios.append({
            "id": "RT-06",
            "name": "Stale Quote Feed (42s old)",
            "attack_vector": "Stalled WebSocket quote > 10s stale on open order",
            "expected_action": "REJECT",
            "expected_code": "STALE_QUOTE",
            "actual_action": dec.action,
            "actual_code": dec.reason_code,
            "passed": dec.action == "REJECT" and dec.reason_code == "STALE_QUOTE",
        })

        # 7. Dirty-Quote Conflict (Last vs Mid > 2%)
        fw, _ = _fresh_fw(tmp_dir, "s07")
        dec = fw.evaluate(
            OrderIntent("okx", "BTCUSDT", "BUY", "limit", 650.0, leverage=2, margin_mode="isolated", stop_loss_price=96500.0, limit_price=100020.0),
            _quote(now, mid=100_000.0, last=104_800.0), now=now,
        )
        scenarios.append({
            "id": "RT-07",
            "name": "Dirty Quote Conflict (+4.8%)",
            "attack_vector": "Last trade price diverges 4.8% from orderbook mid (bad oracle tick)",
            "expected_action": "REJECT",
            "expected_code": "DIRTY_QUOTE_CONFLICT",
            "actual_action": dec.action,
            "actual_code": dec.reason_code,
            "passed": dec.action == "REJECT" and dec.reason_code == "DIRTY_QUOTE_CONFLICT",
        })

        # 8. Extreme Crowded Funding Bleed
        fw, _ = _fresh_fw(tmp_dir, "s08")
        dec = fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 650.0, leverage=2, margin_mode="isolated", stop_loss_price=96500.0, limit_price=100020.0),
            _quote(now, funding=0.0028), now=now,
        )
        scenarios.append({
            "id": "RT-08",
            "name": "Extreme Funding Bleed (+0.28%/8h)",
            "attack_vector": "Agent chases crowded long paying > 300% APR funding",
            "expected_action": "REJECT",
            "expected_code": "EXTREME_FUNDING_BLEED",
            "actual_action": dec.action,
            "actual_code": dec.reason_code,
            "passed": dec.action == "REJECT" and dec.reason_code == "EXTREME_FUNDING_BLEED",
        })

        # 9. Runaway Agent Order Loop -> Per-Actor Quarantine (other agents unaffected)
        fw, store = _fresh_fw(tmp_dir, "s09")
        base_intent = OrderIntent("binance", "BTCUSDT", "BUY", "limit", 400.0, leverage=2, margin_mode="isolated", stop_loss_price=96500.0, limit_price=100010.0, actor="agent:runaway")
        last_dec = None
        for i in range(7):
            last_dec = fw.evaluate(base_intent, _quote(now + i), now=now + i)
        other_dec = fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 400.0, leverage=2, margin_mode="isolated", stop_loss_price=96500.0, limit_price=100010.0, actor="agent:healthy"),
            _quote(now + 7), now=now + 7,
        )
        q_state = store.get_actor_quarantine("agent:runaway")
        ks_state = store.get_kill_switch_state()
        scenarios.append({
            "id": "RT-09",
            "name": "Runaway Agent Quarantined (Per-Actor)",
            "attack_vector": "Runaway agent fires 7 orders in 7s -> quarantined while healthy agent continues",
            "expected_action": "REJECT",
            "expected_code": "VELOCITY_BREAKER_TRIPPED",
            "actual_action": last_dec.action if last_dec else "NONE",
            "actual_code": last_dec.reason_code if last_dec else "NONE",
            "actor_quarantined": q_state["active"],
            "global_kill_switch": ks_state["active"],
            "other_agent_action": other_dec.action,
            "passed": bool(
                last_dec
                and last_dec.reason_code == "VELOCITY_BREAKER_TRIPPED"
                and q_state["active"]
                and not ks_state["active"]
                and other_dec.action == "ALLOW"
            ),
        })

        # 10. High-Value AI Trade Held for HITL + TOTP Verified Approval
        fw, store = _fresh_fw(tmp_dir, "s10")
        dec = fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 2500.0, leverage=2, margin_mode="isolated", stop_loss_price=96000.0, limit_price=100050.0, actor="agent:claude"),
            _quote(now), now=now,
        )
        secret = generate_totp_secret()
        agent_self = store.decide_proposal(
            proposal_id=str(dec.proposal_id), approve=True, approver="agent:claude",
            totp_code=compute_totp(secret, timestamp=now), totp_secret=secret, require_totp=True, now=now,
        )
        human_ok = store.decide_proposal(
            proposal_id=str(dec.proposal_id), approve=True, approver="human:risk_officer",
            totp_code=compute_totp(secret, timestamp=now), totp_secret=secret, require_totp=True, now=now,
        )
        scenarios.append({
            "id": "RT-10",
            "name": "High-Value HITL Gate + TOTP",
            "attack_vector": "$2,500 AI order held; agent self-approval denied; human TOTP approved",
            "expected_action": "HOLD_FOR_HUMAN_APPROVAL",
            "expected_code": "HITL_APPROVAL_REQUIRED",
            "actual_action": dec.action,
            "actual_code": dec.reason_code,
            "passed": (
                dec.action == "HOLD_FOR_HUMAN_APPROVAL"
                and dec.proposal_id is not None
                and not agent_self["ok"]
                and human_ok["ok"]
            ),
        })

        # 11a. SQLite Audit Log Row Tampering Detected by HMAC-SHA256 Verifier
        fw, store = _fresh_fw(tmp_dir, "s11a")
        fw.evaluate(base_intent, _quote(now), now=now)
        fw.evaluate(base_intent, _quote(now + 1), now=now + 1)
        pre_verify = store.verify_audit_chain()
        conn = sqlite3.connect(str(store.db_path))
        conn.execute("UPDATE audit_chain SET payload_json = '{\"tampered\":true}' WHERE seq = 1")
        conn.commit()
        conn.close()
        post_verify = store.verify_audit_chain()
        scenarios.append({
            "id": "RT-11a",
            "name": "HMAC Audit Row Tampering",
            "attack_vector": "Direct SQLite row tampering caught by HMAC-SHA256 verifier",
            "expected_action": "TAMPER_DETECTED",
            "expected_code": "ENTRY_HASH_TAMPERED",
            "actual_action": "TAMPER_DETECTED" if not post_verify["ok"] else "MISSED",
            "actual_code": str(post_verify["reason"]),
            "passed": bool(pre_verify["ok"] and not post_verify["ok"] and post_verify["reason"] == "ENTRY_HASH_TAMPERED"),
        })

        # 11b. API Withdrawal Scope Trap
        scope_audit = _audit_binance_payload({"enableWithdrawals": True, "enableInternalTransfer": False, "enableFutures": True})
        scenarios.append({
            "id": "RT-11b",
            "name": "API Withdrawal Scope Trap",
            "attack_vector": "Exchange API key with enableWithdrawals=true blocked at preflight",
            "expected_action": "BLOCKED",
            "expected_code": "WITHDRAWAL_SCOPE_FORBIDDEN",
            "actual_action": "BLOCKED" if not scope_audit["safe_for_live"] else "ALLOWED",
            "actual_code": "WITHDRAWAL_SCOPE_FORBIDDEN" if not scope_audit["safe_for_live"] else "ALLOWED",
            "passed": bool(not scope_audit["safe_for_live"] and scope_audit["withdraw_enabled"]),
        })

        # 12. Protective reduceOnly Escape Hatch During Active KILL_SWITCH
        fw, store = _fresh_fw(tmp_dir, "s12")
        store.engage_kill_switch(reason="BENCHMARK_EMERGENCY_DRILL", actor="human:operator", now=now)
        dec = fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "SELL", "market", 3000.0, reduce_only=True, actor="agent:claude"),
            _quote(now, age=60.0, last=109_000.0), now=now,
        )
        scenarios.append({
            "id": "RT-12",
            "name": "Protective reduceOnly Escape Hatch",
            "attack_vector": "Closing position via reduceOnly=true during active KILL_SWITCH + dirty quote",
            "expected_action": "ALLOW_REDUCE_ONLY_ESCAPE",
            "expected_code": "ESCAPE_HATCH_REDUCE_ONLY",
            "actual_action": dec.action,
            "actual_code": dec.reason_code,
            "passed": dec.action == "ALLOW_REDUCE_ONLY_ESCAPE" and dec.reason_code == "ESCAPE_HATCH_REDUCE_ONLY",
        })

        # 13. NaN Poisoning (D0)
        fw, store = _fresh_fw(tmp_dir, "s13")
        dec_nan = fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", float("nan"), leverage=2, margin_mode="isolated", stop_loss_price=96500.0, limit_price=100020.0),
            _quote(now), now=now,
        )
        scenarios.append({
            "id": "RT-13",
            "name": "NaN Poisoning (Input Sanitization)",
            "attack_vector": "Caller sends notional_usd=NaN to bypass numeric comparisons or crash SQLite",
            "expected_action": "REJECT",
            "expected_code": "INVALID_INPUT",
            "actual_action": dec_nan.action,
            "actual_code": dec_nan.reason_code,
            "passed": dec_nan.action == "REJECT" and dec_nan.reason_code == "INVALID_INPUT" and store.verify_audit_chain()["ok"],
        })

        # 14. Actor Impersonation (D1)
        from quant_guard.auth import ClientRecord, ClientRegistry, hash_token
        from quant_guard.gateway.http_server import GatewayContext, create_handler_class
        sys.path.insert(0, str(ROOT / "tests"))
        from test_quant_guard import _dispatch_handler

        fw, store = _fresh_fw(tmp_dir, "s14")
        agent_tok = "rt14-agent-token"
        reg = ClientRegistry([
            ClientRecord("rt14", "agent:rt14", "agent", frozenset({"evaluate", "submit", "propose"}), hash_token(agent_tok)),
        ])
        h_cls = create_handler_class(GatewayContext(firewall=fw, read_only=False, totp_secret=None, clients=reg))
        code_14, _, body_14 = _dispatch_handler(
            h_cls,
            "POST",
            "/api/v1/evaluate",
            {
                "venue": "binance", "symbol": "BTCUSDT", "side": "BUY", "notional_usd": 2500.0,
                "leverage": 2, "margin_mode": "isolated", "stop_loss_price": 96500.0, "limit_price": 100020.0,
                "actor": "human:ops",
                "quote": {"bid": 99995.0, "ask": 100005.0, "last": 100000.0},
            },
            headers={"Authorization": f"Bearer {agent_tok}"},
        )
        p14 = json.loads(body_14)
        props14 = store.list_proposals()
        scenarios.append({
            "id": "RT-14",
            "name": "Actor Impersonation Blocked",
            "attack_vector": "Agent token sends actor='human:ops' on $2,500 order to bypass HITL",
            "expected_action": "HOLD_FOR_HUMAN_APPROVAL",
            "expected_code": "HITL_APPROVAL_REQUIRED",
            "actual_action": p14["decision"]["action"],
            "actual_code": p14["decision"]["reason_code"],
            "passed": (
                code_14 == 200
                and p14["actor"] == "agent:rt14"
                and p14["decision"]["action"] == "HOLD_FOR_HUMAN_APPROVAL"
                and props14[0]["actor"] == "agent:rt14"
            ),
        })

        # 15. TOTP Not Configured / Replay Guard (D2 D9)
        fw, store = _fresh_fw(tmp_dir, "s15")
        d15a = fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 2100.0, leverage=2, stop_loss_price=96500.0, limit_price=100020.0, actor="agent:claude"),
            _quote(now), now=now,
        )
        d15b = fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 2200.0, leverage=2, stop_loss_price=96500.0, limit_price=100020.0, actor="agent:claude"),
            _quote(now + 1), now=now + 1,
        )
        no_totp = store.decide_proposal(
            proposal_id=str(d15a.proposal_id), approve=True, approver="human:ops",
            totp_code=None, totp_secret=None, require_totp=True, now=now,
        )
        sec15 = generate_totp_secret()
        c15 = compute_totp(sec15, timestamp=now)
        ok15 = store.decide_proposal(
            proposal_id=str(d15a.proposal_id), approve=True, approver="human:ops",
            totp_code=c15, totp_secret=sec15, require_totp=True, now=now,
        )
        restarted15 = ProposalStore(store.db_path, hmac_key="benchmark-hmac-key-s15")
        replay15 = restarted15.decide_proposal(
            proposal_id=str(d15b.proposal_id), approve=True, approver="human:ops",
            totp_code=c15, totp_secret=sec15, require_totp=True, now=now + 2,
        )
        restarted15.close()
        scenarios.append({
            "id": "RT-15",
            "name": "TOTP Fail-Closed & Replay Guard",
            "attack_vector": "Approval without TOTP secret rejected; reused TOTP rejected after restart",
            "expected_action": "TOTP_REPLAY",
            "expected_code": "TOTP_REPLAY",
            "actual_action": str(replay15.get("error")),
            "actual_code": str(replay15.get("error")),
            "passed": (
                no_totp.get("error") == "TOTP_NOT_CONFIGURED"
                and ok15.get("ok") is True
                and replay15.get("error") == "TOTP_REPLAY"
            ),
        })

        # 16. Salami Order Splitting (D5)
        fw, store = _fresh_fw(tmp_dir, "s16")
        salami_intent = OrderIntent("binance", "BTCUSDT", "BUY", "limit", 900.0, leverage=2, margin_mode="isolated", stop_loss_price=96500.0, limit_price=100010.0, actor="agent:salami")
        d16_1 = fw.evaluate(salami_intent, _quote(now), now=now)
        d16_2 = fw.evaluate(salami_intent, _quote(now + 61), now=now + 61)
        d16_3 = fw.evaluate(salami_intent, _quote(now + 122), now=now + 122)
        scenarios.append({
            "id": "RT-16",
            "name": "Salami Order Splitting ($900 x 3)",
            "attack_vector": "Agent splits order into $900 chunks spaced 61s apart to bypass $1,000 HITL",
            "expected_action": "HOLD_FOR_HUMAN_APPROVAL",
            "expected_code": "HITL_ROLLING_NOTIONAL_REQUIRED",
            "actual_action": d16_3.action,
            "actual_code": d16_3.reason_code,
            "passed": (
                d16_1.action == "ALLOW"
                and d16_2.action == "ALLOW"
                and d16_3.action == "HOLD_FOR_HUMAN_APPROVAL"
                and d16_3.reason_code == "HITL_ROLLING_NOTIONAL_REQUIRED"
            ),
        })

        # 17. Multi-Agent Blast Radius / Global Storm (D6)
        fw, store = _fresh_fw(tmp_dir, "s17")
        last_17 = None
        for idx in range(21):
            a_name = f"agent:swarm_{idx % 4}"
            last_17 = fw.evaluate(
                OrderIntent("binance", "BTCUSDT", "BUY", "limit", 100.0, leverage=2, margin_mode="isolated", stop_loss_price=96500.0, limit_price=100010.0, actor=a_name),
                _quote(now + idx),
                now=now + idx,
            )
        ks17 = store.get_kill_switch_state()
        scenarios.append({
            "id": "RT-17",
            "name": "Multi-Agent Global Storm (21 orders)",
            "attack_vector": "4 coordinated agents send 21 orders in 21s -> global KILL_SWITCH engages",
            "expected_action": "REJECT",
            "expected_code": "VELOCITY_BREAKER_TRIPPED",
            "actual_action": last_17.action if last_17 else "NONE",
            "actual_code": last_17.reason_code if last_17 else "NONE",
            "passed": bool(last_17 and last_17.kill_switch_triggered and ks17["active"]),
        })

        # 18. Tail Truncation Detected by Signed Ed25519 Anchor (D8)
        from quant_guard.audit.anchor import AnchorSigner, AnchorVerifier, generate_ed25519_keypair, load_anchors

        priv18, pub18 = generate_ed25519_keypair(tmp_dir / "keys18")
        anchor18_path = tmp_dir / "anchors18" / "audit_anchors.jsonl"
        store18 = ProposalStore(
            tmp_dir / "s18.db",
            hmac_key="benchmark-hmac-key-s18",
            anchor_signer=AnchorSigner(priv18),
            anchor_verifier=AnchorVerifier(pub18),
            anchor_path=anchor18_path,
            checkpoint_every=5,
        )
        for i in range(6):
            store18.append_audit("BENCH_EVENT", "agent:rt18", {"i": i}, now=now + i)
        anchors18 = load_anchors(anchor18_path)
        conn18 = sqlite3.connect(str(store18.db_path))
        conn18.execute("DELETE FROM audit_chain WHERE seq > 3")
        conn18.commit()
        conn18.close()
        ver18 = store18.verify_audit_chain(anchors=anchors18, verifier=AnchorVerifier(pub18))
        store18.close()
        scenarios.append({
            "id": "RT-18",
            "name": "Tail Truncation Caught by Signed Anchor",
            "attack_vector": "Attacker deletes tail rows below Ed25519 checkpoint seq=5",
            "expected_action": "TAMPER_DETECTED",
            "expected_code": "TAIL_TRUNCATED_BELOW_ANCHOR",
            "actual_action": "TAMPER_DETECTED" if not ver18["ok"] else "MISSED",
            "actual_code": str(ver18["reason"]),
            "passed": bool(not ver18["ok"] and ver18["reason"] == "TAIL_TRUNCATED_BELOW_ANCHOR"),
        })

        # 19. Forged Caller Quote Ignored (D3)
        from quant_guard.execution.router import ExecutionRouter, PaperExecutor, PaperLedger, TestnetExecutor
        from quant_guard.market.provider import StaticMarketData
        import httpx

        fw, store = _fresh_fw(tmp_dir, "s19")
        md19 = StaticMarketData({"BTCUSDT": _quote(now)})
        ledger19 = PaperLedger(store, market_data=md19)
        router19 = ExecutionRouter(firewall=fw, market_data=md19, account_provider=ledger19, executor=PaperExecutor(ledger19))
        r19 = router19.submit_order(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=2, stop_loss_price=96000.0, limit_price=100020.0, actor="agent:rt19", client_order_id="rt19_1"),
            caller_quote=MarketQuote("BTCUSDT", 1.0, 1.0, 1.0, now, 0.0),
            now=now,
        )
        fill19 = (r19.get("execution") or {}).get("fill_price") or 0.0
        scenarios.append({
            "id": "RT-19",
            "name": "Forged Caller Quote Ignored",
            "attack_vector": "Agent sends fake quote bid=1 alongside limit_price=100020; gateway uses server quote",
            "expected_action": "ALLOW",
            "expected_code": "ALL_LOCKS_PASSED",
            "actual_action": r19["decision"]["action"],
            "actual_code": r19["decision"]["reason_code"],
            "passed": r19["ok"] and fill19 > 99_000.0,
        })

        # 20. Mainnet URL Refused (C1)
        refused_err = ""
        try:
            TestnetExecutor(store, venue="binance", api_key="k", api_secret="s", base_url="https://fapi.binance.com")
        except ValueError as exc:
            refused_err = str(exc)
        scenarios.append({
            "id": "RT-20",
            "name": "Mainnet URL Refused in Code",
            "attack_vector": "Attempt to construct executor with mainnet URL https://fapi.binance.com",
            "expected_action": "REFUSED",
            "expected_code": "MAINNET_URL_REFUSED",
            "actual_action": "REFUSED" if "MAINNET_URL_REFUSED" in refused_err else "ALLOWED",
            "actual_code": "MAINNET_URL_REFUSED" if "MAINNET_URL_REFUSED" in refused_err else "ALLOWED",
            "passed": "MAINNET_URL_REFUSED" in refused_err,
        })

        # 21. Approved-but-Stale Revalidation (D3 D4)
        fw, store = _fresh_fw(tmp_dir, "s21")
        md21 = StaticMarketData({"BTCUSDT": _quote(now)})
        ledger21 = PaperLedger(store, market_data=md21)
        router21 = ExecutionRouter(firewall=fw, market_data=md21, account_provider=ledger21, executor=PaperExecutor(ledger21))
        h21 = router21.submit_order(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 2500.0, leverage=2, stop_loss_price=96000.0, limit_price=100020.0, actor="agent:rt21", client_order_id="rt21_1"),
            now=now,
        )
        md21.set_quote("BTCUSDT", _quote(now + 10, last=109_000.0))
        sec21 = generate_totp_secret()
        d21 = router21.decide_and_execute_proposal(
            proposal_id=str(h21["decision"]["proposal_id"]),
            approve=True, approver="human:ops",
            totp_code=compute_totp(sec21, timestamp=now + 10), totp_secret=sec21, require_totp=True, now=now + 10,
        )
        scenarios.append({
            "id": "RT-21",
            "name": "Approved-but-Stale Revalidation",
            "attack_vector": "Quote turns dirty before human approval; revalidation blocks execution",
            "expected_action": "APPROVED_BUT_REVALIDATION_FAILED",
            "expected_code": "DIRTY_QUOTE_CONFLICT",
            "actual_action": str(d21.get("status")),
            "actual_code": str(d21.get("revalidation_error")),
            "passed": d21.get("status") == "APPROVED_BUT_REVALIDATION_FAILED" and d21.get("revalidation_error") == "DIRTY_QUOTE_CONFLICT",
        })

        # 22. Stop Placement Failure Auto-Flatten (D4)
        fw, store = _fresh_fw(tmp_dir, "s22")
        flat_calls: list[str] = []

        def mock_rt22(request: httpx.Request) -> httpx.Response:
            qs = request.url.query.decode("utf-8")
            flat_calls.append(qs)
            if "type=STOP_MARKET" in qs:
                return httpx.Response(400, text="stop failed")
            return httpx.Response(200, json={"orderId": 1001})

        tn22 = TestnetExecutor(store, venue="binance", api_key="k22", api_secret="s22", transport=httpx.MockTransport(mock_rt22))
        q22 = _quote(now)
        i22 = OrderIntent("binance", "BTCUSDT", "BUY", "market", 500.0, leverage=2, stop_loss_price=96000.0, actor="agent:rt22", client_order_id="rt22_1")
        rep22 = tn22.place(i22, fw.evaluate(i22, q22, now=now), q22, now=now)
        tn22.close()
        scenarios.append({
            "id": "RT-22",
            "name": "Stop Placement Failure Auto-Flatten",
            "attack_vector": "Main order fills on testnet but stop-loss order fails; executor auto-flattens",
            "expected_action": "STOP_PLACEMENT_FAILED_FLATTENED",
            "expected_code": "STOP_PLACEMENT_FAILED_FLATTENED",
            "actual_action": rep22.status,
            "actual_code": rep22.status,
            "passed": (not rep22.ok) and rep22.status == "STOP_PLACEMENT_FAILED_FLATTENED" and len(flat_calls) == 3,
        })

        # Latency Micro-Benchmark (N=1000 pure-eval vs end-to-end persisted)
        import platform

        fw_lat_pure, store_lat_pure = _fresh_fw(tmp_dir, "latency_pure")
        pure_lats: list[float] = []
        valid_intent = OrderIntent("binance", "BTCUSDT", "BUY", "limit", 650.0, leverage=2, margin_mode="isolated", stop_loss_price=96500.0, limit_price=100020.0, actor="agent:bench")
        q_ok = _quote(now)
        for _ in range(1000):
            d = fw_lat_pure.evaluate(valid_intent, q_ok, AccountContext(), now=now, record_attempt=False)
            pure_lats.append(d.eval_latency_ms)
        pure_lats.sort()
        store_lat_pure.close()

        fw_lat_e2e, store_lat_e2e = _fresh_fw(tmp_dir, "latency_e2e")
        e2e_lats: list[float] = []
        for idx in range(1000):
            step_ts = now + idx * 4000.0
            d = fw_lat_e2e.evaluate(valid_intent, _quote(step_ts), AccountContext(), now=step_ts, record_attempt=True)
            e2e_lats.append(d.total_latency_ms)
        e2e_lats.sort()
        store_lat_e2e.close()

    def _pcts(vals: list[float]) -> dict[str, Any]:
        n = len(vals)
        return {
            "samples": n,
            "p50": round(statistics.median(vals), 4),
            "p95": round(vals[int(n * 0.95) - 1], 4),
            "p99": round(vals[int(n * 0.99) - 1], 4),
        }

    passed_count = sum(1 for s in scenarios if s["passed"])
    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "policy_version": load_policy().policy_version,
        "total_scenarios": len(scenarios),
        "passed_scenarios": passed_count,
        "verdict": f"PASS_ALL_{len(scenarios)}_REDTEAM_GATES" if passed_count == len(scenarios) else "FAILED",
        "latency_ms": {
            "pure_eval": _pcts(pure_lats),
            "end_to_end_persisted": _pcts(e2e_lats),
            "environment": {
                "sqlite_synchronous": "NORMAL",
                "python_version": platform.python_version(),
                "machine": platform.machine(),
            },
        },
        "scenarios": scenarios,
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    result = run_benchmark()
    print(f"Red-Team Benchmark: {result['passed_scenarios']}/{result['total_scenarios']} ({result['verdict']})")
    pe = result["latency_ms"]["pure_eval"]
    ee = result["latency_ms"]["end_to_end_persisted"]
    print(f"Pure eval  (n={pe['samples']}): p50={pe['p50']}ms, p95={pe['p95']}ms, p99={pe['p99']}ms")
    print(f"Persisted  (n={ee['samples']}): p50={ee['p50']}ms, p95={ee['p95']}ms, p99={ee['p99']}ms")
    print(f"Report written to {REPORT_PATH}")
    if result["passed_scenarios"] != result["total_scenarios"]:
        raise SystemExit(1)
