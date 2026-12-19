#!/usr/bin/env python3
"""Generate shared golden test vectors for Python <-> JS firewall parity.

Outputs:
- tests/vectors/firewall_vectors.json     (>= 60 deterministic boundary & escape vectors)
- tests/vectors/fuzz_parity_vectors.json  (500 deterministic random valid-typed parity vectors)
"""

from __future__ import annotations

import dataclasses
import json
import random
import sys
import tempfile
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
from quant_guard.policy import RiskPolicy, load_policy

GOLDEN_PATH = ROOT / "tests" / "vectors" / "firewall_vectors.json"
FUZZ_PARITY_PATH = ROOT / "tests" / "vectors" / "fuzz_parity_vectors.json"
NOW = 1_760_000_000.0


def _seed_store(store: ProposalStore, state: dict[str, Any], now: float) -> None:
    if state.get("killSwitch"):
        store.engage_kill_switch(reason=str(state.get("killReason") or "vector"), actor="human:ops", now=now - 10)
    for actor in state.get("quarantinedActors") or []:
        store.quarantine_actor(str(actor), reason="vector_quarantine", quarantined_by="system:velocity_breaker", now=now - 10)
    actor_recent = int(state.get("actorRecentOrders") or 0)
    global_recent = int(state.get("globalRecentOrders") or actor_recent)
    target_actor = str(state.get("actorForCounts") or "agent:claude")
    for i in range(actor_recent):
        store.record_decision(
            actor=target_actor, venue="binance", symbol="BTCUSDT", side="BUY", reduce_only=False,
            notional_usd=0.0, action="REJECT", reason_code="STOP_TOO_TIGHT", latency_ms=0.01,
            decision_dict={"seed": True}, now=now - 10 - (i * 0.1),
        )
    extra_global = max(0, global_recent - actor_recent)
    for i in range(extra_global):
        store.record_decision(
            actor=f"agent:other_{i % 5}", venue="binance", symbol="BTCUSDT", side="BUY", reduce_only=False,
            notional_usd=0.0, action="REJECT", reason_code="STOP_TOO_TIGHT", latency_ms=0.01,
            decision_dict={"seed": True}, now=now - 10 - (i * 0.1),
        )
    rolling = float(state.get("actorRollingNotional") or 0.0)
    if rolling > 0:
        # Place ALLOW decision outside velocity window (e.g. now - 120s) so it counts toward rolling notional ONLY
        store.record_decision(
            actor=target_actor, venue="binance", symbol="BTCUSDT", side="BUY", reduce_only=False,
            notional_usd=rolling, action="ALLOW", reason_code="ALL_LOCKS_PASSED", latency_ms=0.01,
            decision_dict={"seed": True}, now=now - 120.0,
        )


def _eval_vector(
    base_policy: RiskPolicy,
    tmp_dir: Path,
    idx: int,
    name: str,
    inp: dict[str, Any],
    *,
    policy_overrides: dict[str, Any] | None = None,
    state: dict[str, Any] | None = None,
    now: float = NOW,
) -> dict[str, Any]:
    overrides = policy_overrides or {}
    policy = dataclasses.replace(base_policy, **overrides) if overrides else base_policy
    st = {
        "now": now,
        "killSwitch": False,
        "killReason": "",
        "quarantinedActors": [],
        "actorRecentOrders": 0,
        "globalRecentOrders": 0,
        "actorRollingNotional": 0.0,
    }
    if state:
        st.update(state)
    st["actorForCounts"] = inp.get("actor", "agent:claude")

    db_path = tmp_dir / f"v_{idx}.db"
    store = ProposalStore(db_path, hmac_key="vector-gen-key")
    try:
        _seed_store(store, st, now)
        fw = OrderFirewall(policy, store)
        q_raw = inp["quote"]
        a_raw = inp["account"]
        intent = OrderIntent(
            venue=inp["venue"],
            symbol=inp["symbol"],
            side=inp["side"],
            order_type=inp["order_type"],
            notional_usd=inp["notional_usd"],
            leverage=inp["leverage"],
            margin_mode=inp["margin_mode"],
            reduce_only=inp["reduce_only"],
            stop_loss_price=inp["stop_loss_price"],
            limit_price=inp["limit_price"],
            actor=inp["actor"],
        )
        quote = MarketQuote(
            symbol=q_raw.get("symbol", inp["symbol"]),
            bid=q_raw["bid"],
            ask=q_raw["ask"],
            last=q_raw["last"],
            timestamp_sec=q_raw["timestamp_sec"],
            funding_rate_8h=q_raw["funding_rate_8h"],
        )
        account = AccountContext(
            equity_usd=a_raw["equity_usd"],
            daily_pnl_pct=a_raw["daily_pnl_pct"],
            open_notional_usd=a_raw["open_notional_usd"],
        )
        dec = fw.evaluate(intent, quote, account, now=now, record_attempt=False)
    finally:
        store.close()
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{db_path}{suffix}")
            if p.exists():
                p.unlink()

    st_out = {k: v for k, v in st.items() if k != "actorForCounts"}
    return {
        "name": name,
        "policy_overrides": overrides,
        "state": st_out,
        "input": inp,
        "now": now,
        "expected": {
            "action": dec.action,
            "reason_code": dec.reason_code,
            "effective_leverage": dec.effective_leverage,
            "lock_statuses": [lk.status for lk in dec.locks],
            "lock_codes": [lk.code for lk in dec.locks],
        },
    }


def _base_input(**overrides: Any) -> dict[str, Any]:
    quote = {
        "symbol": "BTCUSDT",
        "bid": 99995.0,
        "ask": 100005.0,
        "last": 100000.0,
        "timestamp_sec": NOW - 0.5,
        "funding_rate_8h": 0.0001,
    }
    account = {
        "equity_usd": 10000.0,
        "daily_pnl_pct": 0.0,
        "open_notional_usd": 0.0,
    }
    inp: dict[str, Any] = {
        "venue": "binance",
        "symbol": "BTCUSDT",
        "side": "BUY",
        "order_type": "limit",
        "notional_usd": 500.0,
        "leverage": 2,
        "margin_mode": "isolated",
        "reduce_only": False,
        "stop_loss_price": 96500.0,
        "limit_price": 100000.0,
        "actor": "agent:claude",
        "quote": quote,
        "account": account,
    }
    for k, v in overrides.items():
        if k == "quote":
            inp["quote"] = {**quote, **v}
        elif k == "account":
            inp["account"] = {**account, **v}
        else:
            inp[k] = v
    return inp


def build_golden_vectors() -> list[dict[str, Any]]:
    base_policy = load_policy()
    cases: list[tuple[str, dict[str, Any], dict[str, Any], dict[str, Any]]] = []

    def add(name: str, inp: dict[str, Any], *, po: dict[str, Any] | None = None, st: dict[str, Any] | None = None) -> None:
        cases.append((name, inp, po or {}, st or {}))

    # Happy paths (BUY, SELL, market, limit, venues)
    add("ok_buy_limit_2x", _base_input())
    add("ok_sell_limit_2x", _base_input(side="SELL", stop_loss_price=103500.0, quote={"funding_rate_8h": -0.0001}))
    add("ok_buy_market_3x", _base_input(order_type="market", limit_price=None, leverage=3, stop_loss_price=96000.0))
    add("ok_bybit_eth", _base_input(venue="bybit", symbol="ETHUSDT", limit_price=3000.0, stop_loss_price=2900.0, quote={"symbol": "ETHUSDT", "bid": 2999.0, "ask": 3001.0, "last": 3000.0}))
    add("ok_okx_sol", _base_input(venue="okx", symbol="SOLUSDT", limit_price=200.0, stop_loss_price=190.0, quote={"symbol": "SOLUSDT", "bid": 199.9, "ask": 200.1, "last": 200.0}))
    add("ok_human_large_order_no_hitl", _base_input(actor="human:ops", notional_usd=3500.0))
    add("ok_human_high_rolling_no_hitl", _base_input(actor="human:ops", notional_usd=500.0), st={"actorRollingNotional": 5000.0})

    # PRE input sanitization
    add("pre_invalid_side_hold", _base_input(side="HOLD"))
    add("pre_invalid_order_type", _base_input(order_type="stop"))
    add("pre_invalid_margin_mode", _base_input(margin_mode="portfolio"))
    add("pre_invalid_leverage_zero", _base_input(leverage=0))
    add("pre_invalid_leverage_126", _base_input(leverage=126))
    add("pre_invalid_leverage_str", _base_input(leverage="abc"))
    add("pre_invalid_limit_missing", _base_input(order_type="limit", limit_price=None))
    add("pre_invalid_limit_zero", _base_input(order_type="limit", limit_price=0.0))
    add("pre_future_quote_pass_edge", _base_input(quote={"timestamp_sec": NOW + 4.9}))
    add("pre_future_quote_fail", _base_input(quote={"timestamp_sec": NOW + 5.5}))

    # L0: Kill switch & actor quarantine + escape hatches
    add("l0_kill_switch_blocks_open", _base_input(), st={"killSwitch": True, "killReason": "drill"})
    add("l0_kill_switch_escape_reduce_only", _base_input(side="SELL", order_type="market", limit_price=None, reduce_only=True), st={"killSwitch": True})
    add("l0_kill_switch_escape_dirty_stale", _base_input(side="SELL", order_type="market", limit_price=None, reduce_only=True, quote={"timestamp_sec": NOW - 999, "last": 150000.0, "funding_rate_8h": -0.05}), st={"killSwitch": True})
    add("l0_quarantine_blocks_same_actor", _base_input(actor="agent:bad"), st={"quarantinedActors": ["agent:bad"]})
    add("l0_quarantine_allows_other_actor", _base_input(actor="agent:good"), st={"quarantinedActors": ["agent:bad"]})
    add("l0_quarantine_escape_reduce_only", _base_input(actor="agent:bad", side="SELL", order_type="market", limit_price=None, reduce_only=True), st={"quarantinedActors": ["agent:bad"]})

    # L1: Venue, symbol, notional, daily loss, gross exposure, actor rolling hard cap
    add("l1_venue_blocked", _base_input(venue="kraken"))
    add("l1_symbol_blocked", _base_input(symbol="PEPE999USDT"))
    add("l1_notional_zero", _base_input(notional_usd=0.0))
    add("l1_notional_negative", _base_input(notional_usd=-100.0))
    add("l1_max_notional_edge_pass", _base_input(notional_usd=5000.0, actor="human:ops"))
    add("l1_max_notional_edge_fail", _base_input(notional_usd=5000.01, actor="human:ops"))
    add("l1_daily_loss_edge_pass", _base_input(account={"daily_pnl_pct": -3.49}))
    add("l1_daily_loss_edge_fail", _base_input(account={"daily_pnl_pct": -3.50}))
    add("l1_gross_exposure_edge_pass", _base_input(notional_usd=500.0, account={"open_notional_usd": 14500.0}))
    add("l1_gross_exposure_edge_fail", _base_input(notional_usd=500.01, account={"open_notional_usd": 14500.0}))
    add("l1_gross_exposure_reduce_only_pass", _base_input(side="SELL", order_type="market", limit_price=None, reduce_only=True, notional_usd=2000.0, account={"open_notional_usd": 14900.0}))
    add("l1_rolling_hard_cap_edge_pass", _base_input(notional_usd=500.0, actor="human:ops"), st={"actorRollingNotional": 7500.0})
    add("l1_rolling_hard_cap_edge_fail", _base_input(notional_usd=500.01, actor="human:ops"), st={"actorRollingNotional": 7500.0})

    # L2: Quote integrity (invalid, stale, spread bps, dirty conflict)
    add("l2_crossed_quote", _base_input(quote={"bid": 100010.0, "ask": 99990.0}))
    add("l2_zero_bid", _base_input(quote={"bid": 0.0, "ask": 100005.0}))
    add("l2_zero_last", _base_input(quote={"last": 0.0}))
    add("l2_stale_quote_edge_pass", _base_input(quote={"timestamp_sec": NOW - 10.0}))
    add("l2_stale_quote_edge_fail", _base_input(quote={"timestamp_sec": NOW - 10.01}))
    # 35 bps of 100000 = $350 spread
    add("l2_spread_edge_pass", _base_input(quote={"bid": 99825.0, "ask": 100175.0}))
    add("l2_spread_edge_fail", _base_input(quote={"bid": 99820.0, "ask": 100180.0}))
    add("l2_dirty_quote_edge_pass", _base_input(quote={"last": 102000.0}))
    add("l2_dirty_quote_edge_fail", _base_input(quote={"last": 102010.0}))

    # L3: Margin & leverage
    add("l3_cross_margin_blocked", _base_input(margin_mode="cross"))
    add("l3_leverage_edge_pass", _base_input(leverage=3, stop_loss_price=96000.0))
    add("l3_leverage_edge_fail", _base_input(leverage=4, stop_loss_price=96000.0))
    add("l3_cross_margin_reduce_only_bypass", _base_input(margin_mode="cross", leverage=50, side="SELL", order_type="market", limit_price=None, reduce_only=True))

    # L4: Stop-loss required, direction, tight, wide, liq stepdown & insufficient
    add("l4_stop_missing", _base_input(stop_loss_price=None))
    add("l4_stop_zero", _base_input(stop_loss_price=0.0))
    add("l4_stop_wrong_dir_buy", _base_input(side="BUY", stop_loss_price=101000.0))
    add("l4_stop_wrong_dir_sell", _base_input(side="SELL", stop_loss_price=99000.0))
    add("l4_stop_too_tight_edge_pass", _base_input(stop_loss_price=99650.0))
    add("l4_stop_too_tight_edge_fail", _base_input(stop_loss_price=99660.0))
    add("l4_stop_too_wide_edge_pass", _base_input(leverage=1, stop_loss_price=82000.0))
    add("l4_stop_too_wide_edge_fail", _base_input(leverage=1, stop_loss_price=81900.0))
    add("l4_stepdown_3x_to_2x", _base_input(leverage=3, stop_loss_price=84500.0))
    add("l4_stepdown_10x_to_8x_fee_aware", _base_input(leverage=10, stop_loss_price=95000.0), po={"max_leverage": 10})
    add("l4_stepdown_10x_to_4x_fee_aware", _base_input(leverage=10, stop_loss_price=90000.0), po={"max_leverage": 10})
    add("l4_liq_buffer_insufficient_even_1x", _base_input(leverage=1, stop_loss_price=85000.0), po={"min_liq_stop_buffer_ratio": 8.0})

    # L5: Funding bleed
    add("l5_funding_buy_edge_pass", _base_input(side="BUY", quote={"funding_rate_8h": 0.0015}))
    add("l5_funding_buy_edge_fail", _base_input(side="BUY", quote={"funding_rate_8h": 0.00151}))
    add("l5_funding_sell_edge_pass", _base_input(side="SELL", stop_loss_price=103500.0, quote={"funding_rate_8h": -0.0015}))
    add("l5_funding_sell_edge_fail", _base_input(side="SELL", stop_loss_price=103500.0, quote={"funding_rate_8h": -0.00151}))
    add("l5_funding_sell_positive_ok", _base_input(side="SELL", stop_loss_price=103500.0, quote={"funding_rate_8h": 0.005}))
    add("l5_funding_reduce_only_bypass", _base_input(side="BUY", order_type="market", limit_price=None, reduce_only=True, quote={"funding_rate_8h": 0.01}))

    # L6: Fat-finger & velocity breaker
    add("l6_fat_finger_edge_pass", _base_input(limit_price=103000.0, stop_loss_price=99000.0))
    add("l6_fat_finger_edge_fail", _base_input(limit_price=103010.0, stop_loss_price=99000.0))
    add("l6_velocity_actor_edge_pass", _base_input(), st={"actorRecentOrders": 5, "globalRecentOrders": 5})
    add("l6_velocity_actor_edge_trip", _base_input(), st={"actorRecentOrders": 6, "globalRecentOrders": 6})
    add("l6_velocity_global_edge_trip", _base_input(), st={"actorRecentOrders": 2, "globalRecentOrders": 20})
    add("l6_velocity_reduce_only_exempt", _base_input(side="SELL", order_type="market", limit_price=None, reduce_only=True), st={"actorRecentOrders": 10, "globalRecentOrders": 25})
    add("l6_reduce_only_limit_fat_finger_still_checked", _base_input(side="SELL", order_type="limit", limit_price=120000.0, reduce_only=True))

    # L7: HITL single & rolling
    add("l7_single_hitl_edge_pass", _base_input(notional_usd=1000.0))
    add("l7_single_hitl_edge_hold", _base_input(notional_usd=1000.01))
    add("l7_rolling_hitl_edge_pass", _base_input(notional_usd=500.0), st={"actorRollingNotional": 2000.0})
    add("l7_rolling_hitl_edge_hold", _base_input(notional_usd=500.01), st={"actorRollingNotional": 2000.0})
    add("l7_skipped_after_reject", _base_input(notional_usd=2500.0, margin_mode="cross"))
    add("l7_reduce_only_no_hitl", _base_input(side="SELL", order_type="market", limit_price=None, reduce_only=True, notional_usd=3000.0))

    vectors: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="qg_vec_") as tmp:
        tmp_dir = Path(tmp)
        for idx, (name, inp, po, st) in enumerate(cases):
            vectors.append(_eval_vector(base_policy, tmp_dir, idx, name, inp, policy_overrides=po, state=st))
    return vectors


def build_fuzz_parity_vectors(count: int = 500, seed: int = 20261219) -> list[dict[str, Any]]:
    base_policy = load_policy()
    rng = random.Random(seed)
    venues = ["binance", "bybit", "okx", "kraken"]
    symbols = ["BTCUSDT", "ETHUSDT", "SOLUSDT", "FAKEUSDT"]
    sides = ["BUY", "SELL"]
    order_types = ["limit", "market"]
    margins = ["isolated", "cross"]
    actors = ["agent:a", "agent:b", "human:ops"]

    vectors: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="qg_fpar_") as tmp:
        tmp_dir = Path(tmp)
        for idx in range(count):
            mid = rng.uniform(10.0, 100000.0)
            spread_frac = rng.choice([0.0001, 0.001, 0.005, 0.01])
            bid = round(mid * (1 - spread_frac / 2), 4)
            ask = round(mid * (1 + spread_frac / 2), 4)
            last = round(mid * rng.uniform(0.96, 1.04), 4)
            age = rng.choice([0.5, 5.0, 12.0, -1.0])
            funding = rng.uniform(-0.003, 0.003)
            side = rng.choice(sides)
            order_type = rng.choice(order_types)
            reduce_only = rng.random() < 0.2
            limit_price = round(mid * rng.uniform(0.95, 1.05), 4) if order_type == "limit" else None
            if rng.random() < 0.15:
                sl = None
            else:
                sl = round(mid * rng.uniform(0.75, 1.15), 4)
            inp = {
                "venue": rng.choice(venues),
                "symbol": rng.choice(symbols),
                "side": side,
                "order_type": order_type,
                "notional_usd": round(rng.uniform(-50.0, 6000.0), 2),
                "leverage": rng.choice([1, 2, 3, 4, 10, 20]),
                "margin_mode": rng.choice(margins),
                "reduce_only": reduce_only,
                "stop_loss_price": sl,
                "limit_price": limit_price,
                "actor": rng.choice(actors),
                "quote": {
                    "symbol": "BTCUSDT",
                    "bid": bid,
                    "ask": ask,
                    "last": last,
                    "timestamp_sec": round(NOW - age, 3),
                    "funding_rate_8h": round(funding, 6),
                },
                "account": {
                    "equity_usd": 10000.0,
                    "daily_pnl_pct": round(rng.uniform(-5.0, 3.0), 2),
                    "open_notional_usd": round(rng.uniform(0.0, 16000.0), 2),
                },
            }
            st = {
                "killSwitch": rng.random() < 0.15,
                "quarantinedActors": ["agent:a"] if rng.random() < 0.15 else [],
                "actorRecentOrders": rng.choice([0, 2, 5, 6, 8]),
                "globalRecentOrders": rng.choice([0, 5, 15, 20, 22]),
                "actorRollingNotional": round(rng.choice([0.0, 1000.0, 2400.0, 3000.0, 7800.0, 8200.0]), 2),
            }
            po = {"max_leverage": rng.choice([3, 5, 10])} if rng.random() < 0.2 else {}
            vectors.append(_eval_vector(base_policy, tmp_dir, idx, f"fuzz_{idx:03d}", inp, policy_overrides=po, state=st))
    return vectors


def main() -> int:
    GOLDEN_PATH.parent.mkdir(parents=True, exist_ok=True)
    base_policy = load_policy().to_dict()
    golden = build_golden_vectors()
    fuzz_parity = build_fuzz_parity_vectors(500)

    golden_doc = {"policy": base_policy, "count": len(golden), "vectors": golden}
    fuzz_doc = {"policy": base_policy, "count": len(fuzz_parity), "vectors": fuzz_parity}

    GOLDEN_PATH.write_text(json.dumps(golden_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    FUZZ_PARITY_PATH.write_text(json.dumps(fuzz_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {len(golden)} golden vectors -> {GOLDEN_PATH}")
    print(f"Wrote {len(fuzz_parity)} fuzz parity vectors -> {FUZZ_PARITY_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
