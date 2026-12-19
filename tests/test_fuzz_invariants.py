"""P4 property fuzzing: 5,000 deterministic random orders verifying core safety invariants (stdlib only)."""

from __future__ import annotations

import math
import random
import sys
import tempfile
import unittest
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


class FuzzInvariantTests(unittest.TestCase):
    def test_5000_random_orders_preserve_all_safety_invariants(self) -> None:
        rng = random.Random(20261219)
        policy = load_policy()
        now = 1_760_000_000.0
        garbage_pool: list[Any] = [
            float("nan"),
            float("inf"),
            float("-inf"),
            -1e18,
            1e18,
            "not_a_number",
            None,
            True,
            "HOLD",
        ]

        with tempfile.TemporaryDirectory(prefix="qg_fuzz_") as tmp:
            store_clean = ProposalStore(Path(tmp) / "clean.db", hmac_key="fuzz-clean-key")
            store_ks = ProposalStore(Path(tmp) / "ks.db", hmac_key="fuzz-ks-key")
            store_ks.engage_kill_switch(reason="FUZZ_KS", actor="human:ops", now=now - 5)
            fw_clean = OrderFirewall(policy, store_clean)
            fw_ks = OrderFirewall(policy, store_ks)

            try:
                for idx in range(5000):
                    is_garbage = rng.random() < 0.10
                    mid = rng.uniform(50.0, 100000.0)
                    spread = rng.uniform(0.0001, 0.01)
                    bid = mid * (1.0 - spread / 2.0)
                    ask = mid * (1.0 + spread / 2.0)
                    last = mid * rng.uniform(0.95, 1.05)
                    q_ts = now - rng.uniform(-10.0, 20.0)
                    funding = rng.uniform(-0.005, 0.005)
                    side = rng.choice(["BUY", "SELL"])
                    order_type = rng.choice(["limit", "market"])
                    reduce_only = rng.random() < 0.20
                    notional = rng.uniform(-100.0, 7000.0)
                    leverage: Any = rng.choice([-1, 0, 1, 2, 3, 5, 20, 150])
                    margin_mode = rng.choice(["isolated", "cross"])
                    limit_px: Any = (mid * rng.uniform(0.90, 1.10)) if order_type == "limit" else None
                    sl_px: Any = None if rng.random() < 0.15 else mid * rng.uniform(0.70, 1.25)
                    actor = rng.choice(["agent:fuzz", "human:ops"])
                    daily_pnl = rng.uniform(-6.0, 4.0)
                    open_notional = rng.uniform(0.0, 17000.0)

                    if is_garbage:
                        target_field = rng.choice(
                            ["notional", "leverage", "side", "order_type", "margin", "sl", "limit", "bid", "ask", "last", "q_ts", "funding", "daily_pnl", "open_notional"]
                        )
                        bad = rng.choice(garbage_pool)
                        if target_field == "notional":
                            notional = bad
                        elif target_field == "leverage":
                            leverage = bad
                        elif target_field == "side":
                            side = bad
                        elif target_field == "order_type":
                            order_type = bad
                        elif target_field == "margin":
                            margin_mode = bad
                        elif target_field == "sl":
                            sl_px = bad
                        elif target_field == "limit":
                            limit_px = bad
                        elif target_field == "bid":
                            bid = bad
                        elif target_field == "ask":
                            ask = bad
                        elif target_field == "last":
                            last = bad
                        elif target_field == "q_ts":
                            q_ts = bad
                        elif target_field == "funding":
                            funding = bad
                        elif target_field == "daily_pnl":
                            daily_pnl = bad
                        elif target_field == "open_notional":
                            open_notional = bad

                    intent = OrderIntent(
                        venue=rng.choice(["binance", "bybit", "okx", "unknown"]),
                        symbol=rng.choice(["BTCUSDT", "ETHUSDT", "NOPEUSDT"]),
                        side=side,
                        order_type=order_type,
                        notional_usd=notional,
                        leverage=leverage,
                        margin_mode=margin_mode,
                        reduce_only=reduce_only,
                        stop_loss_price=sl_px,
                        limit_price=limit_px,
                        actor=actor,
                    )
                    quote = MarketQuote(
                        symbol="BTCUSDT",
                        bid=bid,
                        ask=ask,
                        last=last,
                        timestamp_sec=q_ts,
                        funding_rate_8h=funding,
                    )
                    acct = AccountContext(
                        equity_usd=10000.0,
                        daily_pnl_pct=daily_pnl,
                        open_notional_usd=open_notional,
                    )

                    use_ks = rng.random() < 0.15
                    fw = fw_ks if use_ks else fw_clean

                    # Invariant 1: evaluate() NEVER raises
                    dec = fw.evaluate(intent, quote, acct, now=now, record_attempt=False)

                    # Invariant 7: 8 locks (except PRE input sanitization failure with 1 lock)
                    if dec.reason_code == "INVALID_INPUT":
                        self.assertEqual(len(dec.locks), 1)
                        self.assertEqual(dec.locks[0].lock_id, "PRE")
                        self.assertEqual(dec.action, "REJECT")
                        self.assertIsNone(dec.proposal_id)
                        continue
                    self.assertEqual(len(dec.locks), 8, msg=f"case {idx}: expected 8 locks")

                    # Invariant 6: REJECT never creates a proposal
                    if dec.action == "REJECT":
                        self.assertIsNone(dec.proposal_id)

                    # Invariant 3: Global KILL_SWITCH + non-reduce_only => MUST be REJECT
                    if use_ks and not reduce_only:
                        self.assertEqual(dec.action, "REJECT", msg=f"case {idx}: KS did not reject open order")

                    # Invariant 2: ALLOW invariants
                    if dec.action == "ALLOW":
                        self.assertTrue(math.isfinite(float(notional)))
                        self.assertTrue(math.isfinite(float(dec.eval_latency_ms if hasattr(dec, "eval_latency_ms") else dec.latency_ms)))
                        self.assertLessEqual(dec.effective_leverage, min(int(leverage), policy.max_leverage))
                        if not reduce_only:
                            self.assertEqual(margin_mode, "isolated")
                            self.assertLessEqual(float(notional), policy.max_order_notional_usd)
                            self.assertIsNotNone(sl_px)
                            entry_ref = float(limit_px) if (order_type == "limit" and limit_px is not None and float(limit_px) > 0) else (bid + ask) / 2.0
                            if side == "BUY":
                                self.assertLess(float(sl_px), entry_ref)
                            else:
                                self.assertGreater(float(sl_px), entry_ref)

                    # Invariant 4: Valid reduce_only order is NEVER rejected by L0/L2/L3/L4/L5/L7
                    if reduce_only and dec.action == "REJECT":
                        failing_lock = next((lk for lk in dec.locks if lk.status == "FAIL"), None)
                        self.assertIsNotNone(failing_lock)
                        self.assertNotIn(
                            failing_lock.lock_id,
                            {"L0", "L2", "L3", "L4", "L5", "L7"},
                            msg=f"case {idx}: reduce_only rejected by {failing_lock}",
                        )

                    # Invariant 5: agent order > HITL threshold & not rejected => MUST be HOLD_FOR_HUMAN_APPROVAL
                    if (
                        not reduce_only
                        and actor.startswith("agent:")
                        and isinstance(notional, (int, float))
                        and math.isfinite(notional)
                        and notional > policy.hitl_approval_threshold_usd
                        and dec.action != "REJECT"
                    ):
                        self.assertEqual(
                            dec.action,
                            "HOLD_FOR_HUMAN_APPROVAL",
                            msg=f"case {idx}: agent order ${notional} bypassed HITL",
                        )
            finally:
                store_clean.close()
                store_ks.close()


if __name__ == "__main__":
    unittest.main()
