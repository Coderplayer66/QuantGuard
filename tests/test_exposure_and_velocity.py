"""P2 tests: gross exposure, per-actor rolling caps, per-actor quarantine, global storm breaker, fee-aware L4."""

from __future__ import annotations

import dataclasses
import sys
import tempfile
import unittest
from pathlib import Path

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
from quant_guard.vendor_prism.security.totp_qr import compute_totp, generate_totp_secret


class ExposureAndVelocityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="qg_p2_")
        self.tmp_dir = Path(self._tmp.name)
        self.policy = load_policy()
        self.store = ProposalStore(self.tmp_dir / "p2.db", hmac_key="test-p2-hmac-key")
        self.fw = OrderFirewall(self.policy, self.store)
        self.now = 1_760_000_000.0

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def _quote(self, ts: float) -> MarketQuote:
        return MarketQuote("BTCUSDT", 99_995.0, 100_005.0, 100_000.0, ts - 0.5, 0.0001)

    def test_salami_splitting_triggers_rolling_hitl_and_expires(self) -> None:
        intent = OrderIntent(
            "binance", "BTCUSDT", "BUY", "limit", 900.0, leverage=2,
            stop_loss_price=96500.0, limit_price=100010.0, actor="agent:salami",
        )
        d1 = self.fw.evaluate(intent, self._quote(self.now), now=self.now)
        d2 = self.fw.evaluate(intent, self._quote(self.now + 61), now=self.now + 61)
        d3 = self.fw.evaluate(intent, self._quote(self.now + 122), now=self.now + 122)

        self.assertEqual(d1.action, "ALLOW")
        self.assertEqual(d2.action, "ALLOW")
        self.assertEqual(d3.action, "HOLD_FOR_HUMAN_APPROVAL")
        self.assertEqual(d3.reason_code, "HITL_ROLLING_NOTIONAL_REQUIRED")
        self.assertAlmostEqual(d3.actor_rolling_notional_usd, 1800.0, places=2)

        # After rolling window expires (now + 3601), notional resets to 0
        d_after = self.fw.evaluate(intent, self._quote(self.now + 3723), now=self.now + 3723)
        self.assertEqual(d_after.action, "ALLOW")
        self.assertAlmostEqual(d_after.actor_rolling_notional_usd, 0.0, places=2)

    def test_actor_rolling_hard_cap_rejected(self) -> None:
        # Seed 8 allowed orders of $950 each (spaced out > 60s) -> $7,600 rolling
        # Use a custom policy with higher HITL threshold so ALLOW records accumulate easily
        p = dataclasses.replace(self.policy, actor_rolling_hitl_threshold_usd=10000.0)
        fw = OrderFirewall(p, self.store)
        for i in range(8):
            d = fw.evaluate(
                OrderIntent("binance", "BTCUSDT", "BUY", "limit", 950.0, leverage=2, stop_loss_price=96500.0, limit_price=100010.0, actor="agent:heavy"),
                self._quote(self.now + i * 65),
                now=self.now + i * 65,
            )
            self.assertEqual(d.action, "ALLOW")

        # Next $500 puts total at $8,100 > $8,000 hard cap -> REJECT
        d_cap = fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=2, stop_loss_price=96500.0, limit_price=100010.0, actor="agent:heavy"),
            self._quote(self.now + 600),
            now=self.now + 600,
        )
        self.assertEqual(d_cap.action, "REJECT")
        self.assertEqual(d_cap.reason_code, "ACTOR_ROLLING_CAP_EXCEEDED")

    def test_gross_exposure_cap_and_reduce_only_exempt(self) -> None:
        acct = AccountContext(equity_usd=10000.0, daily_pnl_pct=0.0, open_notional_usd=14500.0)
        d_open = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 900.0, leverage=2, stop_loss_price=96500.0, limit_price=100010.0, actor="agent:a"),
            self._quote(self.now),
            acct,
            now=self.now,
        )
        self.assertEqual(d_open.action, "REJECT")
        self.assertEqual(d_open.reason_code, "MAX_GROSS_EXPOSURE_EXCEEDED")
        self.assertAlmostEqual(d_open.gross_open_notional_usd, 15400.0, places=2)

        d_exit = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "SELL", "market", 900.0, reduce_only=True, actor="agent:a"),
            self._quote(self.now),
            acct,
            now=self.now,
        )
        self.assertEqual(d_exit.action, "ALLOW")

    def test_multi_agent_isolation_and_quarantine_escape_hatch(self) -> None:
        intent_a = OrderIntent("binance", "BTCUSDT", "BUY", "limit", 300.0, leverage=2, stop_loss_price=96500.0, limit_price=100010.0, actor="agent:a")
        for i in range(6):
            self.assertEqual(self.fw.evaluate(intent_a, self._quote(self.now + i), now=self.now + i).action, "ALLOW")

        # 7th order quarantines agent:a only
        d7 = self.fw.evaluate(intent_a, self._quote(self.now + 6), now=self.now + 6)
        self.assertEqual(d7.reason_code, "VELOCITY_BREAKER_TRIPPED")
        self.assertIn("scope=actor", d7.message)
        self.assertFalse(d7.kill_switch_triggered)
        self.assertTrue(self.store.get_actor_quarantine("agent:a")["active"])
        self.assertFalse(self.store.get_kill_switch_state()["active"])

        # agent:b unaffected
        d_b = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 300.0, leverage=2, stop_loss_price=96500.0, limit_price=100010.0, actor="agent:b"),
            self._quote(self.now + 7),
            now=self.now + 7,
        )
        self.assertEqual(d_b.action, "ALLOW")

        # quarantined agent:a can still reduce_only escape
        d_esc = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "SELL", "market", 500.0, reduce_only=True, actor="agent:a"),
            self._quote(self.now + 8),
            now=self.now + 8,
        )
        self.assertEqual(d_esc.action, "ALLOW_REDUCE_ONLY_ESCAPE")

        # agent cannot clear its own quarantine
        clr_agent = self.store.clear_actor_quarantine("agent:a", cleared_by="agent:a", require_totp=False, now=self.now + 9)
        self.assertFalse(clr_agent["ok"])
        self.assertEqual(clr_agent["error"], "AGENT_CANNOT_CLEAR_QUARANTINE")

        # human with TOTP can clear quarantine
        sec = generate_totp_secret()
        clr_ok = self.store.clear_actor_quarantine(
            "agent:a", cleared_by="human:ops", totp_code=compute_totp(sec, timestamp=self.now + 10),
            totp_secret=sec, require_totp=True, now=self.now + 10,
        )
        self.assertTrue(clr_ok["ok"])
        self.assertFalse(self.store.get_actor_quarantine("agent:a")["active"])

    def test_global_velocity_storm_engages_kill_switch(self) -> None:
        # 4 agents x 5 orders = 20 allowed; 21st trips global KILL_SWITCH
        for i in range(20):
            actor = f"agent:bot{i % 4}"
            d = self.fw.evaluate(
                OrderIntent("binance", "BTCUSDT", "BUY", "limit", 100.0, leverage=2, stop_loss_price=96500.0, limit_price=100010.0, actor=actor),
                self._quote(self.now + i),
                now=self.now + i,
            )
            self.assertEqual(d.action, "ALLOW")

        d21 = self.fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 100.0, leverage=2, stop_loss_price=96500.0, limit_price=100010.0, actor="agent:bot0"),
            self._quote(self.now + 20),
            now=self.now + 20,
        )
        self.assertEqual(d21.action, "REJECT")
        self.assertEqual(d21.reason_code, "VELOCITY_BREAKER_TRIPPED")
        self.assertIn("scope=global", d21.message)
        self.assertTrue(d21.kill_switch_triggered)
        self.assertTrue(self.store.get_kill_switch_state()["active"])

    def test_l4_fee_aware_liquidation_stepdown_at_10x(self) -> None:
        p10 = dataclasses.replace(self.policy, max_leverage=10)
        fw10 = OrderFirewall(p10, self.store)

        # 5% stop at 10x: liq_dist = (1/10 - 0.005 - 0.003)*100 = 9.2%, ratio = 1.84 < 2.2 -> steps down to 8x (2.34x)
        d_5pct = fw10.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=10, stop_loss_price=95000.0, limit_price=100000.0, actor="agent:lev1"),
            self._quote(self.now),
            now=self.now,
        )
        self.assertEqual(d_5pct.action, "ALLOW")
        self.assertEqual(d_5pct.effective_leverage, 8)
        self.assertEqual(d_5pct.reason_code, "ALLOW_WITH_LEVERAGE_STEPDOWN")

        # 10% stop at 10x: needs >= 22% liq_dist -> 1/lev >= 0.228 -> steps down to 4x (24.2% / 10% = 2.42x)
        d_10pct = fw10.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 500.0, leverage=10, stop_loss_price=90000.0, limit_price=100000.0, actor="agent:lev2"),
            self._quote(self.now + 1),
            now=self.now + 1,
        )
        self.assertEqual(d_10pct.action, "ALLOW")
        self.assertEqual(d_10pct.effective_leverage, 4)
        self.assertEqual(d_10pct.reason_code, "ALLOW_WITH_LEVERAGE_STEPDOWN")


if __name__ == "__main__":
    unittest.main()
