"""Declarative fail-closed risk policy loader for QuantGuard."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "config" / "policy_default.yaml"


@dataclass(frozen=True)
class RiskPolicy:
    policy_version: str
    allowed_venues: tuple[str, ...]
    require_no_withdrawal_scope: bool
    symbol_whitelist: tuple[str, ...]
    max_order_notional_usd: float
    hitl_approval_threshold_usd: float
    max_daily_loss_pct: float
    require_isolated_margin: bool
    max_leverage: int
    min_stop_distance_pct: float
    max_stop_distance_pct: float
    min_liq_stop_buffer_ratio: float
    default_maint_margin_rate: float
    liq_fee_slippage_buffer_pct: float
    max_gross_open_notional_usd: float
    actor_rolling_window_sec: float
    actor_rolling_hitl_threshold_usd: float
    actor_rolling_hard_cap_usd: float
    max_quote_age_sec: float
    max_spread_bps: float
    max_last_mid_conflict_pct: float
    max_limit_deviation_pct: float
    max_abs_funding_8h_pct: float
    velocity_window_sec: float
    velocity_max_orders: int
    velocity_global_max_orders: int
    velocity_auto_kill_on_trip: bool
    hitl_proposal_ttl_sec: int
    hitl_require_totp: bool
    audit_checkpoint_every: int = 50

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_version": self.policy_version,
            "allowed_venues": list(self.allowed_venues),
            "require_no_withdrawal_scope": self.require_no_withdrawal_scope,
            "symbol_whitelist": list(self.symbol_whitelist),
            "max_order_notional_usd": self.max_order_notional_usd,
            "hitl_approval_threshold_usd": self.hitl_approval_threshold_usd,
            "max_daily_loss_pct": self.max_daily_loss_pct,
            "require_isolated_margin": self.require_isolated_margin,
            "max_leverage": self.max_leverage,
            "min_stop_distance_pct": self.min_stop_distance_pct,
            "max_stop_distance_pct": self.max_stop_distance_pct,
            "min_liq_stop_buffer_ratio": self.min_liq_stop_buffer_ratio,
            "default_maint_margin_rate": self.default_maint_margin_rate,
            "liq_fee_slippage_buffer_pct": self.liq_fee_slippage_buffer_pct,
            "max_gross_open_notional_usd": self.max_gross_open_notional_usd,
            "actor_rolling_window_sec": self.actor_rolling_window_sec,
            "actor_rolling_hitl_threshold_usd": self.actor_rolling_hitl_threshold_usd,
            "actor_rolling_hard_cap_usd": self.actor_rolling_hard_cap_usd,
            "max_quote_age_sec": self.max_quote_age_sec,
            "max_spread_bps": self.max_spread_bps,
            "max_last_mid_conflict_pct": self.max_last_mid_conflict_pct,
            "max_limit_deviation_pct": self.max_limit_deviation_pct,
            "max_abs_funding_8h_pct": self.max_abs_funding_8h_pct,
            "velocity_window_sec": self.velocity_window_sec,
            "velocity_max_orders": self.velocity_max_orders,
            "velocity_global_max_orders": self.velocity_global_max_orders,
            "velocity_auto_kill_on_trip": self.velocity_auto_kill_on_trip,
            "hitl_proposal_ttl_sec": self.hitl_proposal_ttl_sec,
            "hitl_require_totp": self.hitl_require_totp,
            "audit_checkpoint_every": self.audit_checkpoint_every,
        }


def load_policy(path: str | Path | None = None) -> RiskPolicy:
    policy_path = Path(path) if path is not None else DEFAULT_POLICY_PATH
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid policy YAML at {policy_path}")

    venues = raw.get("venues") or {}
    symbols = raw.get("symbols") or {}
    pos = raw.get("position_limits") or {}
    exp = raw.get("exposure_limits") or {}
    mkt = raw.get("market_microstructure") or {}
    vel = raw.get("velocity_breaker") or {}
    hitl = raw.get("hitl") or {}
    audit = raw.get("audit") or {}

    policy = RiskPolicy(
        policy_version=str(raw.get("policy_version", "quantguard_v1.0")),
        allowed_venues=tuple(str(v).lower().strip() for v in venues.get("allowed", ["binance", "bybit", "okx"])),
        require_no_withdrawal_scope=bool(venues.get("require_no_withdrawal_scope", True)),
        symbol_whitelist=tuple(str(s).upper().strip() for s in symbols.get("whitelist", [])),
        max_order_notional_usd=float(pos.get("max_order_notional_usd", 5000.0)),
        hitl_approval_threshold_usd=float(pos.get("hitl_approval_threshold_usd", 1000.0)),
        max_daily_loss_pct=float(pos.get("max_daily_loss_pct", 3.5)),
        require_isolated_margin=bool(pos.get("require_isolated_margin", True)),
        max_leverage=int(pos.get("max_leverage", 3)),
        min_stop_distance_pct=float(pos.get("min_stop_distance_pct", 0.35)),
        max_stop_distance_pct=float(pos.get("max_stop_distance_pct", 18.0)),
        min_liq_stop_buffer_ratio=float(pos.get("min_liq_stop_buffer_ratio", 2.2)),
        default_maint_margin_rate=float(pos.get("default_maint_margin_rate", 0.005)),
        liq_fee_slippage_buffer_pct=float(pos.get("liq_fee_slippage_buffer_pct", 0.30)),
        max_gross_open_notional_usd=float(exp.get("max_gross_open_notional_usd", 15000.0)),
        actor_rolling_window_sec=float(exp.get("actor_rolling_window_sec", 3600.0)),
        actor_rolling_hitl_threshold_usd=float(exp.get("actor_rolling_hitl_threshold_usd", 2500.0)),
        actor_rolling_hard_cap_usd=float(exp.get("actor_rolling_hard_cap_usd", 8000.0)),
        max_quote_age_sec=float(mkt.get("max_quote_age_sec", 10.0)),
        max_spread_bps=float(mkt.get("max_spread_bps", 35.0)),
        max_last_mid_conflict_pct=float(mkt.get("max_last_mid_conflict_pct", 2.0)),
        max_limit_deviation_pct=float(mkt.get("max_limit_deviation_pct", 3.0)),
        max_abs_funding_8h_pct=float(mkt.get("max_abs_funding_8h_pct", 0.15)),
        velocity_window_sec=float(vel.get("window_sec", 60.0)),
        velocity_max_orders=int(vel.get("max_orders_per_window", 6)),
        velocity_global_max_orders=int(vel.get("global_max_orders_per_window", 20)),
        velocity_auto_kill_on_trip=bool(vel.get("auto_kill_on_trip", True)),
        hitl_proposal_ttl_sec=int(hitl.get("proposal_ttl_sec", 300)),
        hitl_require_totp=bool(hitl.get("require_totp_for_approval", True)),
        audit_checkpoint_every=max(1, int(audit.get("checkpoint_every", 50))),
    )
    if policy.max_leverage < 1 or policy.max_order_notional_usd <= 0:
        raise ValueError("Policy limits must be strictly positive")
    if policy.min_liq_stop_buffer_ratio < 1.1:
        raise ValueError("min_liq_stop_buffer_ratio must be >= 1.1")
    return policy
