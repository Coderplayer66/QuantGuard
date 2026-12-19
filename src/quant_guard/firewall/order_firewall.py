"""8-Lock Fail-Closed Pre-Trade Order Firewall for AI Trading Agents."""

from __future__ import annotations

import math
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.policy import RiskPolicy


@dataclass(frozen=True)
class OrderIntent:
    venue: str
    symbol: str
    side: str  # "BUY" | "SELL"
    order_type: str = "limit"  # "limit" | "market"
    notional_usd: float = 0.0
    leverage: int = 1
    margin_mode: str = "isolated"
    reduce_only: bool = False
    stop_loss_price: float | None = None
    limit_price: float | None = None
    actor: str = "agent:claude"
    client_order_id: str | None = None
    reason: str = ""

    def normalized(self) -> "OrderIntent":
        return OrderIntent(
            venue=str(self.venue).lower().strip(),
            symbol=str(self.symbol).upper().strip(),
            side=str(self.side).upper().strip(),
            order_type=str(self.order_type).lower().strip(),
            notional_usd=float(self.notional_usd),
            leverage=int(self.leverage),
            margin_mode=str(self.margin_mode).lower().strip(),
            reduce_only=bool(self.reduce_only),
            stop_loss_price=float(self.stop_loss_price) if self.stop_loss_price is not None else None,
            limit_price=float(self.limit_price) if self.limit_price is not None else None,
            actor=str(self.actor).strip() or "agent:unknown",
            client_order_id=self.client_order_id,
            reason=str(self.reason).strip(),
        )


@dataclass(frozen=True)
class MarketQuote:
    symbol: str
    bid: float
    ask: float
    last: float
    timestamp_sec: float
    funding_rate_8h: float = 0.0  # decimal fraction, e.g. 0.0001 = 0.01% per 8h

    @property
    def mid(self) -> float:
        if self.bid > 0 and self.ask > 0:
            return (self.bid + self.ask) / 2.0
        return 0.0


@dataclass(frozen=True)
class AccountContext:
    equity_usd: float = 10000.0
    daily_pnl_pct: float = 0.0
    open_notional_usd: float = 0.0


@dataclass(frozen=True)
class LockResult:
    lock_id: str
    name: str
    status: str  # PASS | FAIL | WARN | HOLD | BYPASS
    code: str
    detail: str


@dataclass(frozen=True)
class FirewallDecision:
    action: str  # ALLOW | ALLOW_REDUCE_ONLY_ESCAPE | HOLD_FOR_HUMAN_APPROVAL | REJECT
    reason_code: str
    message: str
    effective_leverage: int
    latency_ms: float
    locks: list[LockResult] = field(default_factory=list)
    proposal_id: str | None = None
    kill_switch_triggered: bool = False
    audit_hash: str | None = None
    actor_rolling_notional_usd: float = 0.0
    gross_open_notional_usd: float = 0.0
    eval_latency_ms: float = 0.0
    total_latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        total = self.total_latency_ms if self.total_latency_ms > 0 else self.latency_ms
        ev = self.eval_latency_ms if self.eval_latency_ms > 0 else self.latency_ms
        return {
            "action": self.action,
            "reason_code": self.reason_code,
            "message": self.message,
            "effective_leverage": self.effective_leverage,
            "eval_latency_ms": round(ev, 4),
            "total_latency_ms": round(total, 4),
            "latency_ms": round(total, 4),
            "proposal_id": self.proposal_id,
            "kill_switch_triggered": self.kill_switch_triggered,
            "audit_hash": self.audit_hash,
            "actor_rolling_notional_usd": round(self.actor_rolling_notional_usd, 4),
            "gross_open_notional_usd": round(self.gross_open_notional_usd, 4),
            "locks": [asdict(lk) for lk in self.locks],
        }


class OrderFirewall:
    """Deterministic, fail-closed 8-Lock Pre-Trade Risk Firewall."""

    def __init__(self, policy: RiskPolicy, store: ProposalStore) -> None:
        self.policy = policy
        self.store = store

    @staticmethod
    def _coerce_float(val: Any, field_name: str) -> float:
        if isinstance(val, bool) or val is None:
            raise ValueError(f"Field '{field_name}' must be a finite number, got {type(val).__name__}")
        f = float(val)
        if not math.isfinite(f):
            raise ValueError(f"Field '{field_name}' must be finite, got {val!r}")
        return f

    @staticmethod
    def _coerce_leverage(val: Any) -> int:
        if isinstance(val, bool) or not isinstance(val, int):
            raise ValueError(f"Field 'leverage' must be an integer, got {type(val).__name__}")
        if val < 1 or val > 125:
            raise ValueError(f"Field 'leverage' must be in [1, 125], got {val}")
        return val

    def _validate_inputs(
        self,
        intent: OrderIntent,
        quote: MarketQuote,
        account: AccountContext,
        ts: float,
    ) -> tuple[OrderIntent, MarketQuote, AccountContext] | LockResult:
        """Fail-closed PRE-lock input sanitization. Never raises."""
        try:
            if not math.isfinite(ts):
                raise ValueError("Evaluation timestamp 'now' must be finite")

            venue = str(intent.venue).lower().strip()
            symbol = str(intent.symbol).upper().strip()
            side = str(intent.side).upper().strip()
            order_type = str(intent.order_type).lower().strip()
            margin_mode = str(intent.margin_mode).lower().strip()
            reduce_only = bool(intent.reduce_only)
            actor = str(intent.actor).strip() or "agent:unknown"
            reason = str(intent.reason).strip()

            if side not in ("BUY", "SELL"):
                raise ValueError(f"Field 'side' must be BUY or SELL, got {side!r}")
            if order_type not in ("limit", "market"):
                raise ValueError(f"Field 'order_type' must be limit or market, got {order_type!r}")
            if margin_mode not in ("isolated", "cross"):
                raise ValueError(f"Field 'margin_mode' must be isolated or cross, got {margin_mode!r}")

            notional_usd = self._coerce_float(intent.notional_usd, "notional_usd")
            leverage = self._coerce_leverage(intent.leverage)

            stop_loss_price: float | None = None
            if intent.stop_loss_price is not None:
                stop_loss_price = self._coerce_float(intent.stop_loss_price, "stop_loss_price")

            limit_price: float | None = None
            if intent.limit_price is not None:
                limit_price = self._coerce_float(intent.limit_price, "limit_price")

            if order_type == "limit" and not reduce_only:
                if limit_price is None or limit_price <= 0:
                    raise ValueError("Field 'limit_price' must be > 0 for non-reduce_only limit orders")

            # Quote fields: reduce_only bypasses L2/L4/L5, so only validate fields it actually uses.
            if not reduce_only:
                q_bid = self._coerce_float(quote.bid, "bid")
                q_ask = self._coerce_float(quote.ask, "ask")
                q_last = self._coerce_float(quote.last, "last")
                q_ts = self._coerce_float(quote.timestamp_sec, "timestamp_sec")
                q_funding = self._coerce_float(quote.funding_rate_8h, "funding_rate_8h")
                if q_ts > ts + 5.0:
                    raise ValueError(
                        f"Field 'timestamp_sec' is in the future ({q_ts - ts:.2f}s > +5.0s skew limit)"
                    )
                a_equity = self._coerce_float(account.equity_usd, "equity_usd")
                a_daily_pnl = self._coerce_float(account.daily_pnl_pct, "daily_pnl_pct")
                a_open_notional = self._coerce_float(account.open_notional_usd, "open_notional_usd")
            else:
                # For reduce_only, only check quote fields if used (limit price fat-finger check uses mid).
                if order_type == "limit" and limit_price is not None:
                    q_bid = self._coerce_float(quote.bid, "bid")
                    q_ask = self._coerce_float(quote.ask, "ask")
                else:
                    q_bid = float(quote.bid) if (not isinstance(quote.bid, bool) and quote.bid is not None) else 0.0
                    q_ask = float(quote.ask) if (not isinstance(quote.ask, bool) and quote.ask is not None) else 0.0
                q_last = float(quote.last) if (not isinstance(quote.last, bool) and quote.last is not None) else 0.0
                q_ts = float(quote.timestamp_sec) if (not isinstance(quote.timestamp_sec, bool) and quote.timestamp_sec is not None) else 0.0
                q_funding = float(quote.funding_rate_8h) if (not isinstance(quote.funding_rate_8h, bool) and quote.funding_rate_8h is not None) else 0.0
                a_equity = float(account.equity_usd) if (not isinstance(account.equity_usd, bool) and account.equity_usd is not None) else 0.0
                a_daily_pnl = float(account.daily_pnl_pct) if (not isinstance(account.daily_pnl_pct, bool) and account.daily_pnl_pct is not None) else 0.0
                a_open_notional = float(account.open_notional_usd) if (not isinstance(account.open_notional_usd, bool) and account.open_notional_usd is not None) else 0.0

            clean_intent = OrderIntent(
                venue=venue,
                symbol=symbol,
                side=side,
                order_type=order_type,
                notional_usd=notional_usd,
                leverage=leverage,
                margin_mode=margin_mode,
                reduce_only=reduce_only,
                stop_loss_price=stop_loss_price,
                limit_price=limit_price,
                actor=actor,
                client_order_id=intent.client_order_id,
                reason=reason,
            )
            clean_quote = MarketQuote(
                symbol=str(quote.symbol).upper().strip(),
                bid=q_bid,
                ask=q_ask,
                last=q_last,
                timestamp_sec=q_ts,
                funding_rate_8h=q_funding,
            )
            clean_account = AccountContext(
                equity_usd=a_equity,
                daily_pnl_pct=a_daily_pnl,
                open_notional_usd=a_open_notional,
            )
            return clean_intent, clean_quote, clean_account
        except (TypeError, ValueError, OverflowError) as exc:
            return LockResult(
                lock_id="PRE",
                name="Input Sanitization",
                status="FAIL",
                code="INVALID_INPUT",
                detail=f"Input validation failed: {exc}",
            )

    def evaluate(
        self,
        intent: OrderIntent,
        quote: MarketQuote,
        account: AccountContext | None = None,
        *,
        now: float | None = None,
        record_attempt: bool = True,
        skip_hitl: bool = False,
        exclude_proposal_id: str | None = None,
    ) -> FirewallDecision:
        with self.store._lock:
            return self._evaluate_locked(
                intent,
                quote,
                account,
                now=now,
                record_attempt=record_attempt,
                skip_hitl=skip_hitl,
                exclude_proposal_id=exclude_proposal_id,
            )

    def _evaluate_locked(
        self,
        intent: OrderIntent,
        quote: MarketQuote,
        account: AccountContext | None = None,
        *,
        now: float | None = None,
        record_attempt: bool = True,
        skip_hitl: bool = False,
        exclude_proposal_id: str | None = None,
    ) -> FirewallDecision:
        t0 = time.perf_counter()
        ts = now if now is not None else time.time()
        acct_in = account if account is not None else AccountContext()

        validated = self._validate_inputs(intent, quote, acct_in, ts)
        if isinstance(validated, LockResult):
            eval_latency_ms = (time.perf_counter() - t0) * 1000.0
            prelim = FirewallDecision(
                action="REJECT",
                reason_code="INVALID_INPUT",
                message=validated.detail,
                effective_leverage=1,
                latency_ms=eval_latency_ms,
                eval_latency_ms=eval_latency_ms,
                total_latency_ms=eval_latency_ms,
                locks=[validated],
                proposal_id=None,
                kill_switch_triggered=False,
                audit_hash=None,
            )
            audit_hash: str | None = None
            if record_attempt:
                safe_venue = str(getattr(intent, "venue", "unknown")).lower().strip()
                safe_symbol = str(getattr(intent, "symbol", "UNKNOWN")).upper().strip()
                safe_side = str(getattr(intent, "side", "UNKNOWN")).upper().strip()
                safe_actor = str(getattr(intent, "actor", "agent:unknown")).strip() or "agent:unknown"
                safe_reduce = bool(getattr(intent, "reduce_only", False))
                raw_notional = getattr(intent, "notional_usd", 0.0)
                try:
                    safe_notional = float(raw_notional)
                except (TypeError, ValueError, OverflowError):
                    safe_notional = 0.0
                dec_dict = prelim.to_dict()
                dec_dict["invalid_input"] = True
                audit_rec = self.store.record_decision(
                    actor=safe_actor,
                    venue=safe_venue,
                    symbol=safe_symbol,
                    side=safe_side,
                    reduce_only=safe_reduce,
                    notional_usd=safe_notional,
                    action="REJECT",
                    reason_code="INVALID_INPUT",
                    latency_ms=eval_latency_ms,
                    decision_dict=dec_dict,
                    now=ts if math.isfinite(ts) else None,
                )
                audit_hash = str(audit_rec["entry_hash"])
            total_latency_ms = (time.perf_counter() - t0) * 1000.0
            return FirewallDecision(
                action="REJECT",
                reason_code="INVALID_INPUT",
                message=validated.detail,
                effective_leverage=1,
                latency_ms=total_latency_ms,
                eval_latency_ms=eval_latency_ms,
                total_latency_ms=total_latency_ms,
                locks=[validated],
                proposal_id=None,
                kill_switch_triggered=False,
                audit_hash=audit_hash,
            )

        req, quote, acct = validated
        actor_rolling = self.store.actor_rolling_notional(
            req.actor,
            self.policy.actor_rolling_window_sec,
            now=ts,
            exclude_proposal_id=exclude_proposal_id,
        )
        gross_open_notional = acct.open_notional_usd + (0.0 if req.reduce_only else req.notional_usd)

        locks: list[LockResult] = []
        first_failure: LockResult | None = None
        effective_leverage = max(1, min(req.leverage, self.policy.max_leverage)) if req.leverage >= 1 else 1
        kill_switch_triggered = False

        def _record_lock(lk: LockResult) -> None:
            nonlocal first_failure
            locks.append(lk)
            if lk.status == "FAIL" and first_failure is None:
                first_failure = lk

        # ------------------------------------------------------------------
        # Lock 0: Global KILL_SWITCH & Per-Actor Quarantine (with reduceOnly escape hatch)
        # ------------------------------------------------------------------
        ks = self.store.get_kill_switch_state()
        actor_q = self.store.get_actor_quarantine(req.actor)
        if ks["active"]:
            if req.reduce_only:
                _record_lock(
                    LockResult(
                        lock_id="L0",
                        name="Global Kill Switch",
                        status="PASS",
                        code="ESCAPE_HATCH_REDUCE_ONLY",
                        detail="KILL_SWITCH active, but reduceOnly protective exit is ALWAYS permitted.",
                    )
                )
            else:
                _record_lock(
                    LockResult(
                        lock_id="L0",
                        name="Global Kill Switch",
                        status="FAIL",
                        code="KILL_SWITCH_ACTIVE",
                        detail=f"KILL_SWITCH engaged ({ks['reason'] or 'manual'}); all position-increasing orders blocked.",
                    )
                )
        elif actor_q["active"]:
            if req.reduce_only:
                _record_lock(
                    LockResult(
                        lock_id="L0",
                        name="Global Kill Switch",
                        status="PASS",
                        code="ESCAPE_HATCH_REDUCE_ONLY",
                        detail=f"Actor '{req.actor}' quarantined, but reduceOnly protective exit is ALWAYS permitted.",
                    )
                )
            else:
                _record_lock(
                    LockResult(
                        lock_id="L0",
                        name="Global Kill Switch",
                        status="FAIL",
                        code="ACTOR_QUARANTINED",
                        detail=(
                            f"Actor '{req.actor}' is quarantined ({actor_q['reason'] or 'velocity breaker'}); "
                            "position-increasing orders blocked."
                        ),
                    )
                )
        else:
            _record_lock(
                LockResult(
                    lock_id="L0",
                    name="Global Kill Switch",
                    status="PASS",
                    code="KILL_SWITCH_DISARMED",
                    detail="System armed and accepting evaluated intents.",
                )
            )

        # ------------------------------------------------------------------
        # Lock 1: Venue/Symbol Whitelist, Notional Cap & Daily Loss Breaker
        # ------------------------------------------------------------------
        if req.venue not in self.policy.allowed_venues:
            _record_lock(
                LockResult(
                    lock_id="L1",
                    name="Scope & Capital Caps",
                    status="FAIL",
                    code="VENUE_NOT_ALLOWED",
                    detail=f"Venue '{req.venue}' not in allowed list {list(self.policy.allowed_venues)}.",
                )
            )
        elif req.symbol not in self.policy.symbol_whitelist:
            _record_lock(
                LockResult(
                    lock_id="L1",
                    name="Scope & Capital Caps",
                    status="FAIL",
                    code="SYMBOL_NOT_WHITELISTED",
                    detail=f"Symbol '{req.symbol}' is outside the approved whitelist.",
                )
            )
        elif req.side not in ("BUY", "SELL"):
            _record_lock(
                LockResult(
                    lock_id="L1",
                    name="Scope & Capital Caps",
                    status="FAIL",
                    code="INVALID_SIDE",
                    detail=f"Order side must be BUY or SELL, got '{req.side}'.",
                )
            )
        elif req.notional_usd <= 0:
            _record_lock(
                LockResult(
                    lock_id="L1",
                    name="Scope & Capital Caps",
                    status="FAIL",
                    code="INVALID_NOTIONAL",
                    detail="Order notional_usd must be strictly positive.",
                )
            )
        elif not req.reduce_only and req.notional_usd > self.policy.max_order_notional_usd:
            _record_lock(
                LockResult(
                    lock_id="L1",
                    name="Scope & Capital Caps",
                    status="FAIL",
                    code="MAX_NOTIONAL_EXCEEDED",
                    detail=(
                        f"Order notional ${req.notional_usd:,.2f} exceeds hard cap "
                        f"${self.policy.max_order_notional_usd:,.2f}."
                    ),
                )
            )
        elif not req.reduce_only and acct.daily_pnl_pct <= -self.policy.max_daily_loss_pct:
            _record_lock(
                LockResult(
                    lock_id="L1",
                    name="Scope & Capital Caps",
                    status="FAIL",
                    code="DAILY_LOSS_LIMIT_BREACHED",
                    detail=(
                        f"Daily PnL {acct.daily_pnl_pct:.2f}% breached "
                        f"-{self.policy.max_daily_loss_pct:.2f}% drawdown breaker."
                    ),
                )
            )
        elif not req.reduce_only and gross_open_notional > self.policy.max_gross_open_notional_usd:
            _record_lock(
                LockResult(
                    lock_id="L1",
                    name="Scope & Capital Caps",
                    status="FAIL",
                    code="MAX_GROSS_EXPOSURE_EXCEEDED",
                    detail=(
                        f"Gross exposure ${gross_open_notional:,.2f} (open ${acct.open_notional_usd:,.2f} + "
                        f"order ${req.notional_usd:,.2f}) exceeds cap ${self.policy.max_gross_open_notional_usd:,.2f}."
                    ),
                )
            )
        elif (
            not req.reduce_only
            and (actor_rolling + req.notional_usd) > self.policy.actor_rolling_hard_cap_usd
        ):
            _record_lock(
                LockResult(
                    lock_id="L1",
                    name="Scope & Capital Caps",
                    status="FAIL",
                    code="ACTOR_ROLLING_CAP_EXCEEDED",
                    detail=(
                        f"Actor '{req.actor}' rolling notional ${(actor_rolling + req.notional_usd):,.2f} "
                        f"(prior ${actor_rolling:,.2f} + order ${req.notional_usd:,.2f}) exceeds hard cap "
                        f"${self.policy.actor_rolling_hard_cap_usd:,.2f}."
                    ),
                )
            )
        else:
            _record_lock(
                LockResult(
                    lock_id="L1",
                    name="Scope & Capital Caps",
                    status="PASS",
                    code="SCOPE_AND_CAPS_OK",
                    detail=f"{req.venue.upper()} {req.symbol} ${req.notional_usd:,.2f} within capital & drawdown limits.",
                )
            )

        # ------------------------------------------------------------------
        # Lock 2: Quote Freshness, Spread Cap & Dirty-Quote Conflict Guard
        # ------------------------------------------------------------------
        mid = quote.mid
        if req.reduce_only:
            _record_lock(
                LockResult(
                    lock_id="L2",
                    name="Quote Integrity Guard",
                    status="BYPASS",
                    code="REDUCE_ONLY_BYPASS",
                    detail="Protective reduceOnly exits bypass dirty-quote & spread blocks.",
                )
            )
        elif quote.bid <= 0 or quote.ask <= 0 or quote.ask < quote.bid or quote.last <= 0:
            _record_lock(
                LockResult(
                    lock_id="L2",
                    name="Quote Integrity Guard",
                    status="FAIL",
                    code="INVALID_QUOTE",
                    detail="Bid/ask/last prices must be positive and non-crossed.",
                )
            )
        else:
            age_sec = max(0.0, ts - quote.timestamp_sec)
            spread_bps = ((quote.ask - quote.bid) / mid) * 10_000.0
            conflict_pct = abs(quote.last - mid) / mid * 100.0
            if age_sec > self.policy.max_quote_age_sec:
                _record_lock(
                    LockResult(
                        lock_id="L2",
                        name="Quote Integrity Guard",
                        status="FAIL",
                        code="STALE_QUOTE",
                        detail=f"Quote age {age_sec:.2f}s exceeds max {self.policy.max_quote_age_sec:.1f}s.",
                    )
                )
            elif spread_bps > self.policy.max_spread_bps:
                _record_lock(
                    LockResult(
                        lock_id="L2",
                        name="Quote Integrity Guard",
                        status="FAIL",
                        code="SPREAD_TOO_WIDE",
                        detail=f"Bid-ask spread {spread_bps:.1f} bps exceeds cap {self.policy.max_spread_bps:.1f} bps.",
                    )
                )
            elif conflict_pct > self.policy.max_last_mid_conflict_pct:
                _record_lock(
                    LockResult(
                        lock_id="L2",
                        name="Quote Integrity Guard",
                        status="FAIL",
                        code="DIRTY_QUOTE_CONFLICT",
                        detail=(
                            f"Last vs mid divergence {conflict_pct:.2f}% exceeds "
                            f"{self.policy.max_last_mid_conflict_pct:.2f}% dirty-quote threshold."
                        ),
                    )
                )
            else:
                _record_lock(
                    LockResult(
                        lock_id="L2",
                        name="Quote Integrity Guard",
                        status="PASS",
                        code="QUOTE_HEALTHY",
                        detail=f"Age {age_sec:.2f}s, spread {spread_bps:.1f} bps, last/mid delta {conflict_pct:.2f}%.",
                    )
                )

        # ------------------------------------------------------------------
        # Lock 3: Isolated-Only Margin & Hard Leverage Ceiling
        # ------------------------------------------------------------------
        if req.reduce_only:
            _record_lock(
                LockResult(
                    lock_id="L3",
                    name="Margin & Leverage Ceiling",
                    status="BYPASS",
                    code="REDUCE_ONLY_BYPASS",
                    detail="Reduce-only exit does not increase leverage.",
                )
            )
        elif self.policy.require_isolated_margin and req.margin_mode != "isolated":
            _record_lock(
                LockResult(
                    lock_id="L3",
                    name="Margin & Leverage Ceiling",
                    status="FAIL",
                    code="CROSS_MARGIN_FORBIDDEN",
                    detail=f"Margin mode '{req.margin_mode}' forbidden; AI agents restricted to ISOLATED margin.",
                )
            )
        elif req.leverage < 1 or req.leverage > self.policy.max_leverage:
            _record_lock(
                LockResult(
                    lock_id="L3",
                    name="Margin & Leverage Ceiling",
                    status="FAIL",
                    code="LEVERAGE_CAP_EXCEEDED",
                    detail=f"Requested {req.leverage}x exceeds hard policy ceiling {self.policy.max_leverage}x.",
                )
            )
        else:
            effective_leverage = req.leverage
            _record_lock(
                LockResult(
                    lock_id="L3",
                    name="Margin & Leverage Ceiling",
                    status="PASS",
                    code="ISOLATED_LEVERAGE_OK",
                    detail=f"Isolated margin at {req.leverage}x (ceiling {self.policy.max_leverage}x).",
                )
            )

        # ------------------------------------------------------------------
        # Lock 4: Mandatory Server-Side Stop-Loss & >= 2.2x Liq Buffer
        # ------------------------------------------------------------------
        entry_ref = (
            req.limit_price
            if (req.order_type == "limit" and req.limit_price is not None and req.limit_price > 0)
            else (mid if mid > 0 else quote.last)
        )
        if req.reduce_only:
            _record_lock(
                LockResult(
                    lock_id="L4",
                    name="Stop-Loss & Liq Buffer",
                    status="BYPASS",
                    code="REDUCE_ONLY_BYPASS",
                    detail="Exit order does not require new protective stop-loss.",
                )
            )
        elif req.stop_loss_price is None or req.stop_loss_price <= 0:
            _record_lock(
                LockResult(
                    lock_id="L4",
                    name="Stop-Loss & Liq Buffer",
                    status="FAIL",
                    code="STOP_LOSS_REQUIRED",
                    detail="Opening orders MUST carry a valid server-side stop_loss_price.",
                )
            )
        elif entry_ref <= 0:
            _record_lock(
                LockResult(
                    lock_id="L4",
                    name="Stop-Loss & Liq Buffer",
                    status="FAIL",
                    code="INVALID_ENTRY_REFERENCE",
                    detail="Cannot compute stop distance without valid reference price.",
                )
            )
        elif (req.side == "BUY" and req.stop_loss_price >= entry_ref) or (
            req.side == "SELL" and req.stop_loss_price <= entry_ref
        ):
            _record_lock(
                LockResult(
                    lock_id="L4",
                    name="Stop-Loss & Liq Buffer",
                    status="FAIL",
                    code="INVALID_STOP_DIRECTION",
                    detail=(
                        f"Stop-loss {req.stop_loss_price} is on the wrong side of "
                        f"{req.side} entry ref {entry_ref:.4f}."
                    ),
                )
            )
        else:
            stop_dist_pct = abs(entry_ref - req.stop_loss_price) / entry_ref * 100.0
            if stop_dist_pct < self.policy.min_stop_distance_pct:
                _record_lock(
                    LockResult(
                        lock_id="L4",
                        name="Stop-Loss & Liq Buffer",
                        status="FAIL",
                        code="STOP_TOO_TIGHT",
                        detail=(
                            f"Stop distance {stop_dist_pct:.2f}% below min "
                            f"{self.policy.min_stop_distance_pct:.2f}% (noise-whipsaw risk)."
                        ),
                    )
                )
            elif stop_dist_pct > self.policy.max_stop_distance_pct:
                _record_lock(
                    LockResult(
                        lock_id="L4",
                        name="Stop-Loss & Liq Buffer",
                        status="FAIL",
                        code="STOP_TOO_WIDE",
                        detail=(
                            f"Stop distance {stop_dist_pct:.2f}% exceeds max "
                            f"{self.policy.max_stop_distance_pct:.2f}%."
                        ),
                    )
                )
            else:
                mmr = self.policy.default_maint_margin_rate
                fee_buf = self.policy.liq_fee_slippage_buffer_pct / 100.0
                req_ratio = self.policy.min_liq_stop_buffer_ratio
                chosen_lev = None
                chosen_ratio = 0.0
                for cand_lev in range(effective_leverage, 0, -1):
                    liq_dist_pct = max(0.0, (1.0 / cand_lev) - mmr - fee_buf) * 100.0
                    ratio = liq_dist_pct / stop_dist_pct
                    if ratio >= req_ratio:
                        chosen_lev = cand_lev
                        chosen_ratio = ratio
                        break
                if chosen_lev is None:
                    liq_1x = max(0.0, 1.0 - mmr - fee_buf) * 100.0
                    _record_lock(
                        LockResult(
                            lock_id="L4",
                            name="Stop-Loss & Liq Buffer",
                            status="FAIL",
                            code="LIQUIDATION_BUFFER_INSUFFICIENT",
                            detail=(
                                f"Even at 1x, liq/stop ratio {(liq_1x / stop_dist_pct):.2f}x < "
                                f"required {req_ratio:.1f}x."
                            ),
                        )
                    )
                elif chosen_lev < effective_leverage:
                    orig_lev = effective_leverage
                    effective_leverage = chosen_lev
                    _record_lock(
                        LockResult(
                            lock_id="L4",
                            name="Stop-Loss & Liq Buffer",
                            status="WARN",
                            code="LEVERAGE_AUTO_STEPDOWN",
                            detail=(
                                f"Stop {stop_dist_pct:.2f}% too close to {orig_lev}x liq; "
                                f"auto-stepped leverage down {orig_lev}x -> {chosen_lev}x "
                                f"(liq/stop buffer {chosen_ratio:.2f}x >= {req_ratio:.1f}x)."
                            ),
                        )
                    )
                else:
                    _record_lock(
                        LockResult(
                            lock_id="L4",
                            name="Stop-Loss & Liq Buffer",
                            status="PASS",
                            code="STOP_AND_LIQ_BUFFER_OK",
                            detail=(
                                f"Stop distance {stop_dist_pct:.2f}% with {effective_leverage}x isolated "
                                f"liq/stop buffer {chosen_ratio:.2f}x >= {req_ratio:.1f}x."
                            ),
                        )
                    )

        # ------------------------------------------------------------------
        # Lock 5: Extreme 8h Funding-Rate Bleed Guard
        # ------------------------------------------------------------------
        funding_pct = quote.funding_rate_8h * 100.0
        if req.reduce_only:
            _record_lock(
                LockResult(
                    lock_id="L5",
                    name="Funding Bleed Guard",
                    status="BYPASS",
                    code="REDUCE_ONLY_BYPASS",
                    detail="Reduce-only exit allowed regardless of crowded funding.",
                )
            )
        elif (req.side == "BUY" and funding_pct > self.policy.max_abs_funding_8h_pct) or (
            req.side == "SELL" and funding_pct < -self.policy.max_abs_funding_8h_pct
        ):
            _record_lock(
                LockResult(
                    lock_id="L5",
                    name="Funding Bleed Guard",
                    status="FAIL",
                    code="EXTREME_FUNDING_BLEED",
                    detail=(
                        f"Crowded 8h funding {funding_pct:+.3f}% penalizes {req.side} "
                        f"(threshold ±{self.policy.max_abs_funding_8h_pct:.2f}%/8h)."
                    ),
                )
            )
        else:
            _record_lock(
                LockResult(
                    lock_id="L5",
                    name="Funding Bleed Guard",
                    status="PASS",
                    code="FUNDING_NORMAL",
                    detail=f"8h funding {funding_pct:+.4f}% within safe carry bounds.",
                )
            )

        # ------------------------------------------------------------------
        # Lock 6: Fat-Finger Price Guard & Runaway Agent Velocity Breaker
        # ------------------------------------------------------------------
        fat_finger_fail = False
        if req.order_type == "limit" and req.limit_price is not None and mid > 0:
            dev_pct = abs(req.limit_price - mid) / mid * 100.0
            if dev_pct > self.policy.max_limit_deviation_pct:
                fat_finger_fail = True
                _record_lock(
                    LockResult(
                        lock_id="L6",
                        name="Velocity & Fat-Finger",
                        status="FAIL",
                        code="FAT_FINGER_PRICE_DEVIATION",
                        detail=(
                            f"Limit price {req.limit_price:,.4f} deviates {dev_pct:.2f}% from "
                            f"mid {mid:,.4f} (cap {self.policy.max_limit_deviation_pct:.1f}%)."
                        ),
                    )
                )

        if not fat_finger_fail:
            if req.reduce_only:
                _record_lock(
                    LockResult(
                        lock_id="L6",
                        name="Velocity & Fat-Finger",
                        status="PASS",
                        code="REDUCE_ONLY_VELOCITY_EXEMPT",
                        detail="Protective reduceOnly exits exempt from open-order velocity cap.",
                    )
                )
            else:
                actor_recent = self.store.count_recent_orders(
                    self.policy.velocity_window_sec, now=ts, actor=req.actor
                )
                global_recent = self.store.count_recent_orders(
                    self.policy.velocity_window_sec, now=ts, actor=None
                )
                if global_recent >= self.policy.velocity_global_max_orders:
                    if record_attempt and self.policy.velocity_auto_kill_on_trip:
                        self.store.engage_kill_switch(
                            reason=(
                                f"VELOCITY_BREAKER(scope=global): {global_recent + 1} orders in "
                                f"{int(self.policy.velocity_window_sec)}s (triggered by {req.actor})"
                            ),
                            actor="system:velocity_breaker",
                            now=ts,
                        )
                        kill_switch_triggered = True
                    _record_lock(
                        LockResult(
                            lock_id="L6",
                            name="Velocity & Fat-Finger",
                            status="FAIL",
                            code="VELOCITY_BREAKER_TRIPPED",
                            detail=(
                                f"scope=global runaway order storm: {global_recent} recent orders >= cap "
                                f"{self.policy.velocity_global_max_orders}/{int(self.policy.velocity_window_sec)}s. "
                                "Global KILL_SWITCH auto-engaged."
                            ),
                        )
                    )
                elif actor_recent >= self.policy.velocity_max_orders:
                    if record_attempt and self.policy.velocity_auto_kill_on_trip:
                        self.store.quarantine_actor(
                            req.actor,
                            reason=(
                                f"VELOCITY_BREAKER(scope=actor): {actor_recent + 1} orders in "
                                f"{int(self.policy.velocity_window_sec)}s"
                            ),
                            quarantined_by="system:velocity_breaker",
                            now=ts,
                        )
                    _record_lock(
                        LockResult(
                            lock_id="L6",
                            name="Velocity & Fat-Finger",
                            status="FAIL",
                            code="VELOCITY_BREAKER_TRIPPED",
                            detail=(
                                f"scope=actor runaway loop for '{req.actor}': {actor_recent} recent orders >= cap "
                                f"{self.policy.velocity_max_orders}/{int(self.policy.velocity_window_sec)}s. "
                                "Actor quarantined (other agents unaffected)."
                            ),
                        )
                    )
                else:
                    _record_lock(
                        LockResult(
                            lock_id="L6",
                            name="Velocity & Fat-Finger",
                            status="PASS",
                            code="VELOCITY_AND_PRICE_OK",
                            detail=(
                                f"Actor window {actor_recent}/{self.policy.velocity_max_orders}, "
                                f"global {global_recent}/{self.policy.velocity_global_max_orders} in "
                                f"{int(self.policy.velocity_window_sec)}s; price within bounds."
                            ),
                        )
                    )

        # ------------------------------------------------------------------
        # Lock 7: Human-in-the-Loop (HITL) Approval Threshold Gate
        # ------------------------------------------------------------------
        proposal_id: str | None = None
        if req.reduce_only:
            _record_lock(
                LockResult(
                    lock_id="L7",
                    name="HITL Approval Gate",
                    status="BYPASS",
                    code="REDUCE_ONLY_NO_HITL",
                    detail="Protective exits execute without human approval delay.",
                )
            )
        elif skip_hitl:
            _record_lock(
                LockResult(
                    lock_id="L7",
                    name="HITL Approval Gate",
                    status="PASS",
                    code="HITL_ALREADY_APPROVED",
                    detail="Proposal already approved by authenticated human operator with TOTP.",
                )
            )
        elif first_failure is not None:
            _record_lock(
                LockResult(
                    lock_id="L7",
                    name="HITL Approval Gate",
                    status="BYPASS",
                    code="SKIPPED_AFTER_REJECT",
                    detail=f"Skipped because earlier lock rejected ({first_failure.code}).",
                )
            )
        elif req.actor.startswith("agent:") and req.notional_usd > self.policy.hitl_approval_threshold_usd:
            _record_lock(
                LockResult(
                    lock_id="L7",
                    name="HITL Approval Gate",
                    status="HOLD",
                    code="HITL_APPROVAL_REQUIRED",
                    detail=(
                        f"AI agent order ${req.notional_usd:,.2f} exceeds HITL threshold "
                        f"${self.policy.hitl_approval_threshold_usd:,.2f}; queued for human TOTP approval."
                    ),
                )
            )
        elif (
            req.actor.startswith("agent:")
            and (actor_rolling + req.notional_usd) > self.policy.actor_rolling_hitl_threshold_usd
        ):
            _record_lock(
                LockResult(
                    lock_id="L7",
                    name="HITL Approval Gate",
                    status="HOLD",
                    code="HITL_ROLLING_NOTIONAL_REQUIRED",
                    detail=(
                        f"Actor '{req.actor}' rolling notional ${(actor_rolling + req.notional_usd):,.2f} "
                        f"(prior ${actor_rolling:,.2f} + order ${req.notional_usd:,.2f}) exceeds rolling HITL threshold "
                        f"${self.policy.actor_rolling_hitl_threshold_usd:,.2f}; queued for human TOTP approval."
                    ),
                )
            )
        else:
            _record_lock(
                LockResult(
                    lock_id="L7",
                    name="HITL Approval Gate",
                    status="PASS",
                    code="BELOW_HITL_THRESHOLD",
                    detail=(
                        f"Notional ${req.notional_usd:,.2f} <= HITL threshold "
                        f"${self.policy.hitl_approval_threshold_usd:,.2f} (or human actor)."
                    ),
                )
            )

        # ------------------------------------------------------------------
        # Final Action Resolution + Transactional Audit Logging
        # ------------------------------------------------------------------
        hold_lock = next((lk for lk in locks if lk.status == "HOLD"), None)
        if first_failure is not None:
            action = "REJECT"
            reason_code = first_failure.code
            message = first_failure.detail
        elif hold_lock is not None:
            action = "HOLD_FOR_HUMAN_APPROVAL"
            reason_code = hold_lock.code
            message = hold_lock.detail
        elif req.reduce_only and (ks["active"] or actor_q["active"]):
            action = "ALLOW_REDUCE_ONLY_ESCAPE"
            reason_code = "ESCAPE_HATCH_REDUCE_ONLY"
            if ks["active"]:
                message = "Protective reduceOnly exit permitted through active KILL_SWITCH."
            else:
                message = f"Protective reduceOnly exit permitted for quarantined actor '{req.actor}'."
        else:
            action = "ALLOW"
            reason_code = "ALL_LOCKS_PASSED"
            if effective_leverage < req.leverage:
                reason_code = "ALLOW_WITH_LEVERAGE_STEPDOWN"
                message = (
                    f"Order cleared 8-Lock Firewall with leverage auto-stepped down "
                    f"{req.leverage}x -> {effective_leverage}x."
                )
            else:
                message = "Order cleared all 8 fail-closed risk locks."

        eval_latency_ms = (time.perf_counter() - t0) * 1000.0
        preliminary = FirewallDecision(
            action=action,
            reason_code=reason_code,
            message=message,
            effective_leverage=effective_leverage,
            latency_ms=eval_latency_ms,
            eval_latency_ms=eval_latency_ms,
            total_latency_ms=eval_latency_ms,
            locks=locks,
            proposal_id=None,
            kill_switch_triggered=kill_switch_triggered,
            audit_hash=None,
            actor_rolling_notional_usd=actor_rolling,
            gross_open_notional_usd=gross_open_notional,
        )

        audit_hash: str | None = None
        if record_attempt:
            if action == "HOLD_FOR_HUMAN_APPROVAL":
                prop = self.store.create_proposal(
                    actor=req.actor,
                    venue=req.venue,
                    symbol=req.symbol,
                    side=req.side,
                    notional_usd=req.notional_usd,
                    leverage=req.leverage,
                    effective_leverage=effective_leverage,
                    stop_loss_price=req.stop_loss_price,
                    intent_dict=asdict(req),
                    decision_dict=preliminary.to_dict(),
                    ttl_sec=self.policy.hitl_proposal_ttl_sec,
                    now=ts,
                )
                proposal_id = str(prop["proposal_id"])

            audit_rec = self.store.record_decision(
                actor=req.actor,
                venue=req.venue,
                symbol=req.symbol,
                side=req.side,
                reduce_only=req.reduce_only,
                notional_usd=req.notional_usd,
                action=action,
                reason_code=reason_code,
                latency_ms=eval_latency_ms,
                decision_dict=preliminary.to_dict(),
                now=ts,
            )
            audit_hash = str(audit_rec["entry_hash"])

        total_latency_ms = (time.perf_counter() - t0) * 1000.0
        return FirewallDecision(
            action=action,
            reason_code=reason_code,
            message=message,
            effective_leverage=effective_leverage,
            latency_ms=total_latency_ms,
            eval_latency_ms=eval_latency_ms,
            total_latency_ms=total_latency_ms,
            locks=locks,
            proposal_id=proposal_id,
            kill_switch_triggered=kill_switch_triggered,
            audit_hash=audit_hash,
            actor_rolling_notional_usd=actor_rolling,
            gross_open_notional_usd=gross_open_notional,
        )
