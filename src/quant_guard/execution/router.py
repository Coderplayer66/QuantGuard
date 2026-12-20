"""Authoritative Paper ledger, PaperExecutor, testnet-only TestnetExecutor, and ExecutionRouter.

HARD SAFETY RULE (C1): Mainnet order URLs are strictly forbidden and refused in code.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import urllib.parse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Protocol

import httpx

from quant_guard.firewall.order_firewall import (
    AccountContext,
    FirewallDecision,
    OrderFirewall,
    OrderIntent,
)
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.market.provider import MarketDataProvider, MarketDataUnavailable, to_okx_inst_id
from quant_guard.vendor_prism.security.api_scope_auditor import audit_exchange_api_permissions
from quant_guard.vendor_prism.venues.base import TransportFn

# Hardcoded testnet/simulated-trading base URL allowlist (NO mainnet order endpoints!)
TESTNET_BASE_URL_ALLOWLIST: dict[str, str] = {
    "binance": "https://testnet.binancefuture.com",
    "bybit": "https://api-testnet.bybit.com",
    "okx": "https://www.okx.com",  # MUST include header x-simulated-trading: 1
}


def _utc_iso(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _utc_day(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.strftime("%Y-%m-%d")


def _redact(text: str, secrets_list: tuple[str, ...]) -> str:
    out = str(text)
    for sec in secrets_list:
        if sec and len(sec) >= 4:
            out = out.replace(sec, "[REDACTED]")
    return out


@dataclass(frozen=True)
class ExecutionReport:
    ok: bool
    status: str  # FILLED | RESTING | REJECTED | STOP_PLACEMENT_FAILED_FLATTENED | ERROR
    executor_mode: str  # PAPER | TESTNET
    venue: str
    symbol: str
    side: str
    reduce_only: bool
    notional_usd: float
    leverage: int
    fill_price: float | None
    stop_loss_price: float | None
    stop_order_id: str | None
    order_id: str | None
    client_order_id: str | None
    detail: str
    ts_utc: str
    idempotent_replay: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AccountProvider(Protocol):
    def get_account(self, venue: str) -> AccountContext: ...


class Executor(Protocol):
    mode: str

    def place(
        self,
        intent: OrderIntent,
        decision: FirewallDecision,
        quote: Any,
        *,
        now: float | None = None,
    ) -> ExecutionReport: ...


def _ensure_execution_schema(store: ProposalStore) -> None:
    with store._lock:
        conn = store._get_conn()
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS paper_positions (
                venue TEXT NOT NULL,
                symbol TEXT NOT NULL,
                side TEXT NOT NULL,
                qty REAL NOT NULL,
                notional_usd REAL NOT NULL,
                entry_price REAL NOT NULL,
                leverage INTEGER NOT NULL,
                stop_loss_price REAL,
                updated_at REAL NOT NULL,
                updated_at_utc TEXT NOT NULL,
                PRIMARY KEY (venue, symbol)
            );

            CREATE TABLE IF NOT EXISTS paper_fills (
                fill_id TEXT PRIMARY KEY,
                order_id TEXT NOT NULL,
                client_order_id TEXT,
                venue TEXT NOT NULL,
                symbol TEXT NOT NULL,
                side TEXT NOT NULL,
                reduce_only INTEGER NOT NULL,
                qty REAL NOT NULL,
                notional_usd REAL NOT NULL,
                fill_price REAL NOT NULL,
                leverage INTEGER NOT NULL,
                realized_pnl_usd REAL NOT NULL,
                ts REAL NOT NULL,
                ts_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS paper_stop_orders (
                stop_id TEXT PRIMARY KEY,
                venue TEXT NOT NULL,
                symbol TEXT NOT NULL,
                side TEXT NOT NULL,
                trigger_price REAL NOT NULL,
                qty REAL NOT NULL,
                status TEXT NOT NULL,
                created_at REAL NOT NULL,
                triggered_at REAL
            );

            CREATE TABLE IF NOT EXISTS executions (
                actor TEXT NOT NULL,
                client_order_id TEXT NOT NULL,
                intent_hash TEXT NOT NULL,
                proposal_id TEXT,
                venue TEXT NOT NULL,
                symbol TEXT NOT NULL,
                side TEXT NOT NULL,
                reduce_only INTEGER NOT NULL,
                status TEXT NOT NULL,
                report_json TEXT NOT NULL,
                created_at REAL NOT NULL,
                created_at_utc TEXT NOT NULL,
                PRIMARY KEY (actor, client_order_id)
            );
            """
        )


def _intent_fingerprint(intent: OrderIntent) -> str:
    core = {
        "venue": str(intent.venue).lower().strip(),
        "symbol": str(intent.symbol).upper().strip(),
        "side": str(intent.side).upper().strip(),
        "order_type": str(intent.order_type).lower().strip(),
        "notional_usd": round(float(intent.notional_usd), 4) if isinstance(intent.notional_usd, (int, float)) else str(intent.notional_usd),
        "leverage": intent.leverage,
        "margin_mode": str(intent.margin_mode).lower().strip(),
        "reduce_only": bool(intent.reduce_only),
        "stop_loss_price": intent.stop_loss_price,
        "limit_price": intent.limit_price,
    }
    raw = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class IdempotencyConflictError(ValueError):
    """Raised when the same (actor, client_order_id) is reused with a different intent."""


def _reserve_idempotent(
    store: ProposalStore,
    intent: OrderIntent,
    *,
    proposal_id: str | None = None,
    now: float | None = None,
) -> tuple[str, ExecutionReport | dict[str, Any] | None]:
    if not intent.client_order_id:
        return "NO_CID", None
    actor = str(intent.actor).strip() or "agent:unknown"
    cid = str(intent.client_order_id).strip()
    fp = _intent_fingerprint(intent)
    ts = now if now is not None else time.time()
    ts_utc = _utc_iso(ts)

    with store._lock:
        conn = store._get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT intent_hash, status, report_json FROM executions WHERE actor = ? AND client_order_id = ?",
                (actor, cid),
            ).fetchone()
            if row is not None:
                if str(row["intent_hash"]) != fp:
                    conn.execute("ROLLBACK")
                    raise IdempotencyConflictError(
                        f"IDEMPOTENCY_CONFLICT: client_order_id '{cid}' already bound to a different intent"
                    )
                status = str(row["status"])
                if status == "IN_FLIGHT":
                    conn.execute("ROLLBACK")
                    return "IN_FLIGHT", None
                if status == "HOLD_FOR_HUMAN_APPROVAL":
                    conn.execute("COMMIT")
                    decision_data = json.loads(str(row["report_json"]))
                    return "REPLAY_HOLD", decision_data
                conn.execute("COMMIT")
                data = json.loads(str(row["report_json"]))
                data["idempotent_replay"] = True
                return "REPLAY", ExecutionReport(**data)

            conn.execute(
                """
                INSERT INTO executions (
                    actor, client_order_id, intent_hash, proposal_id, venue, symbol, side, reduce_only,
                    status, report_json, created_at, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'IN_FLIGHT', '{}', ?, ?)
                """,
                (
                    actor,
                    cid,
                    fp,
                    proposal_id,
                    str(intent.venue).lower().strip(),
                    str(intent.symbol).upper().strip(),
                    str(intent.side).upper().strip(),
                    1 if intent.reduce_only else 0,
                    ts,
                    ts_utc,
                ),
            )
            conn.execute("COMMIT")
            return "RESERVED", None
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise


def _finalize_idempotent(
    store: ProposalStore,
    intent: OrderIntent,
    report: ExecutionReport | None,
    *,
    proposal_id: str | None = None,
    hold_decision: dict[str, Any] | None = None,
) -> None:
    if not intent.client_order_id:
        return
    actor = str(intent.actor).strip() or "agent:unknown"
    cid = str(intent.client_order_id).strip()
    with store._lock:
        conn = store._get_conn()
        if report is None and hold_decision is not None and proposal_id:
            conn.execute(
                """
                UPDATE executions
                SET status = 'HOLD_FOR_HUMAN_APPROVAL',
                    proposal_id = COALESCE(?, proposal_id),
                    report_json = ?
                WHERE actor = ? AND client_order_id = ?
                """,
                (
                    proposal_id,
                    json.dumps(hold_decision, sort_keys=True, separators=(",", ":")),
                    actor,
                    cid,
                ),
            )
            return
        if report is None or report.status == "ERROR":
            conn.execute(
                "DELETE FROM executions WHERE actor = ? AND client_order_id = ? AND status = 'IN_FLIGHT'",
                (actor, cid),
            )
            return
        conn.execute(
            """
            UPDATE executions
            SET status = ?, proposal_id = COALESCE(?, proposal_id), report_json = ?
            WHERE actor = ? AND client_order_id = ?
            """,
            (
                report.status,
                proposal_id,
                json.dumps(report.to_dict(), sort_keys=True, separators=(",", ":")),
                actor,
                cid,
            ),
        )


def _load_idempotent(store: ProposalStore, actor: str, client_order_id: str | None) -> ExecutionReport | None:
    if not client_order_id:
        return None
    with store._lock:
        conn = store._get_conn()
        row = conn.execute(
            "SELECT status, report_json FROM executions WHERE actor = ? AND client_order_id = ?",
            (actor, client_order_id),
        ).fetchone()
    if row is None or str(row["status"]) in ("IN_FLIGHT", "HOLD_FOR_HUMAN_APPROVAL"):
        return None
    data = json.loads(str(row["report_json"]))
    data["idempotent_replay"] = True
    return ExecutionReport(**data)


def _save_idempotent(
    store: ProposalStore,
    intent: OrderIntent,
    report: ExecutionReport,
    *,
    proposal_id: str | None = None,
    now: float | None = None,
) -> None:
    if not report.client_order_id or report.status == "ERROR":
        return
    actor = str(intent.actor).strip() or "agent:unknown"
    cid = str(report.client_order_id).strip()
    fp = _intent_fingerprint(intent)
    ts = now if now is not None else time.time()
    ts_utc = _utc_iso(ts)
    with store._lock:
        conn = store._get_conn()
        conn.execute(
            """
            INSERT INTO executions (
                actor, client_order_id, intent_hash, proposal_id, venue, symbol, side, reduce_only,
                status, report_json, created_at, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(actor, client_order_id) DO UPDATE SET
                status = excluded.status,
                proposal_id = COALESCE(excluded.proposal_id, executions.proposal_id),
                report_json = excluded.report_json
            """,
            (
                actor,
                cid,
                fp,
                proposal_id,
                report.venue,
                report.symbol,
                report.side,
                1 if report.reduce_only else 0,
                report.status,
                json.dumps(report.to_dict(), sort_keys=True, separators=(",", ":")),
                ts,
                ts_utc,
            ),
        )


class PaperLedger:
    """Authoritative SQLite-backed Paper account state, positions, fills & server-side stops."""

    def __init__(
        self,
        store: ProposalStore,
        *,
        initial_equity_usd: float = 10000.0,
        market_data: MarketDataProvider | None = None,
    ) -> None:
        self.store = store
        self.initial_equity_usd = float(initial_equity_usd)
        self.market_data = market_data
        _ensure_execution_schema(store)

    def list_positions(self, *, venue: str | None = None) -> list[dict[str, Any]]:
        with self.store._lock:
            conn = self.store._get_conn()
            if venue:
                rows = conn.execute(
                    "SELECT * FROM paper_positions WHERE venue = ? ORDER BY symbol ASC",
                    (venue.lower().strip(),),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM paper_positions ORDER BY venue, symbol ASC").fetchall()
        return [dict(r) for r in rows]

    def list_stops(self, *, status: str = "OPEN") -> list[dict[str, Any]]:
        with self.store._lock:
            conn = self.store._get_conn()
            rows = conn.execute(
                "SELECT * FROM paper_stop_orders WHERE status = ? ORDER BY created_at DESC",
                (status.upper(),),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_account(self, venue: str, *, now: float | None = None) -> AccountContext:
        ts = now if now is not None else time.time()
        day_prefix = _utc_day(ts)
        with self.store._lock:
            conn = self.store._get_conn()
            pos_rows = conn.execute("SELECT * FROM paper_positions").fetchall()
            real_total_row = conn.execute(
                "SELECT COALESCE(SUM(realized_pnl_usd), 0.0) AS s FROM paper_fills"
            ).fetchone()
            real_today_row = conn.execute(
                "SELECT COALESCE(SUM(realized_pnl_usd), 0.0) AS s FROM paper_fills WHERE ts_utc LIKE ?",
                (f"{day_prefix}%",),
            ).fetchone()

        total_realized = float(real_total_row["s"] if real_total_row else 0.0)
        realized_today = float(real_today_row["s"] if real_today_row else 0.0)
        open_notional = 0.0
        unrealized = 0.0

        for pos in pos_rows:
            qty = float(pos["qty"])
            entry = float(pos["entry_price"])
            side = str(pos["side"]).upper()
            p_venue = str(pos["venue"])
            p_sym = str(pos["symbol"])
            mark = entry
            if self.market_data is not None:
                try:
                    q = self.market_data.get_quote(p_venue, p_sym)
                    mark = q.mid if q.mid > 0 else (q.last if q.last > 0 else entry)
                except MarketDataUnavailable:
                    mark = entry
            open_notional += abs(qty * mark)
            if side == "BUY":
                unrealized += (mark - entry) * qty
            else:
                unrealized += (entry - mark) * qty

        equity = self.initial_equity_usd + total_realized + unrealized
        daily_pnl_pct = ((realized_today + unrealized) / self.initial_equity_usd * 100.0) if self.initial_equity_usd > 0 else 0.0
        return AccountContext(
            equity_usd=round(equity, 4),
            daily_pnl_pct=round(daily_pnl_pct, 4),
            open_notional_usd=round(open_notional, 4),
        )

    def apply_fill(
        self,
        *,
        order_id: str,
        client_order_id: str | None,
        venue: str,
        symbol: str,
        side: str,
        reduce_only: bool,
        notional_usd: float,
        fill_price: float,
        leverage: int,
        stop_loss_price: float | None,
        now: float | None = None,
    ) -> tuple[str, str | None, float]:
        """Atomically record fill, update paper_positions, and register server-side stop."""
        ts = now if now is not None else time.time()
        ts_utc = _utc_iso(ts)
        v = venue.lower().strip()
        s = symbol.upper().strip()
        sd = side.upper().strip()
        qty = notional_usd / fill_price if fill_price > 0 else 0.0
        realized_pnl = 0.0
        stop_id: str | None = None
        fill_id = f"fill_{int(ts)}_{secrets.token_hex(4)}"

        with self.store._lock:
            conn = self.store._get_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute(
                    "SELECT * FROM paper_positions WHERE venue = ? AND symbol = ?",
                    (v, s),
                ).fetchone()

                if reduce_only:
                    if existing is not None:
                        ex_side = str(existing["side"]).upper()
                        ex_qty = float(existing["qty"])
                        ex_entry = float(existing["entry_price"])
                        close_qty = min(ex_qty, qty)
                        if ex_side == "BUY":
                            realized_pnl = (fill_price - ex_entry) * close_qty
                        else:
                            realized_pnl = (ex_entry - fill_price) * close_qty
                        rem_qty = ex_qty - close_qty
                        if rem_qty <= 1e-12:
                            conn.execute("DELETE FROM paper_positions WHERE venue = ? AND symbol = ?", (v, s))
                            conn.execute(
                                "UPDATE paper_stop_orders SET status = 'CANCELLED', triggered_at = ? "
                                "WHERE venue = ? AND symbol = ? AND status = 'OPEN'",
                                (ts, v, s),
                            )
                        else:
                            rem_notional = rem_qty * ex_entry
                            conn.execute(
                                "UPDATE paper_positions SET qty = ?, notional_usd = ?, updated_at = ?, updated_at_utc = ? "
                                "WHERE venue = ? AND symbol = ?",
                                (rem_qty, rem_notional, ts, ts_utc, v, s),
                            )
                else:
                    if existing is None:
                        conn.execute(
                            """
                            INSERT INTO paper_positions (
                                venue, symbol, side, qty, notional_usd, entry_price,
                                leverage, stop_loss_price, updated_at, updated_at_utc
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (v, s, sd, qty, notional_usd, fill_price, int(leverage), stop_loss_price, ts, ts_utc),
                        )
                    elif str(existing["side"]).upper() == sd:
                        old_qty = float(existing["qty"])
                        old_entry = float(existing["entry_price"])
                        new_qty = old_qty + qty
                        new_entry = ((old_qty * old_entry) + (qty * fill_price)) / new_qty
                        conn.execute(
                            """
                            UPDATE paper_positions
                            SET qty = ?, notional_usd = ?, entry_price = ?, leverage = ?,
                                stop_loss_price = ?, updated_at = ?, updated_at_utc = ?
                            WHERE venue = ? AND symbol = ?
                            """,
                            (new_qty, new_qty * new_entry, new_entry, int(leverage), stop_loss_price, ts, ts_utc, v, s),
                        )
                    else:
                        # Opposite-side netting
                        old_qty = float(existing["qty"])
                        old_entry = float(existing["entry_price"])
                        close_qty = min(old_qty, qty)
                        if str(existing["side"]).upper() == "BUY":
                            realized_pnl = (fill_price - old_entry) * close_qty
                        else:
                            realized_pnl = (old_entry - fill_price) * close_qty
                        net = qty - old_qty
                        if net <= 1e-12:
                            rem = old_qty - qty
                            if rem <= 1e-12:
                                conn.execute("DELETE FROM paper_positions WHERE venue = ? AND symbol = ?", (v, s))
                            else:
                                conn.execute(
                                    "UPDATE paper_positions SET qty = ?, notional_usd = ?, updated_at = ?, updated_at_utc = ? "
                                    "WHERE venue = ? AND symbol = ?",
                                    (rem, rem * old_entry, ts, ts_utc, v, s),
                                )
                        else:
                            conn.execute(
                                """
                                UPDATE paper_positions
                                SET side = ?, qty = ?, notional_usd = ?, entry_price = ?, leverage = ?,
                                    stop_loss_price = ?, updated_at = ?, updated_at_utc = ?
                                WHERE venue = ? AND symbol = ?
                                """,
                                (sd, net, net * fill_price, fill_price, int(leverage), stop_loss_price, ts, ts_utc, v, s),
                            )

                    if stop_loss_price is not None and stop_loss_price > 0:
                        stop_id = f"stp_{int(ts)}_{secrets.token_hex(4)}"
                        stop_side = "SELL" if sd == "BUY" else "BUY"
                        conn.execute(
                            """
                            INSERT INTO paper_stop_orders (
                                stop_id, venue, symbol, side, trigger_price, qty, status, created_at
                            ) VALUES (?, ?, ?, ?, ?, ?, 'OPEN', ?)
                            """,
                            (stop_id, v, s, stop_side, float(stop_loss_price), qty, ts),
                        )

                conn.execute(
                    """
                    INSERT INTO paper_fills (
                        fill_id, order_id, client_order_id, venue, symbol, side, reduce_only,
                        qty, notional_usd, fill_price, leverage, realized_pnl_usd, ts, ts_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fill_id, order_id, client_order_id, v, s, sd, 1 if reduce_only else 0,
                        qty, notional_usd, fill_price, int(leverage), realized_pnl, ts, ts_utc,
                    ),
                )
                self.store._append_audit_in_tx(
                    conn,
                    event_type="PAPER_EXECUTION",
                    actor="executor:paper",
                    payload={
                        "order_id": order_id,
                        "client_order_id": client_order_id,
                        "venue": v,
                        "symbol": s,
                        "side": sd,
                        "reduce_only": reduce_only,
                        "notional_usd": round(notional_usd, 4),
                        "fill_price": round(fill_price, 6),
                        "stop_loss_price": stop_loss_price,
                        "stop_order_id": stop_id,
                        "realized_pnl_usd": round(realized_pnl, 4),
                    },
                    now=ts,
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return fill_id, stop_id, realized_pnl

    def evaluate_stops(
        self,
        quote: Any,
        *,
        venue: str | None = None,
        now: float | None = None,
    ) -> list[ExecutionReport]:
        """Trigger any open paper_stop_orders breached by `quote` as reduce_only exits."""
        ts = now if now is not None else time.time()
        sym = str(quote.symbol).upper().strip()
        with self.store._lock:
            conn = self.store._get_conn()
            if venue:
                rows = conn.execute(
                    "SELECT * FROM paper_stop_orders WHERE status = 'OPEN' AND venue = ? AND symbol = ?",
                    (venue.lower().strip(), sym),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM paper_stop_orders WHERE status = 'OPEN' AND symbol = ?",
                    (sym,),
                ).fetchall()

        reports: list[ExecutionReport] = []
        for row in rows:
            stop_side = str(row["side"]).upper()
            trig = float(row["trigger_price"])
            qty = float(row["qty"])
            hit = False
            fill_px = trig
            if stop_side == "SELL" and (quote.bid <= trig or quote.last <= trig):
                hit = True
                fill_px = quote.bid if quote.bid > 0 else quote.last
            elif stop_side == "BUY" and (quote.ask >= trig or quote.last >= trig):
                hit = True
                fill_px = quote.ask if quote.ask > 0 else quote.last

            if not hit:
                continue

            stop_id = str(row["stop_id"])
            v = str(row["venue"])
            oid = f"sl_ord_{int(ts)}_{secrets.token_hex(4)}"
            notional = qty * fill_px
            with self.store._lock:
                conn = self.store._get_conn()
                conn.execute(
                    "UPDATE paper_stop_orders SET status = 'TRIGGERED', triggered_at = ? WHERE stop_id = ?",
                    (ts, stop_id),
                )
            _, _, realized = self.apply_fill(
                order_id=oid,
                client_order_id=None,
                venue=v,
                symbol=sym,
                side=stop_side,
                reduce_only=True,
                notional_usd=notional,
                fill_price=fill_px,
                leverage=1,
                stop_loss_price=None,
                now=ts,
            )
            self.store.append_audit(
                "PAPER_STOP_TRIGGERED",
                "executor:paper",
                {
                    "stop_id": stop_id,
                    "order_id": oid,
                    "venue": v,
                    "symbol": sym,
                    "trigger_price": trig,
                    "fill_price": fill_px,
                    "realized_pnl_usd": round(realized, 4),
                },
                now=ts,
            )
            reports.append(
                ExecutionReport(
                    ok=True,
                    status="FILLED",
                    executor_mode="PAPER",
                    venue=v,
                    symbol=sym,
                    side=stop_side,
                    reduce_only=True,
                    notional_usd=round(notional, 4),
                    leverage=1,
                    fill_price=fill_px,
                    stop_loss_price=None,
                    stop_order_id=stop_id,
                    order_id=oid,
                    client_order_id=None,
                    detail=f"Paper stop-loss {stop_id} triggered at {fill_px:.4f} (realized PnL ${realized:.2f}).",
                    ts_utc=_utc_iso(ts),
                )
            )
        return reports


class PaperExecutor:
    """Simulated order executor backed by PaperLedger with idempotency & server-side stops."""

    mode = "PAPER"

    def __init__(self, ledger: PaperLedger, *, slippage_bps: float = 2.0) -> None:
        self.ledger = ledger
        self.store = ledger.store
        self.slippage_bps = max(0.0, float(slippage_bps))

    def place(
        self,
        intent: OrderIntent,
        decision: FirewallDecision,
        quote: Any,
        *,
        now: float | None = None,
    ) -> ExecutionReport:
        ts = now if now is not None else time.time()
        existing = _load_idempotent(self.store, intent.actor, intent.client_order_id)
        if existing is not None:
            return existing

        side = intent.side.upper().strip()
        order_type = intent.order_type.lower().strip()
        slip = self.slippage_bps / 10_000.0
        fill_price: float | None = None

        if order_type == "market":
            base_px = quote.ask if side == "BUY" else quote.bid
            if base_px <= 0:
                base_px = quote.last
            fill_price = base_px * (1.0 + slip if side == "BUY" else 1.0 - slip)
        else:
            lp = float(intent.limit_price or 0.0)
            if side == "BUY" and lp >= quote.ask and quote.ask > 0:
                fill_price = quote.ask
            elif side == "SELL" and lp <= quote.bid and quote.bid > 0:
                fill_price = quote.bid
            else:
                # Non-marketable limit rests without fill
                report = ExecutionReport(
                    ok=True,
                    status="RESTING",
                    executor_mode="PAPER",
                    venue=intent.venue.lower(),
                    symbol=intent.symbol.upper(),
                    side=side,
                    reduce_only=intent.reduce_only,
                    notional_usd=float(intent.notional_usd),
                    leverage=decision.effective_leverage,
                    fill_price=None,
                    stop_loss_price=intent.stop_loss_price,
                    stop_order_id=None,
                    order_id=f"paper_lim_{int(ts)}_{secrets.token_hex(4)}",
                    client_order_id=intent.client_order_id,
                    detail=f"Paper limit order resting at {lp:.4f} (touch {quote.bid:.4f}/{quote.ask:.4f}).",
                    ts_utc=_utc_iso(ts),
                )
                _save_idempotent(self.store, intent, report, proposal_id=decision.proposal_id, now=ts)
                return report

        order_id = f"paper_{int(ts)}_{secrets.token_hex(4)}"
        _, stop_id, _ = self.ledger.apply_fill(
            order_id=order_id,
            client_order_id=intent.client_order_id,
            venue=intent.venue,
            symbol=intent.symbol,
            side=side,
            reduce_only=intent.reduce_only,
            notional_usd=float(intent.notional_usd),
            fill_price=float(fill_price),
            leverage=decision.effective_leverage,
            stop_loss_price=None if intent.reduce_only else intent.stop_loss_price,
            now=ts,
        )
        report = ExecutionReport(
            ok=True,
            status="FILLED",
            executor_mode="PAPER",
            venue=intent.venue.lower(),
            symbol=intent.symbol.upper(),
            side=side,
            reduce_only=intent.reduce_only,
            notional_usd=float(intent.notional_usd),
            leverage=decision.effective_leverage,
            fill_price=round(float(fill_price), 6),
            stop_loss_price=None if intent.reduce_only else intent.stop_loss_price,
            stop_order_id=stop_id,
            order_id=order_id,
            client_order_id=intent.client_order_id,
            detail=(
                f"Paper {order_type} filled at {fill_price:.4f}"
                + (f" with server-side stop {stop_id} @ {intent.stop_loss_price}" if stop_id else ".")
            ),
            ts_utc=_utc_iso(ts),
        )
        _save_idempotent(self.store, intent, report, proposal_id=decision.proposal_id, now=ts)
        return report


def verify_testnet_key_permissions(
    venue: str,
    *,
    api_key: str,
    api_secret: str,
    passphrase: str = "",
    base_url: str | None = None,
    transport: TransportFn | None = None,
) -> dict[str, Any]:
    """Audit exchange API permissions; refuse non-allowlisted URLs and withdrawal-enabled keys."""
    v = str(venue).lower().strip()
    if v not in TESTNET_BASE_URL_ALLOWLIST:
        raise ValueError(f"MAINNET_URL_REFUSED: unsupported venue '{venue}'")
    allowed_base = TESTNET_BASE_URL_ALLOWLIST[v]
    target_url = (base_url or allowed_base).rstrip("/")
    if target_url != allowed_base:
        raise ValueError(
            f"MAINNET_URL_REFUSED: permission audit base_url '{target_url}' rejected for venue '{v}'. "
            f"Only '{allowed_base}' is permitted."
        )
    res = audit_exchange_api_permissions(
        v,
        api_key=api_key,
        api_secret=api_secret,
        passphrase=passphrase,
        base_url=target_url,
        transport=transport,
    )
    if not res.get("safe_for_live", False):
        raise PermissionError(
            f"API_KEY_WITHDRAWAL_SCOPE_FORBIDDEN: {res.get('reason', 'unsafe permissions')}"
        )
    return res


class TestnetExecutor:
    """Exchange testnet/simulated-trading executor with hardcoded mainnet URL refusal."""

    mode = "TESTNET"

    def __init__(
        self,
        store: ProposalStore,
        *,
        venue: str,
        api_key: str,
        api_secret: str,
        passphrase: str = "",
        base_url: str | None = None,
        extra_headers: dict[str, str] | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout_sec: float = 5.0,
    ) -> None:
        v = str(venue).lower().strip()
        if v not in TESTNET_BASE_URL_ALLOWLIST:
            raise ValueError(f"MAINNET_URL_REFUSED: venue '{venue}' not in testnet allowlist")
        allowed_base = TESTNET_BASE_URL_ALLOWLIST[v]
        resolved_base = (base_url or allowed_base).rstrip("/")
        if resolved_base != allowed_base:
            raise ValueError(
                f"MAINNET_URL_REFUSED: base_url '{resolved_base}' rejected for venue '{v}'. "
                f"Only '{allowed_base}' is permitted."
            )

        headers = dict(extra_headers or {})
        if v == "okx":
            if headers.get("x-simulated-trading") != "1":
                raise ValueError(
                    "OKX_SIMULATED_HEADER_REQUIRED: OKX requires header {'x-simulated-trading': '1'} "
                    "to guarantee simulated trading."
                )

        self.store = store
        _ensure_execution_schema(store)
        self.venue = v
        self.base_url = resolved_base
        self._api_key = str(api_key)
        self._api_secret = str(api_secret)
        self._passphrase = str(passphrase)
        self._extra_headers = headers
        self._client = httpx.Client(transport=transport, timeout=timeout_sec, trust_env=False)

    def _secrets(self) -> tuple[str, ...]:
        return (self._api_key, self._api_secret, self._passphrase)

    def close(self) -> None:
        self._client.close()

    def _signed_headers_and_url(
        self,
        method: str,
        path: str,
        params: dict[str, str],
        body_str: str = "",
    ) -> tuple[str, dict[str, str]]:
        ts_ms = str(int(time.time() * 1000))
        headers = {"Content-Type": "application/json", **self._extra_headers}
        if self.venue == "binance":
            qs = urllib.parse.urlencode({**params, "timestamp": ts_ms, "recvWindow": "5000"})
            sig = hmac.new(self._api_secret.encode("utf-8"), qs.encode("utf-8"), hashlib.sha256).hexdigest()
            headers["X-MBX-APIKEY"] = self._api_key
            return f"{self.base_url}{path}?{qs}&signature={sig}", headers
        if self.venue == "bybit":
            payload = f"{ts_ms}{self._api_key}5000{body_str}"
            sig = hmac.new(self._api_secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
            headers.update(
                {
                    "X-BAPI-API-KEY": self._api_key,
                    "X-BAPI-TIMESTAMP": ts_ms,
                    "X-BAPI-RECV-WINDOW": "5000",
                    "X-BAPI-SIGN": sig,
                }
            )
            return f"{self.base_url}{path}", headers
        # OKX simulated trading
        import base64

        ts_iso = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        prehash = f"{ts_iso}{method.upper()}{path}{body_str}"
        sig = base64.b64encode(
            hmac.new(self._api_secret.encode("utf-8"), prehash.encode("utf-8"), hashlib.sha256).digest()
        ).decode("ascii")
        headers.update(
            {
                "OK-ACCESS-KEY": self._api_key,
                "OK-ACCESS-SIGN": sig,
                "OK-ACCESS-TIMESTAMP": ts_iso,
                "OK-ACCESS-PASSPHRASE": self._passphrase,
            }
        )
        return f"{self.base_url}{path}", headers

    def _send_order_request(
        self,
        *,
        symbol: str,
        side: str,
        order_type: str,
        qty: float,
        price: float | None,
        reduce_only: bool,
        stop_price: float | None = None,
        client_order_id: str | None = None,
    ) -> dict[str, Any]:
        if self.venue == "binance":
            params: dict[str, str] = {
                "symbol": symbol,
                "side": side,
                "type": "STOP_MARKET" if stop_price is not None else order_type.upper(),
                "quantity": f"{qty:.6f}",
            }
            if reduce_only:
                params["reduceOnly"] = "true"
            if stop_price is not None:
                params["stopPrice"] = f"{stop_price:.4f}"
                params["reduceOnly"] = "true"
            elif order_type == "limit" and price is not None:
                params["price"] = f"{price:.4f}"
                params["timeInForce"] = "GTC"
            if client_order_id:
                params["newClientOrderId"] = client_order_id
            url, headers = self._signed_headers_and_url("POST", "/fapi/v1/order", params)
            resp = self._client.post(url, headers=headers)
        elif self.venue == "bybit":
            body: dict[str, Any] = {
                "category": "linear",
                "symbol": symbol,
                "side": "Buy" if side == "BUY" else "Sell",
                "orderType": "Market" if (order_type == "market" or stop_price is not None) else "Limit",
                "qty": f"{qty:.6f}",
                "reduceOnly": bool(reduce_only or stop_price is not None),
            }
            if stop_price is not None:
                body["triggerPrice"] = f"{stop_price:.4f}"
            elif order_type == "limit" and price is not None:
                body["price"] = f"{price:.4f}"
            if client_order_id:
                body["orderLinkId"] = client_order_id
            body_str = json.dumps(body, separators=(",", ":"))
            url, headers = self._signed_headers_and_url("POST", "/v5/order/create", {}, body_str)
            resp = self._client.post(url, headers=headers, content=body_str)
        else:
            body_okx: dict[str, Any] = {
                "instId": to_okx_inst_id(symbol),
                "tdMode": "isolated",
                "side": side.lower(),
                "ordType": "conditional" if stop_price is not None else order_type.lower(),
                "sz": f"{qty:.6f}",
                "reduceOnly": bool(reduce_only or stop_price is not None),
            }
            if stop_price is not None:
                body_okx["slTriggerPx"] = f"{stop_price:.4f}"
                body_okx["slOrdPx"] = "-1"
            elif order_type == "limit" and price is not None:
                body_okx["px"] = f"{price:.4f}"
            if client_order_id:
                body_okx["clOrdId"] = client_order_id
            body_str = json.dumps(body_okx, separators=(",", ":"))
            url, headers = self._signed_headers_and_url("POST", "/api/v5/trade/order", {}, body_str)
            resp = self._client.post(url, headers=headers, content=body_str)

        if resp.status_code >= 400:
            raise RuntimeError(f"Exchange HTTP {resp.status_code}: {resp.text[:200]}")
        data = resp.json()
        if not isinstance(data, dict):
            raise RuntimeError("Exchange returned non-object JSON")
        if self.venue == "bybit" and int(data.get("retCode", 0)) != 0:
            raise RuntimeError(f"Bybit error {data.get('retCode')}: {data.get('retMsg')}")
        if self.venue == "okx" and str(data.get("code", "0")) != "0":
            raise RuntimeError(f"OKX error {data.get('code')}: {data.get('msg')}")
        return data

    def place(
        self,
        intent: OrderIntent,
        decision: FirewallDecision,
        quote: Any,
        *,
        now: float | None = None,
    ) -> ExecutionReport:
        ts = now if now is not None else time.time()
        if str(intent.venue).lower().strip() != self.venue:
            raise ValueError(
                f"VENUE_MISMATCH: intent venue '{intent.venue}' does not match TestnetExecutor venue '{self.venue}'"
            )
        existing = _load_idempotent(self.store, intent.actor, intent.client_order_id)
        if existing is not None:
            return existing

        side = intent.side.upper().strip()
        ref_px = float(intent.limit_price or (quote.mid if quote.mid > 0 else quote.last))
        qty = float(intent.notional_usd) / ref_px if ref_px > 0 else 0.0

        try:
            main_res = self._send_order_request(
                symbol=intent.symbol.upper(),
                side=side,
                order_type=intent.order_type.lower(),
                qty=qty,
                price=intent.limit_price,
                reduce_only=intent.reduce_only,
                client_order_id=intent.client_order_id,
            )
            order_id = str(
                main_res.get("orderId")
                or (main_res.get("result") or {}).get("orderId")
                or ((main_res.get("data") or [{}])[0].get("ordId"))
                or f"tn_{int(ts)}"
            )
        except Exception as exc:
            err_msg = _redact(str(exc), self._secrets())
            self.store.append_audit(
                "TESTNET_ORDER_FAILED",
                "executor:testnet",
                {"venue": self.venue, "symbol": intent.symbol, "error": err_msg},
                now=ts,
            )
            report = ExecutionReport(
                ok=False,
                status="ERROR",
                executor_mode="TESTNET",
                venue=self.venue,
                symbol=intent.symbol.upper(),
                side=side,
                reduce_only=intent.reduce_only,
                notional_usd=float(intent.notional_usd),
                leverage=decision.effective_leverage,
                fill_price=None,
                stop_loss_price=intent.stop_loss_price,
                stop_order_id=None,
                order_id=None,
                client_order_id=intent.client_order_id,
                detail=f"Testnet order placement failed: {err_msg}",
                ts_utc=_utc_iso(ts),
            )
            return report

        stop_order_id: str | None = None
        if not intent.reduce_only and intent.stop_loss_price is not None and intent.stop_loss_price > 0:
            stop_side = "SELL" if side == "BUY" else "BUY"
            try:
                stop_res = self._send_order_request(
                    symbol=intent.symbol.upper(),
                    side=stop_side,
                    order_type="market",
                    qty=qty,
                    price=None,
                    reduce_only=True,
                    stop_price=intent.stop_loss_price,
                )
                stop_order_id = str(
                    stop_res.get("orderId")
                    or (stop_res.get("result") or {}).get("orderId")
                    or ((stop_res.get("data") or [{}])[0].get("ordId"))
                    or f"tn_sl_{int(ts)}"
                )
            except Exception as stop_exc:
                err_msg = _redact(str(stop_exc), self._secrets())
                # Fail-Closed: immediately flatten the unprotected main position!
                flatten_detail = "auto-flatten sent"
                try:
                    self._send_order_request(
                        symbol=intent.symbol.upper(),
                        side=stop_side,
                        order_type="market",
                        qty=qty,
                        price=None,
                        reduce_only=True,
                    )
                except Exception as flat_exc:
                    flatten_detail = f"auto-flatten FAILED: {_redact(str(flat_exc), self._secrets())}"

                self.store.append_audit(
                    "STOP_PLACEMENT_FAILED_FLATTENED",
                    "executor:testnet",
                    {
                        "venue": self.venue,
                        "symbol": intent.symbol.upper(),
                        "order_id": order_id,
                        "error": err_msg,
                        "flatten": flatten_detail,
                    },
                    now=ts,
                )
                report = ExecutionReport(
                    ok=False,
                    status="STOP_PLACEMENT_FAILED_FLATTENED",
                    executor_mode="TESTNET",
                    venue=self.venue,
                    symbol=intent.symbol.upper(),
                    side=side,
                    reduce_only=False,
                    notional_usd=float(intent.notional_usd),
                    leverage=decision.effective_leverage,
                    fill_price=ref_px,
                    stop_loss_price=intent.stop_loss_price,
                    stop_order_id=None,
                    order_id=order_id,
                    client_order_id=intent.client_order_id,
                    detail=f"Stop placement failed ({err_msg}); {flatten_detail}.",
                    ts_utc=_utc_iso(ts),
                )
                _save_idempotent(self.store, intent, report, proposal_id=decision.proposal_id, now=ts)
                return report

        self.store.append_audit(
            "TESTNET_EXECUTION",
            "executor:testnet",
            {
                "venue": self.venue,
                "symbol": intent.symbol.upper(),
                "side": side,
                "order_id": order_id,
                "stop_order_id": stop_order_id,
                "notional_usd": round(float(intent.notional_usd), 4),
            },
            now=ts,
        )
        report = ExecutionReport(
            ok=True,
            status="FILLED",
            executor_mode="TESTNET",
            venue=self.venue,
            symbol=intent.symbol.upper(),
            side=side,
            reduce_only=intent.reduce_only,
            notional_usd=float(intent.notional_usd),
            leverage=decision.effective_leverage,
            fill_price=ref_px,
            stop_loss_price=None if intent.reduce_only else intent.stop_loss_price,
            stop_order_id=stop_order_id,
            order_id=order_id,
            client_order_id=intent.client_order_id,
            detail=f"Testnet order {order_id} placed" + (f" with stop {stop_order_id}." if stop_order_id else "."),
            ts_utc=_utc_iso(ts),
        )
        _save_idempotent(self.store, intent, report, proposal_id=decision.proposal_id, now=ts)
        return report


class ExecutionRouter:
    """Orchestrates server-side quotes, account state, firewall evaluation, HITL revalidation, and execution."""

    def __init__(
        self,
        *,
        firewall: OrderFirewall,
        market_data: MarketDataProvider,
        account_provider: AccountProvider,
        executor: Executor,
        trust_caller_market_data: bool = False,
    ) -> None:
        self.firewall = firewall
        self.store = firewall.store
        self.market_data = market_data
        self.account_provider = account_provider
        self.executor = executor
        self.trust_caller_market_data = bool(trust_caller_market_data)
        _ensure_execution_schema(self.store)

    def submit_order(
        self,
        intent: OrderIntent,
        *,
        caller_quote: Any = None,
        caller_account: AccountContext | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = now if now is not None else time.time()

        try:
            idem_state, prior = _reserve_idempotent(self.store, intent, now=ts)
        except IdempotencyConflictError as exc:
            return {
                "ok": False,
                "error": "IDEMPOTENCY_CONFLICT",
                "http_status": 409,
                "message": str(exc),
                "idempotent_replay": False,
                "decision": None,
                "execution": None,
            }

        if idem_state == "REPLAY" and isinstance(prior, ExecutionReport):
            return {
                "ok": prior.ok,
                "idempotent_replay": True,
                "decision": None,
                "execution": prior.to_dict(),
            }
        if idem_state == "REPLAY_HOLD" and isinstance(prior, dict):
            return {
                "ok": True,
                "idempotent_replay": True,
                "decision": prior,
                "execution": None,
            }
        if idem_state == "IN_FLIGHT":
            return {
                "ok": False,
                "error": "IDEMPOTENCY_IN_FLIGHT",
                "http_status": 409,
                "message": f"Order '{intent.client_order_id}' is currently in-flight.",
                "idempotent_replay": False,
                "decision": None,
                "execution": None,
            }

        reserved = idem_state == "RESERVED"
        execution: ExecutionReport | None = None
        try:
            if self.trust_caller_market_data and caller_quote is not None:
                quote = caller_quote
            else:
                try:
                    quote = self.market_data.get_quote(intent.venue, intent.symbol)
                except MarketDataUnavailable as exc:
                    self.store.append_audit(
                        "MARKET_DATA_UNAVAILABLE",
                        intent.actor,
                        {"venue": intent.venue, "symbol": intent.symbol, "error": str(exc)},
                        now=ts,
                    )
                    if reserved:
                        _finalize_idempotent(self.store, intent, None)
                    return {
                        "ok": False,
                        "error": "MARKET_DATA_UNAVAILABLE",
                        "decision": {
                            "action": "REJECT",
                            "reason_code": "MARKET_DATA_UNAVAILABLE",
                            "message": f"Fail-closed: server market data unavailable ({exc}).",
                            "effective_leverage": 1,
                            "locks": [],
                        },
                        "execution": None,
                    }

            with self.store._lock:
                if self.trust_caller_market_data and caller_account is not None:
                    account = caller_account
                else:
                    account = self.account_provider.get_account(intent.venue)

                decision = self.firewall.evaluate(intent, quote, account, now=ts, record_attempt=True)
                if decision.action in ("ALLOW", "ALLOW_REDUCE_ONLY_ESCAPE"):
                    execution = self.executor.place(intent, decision, quote, now=ts)

            if reserved:
                hold_dec = (
                    decision.to_dict()
                    if decision.action == "HOLD_FOR_HUMAN_APPROVAL" and decision.proposal_id
                    else None
                )
                _finalize_idempotent(
                    self.store,
                    intent,
                    execution,
                    proposal_id=decision.proposal_id,
                    hold_decision=hold_dec,
                )

            return {
                "ok": decision.action != "REJECT" and (execution is None or execution.ok),
                "idempotent_replay": False,
                "decision": decision.to_dict(),
                "execution": execution.to_dict() if execution is not None else None,
            }
        except Exception:
            if reserved:
                _finalize_idempotent(self.store, intent, None)
            raise

    def decide_and_execute_proposal(
        self,
        *,
        proposal_id: str,
        approve: bool,
        approver: str,
        totp_code: str | None = None,
        totp_secret: str | None = None,
        require_totp: bool = True,
        note: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = now if now is not None else time.time()
        res = self.store.decide_proposal(
            proposal_id=proposal_id,
            approve=approve,
            approver=approver,
            totp_code=totp_code,
            totp_secret=totp_secret,
            require_totp=require_totp,
            note=note,
            now=ts,
        )
        if not res.get("ok") or not approve:
            return res

        prop = self.store.get_proposal(proposal_id)
        if prop is None:
            return res
        raw_intent = prop["intent"]
        intent = OrderIntent(
            venue=str(raw_intent["venue"]),
            symbol=str(raw_intent["symbol"]),
            side=str(raw_intent["side"]),
            order_type=str(raw_intent.get("order_type", "limit")),
            notional_usd=float(raw_intent["notional_usd"]),
            leverage=int(raw_intent["leverage"]),
            margin_mode=str(raw_intent.get("margin_mode", "isolated")),
            reduce_only=bool(raw_intent.get("reduce_only", False)),
            stop_loss_price=raw_intent.get("stop_loss_price"),
            limit_price=raw_intent.get("limit_price"),
            actor=str(raw_intent["actor"]),
            client_order_id=raw_intent.get("client_order_id"),
            reason=str(raw_intent.get("reason", "")),
        )

        # Re-fetch FRESH server-side quote & account and re-validate (skipping L7 since approved)
        try:
            fresh_quote = self.market_data.get_quote(intent.venue, intent.symbol)
        except MarketDataUnavailable as exc:
            self.store.update_proposal_status(
                proposal_id,
                status="APPROVED_BUT_REVALIDATION_FAILED",
                note=f"MARKET_DATA_UNAVAILABLE: {exc}",
                actor="system:revalidator",
                now=ts,
            )
            return {
                **res,
                "status": "APPROVED_BUT_REVALIDATION_FAILED",
                "revalidation_error": "MARKET_DATA_UNAVAILABLE",
                "execution": None,
            }

        with self.store._lock:
            fresh_account = self.account_provider.get_account(intent.venue)
            re_dec = self.firewall.evaluate(
                intent,
                fresh_quote,
                fresh_account,
                now=ts,
                record_attempt=True,
                skip_hitl=True,
                exclude_proposal_id=proposal_id,
            )
            if re_dec.action not in ("ALLOW", "ALLOW_REDUCE_ONLY_ESCAPE"):
                self.store.update_proposal_status(
                    proposal_id,
                    status="APPROVED_BUT_REVALIDATION_FAILED",
                    note=f"{re_dec.reason_code}: {re_dec.message}",
                    actor="system:revalidator",
                    now=ts,
                )
                return {
                    **res,
                    "status": "APPROVED_BUT_REVALIDATION_FAILED",
                    "revalidation_error": re_dec.reason_code,
                    "revalidation_decision": re_dec.to_dict(),
                    "execution": None,
                }

            execution = self.executor.place(intent, re_dec, fresh_quote, now=ts)
            if execution.ok:
                self.store.mark_proposal_executed(proposal_id, now=ts)
        return {
            **res,
            "revalidation_decision": re_dec.to_dict(),
            "execution": execution.to_dict(),
        }
