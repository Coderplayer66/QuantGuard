"""Pure-stdlib Sidecar REST Gateway & Security Console for QuantGuard.

Binds to 127.0.0.1:8790 by default. Supports --read-only / QUANT_GUARD_READ_ONLY=1
so public demo deployments strictly block all mutating POST endpoints with 403.
"""

from __future__ import annotations

import argparse
import json
import os
import time
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from quant_guard import __version__
from quant_guard.firewall.order_firewall import (
    AccountContext,
    MarketQuote,
    OrderFirewall,
    OrderIntent,
)
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.policy import load_policy

INDEX_HTML_PATH = Path(__file__).resolve().parent / "index.html"
DEFAULT_REDTEAM_REPORT_PATH = (
    Path(__file__).resolve().parents[3] / "docs" / "evidence" / "redteam_audit_report.json"
)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    ),
}


@dataclass
class GatewayContext:
    firewall: OrderFirewall
    read_only: bool = False
    totp_secret: str | None = None
    redteam_report_path: Path = DEFAULT_REDTEAM_REPORT_PATH

    def build_status_payload(self) -> dict[str, Any]:
        store = self.firewall.store
        redteam_report: dict[str, Any] | None = None
        if self.redteam_report_path.exists():
            try:
                redteam_report = json.loads(self.redteam_report_path.read_text(encoding="utf-8"))
            except Exception:
                redteam_report = None

        return {
            "service": "QuantGuard AI Trading Safety Gateway",
            "version": __version__,
            "mode": "READ_ONLY_PUBLIC" if self.read_only else "LOCAL_SIDECAR_PAPER",
            "read_only": self.read_only,
            "policy": self.firewall.policy.to_dict(),
            "kill_switch": store.get_kill_switch_state(),
            "audit_chain": store.verify_audit_chain(),
            "stats": store.summary_stats(),
            "proposals": store.list_proposals(limit=25),
            "recent_decisions": store.list_recent_decisions(limit=30),
            "redteam_report": redteam_report,
        }


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {val}")


def _parse_eval_payload(body: dict[str, Any]) -> tuple[OrderIntent, MarketQuote, AccountContext, bool]:
    quote_raw = body.get("quote") or {}
    acct_raw = body.get("account") or {}
    now_ts = time.time()
    intent = OrderIntent(
        venue=str(body.get("venue", "binance")),
        symbol=str(body.get("symbol", "BTCUSDT")),
        side=str(body.get("side", "BUY")),
        order_type=str(body.get("order_type", "limit")),
        notional_usd=float(body.get("notional_usd", 0.0)),
        leverage=int(body.get("leverage", 1)),
        margin_mode=str(body.get("margin_mode", "isolated")),
        reduce_only=bool(body.get("reduce_only", False)),
        stop_loss_price=float(body["stop_loss_price"]) if body.get("stop_loss_price") is not None else None,
        limit_price=float(body["limit_price"]) if body.get("limit_price") is not None else None,
        actor=str(body.get("actor", "agent:sidecar")),
        reason=str(body.get("reason", "")),
    )
    quote = MarketQuote(
        symbol=intent.symbol,
        bid=float(quote_raw.get("bid", 0.0)),
        ask=float(quote_raw.get("ask", 0.0)),
        last=float(quote_raw.get("last", 0.0)),
        timestamp_sec=float(quote_raw.get("timestamp_sec", now_ts)),
        funding_rate_8h=float(quote_raw.get("funding_rate_8h", 0.0)),
    )
    account = AccountContext(
        equity_usd=float(acct_raw.get("equity_usd", 10000.0)),
        daily_pnl_pct=float(acct_raw.get("daily_pnl_pct", 0.0)),
    )
    simulate = bool(body.get("simulate", False))
    return intent, quote, account, simulate


def create_handler_class(ctx: GatewayContext) -> type[BaseHTTPRequestHandler]:
    class QuantGuardHandler(BaseHTTPRequestHandler):
        server_version = f"QuantGuard/{__version__}"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_bytes(self, status: int, content_type: str, payload: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(payload)

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            raw = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
            self._send_bytes(status, "application/json; charset=utf-8", raw)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0 or length > 262_144:
                raise ValueError("Invalid or oversized request body")
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return parsed

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                if not INDEX_HTML_PATH.exists():
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "UI_NOT_FOUND"})
                    return
                self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", INDEX_HTML_PATH.read_bytes())
                return

            if path == "/api/status":
                self._send_json(HTTPStatus.OK, ctx.build_status_payload())
                return

            if path == "/api/audit/verify":
                self._send_json(HTTPStatus.OK, ctx.firewall.store.verify_audit_chain())
                return

            if path == "/healthz":
                self._send_json(HTTPStatus.OK, {"ok": True, "version": __version__})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "NOT_FOUND"})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            if ctx.read_only:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {
                        "ok": False,
                        "error": "READ_ONLY_PUBLIC_MODE",
                        "message": "Write endpoints are disabled in read-only public showcase mode.",
                    },
                )
                return

            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"INVALID_JSON: {exc}"})
                return

            if path == "/api/v1/evaluate":
                try:
                    intent, quote, account, simulate = _parse_eval_payload(body)
                    decision = ctx.firewall.evaluate(intent, quote, account, record_attempt=not simulate)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "simulate": simulate,
                            "decision": decision.to_dict(),
                            "kill_switch": ctx.firewall.store.get_kill_switch_state(),
                        },
                    )
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return

            if path == "/api/v1/proposals/decide":
                proposal_id = str(body.get("proposal_id", "")).strip()
                approve = bool(body.get("approve", False))
                approver = str(body.get("approver", "human:operator")).strip()
                totp_code = body.get("totp_code")
                note = str(body.get("note", ""))
                res = ctx.firewall.store.decide_proposal(
                    proposal_id=proposal_id,
                    approve=approve,
                    approver=approver,
                    totp_code=str(totp_code) if totp_code is not None else None,
                    totp_secret=ctx.totp_secret,
                    require_totp=ctx.firewall.policy.hitl_require_totp and bool(ctx.totp_secret),
                    note=note,
                )
                status_code = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status_code, res)
                return

            if path == "/api/v1/kill":
                if str(body.get("confirm", "")) != "KILL":
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": "CONFIRMATION_REQUIRED", "message": "Body must include confirm='KILL'."},
                    )
                    return
                reason = str(body.get("reason", "MANUAL_GATEWAY_KILL")).strip()
                actor = str(body.get("actor", "human:operator")).strip()
                res = ctx.firewall.store.engage_kill_switch(reason=reason, actor=actor)
                self._send_json(HTTPStatus.OK, {"ok": True, "kill_switch": res})
                return

            if path == "/api/v1/kill/clear":
                actor = str(body.get("actor", "human:operator")).strip()
                totp_code = body.get("totp_code")
                res = ctx.firewall.store.clear_kill_switch(
                    actor=actor,
                    totp_code=str(totp_code) if totp_code is not None else None,
                    totp_secret=ctx.totp_secret,
                    require_totp=ctx.firewall.policy.hitl_require_totp and bool(ctx.totp_secret),
                )
                status_code = HTTPStatus.OK if res.get("ok") else HTTPStatus.FORBIDDEN
                self._send_json(status_code, res)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "NOT_FOUND"})

    return QuantGuardHandler


def serve_gateway(
    *,
    host: str = "127.0.0.1",
    port: int = 8790,
    policy_path: str | None = None,
    db_path: str = ".runtime/quant_guard.db",
    read_only: bool = False,
) -> None:
    policy = load_policy(policy_path)
    store = ProposalStore(Path(db_path))
    firewall = OrderFirewall(policy, store)
    totp_secret = os.environ.get("QUANT_GUARD_TOTP_SECRET") or None
    ctx = GatewayContext(firewall=firewall, read_only=read_only, totp_secret=totp_secret)
    handler_cls = create_handler_class(ctx)
    httpd = ThreadingHTTPServer((host, port), handler_cls)
    mode_label = "READ-ONLY" if read_only else "PAPER-SIDECAR"
    print(f"QuantGuard Gateway [{mode_label}] listening on http://{host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantGuard Sidecar REST Gateway & Security Console")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8790)
    parser.add_argument("--policy", default=None)
    parser.add_argument("--db", default=".runtime/quant_guard.db")
    parser.add_argument(
        "--read-only",
        action="store_true",
        default=os.environ.get("QUANT_GUARD_READ_ONLY", "0") == "1",
    )
    args = parser.parse_args(argv)
    serve_gateway(
        host=args.host,
        port=args.port,
        policy_path=args.policy,
        db_path=args.db,
        read_only=args.read_only,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
