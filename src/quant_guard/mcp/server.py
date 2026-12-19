"""Zero-Dependency Tiered JSON-RPC 2.0 STDIO MCP Server for QuantGuard.

Privilege Tiers:
- Tier 0 (Read-Only): qg_get_firewall_status, qg_list_proposals,
  qg_verify_audit_chain, qg_simulate_order_intent
- Tier 1 (Guarded Paper/Intent, requires allow_paper_write=True):
  qg_submit_order_intent (full 8-Lock evaluation + HITL queue; never touches live keys)
- Tier 2 (One-Way Safety Brake):
  qg_emergency_kill (agents can trip KILL_SWITCH, NEVER clear it)
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from pathlib import Path
from typing import Any

from quant_guard import __version__
from quant_guard.firewall.order_firewall import (
    AccountContext,
    MarketQuote,
    OrderFirewall,
    OrderIntent,
)
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.policy import load_policy

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "qg_get_firewall_status",
        "description": "[Tier 0 Read-Only] Return active QuantGuard risk policy, KILL_SWITCH state, stats, and HMAC audit chain verification.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "qg_list_proposals",
        "description": "[Tier 0 Read-Only] List Human-in-the-Loop (HITL) trade proposals awaiting or resolved by human TOTP approval.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string", "enum": ["PENDING", "APPROVED", "REJECTED", "EXPIRED"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "qg_verify_audit_chain",
        "description": "[Tier 0 Read-Only] Cryptographically verify every link in the SQLite SHA-256 + HMAC-SHA256 tamper-evident audit chain.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "qg_simulate_order_intent",
        "description": "[Tier 0 Dry-Run] Evaluate an order intent against all 8 Fail-Closed Firewall locks without mutating state or creating proposals.",
        "inputSchema": {
            "type": "object",
            "required": ["venue", "symbol", "side", "notional_usd", "quote"],
            "properties": {
                "venue": {"type": "string"},
                "symbol": {"type": "string"},
                "side": {"type": "string", "enum": ["BUY", "SELL"]},
                "order_type": {"type": "string", "enum": ["limit", "market"], "default": "limit"},
                "notional_usd": {"type": "number"},
                "leverage": {"type": "integer", "default": 1},
                "margin_mode": {"type": "string", "default": "isolated"},
                "reduce_only": {"type": "boolean", "default": False},
                "stop_loss_price": {"type": "number"},
                "limit_price": {"type": "number"},
                "quote": {
                    "type": "object",
                    "required": ["bid", "ask", "last"],
                    "properties": {
                        "bid": {"type": "number"},
                        "ask": {"type": "number"},
                        "last": {"type": "number"},
                        "timestamp_sec": {"type": "number"},
                        "funding_rate_8h": {"type": "number", "default": 0.0},
                    },
                },
                "account": {
                    "type": "object",
                    "properties": {
                        "equity_usd": {"type": "number", "default": 10000.0},
                        "daily_pnl_pct": {"type": "number", "default": 0.0},
                    },
                },
            },
        },
    },
    {
        "name": "qg_submit_order_intent",
        "description": "[Tier 1 Guarded Paper/HITL] Submit an order intent through all 8 Fail-Closed locks with HMAC audit logging. Orders above the HITL threshold are held for human TOTP approval. Never accesses live exchange keys.",
        "inputSchema": {
            "type": "object",
            "required": ["venue", "symbol", "side", "notional_usd", "quote"],
            "properties": {
                "venue": {"type": "string"},
                "symbol": {"type": "string"},
                "side": {"type": "string", "enum": ["BUY", "SELL"]},
                "order_type": {"type": "string", "enum": ["limit", "market"], "default": "limit"},
                "notional_usd": {"type": "number"},
                "leverage": {"type": "integer", "default": 1},
                "margin_mode": {"type": "string", "default": "isolated"},
                "reduce_only": {"type": "boolean", "default": False},
                "stop_loss_price": {"type": "number"},
                "limit_price": {"type": "number"},
                "reason": {"type": "string", "default": ""},
                "quote": {
                    "type": "object",
                    "required": ["bid", "ask", "last"],
                    "properties": {
                        "bid": {"type": "number"},
                        "ask": {"type": "number"},
                        "last": {"type": "number"},
                        "timestamp_sec": {"type": "number"},
                        "funding_rate_8h": {"type": "number", "default": 0.0},
                    },
                },
                "account": {
                    "type": "object",
                    "properties": {
                        "equity_usd": {"type": "number", "default": 10000.0},
                        "daily_pnl_pct": {"type": "number", "default": 0.0},
                    },
                },
            },
        },
    },
    {
        "name": "qg_place_order",
        "description": "[Tier 1 Guarded Execution] Submit an order intent ONLY (no caller quote/account trusted). QuantGuard fetches authoritative server-side market data, runs all 8 Fail-Closed locks, holds > HITL threshold for human TOTP approval, and routes ALLOW orders to Paper (default) or Testnet executor.",
        "inputSchema": {
            "type": "object",
            "required": ["venue", "symbol", "side", "notional_usd"],
            "properties": {
                "venue": {"type": "string"},
                "symbol": {"type": "string"},
                "side": {"type": "string", "enum": ["BUY", "SELL"]},
                "order_type": {"type": "string", "enum": ["limit", "market"], "default": "limit"},
                "notional_usd": {"type": "number"},
                "leverage": {"type": "integer", "default": 1},
                "margin_mode": {"type": "string", "default": "isolated"},
                "reduce_only": {"type": "boolean", "default": False},
                "stop_loss_price": {"type": "number"},
                "limit_price": {"type": "number"},
                "client_order_id": {"type": "string"},
                "reason": {"type": "string", "default": ""},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "qg_emergency_kill",
        "description": "[Tier 2 One-Way Safety Brake] Immediately engage the global KILL_SWITCH to halt all new AI positions. Protective reduceOnly exits remain allowed. Agents CANNOT clear KILL_SWITCH.",
        "inputSchema": {
            "type": "object",
            "required": ["confirm", "reason"],
            "properties": {
                "confirm": {"type": "string", "description": "Must be exact string 'KILL'"},
                "reason": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
]


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {val}")


def _contains_non_finite(obj: Any) -> str | None:
    if isinstance(obj, float):
        if not math.isfinite(obj):
            return repr(obj)
        return None
    if isinstance(obj, dict):
        for k, v in obj.items():
            bad = _contains_non_finite(v)
            if bad is not None:
                return f"{k}={bad}"
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            bad = _contains_non_finite(item)
            if bad is not None:
                return f"[{idx}]={bad}"
    return None


def _build_eval_objects(
    args: dict[str, Any],
    *,
    pinned_actor: str,
) -> tuple[OrderIntent, MarketQuote, AccountContext]:
    quote_raw = args.get("quote") or {}
    acct_raw = args.get("account") or {}
    now_ts = time.time()
    # Ignore any caller-supplied `actor`; MCP identity is pinned at server startup.
    intent = OrderIntent(
        venue=str(args.get("venue", "")),
        symbol=str(args.get("symbol", "")),
        side=str(args.get("side", "")),
        order_type=str(args.get("order_type", "limit")),
        notional_usd=args.get("notional_usd", 0.0),  # type: ignore[arg-type]
        leverage=args.get("leverage", 1),  # type: ignore[arg-type]
        margin_mode=str(args.get("margin_mode", "isolated")),
        reduce_only=bool(args.get("reduce_only", False)),
        stop_loss_price=args.get("stop_loss_price"),  # type: ignore[arg-type]
        limit_price=args.get("limit_price"),  # type: ignore[arg-type]
        actor=pinned_actor,
        reason=str(args.get("reason", "")),
    )
    quote = MarketQuote(
        symbol=intent.symbol,
        bid=quote_raw.get("bid", 0.0),  # type: ignore[arg-type]
        ask=quote_raw.get("ask", 0.0),  # type: ignore[arg-type]
        last=quote_raw.get("last", 0.0),  # type: ignore[arg-type]
        timestamp_sec=quote_raw.get("timestamp_sec", now_ts),  # type: ignore[arg-type]
        funding_rate_8h=quote_raw.get("funding_rate_8h", 0.0),  # type: ignore[arg-type]
    )
    account = AccountContext(
        equity_usd=acct_raw.get("equity_usd", 10000.0),  # type: ignore[arg-type]
        daily_pnl_pct=acct_raw.get("daily_pnl_pct", 0.0),  # type: ignore[arg-type]
        open_notional_usd=acct_raw.get("open_notional_usd", 0.0),  # type: ignore[arg-type]
    )
    return intent, quote, account


class QuantGuardMCPServer:
    """In-process JSON-RPC 2.0 MCP handler supporting STDIO serving and hermetic testing."""

    def __init__(
        self,
        firewall: OrderFirewall,
        *,
        allow_paper_write: bool = False,
        actor: str = "agent:mcp",
        router: Any = None,
    ) -> None:
        clean_actor = str(actor).strip()
        if not clean_actor.startswith("agent:") or len(clean_actor) <= len("agent:"):
            raise ValueError(f"MCP server --actor must start with 'agent:<name>', got '{actor}'")
        self.firewall = firewall
        self.store = firewall.store
        self.policy = firewall.policy
        self.allow_paper_write = bool(allow_paper_write)
        self.actor = clean_actor
        self.router = router

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "qg_get_firewall_status":
            return {
                "version": __version__,
                "actor": self.actor,
                "allow_paper_write": self.allow_paper_write,
                "policy": self.policy.to_dict(),
                "kill_switch": self.store.get_kill_switch_state(),
                "audit_chain": self.store.verify_audit_chain(),
                "stats": self.store.summary_stats(),
            }

        if name == "qg_list_proposals":
            status = arguments.get("status")
            limit = int(arguments.get("limit", 20))
            return {
                "proposals": self.store.list_proposals(status=status, limit=max(1, min(limit, 100)))
            }

        if name == "qg_verify_audit_chain":
            return self.store.verify_audit_chain()

        if name == "qg_simulate_order_intent":
            intent, quote, account = _build_eval_objects(arguments, pinned_actor=self.actor)
            dec = self.firewall.evaluate(intent, quote, account, record_attempt=False)
            return {"mode": "SIMULATION_ONLY", "actor": self.actor, "decision": dec.to_dict()}

        if name == "qg_submit_order_intent":
            if not self.allow_paper_write:
                return {
                    "ok": False,
                    "error": "TIER1_WRITE_DISABLED",
                    "message": "Server launched in read-only Tier-0 mode; pass --allow-paper-write to enable audited paper/HITL intents.",
                }
            intent, quote, account = _build_eval_objects(arguments, pinned_actor=self.actor)
            dec = self.firewall.evaluate(intent, quote, account, record_attempt=True)
            return {"ok": True, "mode": "PAPER_AUDITED_FIREWALL", "actor": self.actor, "decision": dec.to_dict()}

        if name == "qg_place_order":
            if not self.allow_paper_write:
                return {
                    "ok": False,
                    "error": "TIER1_WRITE_DISABLED",
                    "message": "Server launched in read-only Tier-0 mode; pass --allow-paper-write to enable order placement.",
                }
            if self.router is None:
                return {
                    "ok": False,
                    "error": "ROUTER_NOT_CONFIGURED",
                    "message": "ExecutionRouter is not attached to this MCP server instance.",
                }
            intent = OrderIntent(
                venue=str(arguments.get("venue", "")),
                symbol=str(arguments.get("symbol", "")),
                side=str(arguments.get("side", "")),
                order_type=str(arguments.get("order_type", "limit")),
                notional_usd=arguments.get("notional_usd", 0.0),  # type: ignore[arg-type]
                leverage=arguments.get("leverage", 1),  # type: ignore[arg-type]
                margin_mode=str(arguments.get("margin_mode", "isolated")),
                reduce_only=bool(arguments.get("reduce_only", False)),
                stop_loss_price=arguments.get("stop_loss_price"),  # type: ignore[arg-type]
                limit_price=arguments.get("limit_price"),  # type: ignore[arg-type]
                actor=self.actor,
                client_order_id=str(arguments["client_order_id"]).strip() if arguments.get("client_order_id") else None,
                reason=str(arguments.get("reason", "")),
            )
            res = self.router.submit_order(intent)
            res["actor"] = self.actor
            return res

        if name == "qg_emergency_kill":
            if str(arguments.get("confirm", "")) != "KILL":
                return {"ok": False, "error": "CONFIRMATION_REQUIRED", "message": "Pass confirm='KILL'."}
            reason = str(arguments.get("reason", "")).strip() or "MCP_AGENT_EMERGENCY_KILL"
            res = self.store.engage_kill_switch(reason=reason, actor=self.actor)
            return {"ok": True, "kill_switch": res}

        raise KeyError(f"Unknown tool: {name}")

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        req_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "quant-guard-mcp", "version": __version__},
                },
            }

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            tool_args = params.get("arguments") or {}
            bad_val = _contains_non_finite(tool_args)
            if bad_val is not None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Invalid params: non-finite number ({bad_val})"},
                }
            try:
                payload = self._call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
                        "isError": False,
                    },
                }
            except KeyError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": str(exc)},
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)})}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self) -> None:
        for line in sys.stdin:
            raw = line.strip()
            if not raw:
                continue
            try:
                msg = json.loads(raw, parse_constant=_reject_json_constant)
            except ValueError as exc:
                code = -32700 if isinstance(exc, json.JSONDecodeError) else -32602
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": f"Parse error: {exc}"}}
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()
                continue
            resp = self.handle_message(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantGuard Tiered JSON-RPC 2.0 STDIO MCP Server")
    parser.add_argument("--policy", type=str, default=None, help="Path to policy YAML")
    parser.add_argument("--db", type=str, default=".runtime/quant_guard.db", help="Path to SQLite WAL database")
    parser.add_argument(
        "--actor",
        type=str,
        required=True,
        help="Pinned agent identity (required, must start with 'agent:<name>')",
    )
    parser.add_argument("--hmac-key-file", type=str, default=None, help="Path to external HMAC audit key file")
    parser.add_argument(
        "--dev-ephemeral-key",
        action="store_true",
        help="Use an in-memory ephemeral HMAC key (development only)",
    )
    parser.add_argument(
        "--allow-paper-write",
        action="store_true",
        help="Enable Tier-1 audited paper/HITL intent submission (default: Tier-0 read-only + emergency kill)",
    )
    args = parser.parse_args(argv)
    if not str(args.actor).startswith("agent:") or len(str(args.actor).strip()) <= len("agent:"):
        parser.error("--actor must start with 'agent:<name>'")

    policy = load_policy(args.policy)
    store = ProposalStore(
        Path(args.db),
        hmac_key_file=args.hmac_key_file,
        dev_ephemeral_key=args.dev_ephemeral_key,
        checkpoint_every=policy.audit_checkpoint_every,
        policy_version=policy.policy_version,
    )
    firewall = OrderFirewall(policy, store)
    server = QuantGuardMCPServer(firewall, allow_paper_write=args.allow_paper_write, actor=args.actor)
    server.serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
