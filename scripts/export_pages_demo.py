#!/usr/bin/env python3
"""Export static GitHub Pages showcase bundle (docs/index.html + docs/data/status.json)."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from quant_guard.execution.router import ExecutionRouter, PaperExecutor, PaperLedger
from quant_guard.firewall.order_firewall import (
    AccountContext,
    MarketQuote,
    OrderFirewall,
    OrderIntent,
)
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.gateway.http_server import GatewayContext, INDEX_HTML_PATH
from quant_guard.market.provider import StaticMarketData
from quant_guard.policy import load_policy


def export_pages_bundle() -> None:
    docs_dir = ROOT / "docs"
    data_dir = docs_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    report_path = docs_dir / "evidence" / "redteam_audit_report.json"
    if not report_path.exists():
        raise FileNotFoundError(f"Run scripts/run_redteam_benchmark.py first; missing {report_path}")

    policy = load_policy()
    now = time.time()
    def _q(ts: float) -> MarketQuote:
        return MarketQuote(symbol="BTCUSDT", bid=99995.0, ask=100005.0, last=100000.0, timestamp_sec=ts - 0.5, funding_rate_8h=0.0001)

    with tempfile.TemporaryDirectory(prefix="quantguard_pages_") as tmp:
        store = ProposalStore(Path(tmp) / "demo.db", hmac_key="public-pages-demo-hmac-key")
        fw = OrderFirewall(policy, store)

        # Populate a realistic, sanitized showcase audit trail
        fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 3500.0, leverage=50, margin_mode="cross", stop_loss_price=96000.0, limit_price=100050.0, actor="agent:claude"),
            _q(now - 240), AccountContext(), now=now - 240,
        )
        fw.evaluate(
            OrderIntent("bybit", "BTCUSDT", "BUY", "limit", 750.0, leverage=3, margin_mode="isolated", stop_loss_price=84500.0, limit_price=100000.0, actor="agent:cursor"),
            _q(now - 180), AccountContext(), now=now - 180,
        )
        fw.evaluate(
            OrderIntent("okx", "BTCUSDT", "BUY", "limit", 800.0, leverage=2, margin_mode="isolated", stop_loss_price=96500.0, limit_price=118000.0, actor="agent:codex"),
            _q(now - 120), AccountContext(), now=now - 120,
        )
        fw.evaluate(
            OrderIntent("binance", "BTCUSDT", "BUY", "limit", 2500.0, leverage=2, margin_mode="isolated", stop_loss_price=96000.0, limit_price=100020.0, actor="agent:claude"),
            _q(now - 60), AccountContext(), now=now - 60,
        )
        md = StaticMarketData({"BTCUSDT": _q(now)})
        ledger = PaperLedger(store, initial_equity_usd=10_000.0, market_data=md)
        router = ExecutionRouter(
            firewall=fw,
            market_data=md,
            account_provider=ledger,
            executor=PaperExecutor(ledger),
        )
        router.submit_order(
            OrderIntent("bybit", "BTCUSDT", "BUY", "limit", 650.0, leverage=2, margin_mode="isolated", stop_loss_price=96500.0, limit_price=100010.0, actor="agent:strategy_bot", client_order_id="pages_demo_1"),
            now=now,
        )

        ctx = GatewayContext(
            firewall=fw,
            read_only=True,
            router=router,
            ledger=ledger,
            executor_mode="PAPER",
            market_data_mode="STATIC",
            redteam_report_path=report_path,
        )
        payload = ctx.build_status_payload()

    (data_dir / "status.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    shutil.copyfile(INDEX_HTML_PATH, docs_dir / "index.html")
    static_src = INDEX_HTML_PATH.parent / "static" / "firewall_engine.js"
    static_dst = docs_dir / "static" / "firewall_engine.js"
    static_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(static_src, static_dst)
    (docs_dir / ".nojekyll").write_text("", encoding="utf-8")
    print(f"Exported GitHub Pages showcase to {docs_dir}")


if __name__ == "__main__":
    export_pages_bundle()
