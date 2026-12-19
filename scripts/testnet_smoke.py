#!/usr/bin/env python3
"""Optional exchange TESTNET smoke test (NEVER mainnet; requires explicit user consent & env keys).

Usage (ONLY after user provides testnet API credentials):
  export QUANT_GUARD_TESTNET_API_KEY=...
  export QUANT_GUARD_TESTNET_API_SECRET=...
  python3 scripts/testnet_smoke.py --venue binance --symbol BTCUSDT --notional-usd 25

Writes sanitized report (zero secrets, zero account IDs, zero IPs) to
docs/evidence/testnet_smoke_report.json.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from quant_guard.execution.router import (
    TESTNET_BASE_URL_ALLOWLIST,
    TestnetExecutor,
    verify_testnet_key_permissions,
)
from quant_guard.firewall.order_firewall import OrderFirewall, OrderIntent
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.market.provider import PublicExchangeFeed
from quant_guard.policy import load_policy


def main() -> int:
    parser = argparse.ArgumentParser(description="QuantGuard Testnet Smoke Test (explicit user auth required)")
    parser.add_argument("--venue", choices=sorted(TESTNET_BASE_URL_ALLOWLIST), default="binance")
    parser.add_argument("--symbol", default="BTCUSDT")
    parser.add_argument("--notional-usd", type=float, default=25.0)
    args = parser.parse_args()

    api_key = os.environ.get("QUANT_GUARD_TESTNET_API_KEY", "").strip()
    api_secret = os.environ.get("QUANT_GUARD_TESTNET_API_SECRET", "").strip()
    passphrase = os.environ.get("QUANT_GUARD_TESTNET_PASSPHRASE", "").strip()
    if not api_key or not api_secret:
        print("Missing QUANT_GUARD_TESTNET_API_KEY / QUANT_GUARD_TESTNET_API_SECRET. Aborting.", file=sys.stderr)
        return 2

    perm = verify_testnet_key_permissions(
        args.venue,
        api_key=api_key,
        api_secret=api_secret,
        passphrase=passphrase,
    )
    feed = PublicExchangeFeed()
    quote = feed.get_quote(args.venue, args.symbol)
    stop_px = round(quote.bid * 0.96, 2)

    with tempfile.TemporaryDirectory(prefix="qg_smoke_") as tmp:
        store = ProposalStore(Path(tmp) / "smoke.db", dev_ephemeral_key=True)
        fw = OrderFirewall(load_policy(), store)
        extra = {"x-simulated-trading": "1"} if args.venue == "okx" else None
        exec_tn = TestnetExecutor(
            store,
            venue=args.venue,
            api_key=api_key,
            api_secret=api_secret,
            passphrase=passphrase,
            extra_headers=extra,
        )
        intent = OrderIntent(
            venue=args.venue,
            symbol=args.symbol,
            side="BUY",
            order_type="market",
            notional_usd=args.notional_usd,
            leverage=1,
            margin_mode="isolated",
            stop_loss_price=stop_px,
            actor="agent:testnet_smoke",
            client_order_id=f"qg_smoke_{int(time.time())}",
        )
        dec = fw.evaluate(intent, quote)
        rep = exec_tn.place(intent, dec, quote) if dec.action == "ALLOW" else None
        exec_tn.close()
        store.close()
    feed.close()

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "venue": args.venue,
        "base_url": TESTNET_BASE_URL_ALLOWLIST[args.venue],
        "symbol": args.symbol,
        "permissions_safe": bool(perm.get("safe_for_live")),
        "firewall_action": dec.action,
        "execution_status": rep.status if rep else "NOT_EXECUTED",
    }
    out = ROOT / "docs" / "evidence" / "testnet_smoke_report.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Testnet smoke report written to {out}")
    return 0 if (rep and rep.ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
