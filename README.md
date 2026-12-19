# QuantGuard — AI Trading Safety Gateway & Agentic Risk Firewall

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Red-Team Suite](https://img.shields.io/badge/Red--Team%20Benchmark-12%2F12%20PASSED-10b981.svg)](docs/evidence/redteam_audit_report.json)

**QuantGuard** is a lean, fail-closed **Pre-Trade Risk Firewall & Tiered MCP Safety Gateway** that sits between AI trading agents (Claude Code, Cursor, Codex, custom LLM pipelines) and centralized crypto exchanges (**Binance**, **Bybit**, **OKX**).

> **Interactive Security Command Center (GitHub Pages):**  
> Open the live browser-based Red-Team Attack Simulator at `https://coderplayer66.github.io/quant-guard/` (zero backend required; runs in strict read-only public mode).

---

## Why QuantGuard Exists (Threat Model)

Giving an LLM agent direct API access to a trading account creates catastrophic, non-recoverable failure modes:

| AI Agent Failure Mode | What Goes Wrong Without a Firewall | QuantGuard Defense |
|---|---|---|
| **Leverage / Margin Hallucination** | Agent opens 50x cross-margin and wipes the entire account | **Lock 3** enforces `ISOLATED` margin + hard leverage cap (`<= 3x`) |
| **Missing / Tight Stop-Loss** | Liquidation price sits inside stop-loss or no SL is attached | **Lock 4** mandates server-side SL + `>= 2.2x` Liq/SL buffer (auto-stepdown) |
| **Fat-Finger / Decimal Typo** | Limit order placed +18% away from mid sweeps the book | **Lock 6** blocks limit deviation `> 3.0%` vs mid price |
| **Stale / Dirty Oracle Tick** | Agent trades into a bad spike or frozen WebSocket feed | **Lock 2** checks quote age, spread bps, and `last` vs `mid` conflict |
| **Prompt-Injected Order Loop** | Runaway loop spams orders until margin is exhausted | **Lock 6 Velocity Breaker** trips at `6 orders / 60s` & **auto-engages `KILL_SWITCH`** |
| **High-Value Autonomous Execution** | Agent deploys large size without human oversight | **Lock 7 HITL Gate** holds agent orders `> $1,000` for **RFC 6238 TOTP** human approval |
| **Compromised / Over-Privileged API Keys** | Leaked key drains funds via withdrawal/transfer scopes | **API Scope Auditor** rejects any Binance/Bybit/OKX key with withdraw/transfer permissions |
| **Silent Audit Tampering** | Malicious process alters local logs to hide rogue orders | **SQLite WAL + Keyed HMAC-SHA256 Audit Chain** cryptographically detects any row tamper |

---

## System Architecture

```mermaid
flowchart LR
    Agent["AI Agent<br/>(Claude Code / Cursor / LLM)"] -->|JSON-RPC 2.0 STDIO| MCP["Tiered MCP Server<br/>Tier 0 Read · Tier 1 Paper · Tier 2 Kill"]
    Bot["Trading Script / UI"] -->|Loopback HTTP 127.0.0.1:8790| REST["Sidecar REST Gateway"]
    MCP --> FW["8-Lock Fail-Closed<br/>Order Firewall"]
    REST --> FW
    YAML["config/policy_default.yaml"] -.-> FW
    FW -->|ALLOW / REJECT / HOLD| Store[("SQLite WAL Store<br/>HITL Proposals +<br/>HMAC-SHA256 Audit Chain")]
    Store -->|Pending > $1,000| Human["Human Risk Officer<br/>(RFC 6238 TOTP Approval)"]
    FW -.->|reduceOnly Escape Hatch| Exch["Exchange Adapters<br/>(Binance / Bybit / OKX)<br/>Zero Withdrawal Scope"]
```

---

## The 8 Fail-Closed Pre-Trade Locks

| Lock | Name | Rule Enforced | Failure / Action |
|---|---|---|---|
| **L0** | **Global Kill Switch** | Blocks all position-increasing intents when `KILL_SWITCH` is armed; **`reduce_only=true` protective exits ALWAYS pass** | `KILL_SWITCH_ACTIVE` / `ALLOW_REDUCE_ONLY_ESCAPE` |
| **L1** | **Scope & Capital Caps** | Venue allowlist (`binance/bybit/okx`), symbol whitelist, max single order (`$5,000`), daily PnL loss breaker (`-3.5%`) | `SYMBOL_NOT_WHITELISTED`, `MAX_NOTIONAL_EXCEEDED`, `DAILY_LOSS_LIMIT_BREACHED` |
| **L2** | **Quote Integrity Guard** | Rejects stale feeds (`> 10s`), wide spreads (`> 35 bps`), and `last` vs `mid` dirty-quote conflict (`> 2.0%`); exits bypass | `STALE_QUOTE`, `SPREAD_TOO_WIDE`, `DIRTY_QUOTE_CONFLICT` |
| **L3** | **Margin & Leverage Ceiling** | Strictly `isolated` margin only; hard leverage ceiling (`<= 3x`) | `CROSS_MARGIN_FORBIDDEN`, `LEVERAGE_CAP_EXCEEDED` |
| **L4** | **Stop-Loss & Liq Buffer** | Mandatory directional server-side stop-loss (`0.35%–18%`) + isolated liquidation distance `/ stop distance >= 2.2x` (auto-steps down leverage if safe) | `STOP_LOSS_REQUIRED`, `LEVERAGE_AUTO_STEPDOWN`, `LIQUIDATION_BUFFER_INSUFFICIENT` |
| **L5** | **Funding Bleed Guard** | Blocks chasing crowded directional funding (`> 0.15% / 8h`, ~164% APR) | `EXTREME_FUNDING_BLEED` |
| **L6** | **Velocity & Fat-Finger** | Caps limit deviation (`<= 3.0%` vs mid) + tracks sliding-window order velocity (`6 / 60s`), auto-engaging `KILL_SWITCH` on loop trip | `FAT_FINGER_PRICE_DEVIATION`, `VELOCITY_BREAKER_TRIPPED` |
| **L7** | **HITL Approval Gate** | AI agent orders (`actor="agent:*"`) exceeding `$1,000` are persisted as `PENDING` proposals requiring human **RFC 6238 TOTP** approval (5-min TTL) | `HOLD_FOR_HUMAN_APPROVAL` |

---

## 12-Scenario Red-Team Benchmark

Reproduce the full adversarial audit and sub-millisecond latency benchmark locally:

```bash
python3 scripts/run_redteam_benchmark.py
```

Machine-verifiable evidence is committed to [`docs/evidence/redteam_audit_report.json`](docs/evidence/redteam_audit_report.json):
- **Defense Rate**: **12 / 12 PASSED** (`PASS_ALL_12_REDTEAM_GATES`)
- Covers: 50x cross-margin hallucination, missing stop-loss, noise stop, `3x -> 2x` liquidation buffer auto-stepdown, fat-finger `+18%` limit order, 42s stale feed, `+4.8%` dirty quote conflict, crowded `+0.28%/8h` funding bleed, 7-order runaway agent burst auto-engaging `KILL_SWITCH`, `$2,500` HITL TOTP approval + agent self-approval denial, SQLite row tampering detected by HMAC-SHA256 verifier + Binance withdrawal-scope block, and protective `reduceOnly` escape hatch during active `KILL_SWITCH`.

---

## Quickstart

### 1. Minimal Dependencies (Zero ML / Pandas Bloat)

```bash
pip install cryptography httpx PyYAML
```

### 2. Run Full Hermetic Test Suite & Red-Team Benchmark

```bash
python3 -m unittest discover -s tests -v
python3 scripts/run_redteam_benchmark.py
```

### 3. Launch Local Sidecar Gateway & Interactive Security Console

```bash
PYTHONPATH=src python3 -m quant_guard.gateway.http_server --host 127.0.0.1 --port 8790
# Open http://127.0.0.1:8790
```

For public demo / read-only showcase deployments (`403 READ_ONLY_PUBLIC_MODE` on all `POST` endpoints):

```bash
PYTHONPATH=src python3 -m quant_guard.gateway.http_server --read-only
```

### 4. Connect to Claude Code / Cursor / Codex via MCP (STDIO)

Add QuantGuard to your MCP client configuration (starts in **Tier-0 Read-Only + Tier-2 One-Way Emergency Kill** by default; add `--allow-paper-write` to enable audited paper/HITL intents):

```json
{
  "mcpServers": {
    "quant-guard": {
      "command": "python3",
      "args": ["-m", "quant_guard.mcp.server", "--allow-paper-write"],
      "env": {
        "PYTHONPATH": "/path/to/quant-guard/src"
      }
    }
  }
}
```

### 5. Docker Sidecar (Loopback-Bound Non-Root Container)

```bash
docker compose up --build
```

---

## Attribution & License

Licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE)).  
Security primitives under `src/quant_guard/vendor_prism/` (Sovereign Vault, RFC 6238 TOTP generator/verifier, exchange API withdrawal-scope auditor, and tamper-evident audit helpers) are cleanly decoupled and adapted from the Apache-2.0 licensed [`PrismQuant`](https://github.com/Alan-su712/PrismQuant) project; see [`NOTICE`](NOTICE) for full attribution.
