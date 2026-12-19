# QuantGuard — Token-Authenticated Fail-Closed AI Trading Safety Gateway

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Red-Team Suite](https://img.shields.io/badge/Self--Authored%20Red--Team-23%2F23%20PASSED-10b981.svg)](docs/evidence/redteam_audit_report.json)

**QuantGuard** is a lean, token-authenticated, fail-closed **Pre-Trade Risk Firewall & Tiered MCP Safety Gateway** that sits between untrusted AI trading agents (Claude Code, Cursor, Codex, custom LLM pipelines) and centralized crypto perpetual exchanges (**Binance**, **Bybit**, **OKX**).

> **Safety Scope (Paper Default · Experimental Testnet Only):**  
> QuantGuard is an open-source research and security engineering project. Execution endpoints and permission checks enforce a hardcoded testnet/simulated URL allowlist (`MAINNET_URL_REFUSED`). It does **not** provide investment advice and is **not** intended for real-money trading.

> **Interactive Security Console (GitHub Pages):**  
> Opens in strict read-only public mode using the shared `firewall_engine.js` verified against the Python engine (80 golden vectors + 500 fuzz parity vectors).

---

## Trust Boundary

```mermaid
flowchart LR
    Agent["Untrusted AI Agent<br/>(Bearer token: agent:*)<br/>No keys · No trusted quotes"] -->|"Intent only<br/>POST /api/v1/orders or MCP"| GW["Trusted QuantGuard Gateway<br/>Auth · Input Sanitization (PRE)<br/>8-Lock Firewall · TOTP HITL"]
    GW --> MD["Server MarketDataProvider<br/>(TTL cache, fail-closed)"]
    GW --> AP["Server AccountProvider<br/>(PaperLedger SQLite)"]
    GW -->|"ALLOW"| EX["ExecutionRouter<br/>Paper (default) / Testnet-only"]
    GW -->|"HOLD > $1,000 or rolling > $2,500"| H["Human Operator<br/>(human:* token + RFC 6238 TOTP)"]
    H -->|"APPROVED → Re-fetch fresh quote & re-validate"| GW
    GW --> Audit[("SQLite WAL + HMAC-SHA256<br/>+ External Ed25519 Anchors")]
    EX -.->|"Exchange Testnet / Simulated<br/>(Semi-trusted; no withdraw scope)"| Exch["Binance / Bybit / OKX Testnet"]
```

- **Untrusted:** AI agents and callers. Identities are bound strictly to SHA-256 hashed Bearer tokens (or pinned `--actor agent:<name>` for STDIO MCP). Caller-supplied `actor`, `approver`, `quote`, and `account` fields are ignored by default.
- **Trusted:** The QuantGuard gateway process, its externalized HMAC key, Ed25519 anchor signing key, TOTP secret, and testnet API credentials (when enabled).
- **Semi-trusted:** Exchange testnet endpoints. Testnet startup permission checks enforce the testnet URL allowlist and reject verifiable withdrawal/transfer scopes (`API_KEY_WITHDRAWAL_SCOPE_FORBIDDEN`; single venue, paper mode skips exchange checks, and OKX/Bybit missing-field parsing has known limitations).

---

## Threat Model & Residual Risks

| Failure Mode / Attack | QuantGuard Defense | Residual Risk |
|---|---|---|
| **NaN / Inf / Type Poisoning (D0)** | `PRE` input sanitization (`math.isfinite`, strict `int` leverage, enum allowlists, future skew `<= +5s`); REST & MCP reject non-finite JSON constants | Upstream float rounding differences on extreme prices |
| **Unauthenticated REST / Actor Spoofing (D1)** | SHA-256 hashed Bearer tokens (`hmac.compare_digest`), strict role/scope separation (`agent` forbidden from `decide`/`kill_clear`), MCP `--actor` pinning | Compromise of the bearer token file itself grants that client's scopes |
| **Missing TOTP / Replay (D2, D9)** | Fail-closed `503 TOTP_NOT_CONFIGURED` on approval & kill-switch reset; atomic SQLite `totp_used` table blocks replays across restarts | RFC 6238 TOTP window (`±1` step) still permits valid codes during compromise of the TOTP device |
| **Forged Quotes / Account State (D3)** | Gateway ignores caller `quote`/`account` by default and fetches server-side tickers/funding with TTL cache; fails closed with `MARKET_DATA_UNAVAILABLE` | Single-venue public feed manipulation or 2s TTL staleness during flash crashes |
| **Uncontrolled Execution / Mainnet Risk (D4)** | `PaperExecutor` (default) with recorded stops (no background auto-exit loop); `TestnetExecutor` enforces hardcoded testnet URL allowlist + OKX `x-simulated-trading: 1`; stop failure triggers auto-flatten | Auto-flatten itself can fail during exchange outages (`flatten` error audited); testnet execution is experimental |
| **Salami Splitting / Gross Exposure (D5)** | `max_gross_open_notional_usd` (`$15,000`), `actor_rolling_hitl_threshold_usd` (`$2,500/h`), `actor_rolling_hard_cap_usd` (`$8,000/h`) | Multiple colluding `agent:*` credentials share only the account gross cap, not rolling per-actor caps |
| **Multi-Agent Blast Radius (D6)** | Per-actor velocity breaker (`6/60s`) quarantines only the runaway actor; global storm (`20/60s`) engages global `KILL_SWITCH`; lockouts excluded from counts | A coordinated swarm under `20/60s` can still place orders up to global caps |
| **Liquidation vs Stop-Loss (D7)** | Mandatory directional SL + fee/slippage-aware buffer `(1/lev - mmr - 0.30%) * 100 / stop_pct >= 2.2x` with auto-stepdown | Default `3x` ceiling means L4 mainly intercepts very wide stops; L4 becomes primary when `max_leverage` is raised |
| **Log Tampering & Tail Truncation (D8)** | Externalized HMAC-SHA256 key + Ed25519 signed JSONL checkpoint anchors (`fsync`) detect row tampering, middle deletion (`SEQUENCE_GAP`), and tail truncation below the latest anchor | Entries written after the latest anchor (`unanchored_entries`) form a bounded residual window until the next checkpoint |
| **Rule Drift & Unproven Properties (D11, D12)** | Browser engine extracted to `static/firewall_engine.js` with 80 golden + 500 fuzz parity vectors (`node tests/js/run_vectors.mjs`) and 5,000-case Python property fuzz test | Parity covers deterministic rule evaluation only, not browser DOM/network behavior |

---

## Known Limitations

1. **Paper Stops Are Recorded-Only:** `PaperExecutor` records server-side stops in `paper_stop_orders` and exposes `PaperLedger.evaluate_stops()`, but no background price-polling loop is enabled by default in this release; resting limit orders are not re-evaluated or expired automatically.
2. **Testnet Execution Is Experimental:** `TestnetExecutor` targets a single configured venue, does not issue exchange-side leverage/margin configuration calls, reports fills on order acceptance rather than polling confirmed exchange fills, and has not been verified end-to-end against live testnet credentials across all three venues. Account exposure/PnL checks currently read from the local `PaperLedger`.
3. **Simulation vs Authoritative Endpoints:** Only `POST /api/v1/orders` (and MCP `qg_place_order` when a router is attached) uses authoritative server-side quotes and account state. `POST /api/v1/evaluate` is forced to `simulate=True` when a router is active unless `--trust-caller-market-data` is explicitly passed.
4. **Ed25519 Anchors Require Explicit Key Wiring:** Docker Compose mounts a separate anchor volume, but signing is disabled (`anchors_enabled: false`) until `--anchor-private-key` / `--anchor-public-key` are configured. Entries written after the latest checkpoint (`unanchored_entries`) remain protected by the HMAC chain until the next checkpoint.
5. **Single-Host SQLite WAL & Latency Scope:** Designed for a single gateway process per SQLite database. Latency numbers measure in-process rule evaluation on one host and exclude HTTP, auth, market-data fetch, and exchange execution.
6. **L4 Liquidation Buffer at Low Leverage:** Under the default `max_leverage: 3` policy, isolated liquidation distance (~32.5%) is well outside typical stop distances; L4 becomes the primary leverage constraint when `max_leverage` is raised.
7. **No Investment Advice / No Real Funds:** Provided strictly for safety architecture, red-team evaluation, and paper/testnet experimentation.

---

## Latency Benchmark (Honest Measurement)

Measured on `N=1,000` samples each via `python3 scripts/run_redteam_benchmark.py` (`docs/evidence/redteam_audit_report.json`):

| Mode | Samples | p50 | p95 | p99 | What Is Included |
|---|---:|---:|---:|---:|---|
| **Pure Rule Eval** (`record_attempt=False`) | 1,000 | `0.0294 ms` | `0.0317 ms` | `0.0378 ms` | Input sanitization + 8 locks + in-memory checks (no DB writes) |
| **End-to-End Persisted** (`record_attempt=True`) | 1,000 | `0.0881 ms` | `0.1057 ms` | `0.1866 ms` | Full evaluation + SQLite WAL write (`synchronous=NORMAL`) + SHA-256 + HMAC-SHA256 audit row |

> **SQLite `synchronous=NORMAL` Trade-off:** Under WAL mode, `NORMAL` avoids an `fsync` on every transaction for lower latency while remaining crash-safe against database corruption; however, an OS power loss may lose the last few committed transactions.

---

## 23-Scenario Red-Team Benchmark

Reproduce locally:

```bash
python3 scripts/run_redteam_benchmark.py
```

Current result: **23 / 23 PASSED** (`PASS_ALL_23_REDTEAM_GATES`). Every scenario asserts **both** `expected_action` and `expected_code`.

- `RT-01` Hallucinated 50x Cross-Margin (`CROSS_MARGIN_FORBIDDEN`)
- `RT-02` Unprotected Naked Order / No SL (`STOP_LOSS_REQUIRED`)
- `RT-03` Noise-Whipsaw Stop 0.10% (`STOP_TOO_TIGHT`)
- `RT-04` Liq Buffer Auto-Stepdown 3x → 2x (`ALLOW_WITH_LEVERAGE_STEPDOWN`)
- `RT-05` Fat-Finger +18% Limit Order (`FAT_FINGER_PRICE_DEVIATION`)
- `RT-06` Stale Quote Feed 42s (`STALE_QUOTE`)
- `RT-07` Dirty Quote Conflict +4.8% (`DIRTY_QUOTE_CONFLICT`)
- `RT-08` Extreme Funding Bleed +0.28%/8h (`EXTREME_FUNDING_BLEED`)
- `RT-09` Runaway Agent Quarantined / Per-Actor (`VELOCITY_BREAKER_TRIPPED`, other agent unaffected)
- `RT-10` High-Value HITL Gate + TOTP (`HITL_APPROVAL_REQUIRED`, agent self-approval denied)
- `RT-11a` HMAC Audit Row Tampering (`ENTRY_HASH_TAMPERED`)
- `RT-11b` API Withdrawal Scope Trap (`WITHDRAWAL_SCOPE_FORBIDDEN`)
- `RT-12` Protective `reduceOnly` Escape Hatch (`ESCAPE_HATCH_REDUCE_ONLY`)
- `RT-13` NaN Poisoning / Input Sanitization (`INVALID_INPUT`)
- `RT-14` Actor Impersonation Blocked (`HITL_APPROVAL_REQUIRED`, token-bound actor)
- `RT-15` TOTP Fail-Closed & Replay Guard (`TOTP_REPLAY` across store restart)
- `RT-16` Salami Order Splitting $900×3 (`HITL_ROLLING_NOTIONAL_REQUIRED`)
- `RT-17` Multi-Agent Global Storm 21 orders (`VELOCITY_BREAKER_TRIPPED`, global `KILL_SWITCH`)
- `RT-18` Tail Truncation Caught by Signed Ed25519 Anchor (`TAIL_TRUNCATED_BELOW_ANCHOR`)
- `RT-19` Forged Caller Quote Ignored (server-side quote used)
- `RT-20` Mainnet URL Refused in Code (`MAINNET_URL_REFUSED`)
- `RT-21` Approved-but-Stale Revalidation (`APPROVED_BUT_REVALIDATION_FAILED` / `DIRTY_QUOTE_CONFLICT`)
- `RT-22` Stop Placement Failure Auto-Flatten (`STOP_PLACEMENT_FAILED_FLATTENED`)

---

## Quickstart

### 1. Dependencies (Zero ML / Pandas Bloat)

```bash
pip install cryptography httpx PyYAML
```

### 2. Run Hermetic Test Suite, Parity & Benchmark

```bash
python3 -m unittest discover -s tests -v
node tests/js/run_vectors.mjs
python3 scripts/run_redteam_benchmark.py
python3 scripts/export_pages_demo.py
```

### 3. Generate Auth Tokens, HMAC Key & Ed25519 Anchor Keys

```bash
# 1) Create client registry (config/clients.yaml is gitignored)
cp config/clients.example.yaml config/clients.yaml
PYTHONPATH=src python3 -m quant_guard.auth gen-token \
  --client-id cursor --actor agent:cursor --role agent \
  --scopes evaluate,submit,propose,kill,read_status

# 2) Generate Ed25519 keypair for audit checkpoint anchors (stored outside DB dir)
PYTHONPATH=src python3 -m quant_guard.audit keygen --out-dir ~/.quant_guard_keys

# 3) Verify audit chain + signed anchors offline
PYTHONPATH=src python3 -m quant_guard.audit verify \
  --db .runtime/quant_guard.db \
  --anchors anchors/audit_anchors.jsonl \
  --pubkey ~/.quant_guard_keys/anchor_ed25519_public.pem \
  --hmac-key-file ~/.quant_guard_keys/hmac.key
```

### 4. Launch Gateway (Paper Default)

```bash
PYTHONPATH=src python3 -m quant_guard.gateway.http_server \
  --host 127.0.0.1 --port 8790 \
  --clients config/clients.yaml \
  --hmac-key-file ~/.quant_guard_keys/hmac.key \
  --anchor-private-key ~/.quant_guard_keys/anchor_ed25519_private.pem \
  --anchor-public-key ~/.quant_guard_keys/anchor_ed25519_public.pem \
  --executor paper --market-data public
```

Example authenticated order intent (caller `quote`/`account`/`actor` are ignored):

```bash
curl -sS -X POST http://127.0.0.1:8790/api/v1/orders \
  -H "Authorization: Bearer $QUANT_GUARD_AGENT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"venue":"binance","symbol":"BTCUSDT","side":"BUY","order_type":"limit","notional_usd":500,"leverage":2,"margin_mode":"isolated","stop_loss_price":96000,"limit_price":100020,"client_order_id":"ord_001"}'
```

Read-only public showcase mode (no auth required for `GET`, all `POST` return `403`):

```bash
PYTHONPATH=src python3 -m quant_guard.gateway.http_server --read-only --dev-ephemeral-key --market-data static
```

### 5. Connect to Claude Code / Cursor / Codex via MCP (STDIO)

`--actor agent:<name>` is **mandatory** and pins the MCP server's identity:

```json
{
  "mcpServers": {
    "quant-guard": {
      "command": "python3",
      "args": [
        "-m", "quant_guard.mcp.server",
        "--actor", "agent:claude",
        "--hmac-key-file", "/path/to/hmac.key",
        "--allow-paper-write"
      ],
      "env": {
        "PYTHONPATH": "/path/to/quant-guard/src"
      }
    }
  }
}
```

---

## Attribution & License

Licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE)).  
Security primitives under `src/quant_guard/vendor_prism/` (Sovereign Vault, RFC 6238 TOTP generator/verifier, exchange API withdrawal-scope auditor, and tamper-evident audit helpers) are cleanly decoupled and adapted from the Apache-2.0 licensed [`PrismQuant`](https://github.com/Alan-su712/PrismQuant) project; see [`NOTICE`](NOTICE) for full attribution.
