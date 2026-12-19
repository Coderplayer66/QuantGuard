# Security Policy

## Scope & Intended Use

QuantGuard is an open-source **AI trading safety gateway** designed exclusively for **Paper trading** and **exchange testnets / simulated trading**. Mainnet order URLs are explicitly refused in code (`MAINNET_URL_REFUSED`).

- **Supported version:** `0.3.x`
- **Out of scope:** Live/mainnet trading incidents, investment losses, or deployments that disable fail-closed defaults (`--dev-ephemeral-key`, `--trust-caller-market-data`, or missing `QUANT_GUARD_TOTP_SECRET`).

## Reporting a Vulnerability

Please **do not** open a public issue with exploit details or secrets.
Report vulnerabilities privately to the repository maintainer with:
1. Affected version, module, and reproduction steps (using hermetic/mock tests — never mainnet credentials).
2. Expected fail-closed behavior vs observed behavior.
3. Severity estimate (auth bypass, firewall bypass, secret exposure, or audit forgery).

## Default Security Assumptions

1. **Trusted Gateway Host:** The gateway process and its local key storage (`config/clients.yaml`, HMAC key file, Ed25519 private key, `QUANT_GUARD_TOTP_SECRET`, testnet API keys) are assumed to be isolated from untrusted AI agent processes.
2. **Externalized Keys & Anchors:** In anything beyond ephemeral development, store the HMAC key and Ed25519 anchor JSONL outside the SQLite database directory/volume so a stolen DB file cannot be rewritten or silently truncated below the latest anchor.
3. **Human Operator Separation:** `role: human_operator` tokens (`decide`, `kill_clear`) must never be exposed to AI agents. `role: agent` tokens are rejected at load time if assigned `decide` or `kill_clear`.
4. **No Withdrawal Scopes:** Testnet/simulated exchange API keys must disable withdrawal and transfer permissions. Startup permission auditing fails closed if unsafe permissions are detected.
5. **No Secrets in Repos or Reports:** Never commit `config/clients.yaml`, `*.key`, `*.pem`, `anchors/`, `.env`, or `*.db` files.
