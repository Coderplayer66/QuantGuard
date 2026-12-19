"""Bearer-token client registry and identity binding for QuantGuard Gateway.

Tokens are stored strictly as SHA-256 hex digests and compared in constant time.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml

VALID_ROLES = frozenset({"agent", "human_operator"})
VALID_SCOPES = frozenset(
    {
        "evaluate",
        "submit",
        "propose",
        "decide",
        "kill",
        "kill_clear",
        "read_status",
    }
)
AGENT_FORBIDDEN_SCOPES = frozenset({"decide", "kill_clear"})


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _validate_client_fields(
    *,
    client_id: str,
    actor: str,
    role: str,
    scopes: frozenset[str],
    token_sha256: str,
) -> None:
    if not client_id or not client_id.strip():
        raise ValueError("Client 'client_id' must be non-empty")
    if role not in VALID_ROLES:
        raise ValueError(f"Client '{client_id}': invalid role '{role}', expected one of {sorted(VALID_ROLES)}")
    unknown = scopes - VALID_SCOPES
    if unknown:
        raise ValueError(f"Client '{client_id}': unknown scopes {sorted(unknown)}")
    if not scopes:
        raise ValueError(f"Client '{client_id}': must have at least one scope")
    if len(token_sha256) != 64 or any(c not in "0123456789abcdef" for c in token_sha256.lower()):
        raise ValueError(f"Client '{client_id}': token_sha256 must be a 64-char hex SHA-256 digest")

    if role == "agent":
        if not actor.startswith("agent:"):
            raise ValueError(f"Client '{client_id}': role 'agent' requires actor starting with 'agent:', got '{actor}'")
        forbidden = scopes & AGENT_FORBIDDEN_SCOPES
        if forbidden:
            raise ValueError(
                f"Client '{client_id}': role 'agent' is forbidden from scopes {sorted(forbidden)}"
            )
    elif role == "human_operator":
        if not actor.startswith("human:"):
            raise ValueError(
                f"Client '{client_id}': role 'human_operator' requires actor starting with 'human:', got '{actor}'"
            )


@dataclass(frozen=True)
class ClientRecord:
    client_id: str
    actor: str
    role: Literal["agent", "human_operator"]
    scopes: frozenset[str]
    token_sha256: str

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes


class ClientRegistry:
    """In-memory registry of authenticated API clients keyed by token SHA-256."""

    def __init__(self, clients: list[ClientRecord]) -> None:
        seen_ids: set[str] = set()
        seen_hashes: set[str] = set()
        validated: list[ClientRecord] = []
        for rec in clients:
            norm_hash = rec.token_sha256.lower().strip()
            _validate_client_fields(
                client_id=rec.client_id,
                actor=rec.actor,
                role=rec.role,
                scopes=rec.scopes,
                token_sha256=norm_hash,
            )
            if rec.client_id in seen_ids:
                raise ValueError(f"Duplicate client_id in registry: '{rec.client_id}'")
            if norm_hash in seen_hashes:
                raise ValueError(f"Duplicate token_sha256 in registry for client '{rec.client_id}'")
            seen_ids.add(rec.client_id)
            seen_hashes.add(norm_hash)
            validated.append(
                ClientRecord(
                    client_id=rec.client_id.strip(),
                    actor=rec.actor.strip(),
                    role=rec.role,
                    scopes=frozenset(rec.scopes),
                    token_sha256=norm_hash,
                )
            )
        if not validated:
            raise ValueError("ClientRegistry cannot be empty")
        self._clients: tuple[ClientRecord, ...] = tuple(validated)

    @property
    def clients(self) -> tuple[ClientRecord, ...]:
        return self._clients

    @classmethod
    def load(cls, path: str | Path) -> "ClientRegistry":
        cfg_path = Path(path)
        if not cfg_path.exists():
            raise FileNotFoundError(
                f"Client registry file not found: {cfg_path}. "
                "Copy config/clients.example.yaml to config/clients.yaml and generate tokens with "
                "`python3 -m quant_guard.auth gen-token ...`."
            )
        raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("clients"), list):
            raise ValueError(f"Invalid client registry YAML at {cfg_path}: expected top-level 'clients' list")

        records: list[ClientRecord] = []
        for idx, entry in enumerate(raw["clients"]):
            if not isinstance(entry, dict):
                raise ValueError(f"Invalid client entry at index {idx}: expected mapping")
            scopes_raw = entry.get("scopes") or []
            if not isinstance(scopes_raw, list):
                raise ValueError(f"Client entry {idx}: 'scopes' must be a list")
            records.append(
                ClientRecord(
                    client_id=str(entry.get("client_id", "")).strip(),
                    actor=str(entry.get("actor", "")).strip(),
                    role=str(entry.get("role", "")).strip(),  # type: ignore[arg-type]
                    scopes=frozenset(str(s).strip() for s in scopes_raw if str(s).strip()),
                    token_sha256=str(entry.get("token_sha256", "")).strip().lower(),
                )
            )
        return cls(records)

    def authenticate(self, auth_header: str | None) -> ClientRecord | None:
        if not auth_header or not isinstance(auth_header, str):
            return None
        parts = auth_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        token = parts[1].strip()
        if not token:
            return None
        candidate_hash = hash_token(token)
        matched: ClientRecord | None = None
        for rec in self._clients:
            if hmac.compare_digest(candidate_hash, rec.token_sha256):
                matched = rec
        return matched


def generate_token_entry(
    *,
    client_id: str,
    actor: str,
    role: str,
    scopes: list[str] | frozenset[str],
) -> tuple[str, dict[str, object]]:
    scope_set = frozenset(s.strip() for s in scopes if s.strip())
    plaintext = f"qg_{secrets.token_urlsafe(32)}"
    digest = hash_token(plaintext)
    _validate_client_fields(
        client_id=client_id,
        actor=actor,
        role=role,
        scopes=scope_set,
        token_sha256=digest,
    )
    entry = {
        "client_id": client_id.strip(),
        "actor": actor.strip(),
        "role": role.strip(),
        "scopes": sorted(scope_set),
        "token_sha256": digest,
    }
    return plaintext, entry


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantGuard Client Auth Token Utility")
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("gen-token", help="Generate a bearer token and print its YAML hash entry")
    gen.add_argument("--client-id", required=True)
    gen.add_argument("--actor", required=True)
    gen.add_argument("--role", required=True, choices=sorted(VALID_ROLES))
    gen.add_argument("--scopes", required=True, help="Comma-separated list of scopes")

    args = parser.parse_args(argv)
    if args.command == "gen-token":
        scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
        plaintext, entry = generate_token_entry(
            client_id=args.client_id,
            actor=args.actor,
            role=args.role,
            scopes=scopes,
        )
        print("# Save this plaintext token now — it will NOT be shown again:")
        print(f"TOKEN={plaintext}")
        print("# Paste this entry under `clients:` in config/clients.yaml:")
        print(yaml.safe_dump([entry], sort_keys=False).rstrip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
