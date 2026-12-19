"""CLI for QuantGuard Ed25519 audit anchor key generation and verification."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from quant_guard.audit.anchor import AnchorVerifier, generate_ed25519_keypair, load_anchors
from quant_guard.firewall.proposal_store import ProposalStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantGuard Audit Anchor Utility")
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("keygen", help="Generate Ed25519 keypair for audit checkpoint anchors")
    p_gen.add_argument("--out-dir", required=True, help="Directory to write private/public PEM files")

    p_ver = sub.add_parser("verify", help="Verify SQLite HMAC audit chain against signed Ed25519 anchors")
    p_ver.add_argument("--db", required=True, help="Path to SQLite WAL database")
    p_ver.add_argument("--anchors", required=True, help="Path to audit_anchors.jsonl")
    p_ver.add_argument("--pubkey", required=True, help="Path to Ed25519 public key PEM")
    p_ver.add_argument("--hmac-key-file", default=None, help="Path to external HMAC key file")

    args = parser.parse_args(argv)
    if args.command == "keygen":
        priv, pub = generate_ed25519_keypair(args.out_dir)
        print(f"Private key (chmod 600): {priv}")
        print(f"Public key:              {pub}")
        return 0

    if args.command == "verify":
        store = ProposalStore(
            Path(args.db),
            hmac_key_file=args.hmac_key_file,
        )
        try:
            anchors = load_anchors(args.anchors)
            verifier = AnchorVerifier(args.pubkey)
            result = store.verify_audit_chain(anchors=anchors, verifier=verifier, require_anchor=True)
        finally:
            store.close()
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["ok"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
