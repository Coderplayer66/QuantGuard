#!/usr/bin/env python3
"""Surgically extracts zero-trust vault & API withdrawal-scope primitives from PrismQuant
into `src/quant_guard/vendor_prism/` with 100% decoupling (zero quant_system / numpy / sklearn).
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

PRISM_ROOT = Path(__file__).resolve().parents[2] / "PrismQuant" / "quant_system"
TARGET_ROOT = Path(__file__).resolve().parents[1] / "src" / "quant_guard" / "vendor_prism"

MANIFEST: list[tuple[str, str]] = [
    ("io_utils.py", "io_utils.py"),
    ("broker/base.py", "broker/base.py"),
    ("data/bars.py", "data/bars.py"),
    ("secrets_store.py", "secrets_store.py"),
    ("security/sovereign_vault.py", "security/sovereign_vault.py"),
    ("security/totp_qr.py", "security/totp_qr.py"),
    ("security/audit_chain.py", "security/audit_chain.py"),
    ("security/api_scope_auditor.py", "security/api_scope_auditor.py"),
    ("venues/base.py", "venues/base.py"),
    ("venues/crypto_protocol.py", "venues/crypto_protocol.py"),
]

_IMPORT_RE = re.compile(r"\bquant_system\b")


def _write_shims(target_root: Path) -> None:
    for sub in ("", "broker", "data", "engine", "security", "venues"):
        d = target_root / sub if sub else target_root
        d.mkdir(parents=True, exist_ok=True)
        init_f = d / "__init__.py"
        if not init_f.exists():
            init_f.write_text('"""Decoupled vendor_prism security primitives."""\n', encoding="utf-8")

    (target_root / "paths.py").write_text(
        'from pathlib import Path\n'
        'ROOT = Path(__file__).resolve().parents[3]\n'
        'RUNTIME = ROOT / ".runtime"\n'
        'LOGS_DIR = RUNTIME / "logs"\n'
        'KILL_SWITCH_PATH = RUNTIME / "KILL_SWITCH"\n',
        encoding="utf-8",
    )
    (target_root / "calendar.py").write_text(
        'from datetime import datetime\n'
        'from zoneinfo import ZoneInfo\n'
        'ET = ZoneInfo("America/New_York")\n'
        'def is_regular_session(_dt: datetime | None = None) -> bool:\n'
        '    return True\n',
        encoding="utf-8",
    )
    (target_root / "engine" / "journal.py").write_text(
        'from __future__ import annotations\n'
        'import re\n'
        'from typing import Any\n'
        '_SECRET_RE = re.compile(r"(?i)(api[_-]?key|api[_-]?secret|passphrase|authorization|bearer|token|secret)\\s*[:=]\\s*[^\\s,;]+")\n'
        'def sanitize_text(text: Any, max_len: int = 2000) -> str:\n'
        '    return _SECRET_RE.sub(r"\\1=***REDACTED***", str(text or ""))[:max_len]\n'
        'def _sanitize_obj(obj: Any) -> Any:\n'
        '    if isinstance(obj, dict):\n'
        '        return {k: ("***REDACTED***" if any(t in str(k).lower() for t in ("secret","password","passphrase","api_key","token")) else _sanitize_obj(v)) for k, v in obj.items()}\n'
        '    if isinstance(obj, (list, tuple)):\n'
        '        return [_sanitize_obj(x) for x in obj]\n'
        '    return sanitize_text(obj) if isinstance(obj, str) else obj\n',
        encoding="utf-8",
    )
    (target_root / "runtime_config.py").write_text(
        'VENUE_PRESETS = {"binance": {"domain": "crypto"}, "bybit": {"domain": "crypto"}, "okx": {"domain": "crypto"}}\n'
        'def is_tradfi_venue(_venue: str) -> bool:\n    return False\n'
        'def load_runtime_config(*_a, **_kw):\n    return None\n',
        encoding="utf-8",
    )
    (target_root / "security" / "host_sentinel.py").write_text(
        'import ssl\n'
        'class HostSecuritySentinel:\n'
        '    @staticmethod\n'
        '    def create_hardened_ssl_context(*, verify_cert: bool = True) -> ssl.SSLContext:\n'
        '        ctx = ssl.create_default_context()\n'
        '        ctx.minimum_version = ssl.TLSVersion.TLSv1_2\n'
        '        if not verify_cert:\n'
        '            ctx.check_hostname = False\n'
        '            ctx.verify_mode = ssl.CERT_NONE\n'
        '        return ctx\n',
        encoding="utf-8",
    )
    (target_root / "venues" / "binance_client.py").write_text(
        "from quant_guard.vendor_prism.venues.crypto_protocol import DEFAULT_BINANCE_BASE_URL, sign_binance_hmac_sha256 as binance_hmac_sha256\n",
        encoding="utf-8",
    )
    (target_root / "venues" / "bybit_client.py").write_text(
        "from quant_guard.vendor_prism.venues.crypto_protocol import DEFAULT_BYBIT_BASE_URL, sign_bybit_v5_hmac_sha256 as bybit_v5_hmac_sha256\n",
        encoding="utf-8",
    )
    (target_root / "venues" / "okx_client.py").write_text(
        "from quant_guard.vendor_prism.venues.crypto_protocol import DEFAULT_OKX_BASE_URL, format_okx_iso_timestamp as format_okx_timestamp, sign_okx_v5_base64 as okx_sign_base64\n",
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--prism-root", type=Path, default=PRISM_ROOT)
    args = parser.parse_args()

    for src_rel, dst_rel in MANIFEST:
        src = args.prism_root / src_rel
        dst = TARGET_ROOT / dst_rel
        if not src.is_file():
            raise FileNotFoundError(src)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(_IMPORT_RE.sub("quant_guard.vendor_prism", src.read_text(encoding="utf-8")), encoding="utf-8")

    _write_shims(TARGET_ROOT)
    print(f"Migrated & decoupled {len(MANIFEST)} security primitives into {TARGET_ROOT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
