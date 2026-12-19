from __future__ import annotations
import re
from typing import Any
_SECRET_RE = re.compile(r"(?i)(api[_-]?key|api[_-]?secret|passphrase|authorization|bearer|token|secret)\s*[:=]\s*[^\s,;]+")
def sanitize_text(text: Any, max_len: int = 2000) -> str:
    return _SECRET_RE.sub(r"\1=***REDACTED***", str(text or ""))[:max_len]
def _sanitize_obj(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("***REDACTED***" if any(t in str(k).lower() for t in ("secret","password","passphrase","api_key","token")) else _sanitize_obj(v)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_obj(x) for x in obj]
    return sanitize_text(obj) if isinstance(obj, str) else obj
