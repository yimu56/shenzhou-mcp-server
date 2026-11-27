"""审计日志：每次工具调用输出一行，含平台用户、下游账号、工具、结果与失败摘要。"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, Optional

log = logging.getLogger("shenzhou.audit")


def _client_ip() -> str:
    """从 MCP 请求上下文取调用方 IP（取不到就留空，不影响主流程）。"""
    try:
        from mcp.server.lowlevel.server import request_ctx

        request = request_ctx.get().request
        client = getattr(request, "client", None)
        return getattr(client, "host", "") or ""
    except Exception:  # pragma: no cover - 不在请求上下文
        return ""


def _clean(value: Any, limit: int = 200) -> str:
    text = str(value or "").replace("\n", " ").replace("\r", " ").strip()
    return text[:limit]


def audit_tool_call(
    tool: str,
    identity: Any,
    downstream: str = "",
    downstream_error: str = "",
    ok: bool = True,
    error: Any = "",
    started: float = 0.0,
    extra: Optional[Dict[str, Any]] = None,
) -> None:
    elapsed_ms = int((time.perf_counter() - started) * 1000) if started else -1
    parts = [
        "AUDIT",
        f"tool={_clean(tool, 60)}",
        f"user={_clean(getattr(identity, 'subject', '') or 'anonymous', 80)}",
        f"source={_clean(getattr(identity, 'source', '') or 'anonymous', 20)}",
        f"downstream={_clean(downstream or '-', 60)}",
        f"ok={'true' if ok else 'false'}",
        f"ms={elapsed_ms}",
        f"ip={_clean(_client_ip() or '-', 45)}",
    ]
    if not ok:
        parts.append(f"error={_clean(error, 160)!r}")
    if downstream_error:
        parts.append(f"binding={_clean(downstream_error, 40)}")
    for key, value in (extra or {}).items():
        parts.append(f"{_clean(key, 30)}={_clean(value, 60)}")
    log.info(" ".join(parts))
