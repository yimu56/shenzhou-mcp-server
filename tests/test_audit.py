"""审计日志离线单测：一行一调用、字段齐全、失败摘要被截断且不换行。

用法：
    python tests/test_audit.py
"""

from __future__ import annotations

import io
import logging
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import server  # noqa: E402,F401  # 让 app/ 进入 sys.path
import audit  # noqa: E402
import auth  # noqa: E402

IDENT = auth.Identity(
    subject="yimu56",
    source="employee",
    carrier="oneid",
    mode="static+employee",
    alias_id="yimu56",
    username="张三",
    downstream_account="",
)


def capture(fn) -> str:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logger = logging.getLogger("shenzhou.audit")
    logger.addHandler(handler)
    old_level = logger.level
    logger.setLevel(logging.INFO)
    try:
        fn()
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)
    return stream.getvalue()


def test_audit_success_line():
    lines = capture(
        lambda: audit.audit_tool_call(
            "sz_dashboard", IDENT, downstream="test", ok=True, started=__import__("time").perf_counter()
        )
    ).strip()
    assert lines.startswith("AUDIT "), lines
    for token in ("tool=sz_dashboard", "user=yimu56", "source=employee", "downstream=test", "ok=true", "ms="):
        assert token in lines, (token, lines)
    assert "\n" not in lines, "一次调用只能有一行"


def test_audit_failure_line_reports_error_and_binding():
    lines = capture(
        lambda: audit.audit_tool_call(
            "sz_delete_storage",
            IDENT,
            downstream="",
            downstream_error="credential-not-bound",
            ok=False,
            error="第一行\n第二行" + "x" * 300,
        )
    ).strip()
    assert "ok=false" in lines and "binding=credential-not-bound" in lines, lines
    assert "error=" in lines and "第二行" in lines, lines
    assert len(lines) < 600, len(lines)


def test_audit_anonymous_when_no_identity():
    lines = capture(lambda: audit.audit_tool_call("sz_whoami", None, ok=True)).strip()
    assert "user=anonymous" in lines and "source=anonymous" in lines, lines


def main() -> None:
    cases = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn_name, fn in cases:
        fn()
        print(f"PASS {fn_name}")
    print(f"\n全部通过: {len(cases)} 项")


if __name__ == "__main__":
    main()
