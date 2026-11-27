"""sz_task_history 的离线单测：不连真实平台，用假 client 校验请求参数组合。

背景：3.0.5.11 的 query-task-history 对参数极敏感——缺 taskScheduleId /
taskScheduleResult / orderBy / direction 中任意一项都报 10101，
只给前两个则报 20306 数据库异常。本测试锁定这组实测可用的默认值。

用法：
    python tests/test_task_history.py
"""

from __future__ import annotations

import asyncio
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import server  # noqa: E402

TASK_ID = "550e8400-e29b-41d4-a716-446655440000"


class FakeClient:
    """记录请求参数，按平台成功结构返回。"""

    def __init__(self, code: int = 0):
        self.calls = []
        self.code = code

    def request(self, method, path, params=None, body=None, raise_on_error=True):
        self.calls.append({"method": method, "path": path, "params": params, "body": body})
        if self.code != 0:
            return {"code": self.code, "message": "请求参数错误", "data": None}
        return {"code": 0, "message": "OK", "data": {"list": [], "total": 0}}


def setup(code: int = 0):
    fake = FakeClient(code)
    server.client = fake
    server.READ_ONLY = False
    return fake


def test_default_params_match_platform():
    fake = setup()
    res = server.sz_task_history(task_id=TASK_ID)
    assert res["ok"] is True, res
    call = fake.calls[-1]
    assert call["method"] == "GET", call
    assert call["path"] == "/api/v1/task-manager/tasks/query-task-history", call
    assert call["params"] == {
        "pageNumber": 1,
        "pageSize": 20,
        "taskScheduleId": TASK_ID,
        "taskScheduleResult": "all",
        "orderBy": "startTime",
        "direction": "DESC",
    }, call["params"]


def test_required_task_id():
    fake = setup()
    res = server.sz_task_history()
    assert res["ok"] is False and "task_id" in res["error"], res
    assert fake.calls == [], "缺少 task_id 时不应发出请求"


def test_failed_only_and_paging():
    fake = setup()
    server.sz_task_history(task_id=TASK_ID, result="failed", page_number=2, page_size=50, direction="ASC")
    params = fake.calls[-1]["params"]
    assert params["taskScheduleResult"] == "failed", params
    assert params["pageNumber"] == 2 and params["pageSize"] == 50, params
    assert params["direction"] == "ASC", params


def test_query_overrides_defaults():
    fake = setup()
    server.sz_task_history(task_id=TASK_ID, query={"taskScheduleResult": "failed", "orderBy": "endTime"})
    params = fake.calls[-1]["params"]
    assert params["taskScheduleResult"] == "failed" and params["orderBy"] == "endTime", params


def test_platform_error_is_surfaced():
    setup(code=20306)
    res = server.sz_task_history(task_id=TASK_ID)
    assert res["ok"] is False and res["code"] == 20306, res
    assert res["paramsSent"]["taskScheduleId"] == TASK_ID, res


def test_readonly_allows_get():
    setup()
    server.READ_ONLY = True
    try:
        res = server.sz_task_history(task_id=TASK_ID)
        assert res["ok"] is True, res  # 只读模式只拦写操作，GET 照常放行
    finally:
        server.READ_ONLY = False


def test_tool_registered():
    tools = asyncio.run(server.mcp.list_tools())
    names = [t.name for t in tools]
    assert "sz_task_history" in names, names
    print(f"工具总数: {len(names)}")


def main() -> None:
    cases = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn_name, fn in cases:
        fn()
        print(f"PASS {fn_name}")
    print(f"\n全部通过: {len(cases)} 项")


if __name__ == "__main__":
    main()
