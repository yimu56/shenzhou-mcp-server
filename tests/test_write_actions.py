"""新增写操作工具（sz_run_task / sz_mark_alarms / sz_agent_* / 日志删除 / 平台名 / 测试邮件）的离线单测。

不连真实平台，用假 client 校验参数校验、请求体与只读拦截。

用法：
    python tests/test_write_actions.py
"""

from __future__ import annotations

import asyncio
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import server  # noqa: E402


class FakeClient:
    """记录每次请求并返回统一成功响应。"""

    def __init__(self):
        self.calls = []
        self.base_url = "https://fake.local"
        self.username = "tester"

    def request(self, method, path, params=None, body=None, raise_on_error=True):
        self.calls.append({"method": method, "path": path, "params": params, "body": body})
        return {"code": 0, "message": "OK", "data": None}


def setup():
    fake = FakeClient()
    server.client = fake
    server.READ_ONLY = False
    return fake


def test_run_task():
    fake = setup()
    res = server.sz_run_task(["t1", "t2", "t1"])  # 重复去重
    assert res["ok"] is True, res
    assert fake.calls[-1] == {
        "method": "POST",
        "path": "/api/v1/task-manager/tasks/action/run",
        "params": None,
        "body": {"taskIds": ["t1", "t2"]},
    }, fake.calls[-1]


def test_run_task_empty_and_readonly():
    fake = setup()
    res = server.sz_run_task([])
    assert res["ok"] is False and "task_ids" in res["error"], res
    assert not fake.calls, "空参数不应发请求"

    server.READ_ONLY = True
    res = server.sz_run_task(["t1"])
    assert res["ok"] is False and "只读" in res["error"], res
    assert not fake.calls, "只读模式不应发请求"


def test_mark_alarms():
    fake = setup()
    res = server.sz_mark_alarms(["a1", "a2"], view="unfold")
    assert res["ok"] is True, res
    assert fake.calls[-1]["body"] == {"alarmIds": ["a1", "a2"], "view": "unfold"}, fake.calls[-1]


def test_agent_assign():
    fake = setup()
    res = server.sz_agent_assign(["d1", "d2"])
    assert res["ok"] is True, res
    assert fake.calls[-1] == {
        "method": "PUT",
        "path": "/api/v1/agent/agent-manager/assign",
        "params": None,
        "body": {"agentIds": ["d1", "d2"]},
    }, fake.calls[-1]


def test_agent_upgrade():
    fake = setup()
    res = server.sz_agent_upgrade(["d1"])
    assert res["ok"] is True, res
    assert fake.calls[-1]["method"] == "POST"
    assert fake.calls[-1]["path"] == "/api/v1/agent/agent-manager/upgrade"
    assert fake.calls[-1]["body"] == {"agentIds": ["d1"]}, fake.calls[-1]


def test_agent_delete():
    fake = setup()
    res = server.sz_agent_delete(["d1", "d2"])
    assert res["ok"] is True, res
    assert fake.calls[-1]["method"] == "DELETE"
    assert fake.calls[-1]["path"] == "/api/v1/agent/agent-manager"
    assert fake.calls[-1]["body"] == {"agentIds": ["d1", "d2"]}, fake.calls[-1]


def test_agent_rename():
    fake = setup()
    res = server.sz_agent_rename("d1", "新名字")
    assert res["ok"] is True, res
    assert fake.calls[-1]["method"] == "PUT"
    assert fake.calls[-1]["body"] == {"agentId": "d1", "newAgentName": "新名字"}, fake.calls[-1]

    res = server.sz_agent_rename("", "x")
    assert res["ok"] is False, res


def test_delete_operation_logs():
    fake = setup()
    res = server.sz_delete_operation_logs(["l1", "l2"])
    assert res["ok"] is True, res
    assert fake.calls[-1]["method"] == "DELETE"
    assert fake.calls[-1]["path"] == "/api/v1/operation-logs"
    assert fake.calls[-1]["body"] == {"ids": ["l1", "l2"]}, fake.calls[-1]


def test_set_platform_name():
    fake = setup()
    res = server.sz_set_platform_name("深舟平台")
    assert res["ok"] is True, res
    assert fake.calls[-1]["method"] == "POST"
    assert fake.calls[-1]["path"] == "/api/v1/settings/platform-name"
    assert fake.calls[-1]["body"] == {"platformName": "深舟平台"}, fake.calls[-1]


def test_test_email():
    fake = setup()
    res = server.sz_test_email()
    assert res["ok"] is True, res
    assert fake.calls[-1]["path"] == "/api/v1/alarm-manager/email-sample"
    assert fake.calls[-1]["body"] == {}, fake.calls[-1]


def test_error_bubbles():
    class Err(FakeClient):
        def request(self, method, path, params=None, body=None, raise_on_error=True):
            self.calls.append({"method": method, "path": path, "params": params, "body": body})
            return {"code": 10101, "message": "请求参数错误", "data": None}

    fake = Err()
    server.client = fake
    server.READ_ONLY = False
    res = server.sz_run_task(["t1"])
    assert res["ok"] is False and res["code"] == 10101, res
    assert res["error"] == "请求参数错误", res


def test_tools_registered():
    tools = asyncio.run(server.mcp.list_tools())
    names = [t.name for t in tools]
    for expected in (
        "sz_run_task",
        "sz_mark_alarms",
        "sz_agent_assign",
        "sz_agent_upgrade",
        "sz_agent_delete",
        "sz_agent_rename",
        "sz_delete_operation_logs",
        "sz_set_platform_name",
        "sz_test_email",
        "sz_storage_detail",
        "sz_list_directories",
        "sz_operation_log_detail",
        "sz_ad_auth",
        "sz_ad_groups",
        "sz_ad_users",
    ):
        assert expected in names, f"缺少工具 {expected}"
    print(f"工具总数: {len(names)}")


def main() -> None:
    cases = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn_name, fn in cases:
        fn()
        print(f"PASS {fn_name}")
    print(f"\n全部通过: {len(cases)} 项")


if __name__ == "__main__":
    main()
