"""端到端隔离验收（离线）：同一进程内 A/B 交替 10 次不串数据、未绑定用户明确报错、重启无残留。

用假凭据库 + 假客户端池替代真实下游，验证的是「身份 → 客户端」这条链路本身。

用法：
    python tests/test_isolation.py
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import server  # noqa: E402
import auth  # noqa: E402
import credentials  # noqa: E402
import pool as pool_mod  # noqa: E402

TOTALS = {"alice": 59, "bob": 3}


class FakeClient:
    def __init__(self, username: str):
        self.username = username
        self.base_url = "https://fake.local"
        self.calls = 0

    def request(self, method, path, params=None, body=None, raise_on_error=True):
        self.calls += 1
        if path == "/api/v1/operation-logs":
            return {"code": 0, "message": "OK", "data": {"total": TOTALS.get(self.username, 0), "list": []}}
        return {"code": 0, "message": "OK", "data": {}}

    def get_data(self, path, params=None):
        return self.request("GET", path, params=params).get("data")

    def current_user(self):
        return {"userId": f"u-{self.username}", "username": self.username, "role": 2}


class FakeStore:
    def resolve(self, identity):
        if identity.subject not in TOTALS:
            raise credentials.CredentialError(
                f"平台用户 {identity.subject} 未绑定深舟下游账号",
                reason="credential-not-bound",
                hint=f"cd /opt/shenzhou-mcp && sudo -u shenzhou .venv/bin/python -m app.credctl add --user '{identity.subject}' --sz-user '<深舟账号>'",
            )
        return credentials.Credential(
            platform_user=identity.subject,
            sz_username=identity.subject,
            secret="pw",
            base_url="https://fake.local",
        )


class FakePool:
    def __init__(self):
        self.clients = {}

    def get(self, base_url, username, password, verify_tls=None, timeout=None):
        key = f"{base_url}|{username}"
        if key not in self.clients:
            self.clients[key] = FakeClient(username)
        return self.clients[key]

    def size(self):
        return len(self.clients)


class FakeLegacy:
    def __init__(self):
        self.base_url = "https://legacy.local"
        self.username = "admin"


def make_bound() -> pool_mod.BoundClient:
    return pool_mod.BoundClient(store=FakeStore(), pool=FakePool(), legacy=FakeLegacy())


def identity(subject: str) -> auth.Identity:
    return auth.Identity(
        subject=subject,
        source="employee",
        carrier="oneid",
        mode="static+employee",
        alias_id=subject,
    )


def test_unbound_user_gets_actionable_error():
    server.client = make_bound()
    auth.set_test_identity(identity("nobody"))
    try:
        result = server.sz_dashboard()
    finally:
        auth.set_test_identity(None)
    assert result["ok"] is False, result
    assert result.get("reason") == "credential-not-bound", result
    assert "credctl add" in (result.get("hint") or ""), result


def test_ab_alternating_ten_calls_are_isolated():
    server.client = make_bound()
    results = []
    try:
        for index in range(10):
            who = "alice" if index % 2 == 0 else "bob"
            auth.set_test_identity(identity(who))
            payload = server.sz_operation_logs(page_number=1, page_size=10)
            results.append((who, payload["ok"], payload["data"]["total"]))
    finally:
        auth.set_test_identity(None)
    for who, ok, total in results:
        assert ok is True, (who, ok)
        assert total == TOTALS[who], (who, total)
    assert [item[2] for item in results] == [59, 3] * 5, results


def test_restart_does_not_reuse_old_clients():
    first = make_bound()
    server.client = first
    auth.set_test_identity(identity("alice"))
    server.sz_operation_logs()
    client_before = first.current()
    # 模拟重启：全新池 + 全新代理
    second = make_bound()
    server.client = second
    server.sz_operation_logs()
    client_after = second.current()
    try:
        assert client_after is not client_before
        assert client_after.username == "alice"
        assert second.pool.size() == 1, second.pool.size()
    finally:
        auth.set_test_identity(None)


def test_static_token_keeps_legacy_behaviour():
    legacy = FakeLegacy()
    server.client = pool_mod.BoundClient(store=FakeStore(), pool=FakePool(), legacy=legacy)
    auth.set_test_identity(
        auth.Identity(subject="service:admin", source="static", carrier="bearer", mode="static")
    )
    try:
        assert server.client.current() is legacy
        assert server.client.binding()["source"] == "static"
    finally:
        auth.set_test_identity(None)


def main() -> None:
    cases = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn_name, fn in cases:
        fn()
        print(f"PASS {fn_name}")
    print(f"\n全部通过: {len(cases)} 项")


if __name__ == "__main__":
    main()
