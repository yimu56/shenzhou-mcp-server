"""鉴权层离线单测：载体提取、静态/员工令牌、缓存、401 诊断、身份注入。

不联网：员工令牌校验用假 HTTP 对象（无 base_url 请求）。

用法：
    python tests/test_auth.py
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import server  # noqa: E402

sys.path.insert(0, os.path.join(ROOT, "app"))
import auth as auth_layer  # noqa: E402  # 与 server 使用同一个模块实例

STATIC = "static-token-for-test"
ACCOUNT = "1476391853900179096"


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class FakeHTTP:
    """记录调用次数，按需返回 introspect / userinfo。"""

    def __init__(self, introspect=None, userinfo=None, post_status=200, get_status=200):
        self.introspect = introspect if introspect is not None else {"active": True, "tid": ACCOUNT}
        self.userinfo = userinfo if userinfo is not None else {
            "alias_id": "yimu56",
            "username": "张三",
            "email": "zhangsan@example.com",
            "sub": "u-1001",
        }
        self.post_status = post_status
        self.get_status = get_status
        self.calls = []

    def post(self, url, data=None, timeout=None, verify=None):
        self.calls.append(("POST", url, data))
        return FakeResponse(self.introspect, self.post_status)

    def get(self, url, headers=None, timeout=None, verify=None):
        self.calls.append(("GET", url, headers))
        return FakeResponse(self.userinfo, self.get_status)


def make_config(**overrides):
    base = dict(
        static_token=STATIC,
        allow_static=True,
        oauth_base="https://oauth.test",
        account_id=ACCOUNT,
        client_id="cid",
        client_secret="csecret",
        tenant_id=ACCOUNT,
        require_tid=True,
        verify_tls=False,
        timeout=1.0,
        cache_ttl=300.0,
        negative_ttl=30.0,
        cache_capacity=8,
    )
    base.update(overrides)
    return auth_layer.AuthConfig(**base)


# ------------------------------------------------------------------------ 载体提取
def test_bearer_wins_over_apikey():
    carrier = auth_layer.extract_carrier(
        [(b"authorization", b"Bearer tk-bearer"), (b"x-api-key", b"tk-apikey")]
    )
    assert carrier.kind == "bearer" and carrier.token == "tk-bearer", carrier


def test_basic_is_rejected_and_falls_through():
    carrier = auth_layer.extract_carrier(
        [(b"authorization", b"Basic dXNlcjpwYXNz"), (b"x-oneid-access-token", b"tk-oneid")]
    )
    assert carrier.kind == "oneid" and carrier.token == "tk-oneid", carrier

    # 只有 Basic 时应判定为没有令牌
    assert auth_layer.extract_carrier([(b"authorization", b"Digest abc")]) is None


def test_raw_authorization():
    carrier = auth_layer.extract_carrier([(b"authorization", b"tk-raw-no-scheme")])
    assert carrier.kind == "raw" and carrier.token == "tk-raw-no-scheme", carrier


def test_header_priority_and_query():
    order = [
        (b"x-oneid-access-token", b"tk-oneid"),
        (b"x-access-token", b"tk-access"),
        (b"x-auth-token", b"tk-auth"),
        (b"x-api-key", b"tk-apikey"),
        (b"x-mcp-token", b"tk-mcp"),
    ]
    for index, (name, value) in enumerate(order):
        carrier = auth_layer.extract_carrier(order[index:])
        assert carrier.source == name.decode(), (name, carrier)

    carrier = auth_layer.extract_carrier([], b"a=1&token=tk-query")
    assert carrier.kind == "query" and carrier.token == "tk-query", carrier


# -------------------------------------------------------------- 静态令牌与三路
def test_static_token_ok():
    identity, reason = auth_layer.authenticate(make_config(), None, auth_layer.Carrier(STATIC, "bearer", "authorization"))
    assert reason == "static", reason
    assert identity.source == "static" and identity.subject.startswith("service:"), identity


def test_static_disabled_rejects():
    config = make_config(allow_static=False)
    identity, reason = auth_layer.authenticate(config, None, auth_layer.Carrier(STATIC, "bearer", "authorization"))
    assert identity is None and reason == "static-disabled", (identity, reason)
    assert config.mode == "employee"


def test_no_token_and_no_config():
    config = make_config()
    assert auth_layer.authenticate(config, None, None) == (None, "no-token")
    empty = auth_layer.AuthConfig()
    assert auth_layer.authenticate(empty, None, None) == (None, "no-auth-configured")
    assert empty.enabled is False and empty.mode == "none"


# ---------------------------------------------------------------- 员工令牌校验
def test_employee_identity_from_userinfo():
    http = FakeHTTP()
    introspector = auth_layer.TokenIntrospector(make_config(), http=http)
    identity, reason = introspector.resolve("emp-token", "oneid")
    assert reason == "ok", reason
    assert identity.source == "employee" and identity.subject == "yimu56", identity
    assert identity.username == "张三" and identity.email == "zhangsan@example.com", identity
    assert identity.carrier == "oneid", identity
    kinds = [c[0] for c in http.calls]
    assert kinds == ["POST", "GET"], http.calls
    assert http.calls[0][2]["token"] == "emp-token", http.calls


def test_introspect_inactive():
    introspector = auth_layer.TokenIntrospector(make_config(), http=FakeHTTP(introspect={"active": False}))
    identity, reason = introspector.resolve("t")
    assert identity is None and reason == "introspect-inactive", reason


def test_tenant_mismatch_and_missing():
    introspector = auth_layer.TokenIntrospector(make_config(), http=FakeHTTP(introspect={"active": True, "tid": "other"}))
    assert introspector.resolve("t")[1] == "tenant-mismatch"

    missing = auth_layer.TokenIntrospector(make_config(), http=FakeHTTP(introspect={"active": True}))
    assert missing.resolve("t")[1] == "tenant-missing"

    lenient = auth_layer.TokenIntrospector(
        make_config(require_tid=False), http=FakeHTTP(introspect={"active": True})
    )
    assert lenient.resolve("t")[0] is not None


def test_userinfo_without_identity():
    introspector = auth_layer.TokenIntrospector(make_config(), http=FakeHTTP(userinfo={"foo": "bar"}))
    identity, reason = introspector.resolve("t")
    assert identity is None and reason == "userinfo-empty", reason


def test_http_errors_are_reported():
    bad = auth_layer.TokenIntrospector(make_config(), http=FakeHTTP(post_status=502))
    assert bad.resolve("t")[1] == "introspect-http-502"

    bad_json = auth_layer.TokenIntrospector(make_config(), http=FakeHTTP(introspect=ValueError("x")))
    assert bad_json.resolve("t")[1] == "introspect-bad-json"


# ---------------------------------------------------------------------- 缓存
def test_cache_hit_avoids_second_call():
    http = FakeHTTP()
    introspector = auth_layer.TokenIntrospector(make_config(), http=http)
    first, _ = introspector.resolve("emp-token")
    second, reason = introspector.resolve("emp-token")
    assert second is first and reason == "cache-hit", reason
    assert len(http.calls) == 2, http.calls  # 只有第一次真正打了身份服务


def test_cache_key_is_sha256_and_isolated():
    http = FakeHTTP()
    introspector = auth_layer.TokenIntrospector(make_config(), http=http)
    identity, _ = introspector.resolve("emp-token")
    key = auth_layer.IdentityCache.key_for("emp-token")
    assert key == hashlib.sha256(b"emp-token").hexdigest(), key
    assert introspector.cache.get("emp-token") is identity
    assert introspector.cache.get("emp-token-2") is auth_layer._MISS


def test_cache_ttl_expiry_refetches():
    http = FakeHTTP()
    config = make_config(cache_ttl=0.05)
    introspector = auth_layer.TokenIntrospector(config, http=http)
    introspector.resolve("emp-token")
    time.sleep(0.08)
    introspector.resolve("emp-token")
    assert len(http.calls) == 4, http.calls


def test_negative_cache_blocks_retries():
    http = FakeHTTP(introspect={"active": False})
    introspector = auth_layer.TokenIntrospector(make_config(), http=http)
    introspector.resolve("bad-token")
    identity, reason = introspector.resolve("bad-token")
    assert identity is None and reason == "introspect-inactive", reason
    assert len(http.calls) == 1, http.calls


# ------------------------------------------------------------------ 401 诊断
class InnerApp:
    def __init__(self):
        self.identity = None
        self.called = False

    async def __call__(self, scope, receive, send):
        self.called = True
        self.identity = auth_layer.current_identity()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})


def run_middleware(middleware_factory, path="/mcp", headers=(), query=b""):
    inner = InnerApp()
    middleware = middleware_factory(inner)
    scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "headers": list(headers),
        "query_string": query,
    }
    messages = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    asyncio.run(middleware(scope, receive, send))
    return inner, messages


def test_middleware_no_token_401_with_reason():
    config = make_config()
    introspector = auth_layer.TokenIntrospector(config, http=FakeHTTP())
    inner, messages = run_middleware(lambda app: auth_layer.AuthMiddleware(app, config, introspector))
    assert inner.called is False
    assert messages[0]["status"] == 401, messages
    body = messages[-1]["body"].decode()
    assert '"reason": "no-token"' in body and "hint" in body, body
    assert "eyJ" not in body  # 不含令牌片段


def test_middleware_static_injects_identity():
    config = make_config()
    introspector = auth_layer.TokenIntrospector(config, http=FakeHTTP())
    inner, messages = run_middleware(
        lambda app: auth_layer.AuthMiddleware(app, config, introspector),
        headers=[(b"authorization", b"Bearer " + STATIC.encode())],
    )
    assert messages[0]["status"] == 200, messages
    assert inner.identity is not None and inner.identity.source == "static", inner.identity


def test_middleware_oneid_carrier_employee():
    config = make_config()
    http = FakeHTTP()
    introspector = auth_layer.TokenIntrospector(config, http=http)
    inner, messages = run_middleware(
        lambda app: auth_layer.AuthMiddleware(app, config, introspector),
        headers=[(b"x-oneid-access-token", b"emp-token")],
    )
    assert messages[0]["status"] == 200, messages
    assert inner.identity.source == "employee" and inner.identity.alias_id == "yimu56", inner.identity
    # 身份只在本次请求有效，请求结束后 contextvar 已复位
    assert auth_layer.current_identity() is None


def test_middleware_healthz_exempt():
    config = make_config()
    inner, messages = run_middleware(
        lambda app: auth_layer.AuthMiddleware(app, config, auth_layer.TokenIntrospector(config, http=FakeHTTP())),
        path="/healthz",
    )
    assert messages[0]["status"] == 200 and inner.called is False, messages


def test_describe_request_masks_values():
    info = auth_layer.describe_request(
        {
            "method": "POST",
            "path": "/mcp",
            "headers": [(b"authorization", b"Bearer super-secret"), (b"user-agent", b"probe/1.0")],
        }
    )
    assert info["path"] == "/mcp" and info["ua"] == "probe/1.0", info
    assert "super-secret" not in info["headers"] and "authorization=***" in info["headers"], info


# ----------------------------------------------------------------- 工具联动
def test_sz_whoami_reports_identity():
    auth_layer.set_test_identity(None)
    unauthenticated = server.sz_whoami()
    assert unauthenticated["ok"] is False and unauthenticated["authenticated"] is False, unauthenticated

    identity = auth_layer.Identity(
        subject="yimu56",
        source="employee",
        carrier="oneid",
        mode="static+employee",
        alias_id="yimu56",
        username="张三",
    )
    auth_layer.set_test_identity(identity)
    result = server.sz_whoami()
    assert result["ok"] is True and result["data"]["alias_id"] == "yimu56", result
    assert result["data"]["authenticated"] is True, result
    auth_layer.set_test_identity(None)


def test_access_log_redacts_query_token():
    logger = auth_layer.logging.getLogger("uvicorn.access.test")
    auth_layer.install_access_log_redaction("uvicorn.access.test")
    record = auth_layer.logging.LogRecord(
        "uvicorn.access.test",
        auth_layer.logging.INFO,
        "",
        0,
        '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:1", "POST", "/mcp?token=secret-abc&access_token=x", "1.1", 200),
        None,
    )
    assert logger.filter(record), record.args
    rendered = record.getMessage()
    assert "secret-abc" not in rendered and "token=***" in rendered, rendered


def test_tool_registered():
    tools = asyncio.run(server.mcp.list_tools())
    names = [t.name for t in tools]
    assert "sz_whoami" in names, names
    print(f"工具总数: {len(names)}")


def main() -> None:
    cases = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn_name, fn in cases:
        fn()
        print(f"PASS {fn_name}")
    print(f"\n全部通过: {len(cases)} 项")


if __name__ == "__main__":
    main()
