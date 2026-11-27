"""app/client.py 的离线单测：用假 Session 替换 requests.Session，完全不联网。

覆盖：RSA 公钥抓取与兜底、敏感字段加密、登录成功/失败、401 自动重登、
非 JSON 响应、缺少配置时的明确报错。

用法：
    python tests/test_client.py
"""

from __future__ import annotations

import base64
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app.client import (  # noqa: E402
    FALLBACK_RSA_PUBLIC_KEY,
    ShenZhouClient,
    ShenZhouError,
)

BASE = "https://10.0.0.10"


class FakeCookies:
    def __init__(self):
        self.cleared = 0

    def clear(self):
        self.cleared += 1


class FakeResponse:
    def __init__(self, payload=None, status_code=200, text=None):
        self.status_code = status_code
        self._payload = payload
        self.text = text if text is not None else json.dumps(payload if payload is not None else {})

    def json(self):
        if self._payload is None:
            raise ValueError("Expecting value")
        return self._payload


class FakeSession:
    """按 (METHOD, path) 排队返回响应，队列空了就回落到 defaults。"""

    def __init__(self, base_url=BASE, home_html="<html></html>", login_payload=None):
        self.base_url = base_url
        self.cookies = FakeCookies()
        self.verify = False
        self.trust_env = False
        self.calls = []
        self.queues = {}
        self.defaults = {
            ("GET", "/"): FakeResponse(text=home_html),
            ("GET", "/version"): FakeResponse({"version": "3.0.5.11", "build": "20260101"}),
            ("GET", "/api/v1/users"): FakeResponse(
                {"code": 0, "message": "OK", "data": {"username": "tester", "role": "admin"}}
            ),
            (
                "POST",
                "/api/v1/users/login",
            ): FakeResponse(login_payload or {"code": 0, "message": "OK", "data": None}),
        }

    def _path(self, url: str) -> str:
        return url[len(self.base_url) :] or "/"

    def _pop(self, method: str, path: str) -> FakeResponse:
        key = (method.upper(), path)
        queue = self.queues.get(key) or []
        if queue:
            return queue.pop(0)
        if key in self.defaults:
            return self.defaults[key]
        return FakeResponse({"code": 0, "message": "OK", "data": None})

    def get(self, url, timeout=None):
        path = self._path(url)
        self.calls.append({"method": "GET", "path": path, "body": None})
        return self._pop("GET", path)

    def post(self, url, json=None, headers=None, timeout=None):
        path = self._path(url)
        self.calls.append({"method": "POST", "path": path, "body": json})
        return self._pop("POST", path)

    def request(self, method, url, params=None, json=None, headers=None, timeout=None):
        path = self._path(url)
        self.calls.append({"method": method.upper(), "path": path, "params": params, "body": json})
        return self._pop(method.upper(), path)

    @property
    def paths(self):
        return [c["path"] for c in self.calls]


def make_client(session=None, **kw):
    client = ShenZhouClient(base_url=BASE, username="tester", password="pw", verify_tls=False, timeout=5)
    client._session = session or FakeSession(**kw)
    return client


def test_public_key_fetched_from_homepage():
    key = FALLBACK_RSA_PUBLIC_KEY
    client = make_client(home_html=f"<script>window.rsaPublicKey = '{key}';</script>")
    client._encrypt_password("x")
    assert client._public_key_pem == key, client._public_key_pem[:40]


def test_public_key_falls_back_when_missing():
    client = make_client(home_html="<html><body>no key here</body></html>")
    client._encrypt_password("x")
    assert client._public_key_pem == FALLBACK_RSA_PUBLIC_KEY


def test_encrypt_secret_output_shape():
    client = make_client()
    cipher = client.encrypt_secret("p@ssw0rd")
    assert len(cipher) == 684, len(cipher)  # 4096 位 RSA + PKCS#1 v1.5 的固定密文长度
    assert len(base64.b64decode(cipher)) == 512
    assert client.encrypt_secret("") == "", "空值不应加密"


def test_login_success_and_cached_version():
    client = make_client()
    user = client.login()
    assert client._logged_in is True
    assert user["username"] == "tester" and user["role"] == "admin"
    assert client.version()["version"] == "3.0.5.11"

    body = [c for c in client._session.calls if c["path"] == "/api/v1/users/login"][0]["body"]
    assert body["username"] == "tester"
    assert body["password"] != "pw" and len(body["password"]) == 684, "登录密码必须提交密文"


def test_login_rejected_raises():
    client = make_client(login_payload={"code": 10001, "message": "用户名不存在或密码错误"})
    try:
        client.login()
    except ShenZhouError as exc:
        assert "登录失败" in str(exc) and exc.code == 10001, exc
    else:
        raise AssertionError("登录失败时应抛 ShenZhouError")


def test_relogin_once_on_401():
    session = FakeSession()
    session.queues[("GET", "/api/v1/foo")] = [
        FakeResponse({"code": 401, "message": "unauthorized"}, status_code=401),
        FakeResponse({"code": 0, "message": "OK", "data": {"recovered": True}}),
    ]
    client = make_client(session=session)
    assert client.get_data("/api/v1/foo") == {"recovered": True}

    logins = [c for c in session.calls if c["path"] == "/api/v1/users/login"]
    assert len(logins) == 2, "首次登录 + 会话失效后重登"
    assert session.paths.count("/api/v1/foo") == 2, "401 后应重试一次"


def test_non_json_response_raises():
    session = FakeSession()
    session.queues[("GET", "/api/v1/bad")] = [FakeResponse(None, text="<html>gateway error</html>")]
    client = make_client(session=session)
    try:
        client.get_data("/api/v1/bad")
    except ShenZhouError as exc:
        assert "非 JSON" in str(exc), exc
    else:
        raise AssertionError("非 JSON 响应应抛 ShenZhouError")


def test_missing_config_raises_clear_error():
    no_url = ShenZhouClient(base_url="", username="tester", password="pw", verify_tls=False)
    no_url._session = FakeSession()
    try:
        no_url.login()
    except ShenZhouError as exc:
        assert "SZ_BASE_URL" in str(exc), exc
    else:
        raise AssertionError("缺 SZ_BASE_URL 时应抛 ShenZhouError")

    no_pwd = ShenZhouClient(base_url=BASE, username="tester", password="", verify_tls=False)
    no_pwd._session = FakeSession()
    try:
        no_pwd.login()
    except ShenZhouError as exc:
        assert "SZ_PASSWORD" in str(exc), exc
    else:
        raise AssertionError("缺 SZ_PASSWORD 时应抛 ShenZhouError")


def test_logout_clears_session_state():
    client = make_client()
    client.login()
    out = client.logout()
    assert out["code"] == 0, out
    assert client._logged_in is False
    assert client._session.cookies.cleared == 1


def main() -> None:
    cases = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn_name, fn in cases:
        fn()
        print(f"PASS {fn_name}")
    print(f"\n全部通过: {len(cases)} 项")


if __name__ == "__main__":
    main()
