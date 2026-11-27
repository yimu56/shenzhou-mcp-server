"""深舟数据采集平台 (ShenZhou) API 客户端。

逆向自平台前端（3.0.5.11）的行为：

1. 登录密码必须先用 RSA 公钥做 PKCS#1 v1.5 加密再提交。
   公钥不是写死在前端 bundle 里的，而是首页 HTML 注入的 ``window.rsaPublicKey``，
   因此这里优先从 ``/`` 页面动态抓取（兼容平台升级换密钥），抓不到才用内置兜底值。
2. 登录成功后服务端通过 ``Set-Cookie`` 下发 ``mysession`` / ``ctoken`` 会话 Cookie，
   后续所有 ``/api/v1/**`` 接口都靠这两个 Cookie 鉴权（没有 Authorization 头）。
3. 业务响应统一是 ``{"code": 0, "data": ..., "message": "OK"}``，``code != 0`` 即失败。
4. 会话过期返回 HTTP 401，此时自动重新登录并重试一次。
"""

from __future__ import annotations

import base64
import logging
import os
import re
import threading
from typing import Any, Dict, Optional

import requests
import urllib3
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

log = logging.getLogger("shenzhou.client")

# 兜底公钥（来自 3.0.5.11 版首页注入值）；正常情况下会从页面上动态读取。
FALLBACK_RSA_PUBLIC_KEY = (
    "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAvSgP/Xgh0k/aYKm3At5xRRe0JwJDVdJQ6xKDSGzKHMjHiDwI2hlp0i7goKqsJ2g62GKubTpm5owZRehS9t65bQ0d6YsQI5siVYbw0ZeKAkb5lflY6SG6Ft8t6L3MHQVO0NKrzcfh7/u6YiNrR4taKVCyd3n2az6h4hu+G/9q7E9J0odKnx6L4sJe+CPgM6dopJ5qDEw2ILWl9GXQAUvuGd6bOeEBE+1A+WUg6eUGJ/Mvr3uJ3Ned4p+d2z76FazEUZULPtYbBfTyKlS/DJDYf6miyOslWPnkk708JN7P5sit6ECHtc9xs1hCOKP03PU/tZCwgJHw5bqqCvMcvS5M+AdCmlCurwIM7w7pgaE8WyfOnf0ih5CMz8Z3U2xT68YQIsmIHZsiYN71fPI4OqDedFiH6nw0ej/Ibqe7vMZkLo2jJBKfktasLpuWjAXwrtc0qNKXKG+N42Un8nTRAMqs31pVgnHztteIkqKbydN41B8Jx3C1TajRw4x6UgJGqaayozugrLwaFBIieS0NfMRLzBUyl6lKoGeXOqOsX72MHP7H0r6+eEIUKEmwr7sLFtFb4FiZpldc2VhMEuipgBs1y15nHeYWzt/3JNJ4GgS1kxX+6zM5HobpZmvLzoDNs5Hdj9YeTuMHK2su+N0ZJGnovnoMxmdgjRx2TorEsGjSIqMCAwEAAQ=="
)


class ShenZhouError(RuntimeError):
    """平台返回的业务错误或传输错误。"""

    def __init__(self, message: str, code: Optional[int] = None, payload: Any = None):
        super().__init__(message)
        self.code = code
        self.payload = payload

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"ok": False, "error": str(self)}
        if self.code is not None:
            out["code"] = self.code
        if self.payload is not None:
            out["payload"] = self.payload
        return out


def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on", "y"}


class ShenZhouClient:
    def __init__(
        self,
        base_url: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        verify_tls: Optional[bool] = None,
        timeout: Optional[float] = None,
    ) -> None:
        self.base_url = (base_url if base_url is not None else os.getenv("SZ_BASE_URL", "")).strip().rstrip("/")
        self.username = username or os.getenv("SZ_USERNAME", "admin")
        self.password = password or os.getenv("SZ_PASSWORD", "")
        self.verify_tls = _bool_env("SZ_VERIFY_TLS", False) if verify_tls is None else verify_tls
        self.timeout = float(timeout or os.getenv("SZ_TIMEOUT", "30"))

        if not self.verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        self._session = requests.Session()
        self._session.verify = self.verify_tls
        # 内网设备通常直连；默认不读 HTTP(S)_PROXY 环境变量，需要走代理时设 SZ_USE_ENV_PROXY=1
        self._session.trust_env = _bool_env("SZ_USE_ENV_PROXY", False)
        self._lock = threading.RLock()
        # requests.Session 不保证线程安全，且 401 重登会改写整个 Cookie；
        # MCP 工具在线程池里并发执行，这里把「请求 + 重登 + 重试」整段串行化，
        # 避免两个请求各自 force login 互相覆盖会话。
        self._io_lock = threading.RLock()
        self._logged_in = False
        self._public_key_pem: Optional[str] = None
        self._user: Optional[Dict[str, Any]] = None
        self._version: Optional[Dict[str, Any]] = None

    # ---------------------------------------------------------------- 登录相关
    @property
    def user(self) -> Optional[Dict[str, Any]]:
        return self._user

    def _fetch_public_key(self) -> str:
        """从首页 HTML 里抓 window.rsaPublicKey，失败则用内置兜底公钥。"""
        try:
            resp = self._session.get(self.base_url + "/", timeout=self.timeout)
            m = re.search(r"rsaPublicKey\s*=\s*'([^']+)'", resp.text)
            if m:
                key = m.group(1)
                key = re.sub(r"\\u([0-9a-fA-F]{4})", lambda x: chr(int(x.group(1), 16)), key)
                key = key.replace("\\/", "/").replace("\\n", "").replace("\n", "").strip()
                base64.b64decode(key, validate=True)
                return key
        except Exception as exc:  # pragma: no cover - 兜底路径
            log.warning("获取 RSA 公钥失败，使用内置兜底公钥: %s", exc)
        return FALLBACK_RSA_PUBLIC_KEY

    def _encrypt_password(self, password: str) -> str:
        if self._public_key_pem is None:
            self._public_key_pem = self._fetch_public_key()
        try:
            pub = serialization.load_der_public_key(base64.b64decode(self._public_key_pem))
        except Exception:
            # 万一平台换了密钥格式，重新抓一次
            self._public_key_pem = self._fetch_public_key()
            pub = serialization.load_der_public_key(base64.b64decode(self._public_key_pem))
        cipher = pub.encrypt(password.encode("utf-8"), padding.PKCS1v15())
        return base64.b64encode(cipher).decode()

    def encrypt_secret(self, plain: str) -> str:
        """用平台 RSA 公钥加密敏感字段（登录密码 / CIFS 密码 / S3 secretKey）。

        前端用的是 JSEncrypt 默认填充，即 PKCS#1 v1.5，这里保持一致；
        空值直接返回空串（JSEncrypt 对空串会返回 false，前后端都不加密空值）。
        """
        if not plain:
            return ""
        return self._encrypt_password(plain)

    def login(self, force: bool = False) -> Dict[str, Any]:
        with self._lock:
            if self._logged_in and not force:
                return self._user or {}
            if not self.base_url:
                raise ShenZhouError(
                    "未配置平台地址（环境变量 SZ_BASE_URL），例如 SZ_BASE_URL=https://10.0.0.10"
                )
            if not self.password:
                raise ShenZhouError("未配置平台密码（环境变量 SZ_PASSWORD）")
            body = {"username": self.username, "password": self._encrypt_password(self.password)}
            resp = self._session.post(
                self.base_url + "/api/v1/users/login",
                json=body,
                headers={"Content-Type": "application/json;charset=UTF-8", "Accept": "application/json"},
                timeout=self.timeout,
            )
            payload = self._parse(resp, allow_401=True)
            if resp.status_code != 200 or payload.get("code") != 0:
                raise ShenZhouError(
                    f"登录失败: {payload.get('message') or resp.status_code}",
                    code=payload.get("code"),
                    payload=payload,
                )
            self._logged_in = True
            # 直接走 _request：login 只在 _lock 保护下执行，不能再进 _io_lock，
            # 否则与持有 _io_lock 等待 _lock 的请求线程形成 ABBA 死锁
            self._user = (self._request("GET", "/api/v1/users") or {}).get("data") or {}
            try:
                self._version = self._session.get(self.base_url + "/version", timeout=self.timeout).json()
            except Exception:  # pragma: no cover
                self._version = {}
            log.info("深舟平台登录成功: %s (%s)", self.username, self.base_url)
            return self._user

    def logout(self) -> Dict[str, Any]:
        with self._io_lock, self._lock:
            out = self._request("POST", "/api/v1/users/logout", raise_on_error=False)
            self._logged_in = False
            self._session.cookies.clear()
            return out

    # ---------------------------------------------------------------- 基础请求
    @staticmethod
    def _parse(resp: requests.Response, allow_401: bool = False) -> Dict[str, Any]:
        try:
            data = resp.json()
        except ValueError:
            raise ShenZhouError(
                f"平台返回非 JSON 响应 (HTTP {resp.status_code}): {resp.text[:300]}",
                payload={"status": resp.status_code, "text": resp.text[:300]},
            )
        if not isinstance(data, dict):
            return {"code": 0, "data": data, "message": "OK"}
        if allow_401:
            return data
        if resp.status_code == 401:
            raise ShenZhouError("会话已失效 (HTTP 401)", code=data.get("code", 401), payload=data)
        return data

    def _request(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        body: Optional[Dict[str, Any]] = None,
        raise_on_error: bool = True,
    ) -> Dict[str, Any]:
        url = self.base_url + path
        headers = {"Accept": "application/json", "Content-Type": "application/json;charset=UTF-8"}
        clean_params = {k: v for k, v in (params or {}).items() if v is not None}
        resp = self._session.request(
            method.upper(),
            url,
            params=clean_params or None,
            json=body,
            headers=headers,
            timeout=self.timeout,
        )
        payload = self._parse(resp, allow_401=True)
        if resp.status_code == 401:
            raise ShenZhouError("会话已失效 (HTTP 401)", code=401)
        if raise_on_error and payload.get("code") not in (0, None):
            raise ShenZhouError(
                str(payload.get("message") or f"接口调用失败 (code={payload.get('code')})"),
                code=payload.get("code"),
                payload=payload,
            )
        return payload

    def request(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        body: Optional[Dict[str, Any]] = None,
        raise_on_error: bool = True,
    ) -> Dict[str, Any]:
        """带自动登录/自动重登的请求入口（整段串行执行，见 _io_lock）。"""
        if not path.startswith("/"):
            path = "/" + path
        with self._io_lock:
            self.login()
            try:
                return self._request(method, path, params=params, body=body, raise_on_error=raise_on_error)
            except ShenZhouError as exc:
                if exc.code in (401, 403) and "会话" in str(exc):
                    log.warning("会话失效，重新登录后重试: %s %s", method, path)
                    self.login(force=True)
                    return self._request(method, path, params=params, body=body, raise_on_error=raise_on_error)
                raise

    def get_data(self, path: str, params: Optional[Dict[str, Any]] = None) -> Any:
        return self.request("GET", path, params=params).get("data")

    # ---------------------------------------------------------------- 业务便捷方法
    def version(self) -> Dict[str, Any]:
        self.login()
        return self._version or {}

    def current_user(self) -> Dict[str, Any]:
        self.login()
        return self._user or {}

    def dashboard(self) -> Dict[str, Any]:
        """一次性汇总总览页的 5 个接口。"""
        self.login()
        out: Dict[str, Any] = {}
        items = {
            "task": "/api/v1/task-manager/tasks/query-task-count",
            "storage": "/api/v1/storage-manage/storages/overview",
            "agent": "/api/v1/agent/agent-manager/overview",
            "alarm": "/api/v1/alarm-manager/alarm/overview",
        }
        for key, path in items.items():
            try:
                out[key] = self.get_data(path)
            except ShenZhouError as exc:
                out[key] = {"error": str(exc)}
        try:
            out["platform"] = self.get_data("/api/v1/settings/platform-name")
        except ShenZhouError as exc:
            out["platform"] = {"error": str(exc)}
        out["version"] = self.version()
        return out
