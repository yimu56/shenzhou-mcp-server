"""MCP 鉴权层：令牌载体识别、静态令牌、员工 access_token 校验与身份解析。

通用层模块：只依赖标准库与 requests，不 import 任何业务工具模块，便于复制到
下一个连接器复用。

三条硬约束：
1. 身份只从本次 HTTP 请求的头/查询参数解析，每次请求重新解析，绝不写进 MCP 会话；
2. 校验结果缓存键固定为 ``sha256(token)``，不按用户名，避免跨用户复用；
3. 401 必须带可自证原因（方法+路径、载体形态、头名清单、UA、鉴权模式），
   且日志里不出现令牌明文。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time
from collections import OrderedDict
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Optional, Tuple
from urllib.parse import parse_qs

import requests

log = logging.getLogger("shenzhou.auth")

# 令牌载体优先级（Authorization 之后依次尝试），顺序即业务约定
_HEADER_CARRIERS: Tuple[Tuple[str, str], ...] = (
    ("x-oneid-access-token", "oneid"),
    ("x-access-token", "access"),
    ("x-auth-token", "auth"),
    ("x-api-key", "apikey"),
    ("x-mcp-token", "mcp"),
)
_QUERY_CARRIERS: Tuple[str, ...] = ("token", "access_token")
# 这些 scheme 明确不是本服务的令牌，直接跳过，继续尝试其它载体
_REJECTED_AUTH_SCHEMES = frozenset({"basic", "digest", "negotiate", "ntlm", "aws4-hmac-sha256"})

_MISS = object()


# --------------------------------------------------------------------- 载体提取
@dataclass(frozen=True)
class Carrier:
    """一次请求里提取到的令牌及其来源。"""

    token: str
    kind: str  # bearer / raw / oneid / access / auth / apikey / mcp / query
    source: str  # 头名或 query 参数名


def normalize_headers(raw: Any) -> Dict[str, str]:
    """把 ASGI 的 [(b'k', b'v')] 或普通 dict 统一成小写键的 str 字典。"""
    out: Dict[str, str] = {}
    items: Iterable[Any]
    if isinstance(raw, dict):
        items = raw.items()
    else:
        items = raw or ()
    for key, value in items:
        if isinstance(key, (bytes, bytearray)):
            key = key.decode("latin-1")
        if isinstance(value, (bytes, bytearray)):
            value = value.decode("latin-1")
        key = str(key).lower()
        if key not in out:
            out[key] = str(value)
    return out


def extract_carrier(headers: Any, query_string: Any = b"") -> Optional[Carrier]:
    """按约定顺序提取令牌：Bearer → 裸 Authorization → 专用头 → API Key 头 → query。

    裸 Authorization 只接受不带 scheme 的整串凭据；Basic/Digest/Negotiate 等
    明确拒绝并继续尝试下一个载体。
    """
    normalized = normalize_headers(headers)

    auth = normalized.get("authorization", "").strip()
    if auth:
        scheme, sep, value = auth.partition(" ")
        scheme_l = scheme.strip().lower()
        value = value.strip()
        if scheme_l in _REJECTED_AUTH_SCHEMES:
            pass  # 显式拒绝，落到后面的载体
        elif scheme_l == "bearer" and sep and value:
            return Carrier(value, "bearer", "authorization")
        elif not sep:  # 裸 Authorization：没有空格，整串就是令牌
            return Carrier(auth, "raw", "authorization")
        elif value:  # 其它未知 scheme 视为裸令牌
            return Carrier(value, "raw", "authorization")

    for name, kind in _HEADER_CARRIERS:
        value = normalized.get(name, "").strip()
        if value:
            return Carrier(value, kind, name)

    if isinstance(query_string, (bytes, bytearray)):
        query_string = query_string.decode("latin-1")
    if query_string:
        parsed = parse_qs(query_string)
        for key in _QUERY_CARRIERS:
            values = parsed.get(key) or []
            if values and values[0].strip():
                return Carrier(values[0].strip(), "query", key)

    return None


# ------------------------------------------------------------------------- 身份
@dataclass(frozen=True)
class Identity:
    """一次请求解析出的调用者身份。"""

    subject: str  # alias_id → username → email → sub 中的首个非空值
    source: str  # static / employee
    carrier: str  # 令牌载体形态
    mode: str  # 服务当前鉴权模式
    alias_id: str = ""
    username: str = ""
    email: str = ""
    sub: str = ""
    downstream_account: str = ""  # 静态令牌对应的下游账号（阶段 2 起员工身份也会有）
    claims: Dict[str, Any] = None  # type: ignore[assignment]

    def to_public(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "carrier": self.carrier,
            "mode": self.mode,
            "subject": self.subject,
            "alias_id": self.alias_id,
            "username": self.username,
            "email": self.email,
            "sub": self.sub,
            "downstream_account": self.downstream_account,
        }


_identity_ctx: ContextVar[Optional[Identity]] = ContextVar("shenzhou_identity", default=None)
_RUNTIME: Optional[Tuple["AuthConfig", "TokenIntrospector"]] = None


def current_identity() -> Optional[Identity]:
    """取当前请求的身份；中间件 contextvar 未命中时从 MCP 请求上下文兜底解析。"""
    ident = _identity_ctx.get()
    if ident is not None:
        return ident
    return _resolve_from_request_context()


def set_test_identity(identity: Optional[Identity]) -> None:
    """单测/本地调试用：直接注入身份。"""
    _identity_ctx.set(identity)


def _resolve_from_request_context() -> Optional[Identity]:
    if _RUNTIME is None:
        return None
    try:
        from mcp.server.lowlevel.server import request_ctx

        request = request_ctx.get().request
    except Exception:  # pragma: no cover - 不在 MCP 请求内
        return None
    scope = getattr(request, "scope", None)
    if not isinstance(scope, dict):
        return None
    carrier = extract_carrier(scope.get("headers") or [], scope.get("query_string", b""))
    config, introspector = _RUNTIME
    identity, _reason = authenticate(config, introspector, carrier)
    if identity is not None:
        _identity_ctx.set(identity)
    return identity


# --------------------------------------------------------------------- 配置
def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on", "y"}


@dataclass(frozen=True)
class AuthConfig:
    static_token: str = ""
    allow_static: bool = True
    oauth_base: str = "https://oauth2.account.tencent.com"
    account_id: str = ""
    client_id: str = ""
    client_secret: str = ""
    tenant_id: str = ""
    require_tid: bool = True
    verify_tls: bool = True
    timeout: float = 5.0
    cache_ttl: float = 300.0
    negative_ttl: float = 30.0
    cache_capacity: int = 1024

    @classmethod
    def from_env(cls) -> "AuthConfig":
        try:
            cache_ttl = float(os.getenv("IDENTITY_CACHE_TTL", "300") or 300)
        except ValueError:
            cache_ttl = 300.0
        try:
            negative_ttl = float(os.getenv("IDENTITY_NEGATIVE_TTL", "30") or 30)
        except ValueError:
            negative_ttl = 30.0
        try:
            capacity = int(os.getenv("IDENTITY_CACHE_CAPACITY", "1024") or 1024)
        except ValueError:
            capacity = 1024
        try:
            timeout = float(os.getenv("WB_OAUTH_TIMEOUT", "5") or 5)
        except ValueError:
            timeout = 5.0
        account_id = os.getenv("WB_ACCOUNT_ID", "").strip()
        return cls(
            static_token=os.getenv("MCP_AUTH_TOKEN", "").strip(),
            allow_static=_env_bool("ALLOW_STATIC_TOKEN", True),
            oauth_base=(os.getenv("WB_OAUTH_BASE", "") or "https://oauth2.account.tencent.com").strip().rstrip("/"),
            account_id=account_id,
            client_id=os.getenv("WB_CLIENT_ID", "").strip(),
            client_secret=os.getenv("WB_CLIENT_SECRET", "").strip(),
            tenant_id=(os.getenv("WB_TENANT_ID", "").strip() or account_id),
            require_tid=_env_bool("WB_REQUIRE_TID", True),
            verify_tls=_env_bool("WB_OAUTH_VERIFY_TLS", True),
            timeout=timeout,
            cache_ttl=max(cache_ttl, 0.0),
            negative_ttl=max(negative_ttl, 0.0),
            cache_capacity=max(capacity, 1),
        )

    @property
    def employee_enabled(self) -> bool:
        return bool(self.account_id and self.client_id and self.client_secret)

    @property
    def enabled(self) -> bool:
        return bool(self.static_token or self.employee_enabled)

    @property
    def mode(self) -> str:
        parts = []
        if self.static_token and self.allow_static:
            parts.append("static")
        if self.employee_enabled:
            parts.append("employee")
        if parts:
            return "+".join(parts)
        if self.static_token:
            return "static-disabled"
        return "none"


# --------------------------------------------------------------------- 缓存
class IdentityCache:
    """令牌校验结果缓存：键为 sha256(token)，容量与 TTL 双限，负结果短 TTL。"""

    def __init__(self, capacity: int = 1024, ttl: float = 300.0, negative_ttl: float = 30.0) -> None:
        self.capacity = max(int(capacity), 1)
        self.ttl = ttl
        self.negative_ttl = negative_ttl
        self._data: "OrderedDict[str, Tuple[Any, float]]" = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def key_for(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def get(self, token: str) -> Any:
        key = self.key_for(token)
        with self._lock:
            hit = self._data.get(key)
            if hit is None:
                return _MISS
            value, expires_at = hit
            if expires_at <= time.monotonic():
                del self._data[key]
                return _MISS
            self._data.move_to_end(key)
            return value

    def put(self, token: str, value: Any, ttl: float) -> None:
        if ttl <= 0:
            return
        key = self.key_for(token)
        with self._lock:
            self._data[key] = (value, time.monotonic() + ttl)
            self._data.move_to_end(key)
            while len(self._data) > self.capacity:
                self._data.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)


# --------------------------------------------------------------------- 校验
class TokenIntrospector:
    """员工 access_token 校验：introspect 判活 + userinfo 取身份，结果进缓存。"""

    def __init__(self, config: AuthConfig, http: Any = None, cache: Optional[IdentityCache] = None) -> None:
        self.config = config
        self._http = http if http is not None else requests.Session()
        self.cache = cache or IdentityCache(config.cache_capacity, config.cache_ttl, config.negative_ttl)

    # -- 对外入口
    def resolve(self, token: str, carrier: str = "") -> Tuple[Optional[Identity], str]:
        cached = self.cache.get(token)
        if cached is not _MISS:
            if isinstance(cached, Identity):
                return cached, "cache-hit"
            return None, str(cached)
        identity, reason = self._verify(token, carrier)
        if identity is not None:
            self.cache.put(token, identity, self.config.cache_ttl)
        else:
            self.cache.put(token, reason, self.config.negative_ttl)
        return identity, reason

    # -- 实现
    def _verify(self, token: str, carrier: str) -> Tuple[Optional[Identity], str]:
        base = self.config.oauth_base
        url = f"{base}/authz/oidc/v2/{self.config.account_id}/introspect"
        form = {
            "token": token,
            "client_id": self.config.client_id,
            "client_secret": self.config.client_secret,
        }
        try:
            resp = self._http.post(url, data=form, timeout=self.config.timeout, verify=self.config.verify_tls)
        except Exception as exc:  # 网络/证书问题都要归到可读原因
            log.warning("员工令牌 introspect 请求失败: %s", type(exc).__name__)
            return None, "introspect-error"

        if resp.status_code != 200:
            log.warning("员工令牌 introspect 返回 HTTP %s", resp.status_code)
            return None, f"introspect-http-{resp.status_code}"
        try:
            payload = resp.json()
        except ValueError:
            return None, "introspect-bad-json"
        if not isinstance(payload, dict):
            return None, "introspect-bad-json"
        if not payload.get("active"):
            return None, "introspect-inactive"

        tenant = str(payload.get("tid") or payload.get("tenant_id") or "").strip()
        if self.config.tenant_id:
            if tenant and tenant != self.config.tenant_id:
                log.warning("员工令牌租户不匹配: 期望 %s 实际 %s", self.config.tenant_id, tenant)
                return None, "tenant-mismatch"
            if not tenant and self.config.require_tid:
                return None, "tenant-missing"

        info, reason = self._userinfo(token)
        if info is None:
            return None, reason
        alias_id = str(info.get("alias_id") or info.get("aliasId") or "").strip()
        username = str(info.get("username") or info.get("user_name") or info.get("name") or "").strip()
        email = str(info.get("email") or "").strip()
        sub = str(info.get("sub") or info.get("user_id") or info.get("userId") or "").strip()
        subject = alias_id or username or email or sub
        if not subject:
            return None, "userinfo-empty"
        identity = Identity(
            subject=subject,
            source="employee",
            carrier=carrier,
            mode=self.config.mode,
            alias_id=alias_id,
            username=username,
            email=email,
            sub=sub,
            claims=info,
        )
        return identity, "ok"

    def _userinfo(self, token: str) -> Tuple[Optional[Dict[str, Any]], str]:
        url = f"{self.config.oauth_base}/authz/oidc/v2/{self.config.account_id}/userinfo"
        try:
            resp = self._http.get(
                url,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                timeout=self.config.timeout,
                verify=self.config.verify_tls,
            )
        except Exception as exc:
            log.warning("员工 userinfo 请求失败: %s", type(exc).__name__)
            return None, "userinfo-error"
        if resp.status_code != 200:
            log.warning("员工 userinfo 返回 HTTP %s", resp.status_code)
            return None, f"userinfo-http-{resp.status_code}"
        try:
            payload = resp.json()
        except ValueError:
            return None, "userinfo-bad-json"
        if not isinstance(payload, dict):
            return None, "userinfo-bad-json"
        for key in ("data", "userinfo", "user"):
            nested = payload.get(key)
            if isinstance(nested, dict):
                return nested, "ok"
        return payload, "ok"


def _static_identity(config: AuthConfig, carrier: str) -> Identity:
    account = (os.getenv("SZ_USERNAME", "admin") or "admin").strip()
    return Identity(
        subject=f"service:{account}",
        source="static",
        carrier=carrier,
        mode=config.mode,
        username=account,
        downstream_account=account,
    )


def authenticate(
    config: AuthConfig, introspector: Optional[TokenIntrospector], carrier: Optional[Carrier]
) -> Tuple[Optional[Identity], str]:
    """三路判定：静态令牌 → 员工令牌 → 其余拒绝。返回 (身份, 原因)。"""
    if carrier is None:
        return None, "no-token" if config.enabled else "no-auth-configured"

    if config.static_token and hmac.compare_digest(
        carrier.token.encode("utf-8"), config.static_token.encode("utf-8")
    ):
        if not config.allow_static:
            return None, "static-disabled"
        return _static_identity(config, carrier.kind), "static"

    if config.employee_enabled:
        if introspector is None:
            return None, "introspector-missing"
        return introspector.resolve(carrier.token, carrier.kind)

    return None, "not-configured"


# --------------------------------------------------------------------- 诊断
_HINTS = {
    "no-token": "请求未携带任何令牌；支持 Authorization: Bearer、X-Oneid-Access-Token、X-API-Key 等载体",
    "static-disabled": "静态令牌已被 ALLOW_STATIC_TOKEN=0 关闭，请改用员工 access_token",
    "not-configured": "员工令牌通道未配置（WB_ACCOUNT_ID / WB_CLIENT_ID / WB_CLIENT_SECRET）",
    "no-auth-configured": "服务未开启鉴权",
    "introspect-inactive": "令牌未通过 introspect（inactive 或用户不存在）",
    "introspect-error": "身份服务不可达（网络/证书/超时），请检查 WB_OAUTH_BASE 与出网策略",
    "introspect-bad-json": "身份服务返回的不是合法 JSON",
    "tenant-mismatch": "令牌的租户与 WB_TENANT_ID 不一致",
    "tenant-missing": "introspect 未返回 tid；如确认无需校验可设 WB_REQUIRE_TID=0",
    "userinfo-empty": "userinfo 未返回 alias_id/username/email/sub 任一标识",
    "userinfo-error": "userinfo 接口不可达",
}


def describe_request(scope: Dict[str, Any]) -> Dict[str, str]:
    """构造可自证的诊断信息：头值一律打码，只留长度。"""
    headers = normalize_headers(scope.get("headers") or [])
    masked = ", ".join(f"{name}=***(len={len(value)})" for name, value in sorted(headers.items())[:12])
    return {
        "method": scope.get("method", ""),
        "path": scope.get("path", ""),
        "ua": headers.get("user-agent", "")[:80],
        "headers": masked,
    }


class AuthMiddleware:
    """ASGI 鉴权中间件：三路判定 + 逐请求身份注入 + 401 自证诊断。"""

    def __init__(self, app: Any, config: AuthConfig, introspector: Optional[TokenIntrospector] = None) -> None:
        self.app = app
        self.config = config
        self.introspector = introspector if introspector is not None else TokenIntrospector(config)
        install_runtime(config, self.introspector)

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)

        path = scope.get("path", "")
        if path.rstrip("/") in ("/healthz", "/health"):
            body = json.dumps({"ok": True, "service": "shenzhou-mcp"}).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        carrier = extract_carrier(scope.get("headers") or [], scope.get("query_string", b""))
        identity, reason = authenticate(self.config, self.introspector, carrier)
        if identity is None:
            await self._reject(scope, carrier, reason, send)
            return

        reset_token = _identity_ctx.set(identity)
        try:
            await self.app(scope, receive, send)
        finally:
            _identity_ctx.reset(reset_token)

    async def _reject(
        self, scope: Dict[str, Any], carrier: Optional[Carrier], reason: str, send: Any
    ) -> None:
        info = describe_request(scope)
        carrier_kind = carrier.kind if carrier else "none"
        log.warning(
            "401 %s %s carrier=%s mode=%s reason=%s ua=%r headers=[%s]",
            info["method"],
            info["path"],
            carrier_kind,
            self.config.mode,
            reason,
            info["ua"],
            info["headers"],
        )
        body = json.dumps(
            {
                "error": "unauthorized",
                "reason": reason,
                "carrier": carrier_kind,
                "mode": self.config.mode,
                "hint": _HINTS.get(reason, "令牌无效"),
            },
            ensure_ascii=False,
        ).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json; charset=utf-8"),
                    (b"content-length", str(len(body)).encode()),
                    (b"www-authenticate", b'Bearer realm="shenzhou-mcp"'),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def install_runtime(config: AuthConfig, introspector: TokenIntrospector) -> None:
    """登记运行期配置，供工具内兜底解析身份使用。"""
    global _RUNTIME
    _RUNTIME = (config, introspector)


# --------------------------------------------------------------- 访问日志脱敏
_TOKEN_QUERY_RE = re.compile(r"([?&](?:token|access_token)=)[^&\s\"']+", re.IGNORECASE)


class _AccessLogRedactor(logging.Filter):
    """把 uvicorn 访问日志里 ``?token=...`` / ``?access_token=...`` 的值替换成 ***。"""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple):
            record.args = tuple(
                _TOKEN_QUERY_RE.sub(r"\1***", item) if isinstance(item, str) else item for item in args
            )
        elif isinstance(args, dict):
            record.args = {
                key: (_TOKEN_QUERY_RE.sub(r"\1***", value) if isinstance(value, str) else value)
                for key, value in args.items()
            }
        return True


def install_access_log_redaction(logger_name: str = "uvicorn.access") -> None:
    """安装访问日志脱敏过滤器（幂等）。"""
    access_logger = logging.getLogger(logger_name)
    if not any(isinstance(item, _AccessLogRedactor) for item in access_logger.filters):
        access_logger.addFilter(_AccessLogRedactor())
