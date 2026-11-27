"""下游客户端池与按身份解析的客户端代理。

- 池键固定为 ``base_url|下游账号``，绝不只按 base_url，避免一个身份复用另一个身份的登录态；
- 静态令牌（运维/灰度）继续使用 .env 里那套凭据，行为与改造前一致；
- 员工身份每次工具调用时从凭据库解析（凭据库自身每次重读，改映射不重启）；
- 未绑定用户抛出 CredentialError，错误信息里带可执行的 credctl 命令。
"""

from __future__ import annotations

import logging
import os
import threading
from collections import OrderedDict
from typing import Any, Dict, Optional, Tuple

try:
    from .auth import current_identity
    from .client import ShenZhouClient
    from .credentials import CredentialError, CredentialStore
except ImportError:  # pragma: no cover - 直接运行 server.py 的模式
    from auth import current_identity  # type: ignore
    from client import ShenZhouClient  # type: ignore
    from credentials import CredentialError, CredentialStore  # type: ignore

log = logging.getLogger("shenzhou.pool")


class ClientPool:
    """按 (base_url, 下游账号) 复用已登录的客户端，LRU 限制数量。"""

    def __init__(self, max_size: int = 32) -> None:
        self.max_size = max(int(max_size), 1)
        self._clients: "OrderedDict[str, ShenZhouClient]" = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def key_for(base_url: str, username: str) -> str:
        return f"{(base_url or '').rstrip('/')}|{username or ''}"

    def get(
        self,
        base_url: str,
        username: str,
        password: str,
        verify_tls: Optional[bool] = None,
        timeout: Optional[float] = None,
    ) -> ShenZhouClient:
        key = self.key_for(base_url, username)
        with self._lock:
            client = self._clients.get(key)
            if client is not None:
                self._clients.move_to_end(key)
                return client
            client = ShenZhouClient(
                base_url=base_url,
                username=username,
                password=password,
                verify_tls=verify_tls,
                timeout=timeout,
            )
            self._clients[key] = client
            while len(self._clients) > self.max_size:
                self._clients.popitem(last=False)
            return client

    def size(self) -> int:
        with self._lock:
            return len(self._clients)

    def clear(self) -> None:
        with self._lock:
            self._clients.clear()


class BoundClient:
    """模块级 ``client`` 的替代品：每次属性访问按当前请求身份解析真实客户端。

    25 个工具里的 ``client.xxx`` 调用点完全不用改，签名与返回结构保持不变。
    """

    def __init__(
        self,
        store: Optional[CredentialStore] = None,
        pool: Optional[ClientPool] = None,
        legacy: Optional[ShenZhouClient] = None,
    ) -> None:
        self._store = store or CredentialStore()
        self._pool = pool or ClientPool(int(os.getenv("SZ_CRED_POOL_SIZE", "32") or 32))
        self._legacy = legacy or ShenZhouClient()

    # -- 解析
    def current(self) -> ShenZhouClient:
        identity = current_identity()
        if identity is None or identity.source == "static":
            return self._legacy
        cred = self._store.resolve(identity)
        base_url = cred.base_url or self._legacy.base_url
        return self._pool.get(base_url, cred.sz_username, cred.secret)

    def describe(self) -> Tuple[str, str]:
        """(下游账号, 错误摘要)，审计用；不抛异常。"""
        identity = current_identity()
        if identity is None or identity.source == "static":
            return getattr(identity, "downstream_account", "") or self._legacy.username, ""
        try:
            cred = self._store.resolve(identity)
        except CredentialError as exc:
            return "", exc.reason or "unbound"
        return cred.sz_username, ""

    def binding(self) -> Dict[str, Any]:
        """当前身份在凭据库里的绑定状态（sz_whoami 用）。"""
        identity = current_identity()
        if identity is None:
            return {"bound": False, "reason": "no-identity"}
        if identity.source == "static":
            return {"bound": True, "source": "static", "sz_username": self._legacy.username}
        try:
            cred = self._store.resolve(identity)
        except CredentialError as exc:
            return {"bound": False, "reason": exc.reason, "hint": exc.hint}
        return {
            "bound": True,
            "source": "credential-store",
            "sz_username": cred.sz_username,
            "base_url": cred.base_url,
            "updated": cred.updated,
        }

    # -- 兼容 main() 启动日志与少量直接属性读取
    @property
    def base_url(self) -> str:
        identity = current_identity()
        if identity is not None and identity.source == "employee":
            try:
                cred = self._store.resolve(identity)
                return cred.base_url or self._legacy.base_url
            except CredentialError:
                return self._legacy.base_url
        return self._legacy.base_url

    @property
    def username(self) -> str:
        identity = current_identity()
        if identity is not None and identity.source == "employee":
            try:
                return self._store.resolve(identity).sz_username
            except CredentialError:
                return "<unbound>"
        return self._legacy.username

    @property
    def pool(self) -> ClientPool:
        return self._pool

    @property
    def store(self) -> CredentialStore:
        return self._store

    def __getattr__(self, name: str) -> Any:
        # 只对未定义属性生效：转发到当前身份的客户端
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(self.current(), name)


def build_bound_client() -> BoundClient:
    return BoundClient()
