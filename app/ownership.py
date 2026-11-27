"""归属校验：代理层按平台自身的 userScope / userInfos 判断资源可见性。

策略（可由 SZ_OWNERSHIP_MODE 切换）：
- ``scope``（默认）：userScope=all 视为共享；userScope=specified 时要求当前用户在
  userInfos 里。下游不拦越权（实测普通账号能对任意 storageId 发 DELETE），所以
  删除/创建这类写操作必须在代理层先校验。
- ``off``：完全交给下游，仅用于紧急回滚。

任务的归属字段在 3.0.5.11 的空库上无法验证（任务数为 0），因此暂只对存储做
前置校验；任务侧等有真实数据后再补，README 已标注。
"""

from __future__ import annotations

import os
from typing import Any, Dict, Iterable, List, Optional, Set

try:
    from .client import ShenZhouError
except ImportError:  # pragma: no cover
    from client import ShenZhouError

_SHARED_SCOPES = {"", "all"}


class OwnershipError(ShenZhouError):
    """资源不属于当前用户。错误里列出可用项，方便模型改用正确对象。"""

    def __init__(self, message: str, available: Optional[List[Any]] = None, **extra: Any):
        super().__init__(message)
        self.available = available or []
        self.extra = extra

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"ok": False, "reason": "not-owner", "error": str(self)}
        if self.available:
            out["available"] = self.available
        out.update(self.extra)
        return out


def mode() -> str:
    return (os.getenv("SZ_OWNERSHIP_MODE", "scope") or "scope").strip().lower()


def enabled() -> bool:
    return mode() != "off"


def _ids_of(user: Dict[str, Any]) -> Set[str]:
    values = {
        str(user.get("userId") or "").strip(),
        str(user.get("username") or "").strip(),
        str(user.get("name") or "").strip(),
    }
    return {item.lower() for item in values if item}


def _infos_of(storage: Dict[str, Any]) -> Set[str]:
    """userInfos 可能是 [{userId,username}]、["id"] 或 None，这里都兜住。"""
    raw = storage.get("userInfos") or storage.get("userIds") or []
    out: Set[str] = set()
    if isinstance(raw, dict):
        raw = [raw]
    if isinstance(raw, str):
        raw = [raw]
    for item in raw:
        if isinstance(item, dict):
            for key in ("userId", "username", "name", "id"):
                value = str(item.get(key) or "").strip()
                if value:
                    out.add(value.lower())
        else:
            value = str(item).strip()
            if value:
                out.add(value.lower())
    return out


def storage_visible(storage: Dict[str, Any], user: Dict[str, Any]) -> bool:
    scope = str(storage.get("userScope") or "").strip().lower()
    if scope in _SHARED_SCOPES:
        return True
    mine = _ids_of(user)
    if not mine:
        return False
    return bool(mine & _infos_of(storage))


def filter_visible(storages: Iterable[Dict[str, Any]], user: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [item for item in storages if storage_visible(item, user)]


def require_visible(storages: List[Dict[str, Any]], user: Dict[str, Any], action: str = "操作") -> None:
    """任一目标不可见即整体拒绝，并列出当前用户可用的存储名。"""
    if not enabled():
        return
    blocked = [item for item in storages if not storage_visible(item, user)]
    if not blocked:
        return
    raise OwnershipError(
        f"当前账号无权{action}以下存储（userScope 未包含本人）："
        + "、".join(str(item.get("name") or item.get("storageId")) for item in blocked),
        available=[
            {"name": item.get("name"), "storageId": item.get("storageId")}
            for item in storages
            if storage_visible(item, user)
        ],
        blocked=[
            {"name": item.get("name"), "storageId": item.get("storageId"), "userScope": item.get("userScope")}
            for item in blocked
        ],
    )


def validate_create_scope(
    user_scope: str, user_ids: Optional[List[str]], user: Dict[str, Any]
) -> Optional[Dict[str, Any]]:
    """校验新增存储的授权范围，返回错误体或 None。

    - 管理员（role=1）可创建 all 或任意指定范围；
    - 普通账号只允许把范围限定在本人，避免员工把存储暴露给全员；
    - SZ_OWNERSHIP_MODE=off 时跳过。
    """
    if not enabled():
        return None
    scope = (user_scope or "all").strip().lower()
    role = user.get("role")
    if role == 1:
        return None
    if scope in _SHARED_SCOPES:
        return {
            "ok": False,
            "reason": "scope-shared",
            "error": "普通账号不能创建 userScope=all 的存储（会暴露给全员）；"
            "代理可自动收窄为仅本人，或显式传 user_scope=\"specified\"",
        }
    mine = _ids_of(user)
    requested = {str(item).strip().lower() for item in (user_ids or []) if str(item).strip()}
    if not mine:
        return {"ok": False, "reason": "identity-missing", "error": "无法确定当前账号的 userId，拒绝创建指定范围的存储"}
    if requested and not (requested & mine):
        return {
            "ok": False,
            "reason": "scope-not-mine",
            "error": "user_ids 未包含当前账号，普通账号不能把存储授权给其他用户",
            "myUserIds": sorted(mine),
        }
    return None


def own_scope_payload(user: Dict[str, Any]) -> Dict[str, Any]:
    """普通账号创建存储时的默认范围：仅本人。"""
    uid = str(user.get("userId") or "").strip()
    return {"userScope": "specified", "userIds": [uid] if uid else []}
