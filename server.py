"""深舟数据采集平台 MCP Server。

通过 HTTP(streamable-http) 暴露 MCP 工具，供 WorkBuddy 企业版后台的自定义 MCP 连接器接入。

启动：
    SZ_BASE_URL=https://10.0.0.10 SZ_USERNAME=admin SZ_PASSWORD=*** \
    MCP_AUTH_TOKEN=*** python server.py

MCP 端点：http://<host>:8765/mcp      （请求头 Authorization: Bearer <MCP_AUTH_TOKEN>）
健康检查：http://<host>:8765/healthz
"""

from __future__ import annotations

import functools
import logging
import os
import re
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from mcp.server.fastmcp import FastMCP

try:  # 兼容直接运行与包内导入
    from .client import ShenZhouError
    from .auth import AuthConfig, AuthMiddleware, current_identity, install_access_log_redaction
    from .audit import audit_tool_call
    from .credentials import CredentialStore
    from .ownership import OwnershipError, require_visible, validate_create_scope, own_scope_payload
    from .pool import BoundClient
except ImportError:  # pragma: no cover - 支持 python server.py 直接运行
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "app"))
    from client import ShenZhouError  # type: ignore
    from auth import AuthConfig, AuthMiddleware, current_identity, install_access_log_redaction  # type: ignore
    from audit import audit_tool_call  # type: ignore
    from credentials import CredentialStore  # type: ignore
    from ownership import (  # type: ignore
        OwnershipError,
        require_visible,
        validate_create_scope,
        own_scope_payload,
    )
    from pool import BoundClient  # type: ignore

# 支持 .env 文件（与 systemd EnvironmentFile 二选一即可）
try:
    from dotenv import load_dotenv

    load_dotenv(os.getenv("ENV_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")))
except Exception:  # pragma: no cover - 没有 .env 时忽略
    pass

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s | %(message)s",
)
log = logging.getLogger("shenzhou.mcp")

HOST = os.getenv("MCP_HOST", "0.0.0.0")
PORT = int(os.getenv("MCP_PORT", "8765"))
MCP_PATH = os.getenv("MCP_PATH", "/mcp")
READ_ONLY = os.getenv("SZ_READ_ONLY", "").strip().lower() in {"1", "true", "yes", "on"}

mcp = FastMCP(
    "shenzhou-platform",
    host=HOST,
    port=PORT,
    streamable_http_path=MCP_PATH,
    instructions=(
        "深舟数据采集平台（ShenZhou，深信服备份/数据采集一体机）管理工具集。"
        "所有工具都以 sz_ 开头：查询类工具返回平台原始 JSON 的 data 字段；"
        "sz_api_call 可直接调用平台任意 REST 接口，用于覆盖未封装的读写操作。"
        "重要约定：每个工具的返回都是一个 JSON 对象，ok=true 表示成功，ok=false 表示失败"
        "（失败时一定带 error 字段，可能还有 code / paramsSent / stage），遇到 ok=false 必须"
        "如实向用户报告失败原因，不能当作正常数据继续推断。"
    ),
)

credential_store = CredentialStore()
# 模块级 client 换成按身份解析的代理：25 个工具里的调用点与签名都不需要改
client = BoundClient(store=credential_store)


def _ok(data: Any, **extra: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ok": True, "data": data}
    out.update(extra)
    return out


def _downstream_account() -> Tuple[str, str]:
    """当前身份映射到的下游账号，审计用；无法确定时不抛异常。"""
    describe = getattr(client, "describe", None)
    if callable(describe):
        try:
            return describe()
        except Exception:  # pragma: no cover - 审计不该影响主流程
            return "", ""
    return getattr(client, "username", "") or "", ""


def _platform_user() -> Optional[Dict[str, Any]]:
    """员工身份下取下游账号信息，用于归属校验。

    静态令牌（运维/灰度）与未开启鉴权时返回 None：这类调用保持改造前的行为，
    归属校验只对员工身份生效，避免把运维操作也拦掉。
    """
    identity = current_identity()
    if identity is None or identity.source != "employee":
        return None
    try:
        return client.current_user() or {}
    except ShenZhouError as exc:
        log.warning("归属校验无法获取当前账号，交由下游判定: %s", exc)
        return None


def _guard(fn):
    """统一把平台异常转成结构化错误，并在每次调用后写一行审计。"""

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        started = time.perf_counter()
        identity = current_identity()
        downstream, binding_error = _downstream_account()
        try:
            result = fn(*args, **kwargs)
        except ShenZhouError as exc:
            log.warning("%s 调用失败: %s", fn.__name__, exc)
            payload = exc.to_dict()
            audit_tool_call(
                fn.__name__,
                identity,
                downstream=downstream,
                downstream_error=binding_error,
                ok=False,
                error=payload.get("error"),
                started=started,
            )
            return payload
        except Exception as exc:  # pragma: no cover
            log.exception("%s 未预期异常", fn.__name__)
            audit_tool_call(
                fn.__name__,
                identity,
                downstream=downstream,
                downstream_error=binding_error,
                ok=False,
                error=f"{type(exc).__name__}: {exc}",
                started=started,
            )
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        ok = bool(result.get("ok")) if isinstance(result, dict) else True
        audit_tool_call(
            fn.__name__,
            identity,
            downstream=downstream,
            downstream_error=binding_error,
            ok=ok,
            error="" if ok else (result.get("error") if isinstance(result, dict) else ""),
            started=started,
        )
        return result

    return wrapper


def _page_params(
    page_number: int,
    page_size: int,
    keyword: str = "",
    order_by: str = "",
    direction: str = "",
) -> Dict[str, Any]:
    return {
        "pageNumber": page_number,
        "pageSize": page_size,
        "keyword": keyword,
        "orderBy": order_by,
        "direction": direction,
    }


def _write_denied() -> Optional[Dict[str, Any]]:
    """只读模式（SZ_READ_ONLY=1）下拒绝写操作；否则返回 None 放行。"""
    if READ_ONLY:
        return {"ok": False, "error": "当前 MCP 已开启只读模式（SZ_READ_ONLY=1），禁止写操作"}
    return None


def _unique_ids(raw: Optional[List[Any]]) -> List[str]:
    """把入参清洗成去重后的非空字符串 ID 列表。"""
    out: List[str] = []
    for item in raw or []:
        val = str(item).strip()
        if val and val not in out:
            out.append(val)
    return out


# ====================================================================== 系统信息
@mcp.tool()
@_guard
def sz_system_info() -> Dict[str, Any]:
    """获取平台基本信息：版本号、构建号、平台名称、当前登录账号与角色。

    适合作为连通性/账号权限的自检入口。
    """
    version = client.version()
    user = client.current_user()
    try:
        platform = client.get_data("/api/v1/settings/platform-name")
    except ShenZhouError:
        platform = {}
    return _ok(
        {
            "version": version.get("version"),
            "build": version.get("build"),
            "platformName": (platform or {}).get("platformName"),
            "loginUser": user.get("username"),
            "role": user.get("role"),
            "userId": user.get("userId"),
            "source": user.get("source"),
        },
        baseUrl=client.base_url,
    )


@mcp.tool()
@_guard
def sz_whoami() -> Dict[str, Any]:
    """查看当前调用者在 MCP 侧的身份（鉴权模式、令牌载体、绑定标识）。

    联调与排障入口：用于确认本次请求是用静态令牌还是员工 access_token 进来的，
    以及解析出的 alias_id / username / email / sub。不查询深舟平台。
    """
    identity = current_identity()
    if identity is None:
        return {
            "ok": False,
            "authenticated": False,
            "error": "当前请求没有解析到身份（服务未开启鉴权，或 MCP 请求上下文不可用）",
        }
    binding = client.binding() if hasattr(client, "binding") else {"bound": False, "reason": "unsupported"}
    data = {**identity.to_public(), "authenticated": True, "binding": binding}
    return _ok(data)


@mcp.tool()
@_guard
def sz_dashboard() -> Dict[str, Any]:
    """获取总览看板数据：任务统计、存储概览、Agent 在线情况、告警汇总。

    等价于平台首页的 5 张统计卡片，一次请求全部返回。
    """
    return _ok(client.dashboard())


# ====================================================================== 任务
@mcp.tool()
@_guard
def sz_list_tasks(
    page_number: int = 1,
    page_size: int = 20,
    keyword: str = "",
    order_by: str = "",
    direction: str = "",
    task_schedule_status: str = "",
    task_schedule_result: str = "",
) -> Dict[str, Any]:
    """查询备份/采集任务列表（分页）。

    参数：
        page_number: 页码，从 1 开始
        page_size: 每页条数
        keyword: 按任务名/对象模糊搜索
        order_by / direction: 排序字段与方向，direction 取 ASC / DESC
        task_schedule_status: 任务调度状态过滤（可选）
        task_schedule_result: 任务调度结果过滤（可选）
    """
    params = _page_params(page_number, page_size, keyword, order_by, direction)
    if task_schedule_status:
        params["taskScheduleStatus"] = task_schedule_status
    if task_schedule_result:
        params["taskScheduleResult"] = task_schedule_result
    return _ok(client.get_data("/api/v1/task-manager/tasks", params))


@mcp.tool()
@_guard
def sz_task_count() -> Dict[str, Any]:
    """任务数量统计：总数、运行中、等待中、失败数，以及压缩前后的数据量。"""
    return _ok(client.get_data("/api/v1/task-manager/tasks/query-task-count"))


@mcp.tool()
@_guard
def sz_task_detail(task_id: str) -> Dict[str, Any]:
    """按任务 ID 查询单个任务的详细信息。"""
    return _ok(client.get_data(f"/api/v1/task-manager/tasks/{task_id}/query-task-info"))


@mcp.tool()
@_guard
def sz_task_history(
    task_id: str = "",
    result: str = "all",
    order_by: str = "startTime",
    direction: str = "DESC",
    page_number: int = 1,
    page_size: int = 20,
    query: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """查询指定任务的执行历史记录。

    实测（3.0.5.11）：该接口四个条件全部必填，缺任意一个都报 `10101 请求参数错误`；
    只给 taskScheduleId + taskScheduleResult 时后端会抛 `20306 数据库异常`。
    前端实际报文组合为：

        taskScheduleId=<任务ID>  taskScheduleResult=all|failed
        orderBy=startTime        direction=ASC|DESC

    参数：
        task_id: 任务（计划）ID，必填，可用 sz_list_tasks 获取
        result: all（全部执行记录）或 failed（只看失败记录）
        order_by: 排序字段，默认 startTime
        direction: 排序方向，ASC / DESC，默认 DESC
        page_number / page_size: 分页
        query: 额外原始参数，按需透传，会覆盖同名项
    """
    if not task_id:
        return {
            "ok": False,
            "error": "task_id 必填：平台要求 taskScheduleId，可先用 sz_list_tasks 取任务 ID",
        }
    params: Dict[str, Any] = {
        "pageNumber": page_number,
        "pageSize": page_size,
        "taskScheduleId": task_id,
        "taskScheduleResult": result or "all",
        "orderBy": order_by or "startTime",
        "direction": direction or "DESC",
    }
    params.update(query or {})
    resp = client.request(
        "GET", "/api/v1/task-manager/tasks/query-task-history", params=params, raise_on_error=False
    )
    if resp.get("code") == 0:
        return _ok(resp.get("data"))
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message"), "paramsSent": params}


@mcp.tool()
@_guard
def sz_list_strategies(page_number: int = 1, page_size: int = 20, keyword: str = "") -> Dict[str, Any]:
    """查询备份策略（保护策略）列表。"""
    return _ok(client.get_data("/api/v1/task-manager/strategy", _page_params(page_number, page_size, keyword)))


@mcp.tool()
@_guard
def sz_run_task(task_ids: List[str]) -> Dict[str, Any]:
    """立即运行（手动触发）指定的备份/采集任务。

    对应平台任务列表里的「立即运行」按钮（POST /api/v1/task-manager/tasks/action/run，
    body 为 {"taskIds":[...]}）。任务 ID 用 sz_list_tasks 获取。

    参数：
        task_ids: 任务 ID 列表，一次可触发多个
    """
    denied = _write_denied()
    if denied:
        return denied
    ids = _unique_ids(task_ids)
    if not ids:
        return {"ok": False, "error": "task_ids 不能为空，请先用 sz_list_tasks 取任务 ID"}
    resp = client.request(
        "POST", "/api/v1/task-manager/tasks/action/run", body={"taskIds": ids}, raise_on_error=False
    )
    if resp.get("code") in (0, None):
        return _ok(resp.get("data") if "data" in resp else None, message=resp.get("message"), taskIds=ids)
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message"), "taskIds": ids}


# ====================================================================== 存储
@mcp.tool()
@_guard
def sz_list_storages(
    storage_type: str = "source",
    subtype: str = "fileStore",
    page_number: int = 1,
    page_size: int = 20,
    keyword: str = "",
) -> Dict[str, Any]:
    """查询源端/目标端存储列表。

    平台按 storageType + subtype 严格过滤，默认值只是「源端文件存储」这一种组合：
    目标端、对象存储、本地目录必须显式传参，否则会查成空列表（不等于平台没有存储）。

    参数：
        storage_type: source（源端）或 destination（目标端）
        subtype: fileStore（文件存储）/ localDir（本地目录）/ objectStore（对象存储）
    """
    params = _page_params(page_number, page_size, keyword)
    params["storageType"] = storage_type
    params["subtype"] = subtype
    return _ok(client.get_data("/api/v1/storage-manage/storages", params))


@mcp.tool()
@_guard
def sz_storage_overview() -> Dict[str, Any]:
    """存储总览：源端/目标端存储数量、已绑定/未绑定、在线/离线数量。"""
    return _ok(client.get_data("/api/v1/storage-manage/storages/overview"))


@mcp.tool()
@_guard
def sz_storage_options(storage_type: str = "source") -> Dict[str, Any]:
    """获取已配置存储的简短清单与本地目录清单，便于构造任务参数时选取 ID。"""
    base = client.request(
        "GET",
        "/api/v1/storage-manage/storages/base-list",
        params={"storageType": storage_type},
        raise_on_error=False,
    )
    dirs = client.request(
        "GET",
        "/api/v1/storage-manage/storages/local-dir-list",
        params={"storageType": storage_type},
        raise_on_error=False,
    )
    return _ok(
        {
            "storages": (base.get("data") or {}).get("list") if base.get("code") == 0 else base,
            "localDirs": dirs.get("data") if dirs.get("code") == 0 else dirs,
        }
    )


STORAGE_TYPES = ("source", "destination")
STORAGE_SUBTYPES = ("fileStore", "localDir", "objectStore")


def _storage_brief(item: Dict[str, Any]) -> Dict[str, Any]:
    """存储条目摘要，用于删除前后的回显（不含密钥等敏感字段）。"""
    return {
        "storageId": item.get("storageId"),
        "name": item.get("name"),
        "storageType": item.get("storageType"),
        "subtype": item.get("subtype"),
        "address": item.get("address"),
        "status": item.get("status"),
        "taskBound": item.get("taskBound"),
    }


_STORAGE_LIST_PATH = "/api/v1/storage-manage/storages"
_MAX_STORAGE_PAGES = 50


def _fetch_storage_group(storage_type: str, subtype: str):
    """按 storageType/subtype 拉取该组合下的全量存储条目（自动翻页）。

    pageSize 先用 100，平台若因参数校验拒绝则退回 20。任一分页请求失败即返回
    (None, 异常)，由调用方记录并提示“匹配可能不完整”，绝不把查询失败当成“没有这条存储”。

    返回 (条目列表, None) 或 (None, ShenZhouError)。
    """
    last_exc: Optional[ShenZhouError] = None
    for size in (100, 20):
        items: List[Dict[str, Any]] = []
        total: Optional[int] = None
        page = 1
        failed = False
        while page <= _MAX_STORAGE_PAGES:
            params = _page_params(page, size)
            params["storageType"] = storage_type
            params["subtype"] = subtype
            try:
                data = client.get_data(_STORAGE_LIST_PATH, params) or {}
            except ShenZhouError as exc:
                last_exc = exc
                failed = True
                log.debug(
                    "遍历存储失败 %s/%s (page=%s, pageSize=%s): %s", storage_type, subtype, page, size, exc
                )
                break
            chunk = data.get("list") or []
            items.extend(chunk)
            total = data.get("total")
            if len(chunk) < size:
                break
            if isinstance(total, int) and len(items) >= total:
                break
            page += 1
        if failed:
            continue  # 该 pageSize 不可用（多为参数校验失败），换 20 再试
        if page > _MAX_STORAGE_PAGES and isinstance(total, int) and len(items) < total:
            log.warning(  # pragma: no cover - 极端分页
                "存储 %s/%s 超过 %s 页仍未取完（已取 %s/%s 条），结果可能不完整",
                storage_type,
                subtype,
                _MAX_STORAGE_PAGES,
                len(items),
                total,
            )
        return items, None
    return None, last_exc


def _iter_storages(storage_type: str = "", subtype: str = ""):
    """遍历指定（留空则全部）存储类型下的存储条目。

    平台列表接口必须同时给 storageType + subtype，所以这里按 2×3 组合逐个查。

    返回 (条目列表, 失败列表)：部分组合失败时调用方应提示“匹配可能不完整”，
    全部组合都失败时直接抛首个异常，避免把“查询失败”误报成“存储不存在”。
    """
    types = (storage_type,) if storage_type else STORAGE_TYPES
    subs = (subtype,) if subtype else STORAGE_SUBTYPES
    out: List[Dict[str, Any]] = []
    errors: List[ShenZhouError] = []
    ok_count = 0
    for t in types:
        for s in subs:
            items, exc = _fetch_storage_group(t, s)
            if items is None:
                if exc is not None:
                    errors.append(exc)
                continue
            ok_count += 1
            for item in items:
                item.setdefault("storageType", t)
                item.setdefault("subtype", s)
                out.append(item)
    if ok_count == 0 and errors:
        raise errors[0]
    return out, errors


_B64_RE = re.compile(r"^[A-Za-z0-9+/=]+$")


def _looks_encrypted(value: str) -> bool:
    """判断传入的是否已经是 RSA 密文（4096 位密钥的密文是 684 字符 base64）。"""
    return len(value) > 300 and bool(_B64_RE.match(value))


def _mask_content(content: Dict[str, Any]) -> Dict[str, Any]:
    """回显用的脱敏副本：password / secretKey 只报长度，不回显明文或密文。"""
    masked = dict(content or {})
    for key in ("password", "secretKey"):
        val = masked.get(key)
        if val:
            masked[key] = f"<已加密 {len(str(val))} 字符>"
    return masked


@mcp.tool()
@_guard
def sz_create_storage(
    name: str,
    storage_type: str,
    subtype: str,
    address: str = "",
    remarks: str = "",
    fs_type: str = "",
    protocol_version: str = "3.0",
    share_name: str = "",
    user_name: str = "",
    password: str = "",
    share_path: str = "",
    bucket_name: str = "",
    directory: str = "",
    access_key: str = "",
    secret_key: str = "",
    agreement: str = "https",
    user_scope: str = "all",
    user_ids: Optional[List[str]] = None,
    content: Optional[Dict[str, Any]] = None,
    test_connection: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """新增存储（源端/目标端 × 文件存储 CIFS/NFS / 对象存储 S3 / 本地目录）。

    字段对照抓包（POST /api/v1/storage-manage/storages，v3.0.5.11）：
        {storageId:"", name, remarks, storageType, subtype, userScope, userIds, content}
    其中 CIFS 的 password 与 S3 的 secretKey 由前端用平台 RSA 公钥加密后提交，
    这里会自动完成同样的加密（PKCS#1 v1.5），**传明文即可**。

    常用组合：
        # 目标端对象存储（对应抓包里的对象存储示例）
        storage_type="destination", subtype="objectStore", address="10.0.1.10:12001",
        bucket_name="shenzhou", access_key="...", secret_key="...", agreement="http"

        # 目标端 NFS 文件存储
        storage_type="destination", subtype="fileStore", fs_type="NFS", share_path="10.0.1.10:/data"

        # 目标端 CIFS 文件存储
        storage_type="destination", subtype="fileStore", fs_type="CIFS",
        address="10.0.1.10", share_name="backup", user_name="admin", password="***"

        # 源端 CIFS（源端只支持 CIFS，自动带 protocolVersion）
        storage_type="source", subtype="fileStore", address="...", share_name="...", user_name="...", password="***"

    参数：
        fs_type: CIFS / NFS；留空时按有无 share_path 推断（有 sharePath 无 address → NFS）
        protocol_version: 源端 CIFS 的 SMB 协议版本，默认 3.0
        directory: 对象存储内的子目录（可选，抓包里未设置）
        agreement: http / https，对象存储默认 https
        user_scope: all（所有用户）/ specified（指定用户，配合 user_ids）
        content: 高级用法，直接传平台 content 结构（localDir 必用），其中
                 password / secretKey 若为明文会自动加密；传了 content 就忽略其它可选字段
        test_connection: 是否先调 /storages/connection 试连。默认 False，因为该接口在
                 创建前只接受平台自己的报文形态，未必兼容本工具的 payload；开启后若平台
                 仅因参数校验拒绝（10101/10102），会跳过试连继续创建并在结果里给出
                 connectionWarning，而不是误判成“存储不可用”。
        dry_run: 只回显将要提交的内容（已脱敏），不落库
    """
    if READ_ONLY:
        return {"ok": False, "error": "当前 MCP 已开启只读模式（SZ_READ_ONLY=1），禁止创建操作"}

    name = (name or "").strip()
    storage_type = (storage_type or "").strip()
    subtype = (subtype or "").strip()
    if not name:
        return {"ok": False, "error": "name 不能为空"}
    if storage_type not in STORAGE_TYPES:
        return {"ok": False, "error": f"storage_type 只能是 {' / '.join(STORAGE_TYPES)}"}
    if subtype not in STORAGE_SUBTYPES:
        return {"ok": False, "error": f"subtype 只能是 {' / '.join(STORAGE_SUBTYPES)}"}

    # ---- 1. 拼 content
    if content:
        body_content = dict(content)
        for key in ("password", "secretKey"):
            val = body_content.get(key)
            if isinstance(val, str) and val and not _looks_encrypted(val):
                body_content[key] = client.encrypt_secret(val)
    elif subtype == "objectStore":
        missing = [
            k
            for k, v in (
                ("address", address),
                ("bucket_name", bucket_name),
                ("access_key", access_key),
                ("secret_key", secret_key),
            )
            if not (v or "").strip()
        ]
        if missing:
            return {"ok": False, "error": f"创建对象存储缺少必填参数: {', '.join(missing)}"}
        body_content = {
            "type": "S3",
            "address": address.strip(),
            "bucketName": bucket_name.strip(),
            "accessKey": access_key.strip(),
            "secretKey": client.encrypt_secret(secret_key),
            "agreement": (agreement or "https").strip().lower(),
        }
        if (directory or "").strip():
            body_content["directory"] = directory.strip()
    elif subtype == "fileStore":
        fs = (fs_type or "").strip().upper()
        if not fs:
            fs = "NFS" if (share_path.strip() and not address.strip()) else "CIFS"
        if fs == "NFS":
            if not (share_path or "").strip():
                return {"ok": False, "error": "NFS 文件存储需要 share_path，例如 10.0.1.10:/data"}
            if storage_type == "source":
                return {"ok": False, "error": "源端文件存储只支持 CIFS（NFS 请用于目标端）"}
            body_content = {"type": "NFS", "sharePath": share_path.strip()}
        elif fs == "CIFS":
            missing = [k for k, v in (("address", address), ("share_name", share_name)) if not (v or "").strip()]
            if missing:
                return {"ok": False, "error": f"CIFS 文件存储缺少必填参数: {', '.join(missing)}"}
            body_content = {
                "type": "CIFS",
                "address": address.strip(),
                "shareName": share_name.strip(),
                "userName": (user_name or "").strip(),
                "password": client.encrypt_secret(password),
            }
            if storage_type == "source":
                body_content["protocolVersion"] = (protocol_version or "3.0").strip()
        else:
            return {"ok": False, "error": f"fs_type 只能是 CIFS 或 NFS，收到: {fs}"}
    else:  # localDir
        return {
            "ok": False,
            "error": "本地目录存储依赖具体 Agent 与目录清单，请用 content 参数传平台结构",
            "contentExample": {
                "computerName": "<计算机名>",
                "agentName": "<Agent 名称>",
                "osType": "linux",
                "agentVersion": "<版本>",
                "address": "<Agent IP>",
                "port": 0,
                "uploadPaths": [{"<源路径>": "<存储路径>"}],
                "type": "AGENT",
                "deviceID": "<Agent deviceId>",
            },
        }

    effective_scope = (user_scope or "all").strip()
    effective_ids = [str(u) for u in (user_ids or [])]
    scope_note: Optional[str] = None
    owner = _platform_user()
    if owner is not None:
        problem = validate_create_scope(effective_scope, effective_ids, owner)
        if problem and problem.get("reason") == "scope-shared":
            narrowed = own_scope_payload(owner)
            effective_scope = narrowed["userScope"]
            effective_ids = narrowed["userIds"]
            scope_note = (
                "普通账号新建存储已自动限定为仅本人（userScope=specified）；如需共享请由管理员创建"
            )
        elif problem:
            return problem

    payload: Dict[str, Any] = {
        "storageId": "",
        "name": name,
        "remarks": (remarks or "").strip(),
        "storageType": storage_type,
        "subtype": subtype,
        "userScope": effective_scope,
        "userIds": effective_ids,
        "content": body_content,
    }
    echo = {k: v for k, v in payload.items() if k != "content"}
    echo["content"] = _mask_content(body_content)

    # ---- 2. 演练
    if dry_run:
        extras: Dict[str, Any] = {}
        if scope_note:
            extras["scopeNote"] = scope_note
        return _ok({"dryRun": True, "wouldCreate": echo, "testConnection": test_connection}, total=0, **extras)

    # ---- 3. 可选：先试连。该接口在“创建前”只接受平台自己的报文形态，
    #         参数校验类失败（10101/10102）不代表存储不可用，跳过试连继续创建。
    connection_warning: Optional[str] = None
    if test_connection:
        conn = client.request(
            "POST", "/api/v1/storage-manage/storages/connection", body=payload, raise_on_error=False
        )
        conn_code = conn.get("code")
        if conn_code not in (0, None):
            if conn_code in (10101, 10102):
                connection_warning = (
                    f"试连接口不接受本工具的报文（code={conn_code}: {conn.get('message')}），"
                    "已跳过试连直接创建；如需严格预检请改用平台页面试连"
                )
                log.warning("试连被参数校验拒绝，继续创建 %s: %s", name, connection_warning)
            else:
                return {
                    "ok": False,
                    "stage": "connection",
                    "code": conn_code,
                    "error": conn.get("message"),
                    "wouldCreate": echo,
                    "hint": "如确认存储本身可用，可传 test_connection=false 跳过试连直接创建",
                }

    # ---- 4. 创建
    resp = client.request("POST", "/api/v1/storage-manage/storages", body=payload, raise_on_error=False)
    if resp.get("code") not in (0, None):
        return {
            "ok": False,
            "stage": "create",
            "code": resp.get("code"),
            "error": resp.get("message"),
            "wouldCreate": echo,
        }

    # 平台创建成功只返回 data:null，这里按名字回查一次拿到 storageId，方便后续操作
    matched = None
    try:
        pool, _ = _iter_storages(storage_type, subtype)
        hits = [s for s in pool if str(s.get("name") or "").strip() == name]
        if hits:
            matched = _storage_brief(hits[0])
    except ShenZhouError as exc:
        log.debug("创建后回查存储失败: %s", exc)

    log.info("已创建存储 %s (%s/%s)", name, storage_type, subtype)
    result: Dict[str, Any] = {"created": echo, "matched": matched}
    # 试连被参数校验拒绝、或范围被自动收窄时在顶层给出提示，避免被忽略
    extras = {"connectionWarning": connection_warning} if connection_warning else {}
    if scope_note:
        extras["scopeNote"] = scope_note
    return _ok(result, total=1, **extras)


@mcp.tool()
@_guard
def sz_delete_storage(
    storage_ids: Optional[List[str]] = None,
    name: str = "",
    storage_type: str = "",
    subtype: str = "",
    dry_run: bool = False,
    force: bool = False,
) -> Dict[str, Any]:
    """删除存储配置（不可恢复，请先 dry_run=True 确认对象）。

    两种定位方式，二选一：
        storage_ids: 直接给存储 ID 列表（最稳，先用 sz_list_storages 取 ID）
        name: 按存储名匹配（精确匹配优先，找不到再退化为包含匹配）

    参数：
        storage_type: source / destination；留空表示两端都查
        subtype: fileStore / localDir / objectStore；留空表示三种都查
        dry_run: true 只回显将要删除的对象，不真正删除
        force: 目标存储已绑定任务（taskBound=1）时必须显式传 true

    安全策略：
        - 命中多个同名存储时直接返回候选清单，不会瞎删
        - ID 不存在时整体中止，删除 0 条
        - SZ_READ_ONLY=1 时禁止调用
    """
    if READ_ONLY:
        return {"ok": False, "error": "当前 MCP 已开启只读模式（SZ_READ_ONLY=1），禁止删除操作"}

    storage_type = (storage_type or "").strip()
    subtype = (subtype or "").strip()

    # ---- 1. 定位目标存储
    ids: List[str] = []
    for raw in storage_ids or []:
        val = str(raw).strip()
        if val and val not in ids:
            ids.append(val)

    candidates: List[Dict[str, Any]] = []
    if ids:
        pool, lookup_errors = _iter_storages(storage_type, subtype)
        by_id = {str(s.get("storageId")): s for s in pool}
        missing = [i for i in ids if i not in by_id]
        if missing:
            out: Dict[str, Any] = {
                "ok": False,
                "error": "以下存储 ID 不存在（或不在指定的 storage_type/subtype 范围内），已中止且未删除任何数据",
                "missingIds": missing,
                "requestedIds": ids,
            }
            if lookup_errors:
                out["warning"] = f"部分存储类型查询失败（{len(lookup_errors)} 次），匹配结果可能不完整"
            return out
        candidates = [by_id[i] for i in ids]
    elif (name or "").strip():
        target = name.strip()
        pool, lookup_errors = _iter_storages(storage_type, subtype)
        candidates = [s for s in pool if str(s.get("name") or "").strip() == target]
        if not candidates:  # 退化为包含匹配，方便“删掉名字里带 eds 的那个”
            low = target.lower()
            candidates = [s for s in pool if low in str(s.get("name") or "").lower()]
        if not candidates:
            out = {
                "ok": False,
                "error": f"未找到名为 {target} 的存储",
                "availableNames": [s.get("name") for s in pool],
            }
            if lookup_errors:
                out["warning"] = f"部分存储类型查询失败（{len(lookup_errors)} 次），匹配结果可能不完整"
            return out
        if len(candidates) > 1:
            return {
                "ok": False,
                "error": "命中多个存储，请用 storage_ids 或 storage_type/subtype 精确指定后重试",
                "candidates": [_storage_brief(s) for s in candidates],
            }
    else:
        return {"ok": False, "error": "必须提供 storage_ids 或 name 之一"}

    briefs = [_storage_brief(c) for c in candidates]

    # ---- 1.5 归属校验：下游不拦越权，必须在代理层拦
    owner = _platform_user()
    if owner is not None:
        try:
            require_visible(candidates, owner, action="删除")
        except OwnershipError as exc:
            return exc.to_dict()

    # ---- 2. 绑定任务保护
    bound = [b for b in briefs if b.get("taskBound") == 1]
    if bound and not force:
        return {
            "ok": False,
            "error": "目标存储已绑定备份任务，删除前请先解除任务关联，或显式传 force=true 强制删除",
            "boundStorages": bound,
        }

    # ---- 3. 演练模式
    if dry_run:
        return _ok({"dryRun": True, "wouldDelete": briefs}, total=len(briefs))

    # ---- 4. 真正删除（storageIds 必须走 body，放 query 会报 10102）
    target_ids = [str(c.get("storageId")) for c in candidates]
    resp = client.request(
        "DELETE", "/api/v1/storage-manage/storages", body={"storageIds": target_ids}, raise_on_error=False
    )
    if resp.get("code") not in (0, None):
        return {
            "ok": False,
            "code": resp.get("code"),
            "error": resp.get("message"),
            "storageIds": target_ids,
        }
    data = resp.get("data") or {}
    log.info("已删除存储 %s", target_ids)
    return _ok(
        {
            "requested": briefs,
            "deleted": data.get("successList") or [],
            "failed": data.get("failList") or [],
        },
        total=len(target_ids),
    )


@mcp.tool()
@_guard
def sz_storage_detail(storage_id: str) -> Dict[str, Any]:
    """按存储 ID 查询单个存储的完整配置详情。

    对应 GET /api/v1/storage-manage/storages/{storageId}（含 content 里未脱敏的连接配置，
    其中 CIFS 密码 / S3 secretKey 是 RSA 密文）。存储 ID 用 sz_list_storages 或
    sz_storage_options 获取。
    """
    storage_id = (storage_id or "").strip()
    if not storage_id:
        return {"ok": False, "error": "storage_id 必填，请先用 sz_list_storages 取存储 ID"}
    resp = client.request(
        "GET", f"/api/v1/storage-manage/storages/{storage_id}", raise_on_error=False
    )
    if resp.get("code") == 0:
        return _ok(resp.get("data"))
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message")}


@mcp.tool()
@_guard
def sz_list_directories(device_id: str, dir_name: str = "/") -> Dict[str, Any]:
    """列出指定 Agent（deviceID）上某个目录下的子目录，用于构造本地目录存储。

    对应 GET /api/v1/storage-manage/storages/{deviceId}/list-directories，
    参数 dirName 会 URL 编码后透传。deviceID 用 sz_list_agents 获取。
    """
    device_id = (device_id or "").strip()
    if not device_id:
        return {"ok": False, "error": "device_id 必填，请先用 sz_list_agents 取 Agent 的 deviceID"}
    resp = client.request(
        "GET",
        f"/api/v1/storage-manage/storages/{device_id}/list-directories",
        params={"dirName": (dir_name or "/")},
        raise_on_error=False,
    )
    if resp.get("code") == 0:
        return _ok(resp.get("data"))
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message")}


# ====================================================================== Agent
@mcp.tool()
@_guard
def sz_list_agents(page_number: int = 1, page_size: int = 20, keyword: str = "") -> Dict[str, Any]:
    """查询客户端 Agent 列表（分页）。"""
    return _ok(client.get_data("/api/v1/agent/agent-manager", _page_params(page_number, page_size, keyword)))


@mcp.tool()
@_guard
def sz_agent_overview() -> Dict[str, Any]:
    """Agent 在线/离线数量概览。"""
    return _ok(client.get_data("/api/v1/agent/agent-manager/overview"))


@mcp.tool()
@_guard
def sz_agent_config() -> Dict[str, Any]:
    """Agent 全局配置：日志自动上传、日志保留天数、日志配额、自动升级开关。"""
    return _ok(client.get_data("/api/v1/agent/config-manager"))


@mcp.tool()
@_guard
def sz_agent_installer() -> Dict[str, Any]:
    """Agent 安装包信息（版本、安装包名称、说明）。"""
    return _ok(client.get_data("/api/v1/agent/installer-manager"))


@mcp.tool()
@_guard
def sz_agent_assign(device_ids: List[str]) -> Dict[str, Any]:
    """把选中的 Agent 分配给备份/采集任务。

    对应 PUT /api/v1/agent/agent-manager/assign，body 为 {"agentIds":[...]}（deviceID 列表）。
    deviceID 用 sz_list_agents 获取。

    参数：
        device_ids: 要分配的 Agent 的 deviceID 列表
    """
    denied = _write_denied()
    if denied:
        return denied
    ids = _unique_ids(device_ids)
    if not ids:
        return {"ok": False, "error": "device_ids 不能为空，请先用 sz_list_agents 取 Agent 的 deviceID"}
    resp = client.request(
        "PUT", "/api/v1/agent/agent-manager/assign", body={"agentIds": ids}, raise_on_error=False
    )
    if resp.get("code") in (0, None):
        return _ok(resp.get("data") if "data" in resp else None, message=resp.get("message"), agentIds=ids)
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message"), "agentIds": ids}


@mcp.tool()
@_guard
def sz_agent_upgrade(device_ids: List[str]) -> Dict[str, Any]:
    """触发选中 Agent 的在线升级。

    对应 POST /api/v1/agent/agent-manager/upgrade，body 为 {"agentIds":[...]}（deviceID 列表）。
    升级目标版本由平台当前安装包决定（见 sz_agent_installer）。

    参数：
        device_ids: 要升级的 Agent 的 deviceID 列表
    """
    denied = _write_denied()
    if denied:
        return denied
    ids = _unique_ids(device_ids)
    if not ids:
        return {"ok": False, "error": "device_ids 不能为空，请先用 sz_list_agents 取 Agent 的 deviceID"}
    resp = client.request(
        "POST", "/api/v1/agent/agent-manager/upgrade", body={"agentIds": ids}, raise_on_error=False
    )
    if resp.get("code") in (0, None):
        return _ok(resp.get("data") if "data" in resp else None, message=resp.get("message"), agentIds=ids)
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message"), "agentIds": ids}


@mcp.tool()
@_guard
def sz_agent_delete(device_ids: List[str]) -> Dict[str, Any]:
    """删除选中的 Agent 记录（不可恢复）。

    对应 DELETE /api/v1/agent/agent-manager，body 为 {"agentIds":[...]}（deviceID 列表）。
    删除前建议先用 sz_list_agents 确认目标。

    参数：
        device_ids: 要删除的 Agent 的 deviceID 列表
    """
    denied = _write_denied()
    if denied:
        return denied
    ids = _unique_ids(device_ids)
    if not ids:
        return {"ok": False, "error": "device_ids 不能为空，请先用 sz_list_agents 取 Agent 的 deviceID"}
    resp = client.request(
        "DELETE", "/api/v1/agent/agent-manager", body={"agentIds": ids}, raise_on_error=False
    )
    if resp.get("code") in (0, None):
        return _ok(resp.get("data") if "data" in resp else None, message=resp.get("message"), agentIds=ids)
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message"), "agentIds": ids}


@mcp.tool()
@_guard
def sz_agent_rename(device_id: str, new_name: str) -> Dict[str, Any]:
    """重命名指定 Agent。

    对应 PUT /api/v1/agent/agent-manager，body 为 {"agentId": <deviceID>, "newAgentName": <新名>}。

    参数：
        device_id: 目标 Agent 的 deviceID
        new_name: 新的 Agent 名称
    """
    denied = _write_denied()
    if denied:
        return denied
    device_id = (device_id or "").strip()
    new_name = (new_name or "").strip()
    if not device_id or not new_name:
        return {"ok": False, "error": "device_id 与 new_name 都必填"}
    resp = client.request(
        "PUT",
        "/api/v1/agent/agent-manager",
        body={"agentId": device_id, "newAgentName": new_name},
        raise_on_error=False,
    )
    if resp.get("code") in (0, None):
        return _ok(resp.get("data") if "data" in resp else None, message=resp.get("message"))
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message")}


# ====================================================================== 告警
@mcp.tool()
@_guard
def sz_alarm_summary() -> Dict[str, Any]:
    """告警汇总：未处理告警总数、紧急/重要/警告分级数量与明细。"""
    overview = client.get_data("/api/v1/alarm-manager/alarm/overview")
    count = client.get_data("/api/v1/alarm-manager/alarm/count")
    return _ok({"overview": overview, "unreadCount": (count or {}).get("count")})


@mcp.tool()
@_guard
def sz_list_alarms(
    status: str = "unprocessed",
    level: str = "emergency,important,warning",
    view: str = "fold",
    keyword: str = "",
    page_number: int = 1,
    page_size: int = 20,
    order_by: str = "createTime",
    direction: str = "DESC",
    user_id: str = "",
) -> Dict[str, Any]:
    """查询告警明细列表（分页）。

    参数：
        status: unprocessed（未处理）/ processed（已处理）
        level: 告警等级，逗号分隔，可选 emergency/important/warning
        view: fold（聚合视图）/ unfold（展开视图）
        user_id: 按账号筛选（可选）

    说明：本版本（3.0.5.11）后端对该接口的参数校验很严格，多传一个未支持的字段
    就会返回“请求参数错误”，因此这里只发送实测可用的参数（不含告警类型 type）。
    """
    params = {
        "pageNumber": page_number,
        "pageSize": page_size,
        "keyword": keyword,
        "orderBy": order_by,
        "direction": direction,
        "level": level,
        "status": status,
        "view": view,
        "userId": user_id,
    }
    resp = client.request("GET", "/api/v1/alarm-manager/alarms", params=params, raise_on_error=False)
    if resp.get("code") == 0:
        return _ok(resp.get("data"))
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message"), "paramsSent": params}


@mcp.tool()
@_guard
def sz_alarm_ignore_config() -> Dict[str, Any]:
    """告警忽略配置：可忽略的告警对象清单、已配置的忽略规则、同源告警聚合。"""
    ignored = client.get_data("/api/v1/alarm-manager/ignore")
    objects = client.get_data("/api/v1/alarm-manager/ignore-object")
    same = client.get_data("/api/v1/alarm-manager/same-alarms", {"pageNumber": 1, "pageSize": 20})
    return _ok({"ignoreRules": ignored, "ignoreObjects": objects, "sameAlarms": same})


@mcp.tool()
@_guard
def sz_alarm_notify_config() -> Dict[str, Any]:
    """告警通知配置：邮件通知开关/收件人/间隔，以及 SMTP 服务器配置（密码已脱敏）。"""
    notice = client.get_data("/api/v1/alarm-manager/notice")
    server = client.get_data("/api/v1/alarm-manager/email-server") or {}
    if isinstance(server, dict) and server.get("smtpSendPwd"):
        server["smtpSendPwd"] = "********"
    return _ok({"notice": notice, "emailServer": server})


@mcp.tool()
@_guard
def sz_mark_alarms(alarm_ids: List[str], view: str = "fold") -> Dict[str, Any]:
    """标记告警为已处理（或从已处理恢复为未处理）。

    对应 PUT /api/v1/alarm-manager/alarms，body 为 {"alarmIds":[...], "view":"fold"}。
    view 取值与 sz_list_alarms 一致：fold（聚合视图）/ unfold（展开视图）。
    告警 ID 用 sz_list_alarms 获取。

    参数：
        alarm_ids: 告警 ID 列表
        view: fold / unfold，默认 fold
    """
    denied = _write_denied()
    if denied:
        return denied
    ids = _unique_ids(alarm_ids)
    if not ids:
        return {"ok": False, "error": "alarm_ids 不能为空，请先用 sz_list_alarms 取告警 ID"}
    view = (view or "fold").strip() or "fold"
    resp = client.request(
        "PUT",
        "/api/v1/alarm-manager/alarms",
        body={"alarmIds": ids, "view": view},
        raise_on_error=False,
    )
    if resp.get("code") in (0, None):
        return _ok(resp.get("data") if "data" in resp else None, message=resp.get("message"), alarmIds=ids)
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message"), "alarmIds": ids}


@mcp.tool()
@_guard
def sz_test_email(content: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """发送一封测试告警邮件，验证 SMTP 配置是否生效。

    对应 POST /api/v1/alarm-manager/email-sample。收件人取自已配置的告警邮件通知，
    一般无需传参；如需覆盖收件人等字段，用 content 透传平台结构。
    """
    denied = _write_denied()
    if denied:
        return denied
    resp = client.request(
        "POST", "/api/v1/alarm-manager/email-sample", body=content or {}, raise_on_error=False
    )
    if resp.get("code") in (0, None):
        return _ok(resp.get("data") if "data" in resp else None, message=resp.get("message"))
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message")}


# ====================================================================== 策略/日志/账号
@mcp.tool()
@_guard
def sz_policies(page_number: int = 1, page_size: int = 20, keyword: str = "") -> Dict[str, Any]:
    """查询压缩策略与标签策略列表。"""
    params = _page_params(page_number, page_size, keyword)
    out = {}
    for key, path in (
        ("compressStrategy", "/api/v1/compress-manager/strategy"),
        ("tagStrategy", "/api/v1/tag-manager/strategy"),
    ):
        try:
            out[key] = client.get_data(path, params)
        except ShenZhouError as exc:
            out[key] = {"error": str(exc)}
    return _ok(out)


@mcp.tool()
@_guard
def sz_operation_logs(
    page_number: int = 1,
    page_size: int = 20,
    keyword: str = "",
    order_by: str = "operationTime",
    direction: str = "DESC",
) -> Dict[str, Any]:
    """查询平台操作审计日志（登录、配置变更、任务操作等）。

    注意：该接口要求 pageSize 为 10 的整数倍，否则平台返回“请求参数错误”，
    这里会自动向上取整到 10 的倍数。
    """
    page_size = max(10, ((int(page_size) + 9) // 10) * 10)
    params = {"pageNumber": page_number, "pageSize": page_size}
    if keyword:
        params["keyword"] = keyword
    if order_by:
        params["orderBy"] = order_by
    if direction:
        params["direction"] = direction
    resp = client.request("GET", "/api/v1/operation-logs", params=params, raise_on_error=False)
    if resp.get("code") == 0:
        return _ok(resp.get("data"), pageSize=page_size)
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message"), "paramsSent": params}


@mcp.tool()
@_guard
def sz_operation_log_detail(log_id: str) -> Dict[str, Any]:
    """按 ID 查询单条操作审计日志的详情。

    对应 GET /api/v1/operation-logs/{id}。日志 ID 用 sz_operation_logs 获取。
    """
    log_id = (log_id or "").strip()
    if not log_id:
        return {"ok": False, "error": "log_id 必填，请先用 sz_operation_logs 取日志 ID"}
    resp = client.request("GET", f"/api/v1/operation-logs/{log_id}", raise_on_error=False)
    if resp.get("code") == 0:
        return _ok(resp.get("data"))
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message")}


@mcp.tool()
@_guard
def sz_delete_operation_logs(log_ids: List[str]) -> Dict[str, Any]:
    """删除指定的操作审计日志（不可恢复）。

    对应 DELETE /api/v1/operation-logs，body 为 {"ids":[...]}（日志 ID 列表）。
    删除前建议先用 sz_operation_logs 确认目标。

    参数：
        log_ids: 要删除的日志 ID 列表
    """
    denied = _write_denied()
    if denied:
        return denied
    ids = _unique_ids(log_ids)
    if not ids:
        return {"ok": False, "error": "log_ids 不能为空，请先用 sz_operation_logs 取日志 ID"}
    resp = client.request(
        "DELETE", "/api/v1/operation-logs", body={"ids": ids}, raise_on_error=False
    )
    if resp.get("code") in (0, None):
        return _ok(resp.get("data") if "data" in resp else None, message=resp.get("message"), ids=ids)
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message"), "ids": ids}


@mcp.tool()
@_guard
def sz_list_users(page_number: int = 1, page_size: int = 20, keyword: str = "") -> Dict[str, Any]:
    """查询平台账号列表（本地账号 + AD 导入账号）。"""
    base = client.request("GET", "/api/v1/users/base-list", raise_on_error=False)
    page = client.request(
        "GET", "/api/v1/users/list", params=_page_params(page_number, page_size, keyword), raise_on_error=False
    )
    return _ok(
        {
            "allUsers": (base.get("data") or {}).get("userBaseInfos") if base.get("code") == 0 else base,
            "page": page.get("data") if page.get("code") == 0 else page,
        }
    )


@mcp.tool()
@_guard
def sz_global_settings() -> Dict[str, Any]:
    """全局设置：CIFS v1 开关、单 Agent 最大源端数、单源端最大目录数、平台名称与平台地址。"""
    settings = client.get_data("/api/v1/settings/global-setting")
    name = client.get_data("/api/v1/settings/platform-name")
    adders = client.request("GET", "/api/v1/settings/platform-adders", raise_on_error=False)
    return _ok(
        {
            "globalSetting": settings,
            "platformName": name,
            "platformAdders": adders.get("data") if adders.get("code") == 0 else adders,
        }
    )


@mcp.tool()
@_guard
def sz_set_platform_name(name: str) -> Dict[str, Any]:
    """修改平台显示名称。

    对应 POST /api/v1/settings/platform-name，body 为 {"platformName": <名称>}。
    修改后登录页与页面标题会随之变化。
    """
    denied = _write_denied()
    if denied:
        return denied
    name = (name or "").strip()
    if not name:
        return {"ok": False, "error": "name 不能为空"}
    resp = client.request(
        "POST", "/api/v1/settings/platform-name", body={"platformName": name}, raise_on_error=False
    )
    if resp.get("code") in (0, None):
        return _ok(resp.get("data") if "data" in resp else None, message=resp.get("message"))
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message")}


@mcp.tool()
@_guard
def sz_ad_auth() -> Dict[str, Any]:
    """查询 AD/LDAP 域认证配置：是否已加域、域信息、DNS 等。

    对应 GET /api/v1/settings/ad-auth 与 /api/v1/settings/ad-auth/dns。
    未加域时返回当前状态，不会报错。
    """
    auth = client.request("GET", "/api/v1/settings/ad-auth", raise_on_error=False)
    dns = client.request("GET", "/api/v1/settings/ad-auth/dns", raise_on_error=False)
    return _ok(
        {
            "adAuth": auth.get("data") if auth.get("code") == 0 else auth,
            "dns": dns.get("data") if dns.get("code") == 0 else dns,
        }
    )


@mcp.tool()
@_guard
def sz_ad_groups(domain: str = "", keyword: str = "") -> Dict[str, Any]:
    """查询 AD 域里的组清单（用于导入 AD 用户时选取）。

    对应 GET /api/v1/users/ad-import/groups。未加域或域不可达时返回 code=10147（域连接异常）。
    """
    params: Dict[str, Any] = {}
    if domain:
        params["domain"] = domain
    if keyword:
        params["keyword"] = keyword
    resp = client.request("GET", "/api/v1/users/ad-import/groups", params=params or None, raise_on_error=False)
    if resp.get("code") == 0:
        return _ok(resp.get("data"))
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message")}


@mcp.tool()
@_guard
def sz_ad_users(domain: str = "", keyword: str = "") -> Dict[str, Any]:
    """查询 AD 域里的用户清单（用于导入 AD 用户时选取）。

    对应 GET /api/v1/users/ad-import/users。未加域或域不可达时返回 code=10147（域连接异常）。
    """
    params: Dict[str, Any] = {}
    if domain:
        params["domain"] = domain
    if keyword:
        params["keyword"] = keyword
    resp = client.request("GET", "/api/v1/users/ad-import/users", params=params or None, raise_on_error=False)
    if resp.get("code") == 0:
        return _ok(resp.get("data"))
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message")}


# ====================================================================== 通用透传
@mcp.tool()
@_guard
def sz_api_call(
    method: str,
    path: str,
    params: Optional[Dict[str, Any]] = None,
    body: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """直接调用深舟平台 REST 接口（读写均可），用于覆盖上面未封装的接口。

    参数：
        method: GET / POST / PUT / DELETE
        path: 以 /api/v1 或 /version 开头，例如 /api/v1/task-manager/tasks
        params: query 参数（GET 拼查询串；其它方法平台按 JSON body 收发时也可一并传）
        body: JSON 请求体（POST/PUT/DELETE 用）

    注意：这是真实写操作入口，调用前请确认目标对象；DELETE 会真实删除数据。
    """
    method = method.upper()
    if method not in {"GET", "POST", "PUT", "DELETE", "PATCH"}:
        return {"ok": False, "error": f"不支持的 HTTP 方法: {method}"}
    if not path.startswith("/"):
        path = "/" + path
    if not (path.startswith("/api/v1") or path.startswith("/version")):
        return {"ok": False, "error": "path 必须以 /api/v1 或 /version 开头"}
    if READ_ONLY and method != "GET":
        return {"ok": False, "error": "当前 MCP 已开启只读模式（SZ_READ_ONLY=1），禁止非 GET 请求"}

    # 存储删除是这个透传口里唯一能确认归属的写操作，先校验再放行
    if method == "DELETE" and path.rstrip("/") == _STORAGE_LIST_PATH:
        ids = [str(item) for item in ((body or {}).get("storageIds") or [])]
        owner = _platform_user()
        if owner is not None and ids:
            pool, _errors = _iter_storages()
            by_id = {str(item.get("storageId")): item for item in pool}
            targets = [by_id[i] for i in ids if i in by_id]
            try:
                require_visible(targets, owner, action="删除")
            except OwnershipError as exc:
                return exc.to_dict()

    resp = client.request(method, path, params=params, body=body, raise_on_error=False)
    if resp.get("code") in (0, None):
        return _ok(resp.get("data") if "data" in resp else resp, message=resp.get("message"))
    return {"ok": False, "code": resp.get("code"), "error": resp.get("message")}


# ====================================================================== HTTP 服务
def build_http_app():
    """按 MCP_TRANSPORT 选择传输方式，默认 streamable-http（推荐）。"""
    transport = os.getenv("MCP_TRANSPORT", "streamable-http").strip().lower()
    if transport in ("sse", "sse-only"):
        log.info("使用 SSE 传输，端点: /sse")
        app = mcp.sse_app()
    else:
        app = mcp.streamable_http_app()

    install_access_log_redaction()
    log.info(
        "凭据库: %s（%s），客户端池上限=%s，归属校验=%s",
        credential_store.path,
        "已存在" if os.path.exists(credential_store.path) else "尚未创建",
        client.pool.max_size if hasattr(client, "pool") else "-",
        os.getenv("SZ_OWNERSHIP_MODE", "scope"),
    )
    config = AuthConfig.from_env()
    if config.enabled:
        app = AuthMiddleware(app, config)
        log.info(
            "MCP 鉴权已开启（模式=%s，静态令牌=%s，员工令牌=%s）",
            config.mode,
            "开" if (config.static_token and config.allow_static) else "关",
            "开" if config.employee_enabled else "关",
        )
        if config.static_token and not config.allow_static:
            log.warning(
                "ALLOW_STATIC_TOKEN=0：静态令牌已停用，只能用员工 access_token 访问；"
                "旧连接器会立即 401，请确认新连接器已验证通过"
            )
    else:
        log.warning("未配置任何鉴权（MCP_AUTH_TOKEN / WB_* 均为空）—— MCP 端点无鉴权，请仅在可信内网暴露")
    return app


def main() -> None:
    import uvicorn

    log.info("深舟 MCP Server 启动: 平台=%s 用户=%s 监听=%s:%s%s", client.base_url, client.username, HOST, PORT, MCP_PATH)
    app = build_http_app()
    uvicorn.run(app, host=HOST, port=PORT, log_level=os.getenv("UVICORN_LOG_LEVEL", "info"))


if __name__ == "__main__":
    main()
