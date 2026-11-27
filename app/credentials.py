"""加密凭据库：平台用户 → 深舟下游账号。

设计要点：
- 密码不落明文：HMAC-SHA256 派生密钥流 XOR + encrypt-then-MAC（16 字节截断 tag），
  每条记录独立 16 字节随机 nonce，AAD 绑定「平台用户 + 下游用户名」，防止抄错行；
- 主密钥来自环境变量 ``SZ_CRED_KEY``（hex/base64）或自动生成的 ``.key`` 文件（0600）；
- 文件写入先写临时文件再 ``os.replace``，避免并发写坏；
- 每次解析都重新读文件，改映射不需要重启服务；
- 查找键顺序固定：alias_id → username → email → sub，命中即用。
"""

from __future__ import annotations

import base64
import binascii
import csv
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from .client import ShenZhouError
except ImportError:  # pragma: no cover - 直接运行 server.py 的模式
    from client import ShenZhouError

log = logging.getLogger("shenzhou.credentials")

STORE_VERSION = 1
_KEY_TAG = b"shenzhou-credential-store-v1"


class CredentialError(ShenZhouError):
    """凭据缺失/损坏/未绑定。带上可直接执行的绑定命令。"""

    def __init__(self, message: str, reason: str = "", hint: str = "", detail: Any = None):
        super().__init__(message)
        self.reason = reason
        self.hint = hint
        self.detail = detail

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"ok": False, "error": str(self)}
        if self.reason:
            out["reason"] = self.reason
        if self.hint:
            out["hint"] = self.hint
        if self.detail is not None:
            out["detail"] = self.detail
        return out


@dataclass
class Credential:
    platform_user: str
    sz_username: str
    secret: str
    base_url: str = ""
    note: str = ""
    updated: str = ""
    enabled: bool = True
    aliases: Tuple[str, ...] = ()

    def to_public(self) -> Dict[str, Any]:
        return {
            "platform_user": self.platform_user,
            "sz_username": self.sz_username,
            "base_url": self.base_url,
            "note": self.note,
            "updated": self.updated,
            "enabled": self.enabled,
            "aliases": list(self.aliases),
        }


# ------------------------------------------------------------------ 加解密
def load_key(key_path: Optional[str] = None, create: bool = True) -> bytes:
    """取主密钥：优先 SZ_CRED_KEY（hex 或 base64），其次 .key 文件。"""
    raw = (os.getenv("SZ_CRED_KEY") or "").strip()
    if raw:
        return _decode_key(raw, "SZ_CRED_KEY")

    path = key_path or default_key_path()
    if os.path.exists(path):
        with open(path, "rb") as fp:
            text = fp.read().decode("ascii", "ignore").strip()
        return _decode_key(text, path)

    if not create:
        raise CredentialError(
            f"凭据库主密钥不存在: {path}",
            reason="key-missing",
            hint="执行 python -m app.credctl keygen 生成，或设置环境变量 SZ_CRED_KEY",
        )
    key = secrets.token_bytes(32)
    _atomic_write(path, base64.b64encode(key).decode().encode() + b"\n", mode=0o600)
    log.info("已生成凭据库主密钥: %s（权限 600，请随备份一起妥善保存）", path)
    return key


def _decode_key(raw: str, source: str) -> bytes:
    raw = raw.strip()
    for decoder, name in ((bytes.fromhex, "hex"), (base64.b64decode, "base64")):
        try:
            key = decoder(raw)
        except (ValueError, binascii.Error):
            continue
        if len(key) >= 16:
            return key
    raise CredentialError(
        f"{source} 不是合法的 hex/base64 密钥（至少 16 字节）",
        reason="key-invalid",
        hint="重新生成：python -m app.credctl keygen",
    )


def _derive(key: bytes) -> Tuple[bytes, bytes]:
    enc = hmac.new(key, b"shenzhou-cred-enc", hashlib.sha256).digest()
    mac = hmac.new(key, b"shenzhou-cred-mac", hashlib.sha256).digest()
    return enc, mac


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hmac.new(enc_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return bytes(out[:length])


def encrypt_secret(plain: str, key: bytes, aad: bytes, nonce: Optional[bytes] = None) -> Dict[str, str]:
    """XOR 加密 + encrypt-then-MAC，返回可直接落 JSON 的字段。"""
    enc_key, mac_key = _derive(key)
    nonce = nonce or secrets.token_bytes(16)
    data = plain.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(data))
    cipher = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(mac_key, nonce + aad + cipher, hashlib.sha256).digest()[:16]
    return {
        "nonce": base64.b64encode(nonce).decode(),
        "secret": base64.b64encode(cipher).decode(),
        "tag": base64.b64encode(tag).decode(),
    }


def decrypt_secret(record: Dict[str, str], key: bytes, aad: bytes) -> str:
    enc_key, mac_key = _derive(key)
    try:
        nonce = base64.b64decode(record["nonce"])
        cipher = base64.b64decode(record["secret"])
        tag = base64.b64decode(record["tag"])
    except (KeyError, TypeError, binascii.Error) as exc:
        raise CredentialError(f"凭据记录格式损坏: {exc}", reason="store-corrupt") from exc
    expect = hmac.new(mac_key, nonce + aad + cipher, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(expect, tag):
        raise CredentialError(
            "凭据校验失败（tag 不匹配）：文件被改坏或主密钥不匹配",
            reason="store-tampered",
            hint="确认 SZ_CRED_KEY / credentials.key 与写入时一致；必要时重新 add 该账号",
        )
    stream = _keystream(enc_key, nonce, len(cipher))
    return bytes(a ^ b for a, b in zip(cipher, stream)).decode("utf-8")


def _atomic_write(path: str, data: bytes, mode: int = 0o600) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


# ------------------------------------------------------------------ 路径
def default_data_dir() -> str:
    return os.getenv("SZ_DATA_DIR", "").strip() or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data"
    )


def default_store_path() -> str:
    return os.getenv("SZ_CRED_STORE", "").strip() or os.path.join(default_data_dir(), "credentials.json")


def default_key_path() -> str:
    return os.getenv("SZ_CRED_KEY_FILE", "").strip() or os.path.join(default_data_dir(), "credentials.key")


def credctl_hint(subject: str) -> str:
    """未绑定用户时给出的可执行命令（路径按默认安装位置）。"""
    app_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return (
        f"cd {app_dir} && sudo -u shenzhou .venv/bin/python -m app.credctl add "
        f"--user '{subject}' --sz-user '<深舟账号>'"
    )


def _normalize(value: str) -> str:
    return (value or "").strip().lower()


# ------------------------------------------------------------------ 凭据库
class CredentialStore:
    """凭据库读写。每次 resolve 都重新读文件，保证改映射不重启。"""

    def __init__(self, path: Optional[str] = None, key_path: Optional[str] = None) -> None:
        self.path = path or default_store_path()
        self.key_path = key_path or default_key_path()
        self._lock = threading.Lock()

    # -- 读
    def _read(self) -> Dict[str, Any]:
        if not os.path.exists(self.path):
            return {"version": STORE_VERSION, "records": {}}
        try:
            with open(self.path, "r", encoding="utf-8") as fp:
                data = json.load(fp)
        except (OSError, ValueError) as exc:
            raise CredentialError(f"凭据库读取失败: {self.path}: {exc}", reason="store-unreadable") from exc
        if not isinstance(data, dict):
            raise CredentialError("凭据库格式非法（顶层不是对象）", reason="store-corrupt")
        data.setdefault("records", {})
        return data

    def list(self) -> List[Dict[str, Any]]:
        data = self._read()
        out = []
        for record in (data.get("records") or {}).values():
            out.append(
                {
                    "platform_user": record.get("platform_user", ""),
                    "sz_username": record.get("sz_username", ""),
                    "base_url": record.get("base_url", ""),
                    "note": record.get("note", ""),
                    "updated": record.get("updated", ""),
                    "enabled": bool(record.get("enabled", True)),
                    "aliases": list(record.get("keys") or []),
                }
            )
        return sorted(out, key=lambda item: item["platform_user"])

    def resolve(self, identity: Any) -> Credential:
        """按 alias_id → username → email → sub 顺序匹配，命中即用。"""
        candidates = [
            ("alias_id", getattr(identity, "alias_id", "")),
            ("username", getattr(identity, "username", "")),
            ("email", getattr(identity, "email", "")),
            ("sub", getattr(identity, "sub", "")),
        ]
        data = self._read()
        records = data.get("records") or {}
        subject = getattr(identity, "subject", "") or "unknown"
        for label, value in candidates:
            needle = _normalize(value)
            if not needle:
                continue
            for record in records.values():
                keys = [_normalize(k) for k in (record.get("keys") or [])]
                if needle in keys or needle == _normalize(record.get("platform_user", "")):
                    if not record.get("enabled", True):
                        raise CredentialError(
                            f"平台用户 {subject} 的下游凭据已停用（匹配键 {label}={value}）",
                            reason="credential-disabled",
                            hint=f"启用：cd {os.path.dirname(os.path.dirname(os.path.abspath(__file__)))} && "
                            f"sudo -u shenzhou .venv/bin/python -m app.credctl enable --user '{record.get('platform_user')}'",
                        )
                    return self._to_credential(record)
        raise CredentialError(
            f"平台用户 {subject} 未绑定深舟下游账号（已尝试 alias_id/username/email/sub）",
            reason="credential-not-bound",
            hint=credctl_hint(subject),
            detail={"candidates": {label: value for label, value in candidates if value}},
        )

    def _to_credential(self, record: Dict[str, Any]) -> Credential:
        aad = f"{_normalize(record.get('platform_user', ''))}|{_normalize(record.get('sz_username', ''))}".encode()
        secret = decrypt_secret(record, load_key(self.key_path), aad)
        return Credential(
            platform_user=record.get("platform_user", ""),
            sz_username=record.get("sz_username", ""),
            secret=secret,
            base_url=record.get("base_url", "") or "",
            note=record.get("note", ""),
            updated=record.get("updated", ""),
            enabled=bool(record.get("enabled", True)),
            aliases=tuple(record.get("keys") or []),
        )

    def get(self, platform_user: str) -> Optional[Dict[str, Any]]:
        record = (self._read().get("records") or {}).get(_normalize(platform_user))
        return dict(record) if record else None

    # -- 写
    def add(
        self,
        platform_user: str,
        sz_username: str,
        secret: str,
        base_url: str = "",
        note: str = "",
        aliases: Sequence[str] = (),
        enabled: bool = True,
    ) -> Credential:
        platform_user = (platform_user or "").strip()
        sz_username = (sz_username or "").strip()
        if not platform_user or not sz_username:
            raise CredentialError("platform_user 与 sz_username 都不能为空", reason="bad-input")
        if not secret:
            raise CredentialError("下游密码不能为空", reason="bad-input")

        # 只索引平台侧标识（用户填写的主键 + 别名）；下游账号名不能当匹配键，
        # 否则平台里同名的员工会串到别人的下游账号
        keys = {_normalize(platform_user)}
        keys.update(_normalize(item) for item in aliases if item)
        keys.discard("")

        key = load_key(self.key_path)
        aad = f"{_normalize(platform_user)}|{_normalize(sz_username)}".encode()
        sealed = encrypt_secret(secret, key, aad)
        record = {
            "platform_user": platform_user,
            "sz_username": sz_username,
            "base_url": (base_url or "").strip(),
            "note": (note or "").strip(),
            "enabled": bool(enabled),
            "updated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "keys": sorted(keys),
            **sealed,
        }

        with self._lock:
            data = self._read()
            records = data.setdefault("records", {})
            records[_normalize(platform_user)] = record
            data["version"] = STORE_VERSION
            payload = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
            _atomic_write(self.path, payload, mode=0o600)
            _fix_owner(self.path)
            _fix_owner(os.path.dirname(os.path.abspath(self.path)))
        return self._to_credential(record)

    def set_enabled(self, platform_user: str, enabled: bool) -> bool:
        with self._lock:
            data = self._read()
            key = _normalize(platform_user)
            record = (data.get("records") or {}).get(key)
            if not record:
                return False
            record["enabled"] = bool(enabled)
            record["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            _atomic_write(self.path, json.dumps(data, ensure_ascii=False, indent=2).encode(), mode=0o600)
            _fix_owner(self.path)
        return True

    def remove(self, platform_user: str) -> bool:
        with self._lock:
            data = self._read()
            key = _normalize(platform_user)
            if key not in (data.get("records") or {}):
                return False
            del data["records"][key]
            _atomic_write(self.path, json.dumps(data, ensure_ascii=False, indent=2).encode(), mode=0o600)
            _fix_owner(self.path)
        return True

    def import_csv(self, csv_path: str, base_url: str = "") -> Dict[str, Any]:
        """CSV 表头：platform_user,sz_username,password[,base_url,note]。"""
        added, failed = [], []
        with open(csv_path, "r", encoding="utf-8-sig", newline="") as fp:
            reader = csv.DictReader(fp)
            for row in reader:
                try:
                    cred = self.add(
                        platform_user=row.get("platform_user", ""),
                        sz_username=row.get("sz_username", ""),
                        secret=row.get("password", ""),
                        base_url=row.get("base_url", "") or base_url,
                        note=row.get("note", ""),
                    )
                    added.append(cred.platform_user)
                except (CredentialError, OSError) as exc:
                    failed.append({"row": row.get("platform_user", ""), "error": str(exc)})
        return {"added": added, "failed": failed}


def _fix_owner(path: str) -> None:
    """root 执行时把文件属主纠正为数据目录属主（通常是 shenzhou）。"""
    if getattr(os, "geteuid", lambda: -1)() != 0:
        return
    try:
        st = os.stat(os.path.dirname(os.path.abspath(path)) if os.path.isfile(path) else path)
        os.chown(path, st.st_uid, st.st_gid)
    except OSError as exc:  # pragma: no cover - 权限受限时忽略
        log.debug("修正属主失败 %s: %s", path, exc)


def describe_binding(identity: Any, store: CredentialStore) -> Dict[str, Any]:
    """给 sz_whoami 用的绑定状态（不抛异常）。"""
    try:
        cred = store.resolve(identity)
    except CredentialError as exc:
        return {"bound": False, "reason": exc.reason, "hint": exc.hint}
    return {"bound": True, "sz_username": cred.sz_username, "base_url": cred.base_url, "updated": cred.updated}


__all__ = [
    "Credential",
    "CredentialError",
    "CredentialStore",
    "credctl_hint",
    "decrypt_secret",
    "default_data_dir",
    "default_key_path",
    "default_store_path",
    "describe_binding",
    "encrypt_secret",
    "load_key",
]
