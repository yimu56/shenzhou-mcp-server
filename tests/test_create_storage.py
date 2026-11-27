"""sz_create_storage 的离线单测：用假 client 校验字段拼装、加密、试连与保护逻辑。

不连真实平台、不会在平台上创建任何东西：
    python tests/test_create_storage.py
"""

from __future__ import annotations

import asyncio
import copy
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import server  # noqa: E402

FAKE_CIPHERTEXT = "A" * 684  # 模拟 4096 位 RSA 密文长度


class FakeClient:
    """假 client：encrypt_secret 可断言，POST 建存储后把条目加进列表。"""

    def __init__(self, conn_ok: bool = True, create_ok: bool = True, storages=None, conn_code=None):
        self.conn_ok = conn_ok
        self.conn_code = conn_code if conn_code is not None else (0 if conn_ok else 20001)
        self.create_ok = create_ok
        self.storages = storages if storages is not None else []
        self.calls = []
        self.base_url = "https://fake.local"
        self.username = "tester"

    def encrypt_secret(self, plain):
        return f"ENC[{plain}]" if plain else ""

    def get_data(self, path, params=None):
        params = params or {}
        t, s = params.get("storageType"), params.get("subtype")
        hits = [copy.deepcopy(x) for x in self.storages if x["storageType"] == t and x["subtype"] == s]
        return {"list": hits, "total": len(hits)}

    def request(self, method, path, params=None, body=None, raise_on_error=True):
        self.calls.append({"method": method, "path": path, "body": body})
        if path.endswith("/connection"):
            if self.conn_code == 0:
                return {"code": 0, "message": "OK", "data": None}
            message = "请求参数错误" if self.conn_code in (10101, 10102) else "连接失败：认证错误"
            return {"code": self.conn_code, "message": message}
        if method == "POST" and path.endswith("/storages"):
            if not self.create_ok:
                return {"code": 10101, "message": "存储名称已存在"}
            self.storages.append(
                {
                    "storageId": "new-id-0001",
                    "name": body["name"],
                    "storageType": body["storageType"],
                    "subtype": body["subtype"],
                    "address": (body.get("content") or {}).get("address"),
                    "status": "connect_normal",
                    "taskBound": 0,
                }
            )
            return {"code": 0, "message": "OK", "data": None}
        return {"code": 0, "message": "OK", "data": None}

    @property
    def paths(self):
        return [c["path"] for c in self.calls]


def setup(**kw):
    fake = FakeClient(**kw)
    server.client = fake
    server.READ_ONLY = False
    return fake


def test_create_object_store():
    fake = setup()
    res = server.sz_create_storage(
        name="EDS",
        storage_type="destination",
        subtype="objectStore",
        address="10.0.1.10:12001",
        bucket_name="shenzhou",
        access_key="AKIAEXAMPLE",
        secret_key="s3cr3t",
        agreement="http",
        test_connection=True,
    )
    assert res["ok"] is True, res
    # 显式开启试连：先试连，再创建
    assert fake.paths == [
        "/api/v1/storage-manage/storages/connection",
        "/api/v1/storage-manage/storages",
    ], fake.paths
    payload = fake.calls[-1]["body"]
    assert payload["storageId"] == "" and payload["name"] == "EDS", payload
    assert payload["storageType"] == "destination" and payload["subtype"] == "objectStore", payload
    assert payload["userScope"] == "all" and payload["userIds"] == [], payload
    assert payload["content"] == {
        "type": "S3",
        "address": "10.0.1.10:12001",
        "bucketName": "shenzhou",
        "accessKey": "AKIAEXAMPLE",
        "secretKey": "ENC[s3cr3t]",
        "agreement": "http",
    }, payload["content"]
    assert res["data"]["matched"]["storageId"] == "new-id-0001", res
    assert "s3cr3t" not in str(res), "返回里不能出现明文密钥"


def test_create_skips_connection_by_default():
    """默认不试连：只发一次创建请求（避免被未验证的试连接口卡死）。"""
    fake = setup()
    res = server.sz_create_storage(
        name="默认不试连",
        storage_type="destination",
        subtype="objectStore",
        address="10.0.1.10:9000",
        bucket_name="b",
        access_key="ak",
        secret_key="sk",
    )
    assert res["ok"] is True, res
    assert fake.paths == ["/api/v1/storage-manage/storages"], fake.paths
    assert "connectionWarning" not in res, res


def test_dry_run_masks_and_skips_requests():
    fake = setup()
    res = server.sz_create_storage(
        name="EDS",
        storage_type="destination",
        subtype="objectStore",
        address="10.0.1.10:12001",
        bucket_name="shenzhou",
        access_key="ak",
        secret_key="s3cr3t",
        dry_run=True,
    )
    assert res["ok"] is True and res["data"]["dryRun"] is True, res
    assert fake.calls == [], "dry_run 不应发出任何请求"
    content = res["data"]["wouldCreate"]["content"]
    assert content["secretKey"].startswith("<已加密"), content
    assert "s3cr3t" not in str(res), res


def test_connection_failure_blocks_create():
    fake = setup(conn_ok=False)
    res = server.sz_create_storage(
        name="EDS",
        storage_type="destination",
        subtype="objectStore",
        address="10.0.1.10:12001",
        bucket_name="b",
        access_key="ak",
        secret_key="sk",
        test_connection=True,
    )
    assert res["ok"] is False and res["stage"] == "connection", res
    assert "test_connection=false" in res["hint"], res
    assert fake.paths == ["/api/v1/storage-manage/storages/connection"], fake.paths


def test_connection_param_error_is_tolerated():
    """平台只报参数校验错误（10101/10102）时，不能据此判断存储不可用，应继续创建。"""
    fake = setup(conn_code=10101)
    res = server.sz_create_storage(
        name="参数不兼容",
        storage_type="destination",
        subtype="objectStore",
        address="10.0.1.10:12001",
        bucket_name="b",
        access_key="ak",
        secret_key="sk",
        test_connection=True,
    )
    assert res["ok"] is True, res
    assert "connectionWarning" in res and "10101" in res["connectionWarning"], res
    assert fake.paths == [
        "/api/v1/storage-manage/storages/connection",
        "/api/v1/storage-manage/storages",
    ], fake.paths


def test_create_failure_reported():
    fake = setup(create_ok=False)
    res = server.sz_create_storage(
        name="EDS",
        storage_type="destination",
        subtype="objectStore",
        address="10.0.1.10:12001",
        bucket_name="b",
        access_key="ak",
        secret_key="sk",
        test_connection=False,
    )
    assert res["ok"] is False and res["stage"] == "create", res
    assert "已存在" in res["error"], res
    assert fake.paths == ["/api/v1/storage-manage/storages"], fake.paths


def test_nfs_target_ok_source_rejected():
    fake = setup()
    res = server.sz_create_storage(
        name="NFS-池",
        storage_type="destination",
        subtype="fileStore",
        fs_type="NFS",
        share_path="10.0.1.10:/data",
    )
    assert res["ok"] is True, res
    assert fake.calls[-1]["body"]["content"] == {"type": "NFS", "sharePath": "10.0.1.10:/data"}, fake.calls[-1]

    fake2 = setup()
    res = server.sz_create_storage(
        name="x", storage_type="source", subtype="fileStore", fs_type="NFS", share_path="10.0.0.1:/d"
    )
    assert res["ok"] is False and "CIFS" in res["error"], res
    assert fake2.calls == [], fake2.calls


def test_cifs_carries_protocol_version_for_source():
    fake = setup()
    res = server.sz_create_storage(
        name="源端CIFS",
        storage_type="source",
        subtype="fileStore",
        address="10.0.1.11",
        share_name="share",
        user_name="admin",
        password="pwd123",
        protocol_version="2.0",
    )
    assert res["ok"] is True, res
    content = fake.calls[-1]["body"]["content"]
    assert content["type"] == "CIFS" and content["protocolVersion"] == "2.0", content
    assert content["password"] == "ENC[pwd123]", content
    assert content["shareName"] == "share" and content["userName"] == "admin", content


def test_missing_required_fields():
    fake = setup()
    res = server.sz_create_storage(name="x", storage_type="destination", subtype="objectStore", address="1.2.3.4:9000")
    assert res["ok"] is False and "bucket_name" in res["error"], res
    assert fake.calls == [], res

    res = server.sz_create_storage(name="x", storage_type="destination", subtype="fileStore", fs_type="CIFS")
    assert res["ok"] is False and "share_name" in res["error"], res
    assert fake.calls == [], res


def test_local_dir_needs_content():
    fake = setup()
    res = server.sz_create_storage(name="x", storage_type="source", subtype="localDir")
    assert res["ok"] is False and "content" in res["error"], res
    assert "deviceID" in res["contentExample"], res

    res = server.sz_create_storage(
        name="本地目录",
        storage_type="source",
        subtype="localDir",
        content={"agentName": "agent-1", "uploadPaths": [{"/data": "/backup"}], "type": "AGENT", "deviceID": "d1"},
    )
    assert res["ok"] is True, res
    assert fake.calls[-1]["body"]["content"]["deviceID"] == "d1", fake.calls[-1]


def test_content_password_encrypted_unless_already_ciphertext():
    fake = setup()
    res = server.sz_create_storage(
        name="源端CIFS",
        storage_type="source",
        subtype="fileStore",
        content={"type": "CIFS", "address": "1.1.1.1", "shareName": "s", "password": "plain"},
    )
    assert res["ok"] is True, res
    assert fake.calls[-1]["body"]["content"]["password"] == "ENC[plain]", fake.calls[-1]

    fake2 = setup()
    res = server.sz_create_storage(
        name="源端CIFS2",
        storage_type="source",
        subtype="fileStore",
        content={"type": "CIFS", "address": "1.1.1.1", "shareName": "s", "password": FAKE_CIPHERTEXT},
    )
    assert res["ok"] is True, res
    assert fake2.calls[-1]["body"]["content"]["password"] == FAKE_CIPHERTEXT, "已是密文不应二次加密"


def test_invalid_enums_and_readonly():
    fake = setup()
    assert server.sz_create_storage(name="", storage_type="source", subtype="fileStore")["ok"] is False
    res = server.sz_create_storage(name="x", storage_type="middle", subtype="fileStore")
    assert res["ok"] is False and "storage_type" in res["error"], res
    res = server.sz_create_storage(name="x", storage_type="source", subtype="weird")
    assert res["ok"] is False and "subtype" in res["error"], res

    server.READ_ONLY = True
    res = server.sz_create_storage(
        name="x",
        storage_type="destination",
        subtype="objectStore",
        address="1.2.3.4:9000",
        bucket_name="b",
        access_key="a",
        secret_key="s",
    )
    assert res["ok"] is False and "只读" in res["error"], res
    assert fake.calls == [], fake.calls


def test_tool_registered():
    tools = asyncio.run(server.mcp.list_tools())
    names = [t.name for t in tools]
    assert "sz_create_storage" in names and "sz_delete_storage" in names, names
    print(f"工具总数: {len(names)}")


def main() -> None:
    cases = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn_name, fn in cases:
        fn()
        print(f"PASS {fn_name}")
    print(f"\n全部通过: {len(cases)} 项")


if __name__ == "__main__":
    main()
