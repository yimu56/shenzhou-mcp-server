"""sz_delete_storage 的离线单测：不连真实平台，用假 client 校验定位/保护/请求体。

用法：
    python tests/test_delete_storage.py
"""

from __future__ import annotations

import asyncio
import copy
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import server  # noqa: E402

EDS = {
    "storageId": "0123456789abcdef0123456789abcdef",
    "name": "EDS",
    "storageType": "destination",
    "subtype": "objectStore",
    "address": "10.0.1.10",
    "status": "connect_normal",
    "taskBound": 0,
}
BOUND = {
    "storageId": "aaaabbbbccccdddd0000111122223333",
    "name": "NAS-主备",
    "storageType": "source",
    "subtype": "fileStore",
    "address": "10.0.1.11",
    "status": "connect_normal",
    "taskBound": 1,
}
DUP_A = {
    "storageId": "dup-0001",
    "name": "备份池",
    "storageType": "source",
    "subtype": "fileStore",
    "address": "10.0.0.1",
    "status": "connect_normal",
    "taskBound": 0,
}
DUP_B = {
    "storageId": "dup-0002",
    "name": "备份池",
    "storageType": "destination",
    "subtype": "fileStore",
    "address": "10.0.0.2",
    "status": "connect_normal",
    "taskBound": 0,
}

ALL = [EDS, BOUND, DUP_A, DUP_B]


class FakeClient:
    """最小假实现：列表接口按 storageType/subtype 过滤，DELETE 记录请求并回 successList。"""

    def __init__(self, storages):
        self.storages = storages
        self.calls = []
        self.base_url = "https://fake.local"
        self.username = "tester"

    def get_data(self, path, params=None):
        params = params or {}
        t, s = params.get("storageType"), params.get("subtype")
        hits = [copy.deepcopy(x) for x in self.storages if x["storageType"] == t and x["subtype"] == s]
        return {"list": hits, "total": len(hits)}

    def request(self, method, path, params=None, body=None, raise_on_error=True):
        self.calls.append({"method": method, "path": path, "params": params, "body": body})
        ids = (body or {}).get("storageIds") or []
        names = [x["name"] for x in self.storages if x["storageId"] in ids]
        return {
            "code": 0,
            "message": "OK",
            "data": {
                "successList": [{"name": n, "message": "OK"} for n in names],
                "failList": [],
                "total": len(names),
            },
        }

    @property
    def deletes(self):
        return [c for c in self.calls if c["method"] == "DELETE"]


def setup():
    fake = FakeClient(ALL)
    server.client = fake
    server.READ_ONLY = False
    return fake


def test_delete_by_name():
    fake = setup()
    res = server.sz_delete_storage(name="EDS")
    assert res["ok"] is True, res
    assert res["data"]["deleted"] == [{"name": "EDS", "message": "OK"}], res
    assert fake.deletes == [
        {
            "method": "DELETE",
            "path": "/api/v1/storage-manage/storages",
            "params": None,
            "body": {"storageIds": [EDS["storageId"]]},
        }
    ], fake.deletes


def test_dry_run_does_not_delete():
    fake = setup()
    res = server.sz_delete_storage(name="eds", dry_run=True)  # 大小写不敏感
    assert res["ok"] is True and res["data"]["dryRun"] is True, res
    assert res["data"]["wouldDelete"][0]["storageId"] == EDS["storageId"], res
    assert fake.deletes == [], "dry_run 不应发出删除请求"


def test_bound_requires_force():
    fake = setup()
    res = server.sz_delete_storage(storage_ids=[BOUND["storageId"]])
    assert res["ok"] is False and "绑定" in res["error"], res
    assert fake.deletes == [], res

    res = server.sz_delete_storage(storage_ids=[BOUND["storageId"]], force=True)
    assert res["ok"] is True and fake.deletes, res


def test_missing_id_aborts():
    fake = setup()
    res = server.sz_delete_storage(storage_ids=["not-a-real-id"])
    assert res["ok"] is False and res["missingIds"] == ["not-a-real-id"], res
    assert fake.deletes == [], res


def test_ambiguous_name():
    fake = setup()
    res = server.sz_delete_storage(name="备份池")
    assert res["ok"] is False and len(res["candidates"]) == 2, res
    assert fake.deletes == [], res

    # 加 storage_type 缩小范围后可以精确删除
    res = server.sz_delete_storage(name="备份池", storage_type="destination")
    assert res["ok"] is True and fake.deletes, res
    assert fake.deletes[-1]["body"] == {"storageIds": [DUP_B["storageId"]]}, fake.deletes


def test_unknown_name_lists_available():
    fake = setup()
    res = server.sz_delete_storage(name="根本不存在的名字")
    assert res["ok"] is False and "EDS" in res["availableNames"], res
    assert fake.deletes == [], res


def test_no_args_and_readonly():
    fake = setup()
    res = server.sz_delete_storage()
    assert res["ok"] is False and "storage_ids" in res["error"], res

    server.READ_ONLY = True
    res = server.sz_delete_storage(name="EDS")
    assert res["ok"] is False and "只读" in res["error"], res
    assert fake.deletes == [], res


class BrokenClient(FakeClient):
    """列表接口全部失败：删除必须中止，不能把“查不到”当成“不存在”。"""

    def __init__(self, storages, fail_types=(), fail_subtypes=()):
        super().__init__(storages)
        self.fail_types = fail_types
        self.fail_subtypes = fail_subtypes

    def get_data(self, path, params=None):
        params = params or {}
        if params.get("storageType") in self.fail_types or params.get("subtype") in self.fail_subtypes:
            raise server.ShenZhouError("平台返回 500", code=500)
        return super().get_data(path, params)


def test_lookup_failure_aborts():
    fake = BrokenClient(ALL, fail_types=("source", "destination"))
    server.client = fake
    server.READ_ONLY = False
    res = server.sz_delete_storage(name="EDS")
    assert res["ok"] is False and "500" in str(res.get("error")), res
    assert fake.deletes == [], "查询全失败时绝不能发起删除"


def test_partial_lookup_failure_warns():
    fake = BrokenClient(ALL, fail_subtypes=("objectStore",))
    server.client = fake
    server.READ_ONLY = False
    res = server.sz_delete_storage(name="EDS")  # EDS 正好在失败的 objectStore 里
    assert res["ok"] is False and "warning" in res, res
    assert fake.deletes == [], res


class BigPoolClient(FakeClient):
    """目标条目排在第 250 条：验证 _iter_storages 会翻页，而不是只看第一页。"""

    def get_data(self, path, params=None):
        params = params or {}
        t, s = params.get("storageType"), params.get("subtype")
        page = int(params.get("pageNumber", 1))
        size = int(params.get("pageSize", 20))
        if (t, s) != ("destination", "objectStore"):
            return {"list": [], "total": 0}
        target = [x for x in self.storages if x["storageType"] == t and x["subtype"] == s][0]
        items = [
            {
                "storageId": f"pad-{i}",
                "name": f"pad-{i}",
                "storageType": t,
                "subtype": s,
                "address": "10.0.0.1",
                "status": "connect_normal",
                "taskBound": 0,
            }
            for i in range(249)
        ] + [copy.deepcopy(target)]
        start = (page - 1) * size
        return {"list": items[start : start + size], "total": len(items)}


def test_pagination_collects_beyond_first_page():
    fake = BigPoolClient(ALL)
    server.client = fake
    server.READ_ONLY = False
    res = server.sz_delete_storage(name="EDS", dry_run=True)
    assert res["ok"] is True, res
    matched = res["data"]["wouldDelete"]
    assert len(matched) == 1 and matched[0]["storageId"] == EDS["storageId"], matched


def test_tool_registered():
    tools = asyncio.run(server.mcp.list_tools())
    names = [t.name for t in tools]
    assert "sz_delete_storage" in names, names
    print(f"工具总数: {len(names)}")


def main() -> None:
    cases = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn_name, fn in cases:
        fn()
        print(f"PASS {fn_name}")
    print(f"\n全部通过: {len(cases)} 项")


if __name__ == "__main__":
    main()
