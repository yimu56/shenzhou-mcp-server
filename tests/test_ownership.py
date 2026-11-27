"""归属校验离线单测：userScope 可见性、拒绝时列出可用项、创建范围收紧。

用法：
    python tests/test_ownership.py
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import server  # noqa: E402,F401  # 让 app/ 进入 sys.path
import ownership  # noqa: E402

USER_A = {"userId": "u-a", "username": "alice", "role": 2}
USER_B = {"userId": "u-b", "username": "bob", "role": 2}
ADMIN = {"userId": "u-root", "username": "admin", "role": 1}

SHARED = {"storageId": "s1", "name": "EDS", "userScope": "all", "userInfos": None}
OWNED_BY_B = {
    "storageId": "s2",
    "name": "bob-only",
    "userScope": "specified",
    "userInfos": [{"userId": "u-b", "username": "bob"}],
}


def test_shared_scope_visible_to_everyone():
    assert ownership.storage_visible(SHARED, USER_A) is True
    assert ownership.storage_visible(SHARED, USER_B) is True
    assert ownership.storage_visible({"userScope": ""}, USER_A) is True


def test_specified_scope_requires_membership():
    assert ownership.storage_visible(OWNED_BY_B, USER_B) is True
    assert ownership.storage_visible(OWNED_BY_B, USER_A) is False


def test_require_visible_lists_available():
    try:
        ownership.require_visible([SHARED, OWNED_BY_B], USER_A, action="删除")
    except ownership.OwnershipError as exc:
        payload = exc.to_dict()
        assert payload["reason"] == "not-owner", payload
        assert [item["name"] for item in payload["available"]] == ["EDS"], payload
        assert [item["name"] for item in payload["blocked"]] == ["bob-only"], payload
        assert "bob-only" in payload["error"], payload
    else:  # pragma: no cover
        raise AssertionError("越权删除必须被拒绝")


def test_require_visible_passes_when_all_visible():
    ownership.require_visible([SHARED], USER_A, action="删除")


def test_create_scope_admin_can_share():
    assert ownership.validate_create_scope("all", [], ADMIN) is None
    assert ownership.validate_create_scope("specified", ["u-a"], ADMIN) is None


def test_create_scope_normal_user_cannot_share():
    problem = ownership.validate_create_scope("all", [], USER_A)
    assert problem and problem["reason"] == "scope-shared", problem


def test_create_scope_normal_user_can_own():
    assert ownership.validate_create_scope("specified", ["u-a"], USER_A) is None
    problem = ownership.validate_create_scope("specified", ["u-b"], USER_A)
    assert problem and problem["reason"] == "scope-not-mine", problem


def test_own_scope_payload():
    payload = ownership.own_scope_payload(USER_A)
    assert payload == {"userScope": "specified", "userIds": ["u-a"]}, payload


def test_mode_off_disables_checks():
    os.environ["SZ_OWNERSHIP_MODE"] = "off"
    try:
        assert ownership.enabled() is False
        ownership.require_visible([OWNED_BY_B], USER_A, action="删除")  # 不抛异常
        assert ownership.validate_create_scope("all", [], USER_A) is None
    finally:
        os.environ.pop("SZ_OWNERSHIP_MODE", None)


def main() -> None:
    cases = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn_name, fn in cases:
        fn()
        print(f"PASS {fn_name}")
    print(f"\n全部通过: {len(cases)} 项")


if __name__ == "__main__":
    main()
