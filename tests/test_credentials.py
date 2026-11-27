"""凭据库离线单测：加密往返、防篡改、原子写、查找优先级、未绑定提示、CSV 导入。

用法：
    python tests/test_credentials.py
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import server  # noqa: E402,F401  # 让 app/ 进入 sys.path
import auth  # noqa: E402
import credentials  # noqa: E402

KEY_HEX = "ab" * 32


def tmpdir() -> str:
    path = tempfile.mkdtemp(prefix="cred-", dir=ROOT)
    os.environ["SZ_CRED_KEY"] = KEY_HEX
    return path


def make_store(path: str) -> credentials.CredentialStore:
    return credentials.CredentialStore(
        path=os.path.join(path, "credentials.json"), key_path=os.path.join(path, "credentials.key")
    )


def identity(**kwargs) -> auth.Identity:
    base = dict(subject="yimu56", source="employee", carrier="oneid", mode="static+employee", alias_id="yimu56")
    base.update(kwargs)
    return auth.Identity(**base)


def test_encrypt_roundtrip_and_no_plaintext():
    path = tmpdir()
    try:
        store = make_store(path)
        store.add("yimu56", "test", "Abc@2026", base_url="https://192.168.2.22", aliases=["Yimu56@Example.com"])
        raw = open(store.path, encoding="utf-8").read()
        assert "Abc@2026" not in raw, "凭据库不能出现明文密码"
        data = json.loads(raw)
        record = data["records"]["yimu56"]
        assert record["nonce"] and record["secret"] and record["tag"], record
        cred = store.resolve(identity())
        assert cred.sz_username == "test" and cred.secret == "Abc@2026", cred
        assert cred.base_url == "https://192.168.2.22", cred
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_lookup_priority_alias_username_email_sub():
    path = tmpdir()
    try:
        store = make_store(path)
        store.add(
            "yimu56",
            "test",
            "pw-1",
            aliases=["张三", "zhangsan@example.com", "u-1001"],
        )
        for kwargs in (
            {"alias_id": "yimu56"},
            {"username": "张三"},
            {"email": "zhangsan@example.com"},
            {"sub": "u-1001"},
        ):
            cred = store.resolve(identity(**kwargs))
            assert cred.sz_username == "test", (kwargs, cred)
        # 大小写不敏感
        assert store.resolve(identity(email="ZhangSan@Example.com")).sz_username == "test"
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_unbound_reports_credctl_command():
    path = tmpdir()
    try:
        store = make_store(path)
        try:
            store.resolve(identity(subject="nobody", alias_id="nobody"))
        except credentials.CredentialError as exc:
            assert exc.reason == "credential-not-bound", exc.reason
            assert "credctl add" in (exc.hint or ""), exc.hint
            assert "nobody" in str(exc), str(exc)
        else:  # pragma: no cover
            raise AssertionError("未绑定用户必须报错")
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_disabled_credential_is_rejected():
    path = tmpdir()
    try:
        store = make_store(path)
        store.add("yimu56", "test", "pw-1")
        store.set_enabled("yimu56", False)
        try:
            store.resolve(identity())
        except credentials.CredentialError as exc:
            assert exc.reason == "credential-disabled", exc.reason
            assert "enable" in (exc.hint or ""), exc.hint
        else:  # pragma: no cover
            raise AssertionError("停用的凭据必须被拒绝")
        store.set_enabled("yimu56", True)
        assert store.resolve(identity()).sz_username == "test"
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_tampered_record_detected():
    path = tmpdir()
    try:
        store = make_store(path)
        store.add("yimu56", "test", "pw-1")
        data = json.loads(open(store.path, encoding="utf-8").read())
        record = data["records"]["yimu56"]
        raw = bytearray(__import__("base64").b64decode(record["secret"]))
        raw[0] ^= 0xFF
        record["secret"] = __import__("base64").b64encode(bytes(raw)).decode()
        open(store.path, "w", encoding="utf-8").write(json.dumps(data))
        try:
            store.resolve(identity())
        except credentials.CredentialError as exc:
            assert exc.reason == "store-tampered", exc.reason
        else:  # pragma: no cover
            raise AssertionError("密文被篡改必须校验失败")
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_atomic_write_leaves_no_tmp_and_mode_600():
    path = tmpdir()
    try:
        store = make_store(path)
        store.add("yimu56", "test", "pw-1")
        leftovers = [name for name in os.listdir(path) if ".tmp." in name]
        assert leftovers == [], leftovers
        if os.name != "nt":  # Windows 上 chmod 不体现 POSIX 权限位
            mode = oct(os.stat(store.path).st_mode & 0o777)
            assert mode == "0o600", mode
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_key_file_created_when_env_missing():
    path = tmpdir()
    try:
        os.environ.pop("SZ_CRED_KEY", None)
        key_path = os.path.join(path, "credentials.key")
        key = credentials.load_key(key_path, create=True)
        assert len(key) == 32, len(key)
        if os.name != "nt":
            assert oct(os.stat(key_path).st_mode & 0o777) == "0o600"
        assert credentials.load_key(key_path) == key
    finally:
        os.environ["SZ_CRED_KEY"] = KEY_HEX
        shutil.rmtree(path, ignore_errors=True)


def test_two_records_use_different_nonces():
    path = tmpdir()
    try:
        store = make_store(path)
        store.add("a", "sz-a", "same-password")
        store.add("b", "sz-b", "same-password")
        data = json.loads(open(store.path, encoding="utf-8").read())
        assert data["records"]["a"]["nonce"] != data["records"]["b"]["nonce"]
        assert data["records"]["a"]["secret"] != data["records"]["b"]["secret"], "相同明文不能产生相同密文"
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_import_csv():
    path = tmpdir()
    try:
        store = make_store(path)
        csv_path = os.path.join(path, "users.csv")
        with open(csv_path, "w", encoding="utf-8") as fp:
            fp.write("platform_user,sz_username,password,base_url,note\n")
            fp.write("yimu56,test,Abc@2026,https://192.168.2.22,测试账号\n")
            fp.write("nobody,,,,\n")
        result = store.import_csv(csv_path)
        assert result["added"] == ["yimu56"], result
        assert len(result["failed"]) == 1, result
        assert store.resolve(identity()).sz_username == "test"
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_list_never_exposes_secret():
    path = tmpdir()
    try:
        store = make_store(path)
        store.add("yimu56", "test", "Abc@2026")
        rows = store.list()
        assert rows and rows[0]["sz_username"] == "test", rows
        assert "secret" not in json.dumps(rows), rows
    finally:
        shutil.rmtree(path, ignore_errors=True)


def main() -> None:
    cases = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn_name, fn in cases:
        fn()
        print(f"PASS {fn_name}")
    print(f"\n全部通过: {len(cases)} 项")


if __name__ == "__main__":
    main()
