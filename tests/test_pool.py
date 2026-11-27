"""客户端池与身份代理离线单测：池键隔离、静态/员工分支、未绑定报错、A/B 交替、重启无残留。

用法：
    python tests/test_pool.py
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import server  # noqa: E402,F401  # 让 app/ 进入 sys.path
import auth  # noqa: E402
import credentials  # noqa: E402
import pool as pool_mod  # noqa: E402


class FakeLegacy:
    """替代 .env 里那套静态凭据客户端。"""

    def __init__(self):
        self.base_url = "https://legacy.local"
        self.username = "admin"
        self.calls = 0

    def version(self):
        self.calls += 1
        return {"version": "fake"}


def setup_store(tmp: str) -> credentials.CredentialStore:
    os.environ["SZ_CRED_KEY"] = "cd" * 32
    store = credentials.CredentialStore(
        path=os.path.join(tmp, "credentials.json"), key_path=os.path.join(tmp, "credentials.key")
    )
    store.add("alice", "sz-alice", "pw-a", base_url="https://sz.local")
    store.add("bob", "sz-bob", "pw-b", base_url="https://sz.local")
    return store


def identity(subject: str, source: str = "employee") -> auth.Identity:
    return auth.Identity(subject=subject, source=source, carrier="oneid", mode="static+employee", alias_id=subject)


def test_pool_key_includes_identity():
    key_a = pool_mod.ClientPool.key_for("https://sz.local", "sz-alice")
    key_b = pool_mod.ClientPool.key_for("https://sz.local", "sz-bob")
    assert key_a != key_b, (key_a, key_b)
    assert key_a.startswith("https://sz.local|"), key_a


def test_same_identity_reuses_client():
    tmp = tempfile.mkdtemp(prefix="pool-", dir=ROOT)
    try:
        store = setup_store(tmp)
        bound = pool_mod.BoundClient(store=store, pool=pool_mod.ClientPool(), legacy=FakeLegacy())
        auth.set_test_identity(identity("alice"))
        one = bound.current()
        two = bound.current()
        assert one is two, "同一身份必须复用同一个客户端"
        assert one.username == "sz-alice", one.username
        assert bound.pool.size() == 1, bound.pool.size()
    finally:
        auth.set_test_identity(None)
        shutil.rmtree(tmp, ignore_errors=True)


def test_ab_alternating_ten_times_no_cross_talk():
    tmp = tempfile.mkdtemp(prefix="pool-", dir=ROOT)
    try:
        store = setup_store(tmp)
        bound = pool_mod.BoundClient(store=store, pool=pool_mod.ClientPool(), legacy=FakeLegacy())
        seen = []
        for index in range(10):
            who = "alice" if index % 2 == 0 else "bob"
            auth.set_test_identity(identity(who))
            client = bound.current()
            seen.append((who, client.username, id(client)))
        assert bound.pool.size() == 2, bound.pool.size()
        for who, username, _ in seen:
            expected = "sz-alice" if who == "alice" else "sz-bob"
            assert username == expected, (who, username)
        ids = {username: client_id for _, username, client_id in seen}
        assert len(set(ids.values())) == 2, ids
    finally:
        auth.set_test_identity(None)
        shutil.rmtree(tmp, ignore_errors=True)


def test_restart_creates_fresh_clients_without_stale_data():
    tmp = tempfile.mkdtemp(prefix="pool-", dir=ROOT)
    try:
        store = setup_store(tmp)
        first = pool_mod.BoundClient(store=store, pool=pool_mod.ClientPool(), legacy=FakeLegacy())
        auth.set_test_identity(identity("alice"))
        client_before = first.current()
        # 模拟进程重启：新的池 + 新的代理对象，不应带回旧实例/旧会话
        second = pool_mod.BoundClient(store=store, pool=pool_mod.ClientPool(), legacy=FakeLegacy())
        client_after = second.current()
        assert client_after is not client_before
        assert client_after.username == "sz-alice", client_after.username
        assert second.pool.size() == 1, second.pool.size()
    finally:
        auth.set_test_identity(None)
        shutil.rmtree(tmp, ignore_errors=True)


def test_static_identity_uses_legacy_client():
    tmp = tempfile.mkdtemp(prefix="pool-", dir=ROOT)
    try:
        legacy = FakeLegacy()
        bound = pool_mod.BoundClient(store=setup_store(tmp), pool=pool_mod.ClientPool(), legacy=legacy)
        auth.set_test_identity(auth.Identity(subject="service:admin", source="static", carrier="bearer", mode="static"))
        assert bound.current() is legacy
        assert bound.describe()[0] == "admin", bound.describe()
        assert bound.binding()["bound"] is True
    finally:
        auth.set_test_identity(None)
        shutil.rmtree(tmp, ignore_errors=True)


def test_unbound_identity_raises_with_hint():
    tmp = tempfile.mkdtemp(prefix="pool-", dir=ROOT)
    try:
        bound = pool_mod.BoundClient(store=setup_store(tmp), pool=pool_mod.ClientPool(), legacy=FakeLegacy())
        auth.set_test_identity(identity("nobody"))
        try:
            bound.current()
        except credentials.CredentialError as exc:
            assert "credctl add" in (exc.hint or ""), exc.hint
        else:  # pragma: no cover
            raise AssertionError("未绑定身份必须报错")
        downstream, reason = bound.describe()
        assert downstream == "" and reason == "credential-not-bound", (downstream, reason)
        status = bound.binding()
        assert status["bound"] is False and "credctl" in status["hint"], status
    finally:
        auth.set_test_identity(None)
        shutil.rmtree(tmp, ignore_errors=True)


def test_pool_lru_eviction_bound():
    tmp = tempfile.mkdtemp(prefix="pool-", dir=ROOT)
    try:
        setup_store(tmp)
        bounded = pool_mod.ClientPool(max_size=1)
        client_a = bounded.get("https://sz.local", "sz-alice", "pw-a")
        bounded.get("https://sz.local", "sz-bob", "pw-b")
        assert bounded.size() == 1, bounded.size()
        client_a_again = bounded.get("https://sz.local", "sz-alice", "pw-a")
        assert client_a_again is not client_a, "容量 1 时旧条目应被淘汰"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_client_exposes_base_url_and_username():
    tmp = tempfile.mkdtemp(prefix="pool-", dir=ROOT)
    try:
        bound = pool_mod.BoundClient(store=setup_store(tmp), pool=pool_mod.ClientPool(), legacy=FakeLegacy())
        auth.set_test_identity(identity("bob"))
        assert bound.base_url == "https://sz.local", bound.base_url
        assert bound.username == "sz-bob", bound.username
        assert bound.current().username == "sz-bob"
    finally:
        auth.set_test_identity(None)
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> None:
    cases = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn_name, fn in cases:
        fn()
        print(f"PASS {fn_name}")
    print(f"\n全部通过: {len(cases)} 项")


if __name__ == "__main__":
    main()
