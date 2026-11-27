"""凭据库管理 CLI：add / list / enable / disable / remove / import / keygen。

用法（在部署目录下，用服务自身的 venv）：

    sudo -u shenzhou .venv/bin/python -m app.credctl add --user 'yimu56' --sz-user test
    sudo -u shenzhou .venv/bin/python -m app.credctl list
    sudo -u shenzhou .venv/bin/python -m app.credctl disable --user yimu56
    sudo -u shenzhou .venv/bin/python -m app.credctl import --csv users.csv
    sudo -u shenzhou .venv/bin/python -m app.credctl            # 交互式菜单

密码来源：默认交互输入（不回显、不进 shell 历史）；脚本场景用 --password-stdin 从
标准输入读取一行。保存后默认真实登录一次下游验证，失败则不落库（--force 可强制）。
"""

from __future__ import annotations

import argparse
import csv
import getpass
import os
import sys
from typing import Any, Dict, List, Optional

try:
    from .client import ShenZhouClient, ShenZhouError
    from .credentials import (
        CredentialError,
        CredentialStore,
        default_data_dir,
        default_key_path,
        default_store_path,
        load_key,
    )
except ImportError:  # pragma: no cover - 直接运行脚本的模式
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from client import ShenZhouClient, ShenZhouError  # type: ignore
    from credentials import (  # type: ignore
        CredentialError,
        CredentialStore,
        default_data_dir,
        default_key_path,
        default_store_path,
        load_key,
    )

try:
    from dotenv import load_dotenv

    load_dotenv(os.getenv("ENV_FILE", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")))
except Exception:  # pragma: no cover
    pass


def _mask(value: str, keep: int = 2) -> str:
    if not value:
        return ""
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "*" * (len(value) - keep)


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        line = sys.stdin.readline()
        if not line:
            raise SystemExit("未从标准输入读到密码")
        return line.rstrip("\r\n")
    if not sys.stdin.isatty():
        raise SystemExit("非交互环境请用 --password-stdin 从标准输入提供密码")
    first = getpass.getpass("深舟账号密码（不回显）: ")
    second = getpass.getpass("再次输入确认: ")
    if first != second:
        raise SystemExit("两次输入不一致，已取消")
    return first


def _verify(base_url: str, username: str, password: str) -> Optional[str]:
    """真实登录一次下游，返回 None 表示通过，否则返回错误摘要。"""
    if not base_url:
        return "未配置下游地址（--base-url 或 .env 的 SZ_BASE_URL）"
    client = ShenZhouClient(base_url=base_url, username=username, password=password)
    try:
        user = client.login()
    except ShenZhouError as exc:
        return f"登录失败: {exc}"
    except Exception as exc:  # pragma: no cover - 网络异常
        return f"登录异常: {type(exc).__name__}: {exc}"
    role = user.get("role")
    print(f"  验证通过：{username} 登录成功（role={role}, userId={user.get('userId')}）")
    try:
        client.logout()
    except Exception:  # pragma: no cover
        pass
    return None


def cmd_add(args: argparse.Namespace, store: CredentialStore) -> int:
    base_url = (args.base_url or os.getenv("SZ_BASE_URL", "") or "").strip().rstrip("/")
    password = args.password or _read_password(args.password_stdin)
    if args.verify:
        problem = _verify(base_url, args.sz_user, password)
        if problem and not args.force:
            print(f"  未保存：{problem}")
            print("  如需跳过验证强制保存，加 --force")
            return 1
        if problem:
            print(f"  [警告] {problem}（--force 已强制保存）")
    cred = store.add(
        platform_user=args.user,
        sz_username=args.sz_user,
        secret=password,
        base_url=base_url,
        note=args.note or "",
        aliases=args.alias or (),
    )
    print(f"  已写入：{cred.platform_user} → {cred.sz_username}（{default_store_path()}）")
    print(f"  密钥：{default_key_path()}（勿随代码提交；备份凭据库时一并备份）")
    return 0


def cmd_list(store: CredentialStore) -> int:
    records = store.list()
    if not records:
        print("凭据库为空。添加示例：")
        print("  .venv/bin/python -m app.credctl add --user 'yimu56' --sz-user test")
        return 0
    print(f"{'平台用户':<24}{'下游账号':<16}{'状态':<8}{'更新':<22}别名")
    for item in records:
        state = "启用" if item["enabled"] else "停用"
        print(
            f"{item['platform_user']:<24}{item['sz_username']:<16}{state:<8}"
            f"{item.get('updated', '')[:19]:<22}{','.join(item.get('aliases') or [])}"
        )
    print(f"\n共 {len(records)} 条；文件 {default_store_path()}")
    return 0


def cmd_toggle(store: CredentialStore, user: str, enabled: bool) -> int:
    if not store.set_enabled(user, enabled):
        print(f"未找到平台用户 {user}")
        return 1
    print(f"已{'启用' if enabled else '停用'} {user}")
    return 0


def cmd_remove(store: CredentialStore, user: str) -> int:
    if not store.remove(user):
        print(f"未找到平台用户 {user}")
        return 1
    print(f"已删除 {user}")
    return 0


def cmd_import(args: argparse.Namespace, store: CredentialStore) -> int:
    base_url = (args.base_url or os.getenv("SZ_BASE_URL", "") or "").strip()
    added, failed = [], []
    with open(args.csv, "r", encoding="utf-8-sig", newline="") as fp:
        for row in csv.DictReader(fp):
            user = (row.get("platform_user") or "").strip()
            sz_user = (row.get("sz_username") or "").strip()
            password = row.get("password") or ""
            row_base = (row.get("base_url") or base_url).strip()
            if not user or not sz_user or not password:
                failed.append({"row": user or "?", "error": "缺少 platform_user / sz_username / password"})
                continue
            problem = _verify(row_base, sz_user, password) if args.verify else None
            if problem and not args.force:
                failed.append({"row": user, "error": problem})
                continue
            try:
                store.add(
                    platform_user=user,
                    sz_username=sz_user,
                    secret=password,
                    base_url=row_base,
                    note=row.get("note") or "",
                )
                added.append(user)
            except CredentialError as exc:
                failed.append({"row": user, "error": str(exc)})
    print(f"导入完成：成功 {len(added)}，失败 {len(failed)}")
    for item in failed:
        print(f"  失败 {item['row']}: {item['error']}")
    return 0 if not failed else 2


def cmd_keygen() -> int:
    key = load_key(default_key_path(), create=True)
    print(f"主密钥已就绪：{default_key_path()}（{len(key) * 8} bit，权限 600）")
    return 0


def interactive(store: CredentialStore) -> int:
    menu = """
凭据库管理
  1) 添加 / 更新映射
  2) 查看列表
  3) 停用
  4) 启用
  5) 删除
  6) 从 CSV 导入
  7) 生成主密钥
  0) 退出
"""
    while True:
        print(menu)
        try:
            choice = input("选择: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice in ("0", "q", ""):
            return 0
        if choice == "1":
            user = input("平台用户（alias_id / username / email）: ").strip()
            sz_user = input("深舟账号: ").strip()
            note = input("备注（可空）: ").strip()
            try:
                password = _read_password(False)
            except SystemExit as exc:
                print(f"  {exc}")
                continue
            base_url = (os.getenv("SZ_BASE_URL", "") or "").strip()
            problem = _verify(base_url, sz_user, password)
            if problem and input("  验证失败，仍要保存吗？[y/N]: ").strip().lower() != "y":
                continue
            try:
                store.add(platform_user=user, sz_username=sz_user, secret=password, base_url=base_url, note=note)
                print("  已保存")
            except CredentialError as exc:
                print(f"  保存失败: {exc}")
        elif choice == "2":
            cmd_list(store)
        elif choice in ("3", "4"):
            user = input("平台用户: ").strip()
            cmd_toggle(store, user, choice == "4")
        elif choice == "5":
            user = input("平台用户: ").strip()
            if input(f"确认删除 {user}？[y/N]: ").strip().lower() == "y":
                cmd_remove(store, user)
        elif choice == "6":
            path = input("CSV 路径: ").strip()
            args = argparse.Namespace(csv=path, base_url="", verify=True, force=False)
            cmd_import(args, store)
        elif choice == "7":
            cmd_keygen()
        else:
            print("  无效选择")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="credctl", description="深舟 MCP 凭据库管理")
    sub = parser.add_subparsers(dest="command")

    add = sub.add_parser("add", help="添加或更新映射")
    add.add_argument("--user", required=True, help="平台用户（alias_id / username / email / sub）")
    add.add_argument("--sz-user", required=True, help="深舟下游账号")
    add.add_argument("--base-url", default="", help="下游地址，默认取 .env 的 SZ_BASE_URL")
    add.add_argument("--note", default="", help="备注")
    add.add_argument("--alias", action="append", help="额外的匹配别名，可重复")
    add.add_argument("--password", default="", help="下游密码（不推荐，会留在 shell 历史）")
    add.add_argument("--password-stdin", action="store_true", help="从标准输入读一行密码")
    add.add_argument("--no-verify", dest="verify", action="store_false", help="跳过真实登录验证")
    add.add_argument("--force", action="store_true", help="验证失败仍保存")

    sub.add_parser("list", help="列出映射")
    for name, text in (("enable", "启用"), ("disable", "停用"), ("remove", "删除")):
        item = sub.add_parser(name, help=text)
        item.add_argument("--user", required=True)

    imp = sub.add_parser("import", help="从 CSV 批量导入")
    imp.add_argument("--csv", required=True, help="表头：platform_user,sz_username,password[,base_url,note]")
    imp.add_argument("--base-url", default="")
    imp.add_argument("--no-verify", dest="verify", action="store_false")
    imp.add_argument("--force", action="store_true")

    sub.add_parser("keygen", help="生成主密钥文件")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    store = CredentialStore()
    os.makedirs(default_data_dir(), exist_ok=True)
    try:
        os.chmod(default_data_dir(), 0o700)
    except OSError:  # pragma: no cover
        pass

    if not args.command:
        return interactive(store)
    if args.command == "add":
        return cmd_add(args, store)
    if args.command == "list":
        return cmd_list(store)
    if args.command == "enable":
        return cmd_toggle(store, args.user, True)
    if args.command == "disable":
        return cmd_toggle(store, args.user, False)
    if args.command == "remove":
        return cmd_remove(store, args.user)
    if args.command == "import":
        return cmd_import(args, store)
    if args.command == "keygen":
        return cmd_keygen()
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())


__all__: List[Dict[str, Any]] = []
