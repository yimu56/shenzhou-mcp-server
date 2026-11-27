"""MCP 端到端冒烟测试：连接本机 MCP Server，列出工具并调用几个查询工具。

用法：
    python tests/smoke_test.py [http://127.0.0.1:8765/mcp] [token]
"""

from __future__ import annotations

import asyncio
import json
import os
import sys

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

URL = sys.argv[1] if len(sys.argv) > 1 else os.getenv("MCP_URL", "http://127.0.0.1:8765/mcp")
TOKEN = sys.argv[2] if len(sys.argv) > 2 else os.getenv("MCP_AUTH_TOKEN", "")


async def main() -> None:
    headers = {"Authorization": f"Bearer {TOKEN}"} if TOKEN else {}
    async with streamablehttp_client(URL, headers=headers, timeout=60) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = (await session.list_tools()).tools
            print(f"工具数量: {len(tools)}")
            for t in tools:
                print(f"  - {t.name}: {(t.description or '').splitlines()[0][:60]}")

            for name, args in (
                ("sz_system_info", {}),
                ("sz_dashboard", {}),
                ("sz_list_tasks", {"page_size": 10}),
                ("sz_list_storages", {"storage_type": "source", "subtype": "fileStore"}),
                # 用不存在的名字 + dry_run 验证工具已注册且不会误删任何东西
                ("sz_delete_storage", {"name": "__smoke_test_placeholder__", "dry_run": True}),
                # dry_run 只回显报文，不会真的创建存储
                (
                    "sz_create_storage",
                    {
                        "name": "__smoke_test_placeholder__",
                        "storage_type": "destination",
                        "subtype": "objectStore",
                        "address": "127.0.0.1:9000",
                        "bucket_name": "smoke",
                        "access_key": "ak",
                        "secret_key": "sk",
                        "dry_run": True,
                    },
                ),
                ("sz_list_alarms", {"page_size": 10}),
                ("sz_operation_logs", {"page_size": 10}),
            ):
                res = await session.call_tool(name, args)
                text = res.content[0].text if res.content else ""
                try:
                    parsed = json.loads(text)
                    brief = json.dumps(parsed, ensure_ascii=False)[:220]
                except Exception:
                    brief = text[:220]
                print(f"\n[{name}] isError={res.isError}\n  {brief}")


if __name__ == "__main__":
    asyncio.run(main())
