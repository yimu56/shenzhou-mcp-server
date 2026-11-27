#!/usr/bin/env bash
# 修复 Windows 换行（CRLF -> LF）。
# 症状：bash 执行时报 `: invalid option nameet: pipefail` 或 `$'\r': command not found`。
# 用法： bash deploy/fix-crlf.sh          # 修复本目录树内所有文本文件
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

FILES="deploy/install.sh deploy/uninstall.sh deploy/shenzhou-mcp.service deploy/fix-crlf.sh
server.py app/client.py tests/smoke_test.py requirements.txt .env.example
Dockerfile docker-compose.yml README.md"

echo "目标目录: $ROOT"
for f in $FILES; do
  [[ -f "$f" ]] || continue
  if LC_ALL=C grep -q $'\r' "$f" 2>/dev/null; then
    # 用 tr 而不是 sed，避免不同平台 sed -i 参数差异
    tr -d '\r' < "$f" > "$f.tmp" && mv "$f.tmp" "$f"
    echo "  已修复: $f"
  else
    echo "  无需处理: $f"
  fi
done

chmod +x deploy/*.sh 2>/dev/null || true
echo "完成。现在可以执行: sudo bash deploy/install.sh"
