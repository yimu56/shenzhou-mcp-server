#!/usr/bin/env bash
# 深舟 MCP Server 自检 / 接入信息一键查看
# 作用：不用手动翻 .env，直接给出 URL + Token，并逐项检查配置、服务、平台连通性。
# 用法： sudo bash deploy/doctor.sh        （退出码 0 = 全通过，1 = 有 FAIL）
set -u

SZ_HOME="${SZ_HOME:-/opt/shenzhou-mcp}"
ENV_FILE="$SZ_HOME/.env"
SERVICE="${SERVICE:-shenzhou-mcp}"

PASS=0; WARN=0; FAIL=0
ok()   { printf '  [ OK ] %s\n' "$*"; PASS=$((PASS+1)); }
warn() { printf '  [WARN] %s\n' "$*"; WARN=$((WARN+1)); }
bad()  { printf '  [FAIL] %s\n' "$*"; FAIL=$((FAIL+1)); }

# 从 .env 取值（不用 source，避免把注释/特殊字符当成命令执行）
getv() { grep -E "^$1=" "$ENV_FILE" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\r' | sed 's/[[:space:]]*$//'; }

echo "======================= 配置检查 ======================="
if [[ -r "$ENV_FILE" ]]; then
  ok "配置文件可读: $ENV_FILE"
else
  bad "配置文件不存在或不可读: $ENV_FILE"
  echo; echo "请先执行安装： sudo bash $SZ_HOME/deploy/install.sh"; exit 1
fi

if grep -q $'\r' "$ENV_FILE" 2>/dev/null; then
  warn "文件含 CRLF 换行，建议执行: tr -d '\\r' < $ENV_FILE > t && mv t $ENV_FILE"
else
  ok "换行符正常（无 CR）"
fi

# 行内注释被拼进值的情况（python-dotenv：'#' 前带空格才算注释，否则整串都算值）
POLLUTED=""
for k in MCP_HOST MCP_PORT MCP_PATH MCP_AUTH_TOKEN MCP_TRANSPORT SZ_BASE_URL SZ_USERNAME; do
  v="$(getv "$k")"
  [[ "$v" == *"#"* ]] && POLLUTED="${POLLUTED}${k}=${v}"$'\n'
done
if [[ -n "$POLLUTED" ]]; then
  bad "发现被拼接的行内注释，值已被污染："
  printf '%s' "$POLLUTED" | sed 's/^/         /'
  echo "         修复: sudo bash $SZ_HOME/deploy/install.sh 会自愈，或手工"
  echo "               sed -i -E 's|^([A-Za-z_]+=[^#[:space:]]+)[[:space:]]*#.*$|\\1|' $ENV_FILE"
else
  ok "未发现被拼接的行内注释"
fi

SZ_BASE_URL="$(getv SZ_BASE_URL)"
SZ_USERNAME="$(getv SZ_USERNAME)"
SZ_PASSWORD="$(getv SZ_PASSWORD)"
MCP_PORT="$(getv MCP_PORT)"; MCP_PORT="${MCP_PORT:-8765}"
MCP_PATH="$(getv MCP_PATH)"; MCP_PATH="${MCP_PATH:-/mcp}"
MCP_TOKEN="$(getv MCP_AUTH_TOKEN)"
MCP_TRANSPORT="$(getv MCP_TRANSPORT)"; MCP_TRANSPORT="${MCP_TRANSPORT:-streamable-http}"
# SSE 传输的端点是 mcp.sse_app() 的固定路径，与 MCP_PATH 无关
if [[ "$MCP_TRANSPORT" == sse* ]]; then ENDPOINT="/sse"; else ENDPOINT="$MCP_PATH"; fi

if [[ "$SZ_BASE_URL" == http* ]]; then
  if [[ "$SZ_BASE_URL" == *"10.0.0.10"* ]]; then
    warn "SZ_BASE_URL 仍是示例地址 $SZ_BASE_URL，请在 $ENV_FILE 中改成实际平台地址"
  else
    ok "SZ_BASE_URL = $SZ_BASE_URL"
  fi
else
  bad "SZ_BASE_URL 异常: '$SZ_BASE_URL'"
fi
[[ -n "$SZ_USERNAME" ]] && ok "SZ_USERNAME = $SZ_USERNAME" || bad "SZ_USERNAME 为空"
if [[ -z "$SZ_PASSWORD" ]]; then
  bad "SZ_PASSWORD 为空（登录会失败）"
elif [[ "$SZ_PASSWORD" == "change-me" ]]; then
  bad "SZ_PASSWORD 仍是占位值 change-me，请在 $ENV_FILE 中填写真实密码"
else
  ok "SZ_PASSWORD 已设置（明文，长度 ${#SZ_PASSWORD}）"
fi
if [[ "$MCP_PATH" =~ ^/[A-Za-z0-9/_-]*$ ]]; then
  ok "MCP_PATH = $MCP_PATH"
else
  bad "MCP_PATH 非法（应为 / 开头的纯路径，不含空格/中文/#），当前: '$MCP_PATH'"
fi
if [[ ${#MCP_TOKEN} -ge 16 ]]; then
  ok "MCP_AUTH_TOKEN 已设置（长度 ${#MCP_TOKEN}）"
else
  bad "MCP_AUTH_TOKEN 过短或为空，企业版后台会 401"
fi

echo
echo "======================= 运行环境 ======================="
PYBIN="$SZ_HOME/.venv/bin/python"
if [[ -x "$PYBIN" ]]; then
  ok "venv Python: $("$PYBIN" -V 2>&1 | tr -d '\n')"
else
  warn "未找到 $PYBIN（将回退系统 python3）"
  PYBIN="$(command -v python3 || true)"
  [[ -n "$PYBIN" ]] && ok "系统 Python: $("$PYBIN" -V 2>&1 | tr -d '\n')" || bad "没有可用的 python3"
fi
if command -v systemctl >/dev/null 2>&1; then
  ST="$(systemctl is-active "$SERVICE" 2>/dev/null || true)"
  [[ "$ST" == "active" ]] && ok "服务 $SERVICE: active" || bad "服务 $SERVICE: ${ST:-unknown}（journalctl -u $SERVICE -n 50）"
else
  warn "无 systemctl（容器内运行？），跳过服务状态检查"
fi

echo
echo "======================= 连通性 ======================="
if curl -sf -m 5 "http://127.0.0.1:${MCP_PORT}/healthz" >/dev/null 2>&1; then
  ok "本机 /healthz 正常"
else
  bad "本机 /healthz 无响应（服务没起来或端口不是 ${MCP_PORT}）"
fi

if [[ "$MCP_TRANSPORT" == sse* ]]; then
  NCODE="$(curl -s -o /dev/null -w '%{http_code}' -m 8 "http://127.0.0.1:${MCP_PORT}${ENDPOINT}" 2>/dev/null)"
  [[ "$NCODE" == "401" ]] && ok "无 token 访问 ${ENDPOINT} 返回 401（鉴权生效）" || warn "无 token 访问 ${ENDPOINT} 返回 $NCODE（期望 401）"

  # SSE 带 token 时连接会一直挂起，curl 到 -m 上限返回 000，200 与 000 都应视为“连接可建立”
  TCODE="$(curl -s -o /dev/null -w '%{http_code}' -m 4 -H "Authorization: Bearer ${MCP_TOKEN}" \
    "http://127.0.0.1:${MCP_PORT}${ENDPOINT}" 2>/dev/null)"
  if [[ "$TCODE" == "200" || "$TCODE" == "000" ]]; then
    ok "带 token 访问 ${ENDPOINT} 已建立 SSE 连接（流式挂起属正常）"
  else
    bad "带 token 访问 ${ENDPOINT} 返回 $TCODE（期望 200 或连接挂起）"
  fi
else
  NCODE="$(curl -s -o /dev/null -w '%{http_code}' -m 8 -X POST "http://127.0.0.1:${MCP_PORT}${ENDPOINT}" \
    -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"doctor","version":"1"}}}' 2>/dev/null)"
  [[ "$NCODE" == "401" ]] && ok "无 token 访问 ${ENDPOINT} 返回 401（鉴权生效）" || warn "无 token 访问 ${ENDPOINT} 返回 $NCODE（期望 401）"

  TCODE="$(curl -s -o /dev/null -w '%{http_code}' -m 8 -X POST "http://127.0.0.1:${MCP_PORT}${ENDPOINT}" \
    -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
    -H "Authorization: Bearer ${MCP_TOKEN}" \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"doctor","version":"1"}}}' 2>/dev/null)"
  [[ "$TCODE" == "200" ]] && ok "带 token 访问 ${ENDPOINT} 返回 200（MCP 就绪）" || bad "带 token 访问 ${ENDPOINT} 返回 $TCODE（期望 200，检查 MCP_PATH/token）"
fi

VER="$(curl -sk -m 8 "${SZ_BASE_URL}/version" 2>/dev/null)"
if [[ "$VER" == *'"version"'* ]]; then
  ok "深舟平台可达: $(echo "$VER" | tr -d '\n' | cut -c1-100)"
else
  bad "深舟平台不可达（${SZ_BASE_URL}/version 无正常响应）"
fi

LAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
[[ -z "$LAN_IP" ]] && LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
[[ -z "$LAN_IP" ]] && LAN_IP="$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)"
[[ -z "$LAN_IP" ]] && LAN_IP="<本机IP>"

echo
echo "==================== 接入信息（可直接复制） ===================="
echo "  传输   : ${MCP_TRANSPORT}"
echo "  URL    : http://${LAN_IP}:${MCP_PORT}${ENDPOINT}"
echo "  请求头 : Authorization: Bearer ${MCP_TOKEN}"
echo "  Token  : ${MCP_TOKEN}"
echo "=============================================================="
echo
printf '结果: %d 通过, %d 警告, %d 失败\n' "$PASS" "$WARN" "$FAIL"
[[ $FAIL -eq 0 ]] || exit 1
