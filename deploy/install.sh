#!/usr/bin/env bash
# 深舟 MCP Server 一键安装脚本（在 MCP Server 这台 Linux 上以 root 执行）
#   bash deploy/install.sh
# 作用：建用户、部署到 /opt/shenzhou-mcp、建 venv、装依赖、生成 token、装 systemd 服务并启动
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DST_DIR="/opt/shenzhou-mcp"
RUN_USER="shenzhou"
PORT="${MCP_PORT:-8765}"

# pip 国内镜像（默认清华源；内网或无法直连 pypi.org 的环境必备）。
# 需要换源时用环境变量覆盖，例如：
#   PIP_INDEX_URL=https://mirrors.aliyun.com/pypi/simple PIP_TRUSTED_HOST=mirrors.aliyun.com \
#   sudo bash deploy/install.sh
PIP_INDEX_URL="${PIP_INDEX_URL:-https://pypi.tuna.tsinghua.edu.cn/simple}"
PIP_TRUSTED_HOST="${PIP_TRUSTED_HOST:-pypi.tuna.tsinghua.edu.cn}"
export PIP_INDEX_URL PIP_TRUSTED_HOST

if [[ $EUID -ne 0 ]]; then
  echo "请用 root 执行（sudo bash deploy/install.sh）" >&2
  exit 1
fi

echo "==> 检查 Python"
PY="$(command -v python3 || true)"
[[ -n "$PY" ]] || { echo "未找到 python3，请先安装：yum install -y python3 或 apt install -y python3 python3-venv" >&2; exit 1; }
"$PY" -c 'import sys; assert sys.version_info >= (3, 10), "需要 Python 3.10+"' || {
  echo "当前 python3 版本过低，需要 3.10+：$("$PY" -V 2>&1)" >&2; exit 1; }
PYVER="$("$PY" -c 'import sys;print("%d.%d" % sys.version_info[:2])')"
echo "    python3 = $PY ($("$PY" -V 2>&1))"

echo "==> 创建运行用户 $RUN_USER"
NOLOGIN="$(command -v nologin || echo /usr/sbin/nologin)"
id -u "$RUN_USER" >/dev/null 2>&1 || useradd --system --no-create-home --shell "$NOLOGIN" "$RUN_USER" 2>/dev/null || \
  useradd -r -M -s "$NOLOGIN" "$RUN_USER"

echo "==> 部署文件到 $DST_DIR"
mkdir -p "$DST_DIR"
if [[ "$(cd "$SRC_DIR" && pwd -P)" == "$(cd "$DST_DIR" && pwd -P)" ]]; then
  echo "    已在目标目录内，跳过复制"
else
  cp -r "$SRC_DIR/app" "$SRC_DIR/deploy" "$SRC_DIR/server.py" "$SRC_DIR/requirements.txt" "$SRC_DIR/README.md" "$DST_DIR/"
  if [[ -f "$SRC_DIR/LICENSE" ]]; then cp "$SRC_DIR/LICENSE" "$DST_DIR/"; fi
fi
chmod +x "$DST_DIR"/deploy/*.sh

ENV_FILE="$DST_DIR/.env"
echo "==> 准备配置文件 $ENV_FILE"
if [[ -f "$ENV_FILE" ]]; then
  echo "    已存在，保留原值（仅修行尾与格式，不覆盖你的配置）"
else
  cp "$SRC_DIR/.env.example" "$ENV_FILE"
  echo "    由 .env.example 新建"
fi

# 1) 去掉 Windows 换行，避免值尾带 \r
tr -d '\r' < "$ENV_FILE" > "$ENV_FILE.tmp" && mv "$ENV_FILE.tmp" "$ENV_FILE"

# 2) 修掉被拼接在值后面的行内注释：MCP_PATH=/mcp# 说明  ->  MCP_PATH=/mcp
#    （python-dotenv 只有 “# 前带空格” 才算注释，否则整串都算值）
for k in MCP_HOST MCP_PORT MCP_PATH MCP_AUTH_TOKEN MCP_TRANSPORT SZ_BASE_URL SZ_USERNAME; do
  sed -i -E "s|^(${k}=[^#[:space:]]+)[[:space:]]*#.*$|\1|" "$ENV_FILE"
done

# 3) MCP_PATH 必须是 / 开头
PATH_VAL="$(grep -E '^MCP_PATH=' "$ENV_FILE" | head -1 | cut -d= -f2- | tr -d '[:space:]')"
if [[ "$PATH_VAL" != /* ]]; then
  sed -i "s|^MCP_PATH=.*|MCP_PATH=/mcp|" "$ENV_FILE"
  echo "    已修正异常的 MCP_PATH -> /mcp"
fi

# 4) token 缺失或仍是占位符时生成新的
TOKEN_VAL="$(grep -E '^MCP_AUTH_TOKEN=' "$ENV_FILE" | head -1 | cut -d= -f2- | tr -d '[:space:]')"
if [[ -z "$TOKEN_VAL" || "$TOKEN_VAL" == "please-change-me-to-a-long-random-token" ]]; then
  TOKEN_VAL="$(head -c 32 /dev/urandom | base64 | tr -d '=+/' | cut -c1-40)"
  sed -i "s|^MCP_AUTH_TOKEN=.*|MCP_AUTH_TOKEN=$TOKEN_VAL|" "$ENV_FILE"
  echo "    已生成 MCP_AUTH_TOKEN"
fi

# 5) 端口以 .env 为准（后面的健康检查与回显都用它）
ENV_PORT="$(grep -E '^MCP_PORT=' "$ENV_FILE" | head -1 | cut -d= -f2- | tr -d '[:space:]')"
[[ -n "$ENV_PORT" ]] && PORT="$ENV_PORT"

# 6) 凭据占位检查：模板里的 change-me / 示例地址不能直接上线
PW_VAL="$(grep -E '^SZ_PASSWORD=' "$ENV_FILE" | head -1 | cut -d= -f2- | tr -d '[:space:]')"
URL_VAL="$(grep -E '^SZ_BASE_URL=' "$ENV_FILE" | head -1 | cut -d= -f2- | tr -d '[:space:]')"
if [[ -z "$PW_VAL" || "$PW_VAL" == "change-me" ]]; then
  echo "    [警告] SZ_PASSWORD 仍是占位值：服务会启动，但登录平台一定失败"
  echo "           请编辑 $ENV_FILE 填入明文密码，然后 systemctl restart shenzhou-mcp"
fi
if [[ "$URL_VAL" == *"10.0.0.10"* ]]; then
  echo "    [警告] SZ_BASE_URL 仍是示例地址 $URL_VAL，请改成实际平台地址"
fi

echo "==> 建立 venv 并安装依赖"
VENV_OK=0
if "$PY" -m venv "$DST_DIR/.venv" >/dev/null 2>&1; then
  VENV_OK=1
else
  # Debian/Ubuntu 常见问题：有 venv 模块但缺 ensurepip（没装 python3.X-venv）
  echo "    venv 创建失败（通常缺 ensurepip），尝试自动安装 python${PYVER}-venv"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y "python${PYVER}-venv" "python${PYVER}-dev" "python3-venv" "python3-pip" >/dev/null 2>&1 || true
    # apt 被上次未完成的 dpkg 操作卡住时会直接拒装，这里先修一次再重试
    if ! "$PY" -c 'import ensurepip' >/dev/null 2>&1; then
      echo "    仍缺 ensurepip，尝试修复 dpkg 中断状态后重试"
      DEBIAN_FRONTEND=noninteractive dpkg --configure -a >/dev/null 2>&1 || true
      DEBIAN_FRONTEND=noninteractive apt-get install -y "python${PYVER}-venv" "python3-venv" "python3-pip" >/dev/null 2>&1 || true
    fi
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y python3 python3-pip >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y python3 python3-pip >/dev/null 2>&1 || true
  fi
  rm -rf "$DST_DIR/.venv"
  "$PY" -m venv "$DST_DIR/.venv" >/dev/null 2>&1 && VENV_OK=1 || true
fi

if [[ $VENV_OK -eq 1 ]]; then
  "$DST_DIR/.venv/bin/pip" install --upgrade pip >/dev/null 2>&1 || true
  "$DST_DIR/.venv/bin/pip" install -r "$DST_DIR/requirements.txt"
else
  echo "    [警告] 仍无法创建 venv，改为直接用系统 Python 安装依赖"
  if ! "$PY" -m pip --version >/dev/null 2>&1; then
    echo "    [错误] 系统 Python 也没有可用的 pip，依赖无法安装。" >&2
    echo "           请先安装 python3-venv / python3-pip（Debian/Ubuntu：apt install -y python3-venv python3-pip），" >&2
    echo "           或修复被中断的包管理器（dpkg --configure -a）后重跑本脚本。" >&2
    exit 1
  fi
  "$PY" -m pip install --upgrade pip >/dev/null 2>&1 || true
  if ! "$PY" -m pip install -r "$DST_DIR/requirements.txt" --break-system-packages 2>/dev/null; then
    "$PY" -m pip install -r "$DST_DIR/requirements.txt"
  fi
fi

cat > "$DST_DIR/run.sh" <<'RUNSH'
#!/usr/bin/env bash
# 启动包装器：优先用 venv，venv 不可用时回退系统 python3
cd "$(dirname "$0")" || exit 1
if [[ -x .venv/bin/python ]]; then
  exec .venv/bin/python -u server.py
fi
exec "$(command -v python3)" -u server.py
RUNSH
chmod +x "$DST_DIR/run.sh"

chown -R "$RUN_USER:$RUN_USER" "$DST_DIR"
chmod 600 "$DST_DIR/.env"

# 凭据库目录 + 主密钥：员工身份与下游账号的映射存在这里，必须 700/600
echo "==> 准备凭据目录"
mkdir -p "$DST_DIR/data"
chown "$RUN_USER:$RUN_USER" "$DST_DIR/data"
chmod 700 "$DST_DIR/data"
PYRUN="$DST_DIR/.venv/bin/python"
[[ -x "$PYRUN" ]] || PYRUN="$PY"
if [[ ! -f "$DST_DIR/data/credentials.key" && -z "${SZ_CRED_KEY:-}" ]]; then
  ( cd "$DST_DIR" && "$PYRUN" -m app.credctl keygen >/dev/null 2>&1 ) || \
    echo "    [警告] 主密钥未生成，首次添加凭据时会自动创建"
fi
chown -R "$RUN_USER:$RUN_USER" "$DST_DIR/data"
chmod 700 "$DST_DIR/data"
find "$DST_DIR/data" -type f -exec chmod 600 {} \; 2>/dev/null || true

echo "==> 安装 systemd 服务"
cp "$SRC_DIR/deploy/shenzhou-mcp.service" /etc/systemd/system/shenzhou-mcp.service
sed -i "s|^User=.*|User=$RUN_USER|; s|^Group=.*|Group=$RUN_USER|" /etc/systemd/system/shenzhou-mcp.service
systemctl daemon-reload
systemctl enable --now shenzhou-mcp

sleep 3
systemctl --no-pager --full status shenzhou-mcp | head -20 || true

echo
echo "==> 完成。健康检查："
if ! curl -sf -m 5 "http://127.0.0.1:$PORT/healthz"; then
  echo "  (未响应，请看 journalctl -u shenzhou-mcp -n 50)"
fi
echo

# 取真实值回显，避免“让用户自己去翻配置”
TOKEN_SHOW="$(grep -E '^MCP_AUTH_TOKEN=' "$ENV_FILE" | head -1 | cut -d= -f2- | tr -d '[:space:]')"
MCP_PATH_SHOW="$(grep -E '^MCP_PATH=' "$ENV_FILE" | head -1 | cut -d= -f2- | tr -d '[:space:]')"
[[ -n "$MCP_PATH_SHOW" ]] || MCP_PATH_SHOW="/mcp"
LAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
[[ -z "$LAN_IP" ]] && LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
[[ -z "$LAN_IP" ]] && LAN_IP="$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)"
[[ -z "$LAN_IP" ]] && LAN_IP="<本机IP>"

echo "==================== 接入信息（可直接复制） ===================="
echo "  配置文件 : $ENV_FILE"
echo "  URL      : http://${LAN_IP}:${PORT}${MCP_PATH_SHOW}"
echo "  请求头   : Authorization: Bearer ${TOKEN_SHOW}"
echo "  Token    : ${TOKEN_SHOW}"
echo "=============================================================="
echo
echo "如需放行防火墙： firewall-cmd --add-port=$PORT/tcp --permanent && firewall-cmd --reload"
echo "随时自检配置与连通性： sudo bash $DST_DIR/deploy/doctor.sh"
echo "卸载（含配置备份）： sudo bash $DST_DIR/deploy/uninstall.sh"
