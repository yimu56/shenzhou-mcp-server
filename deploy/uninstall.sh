#!/usr/bin/env bash
# 深舟 MCP Server 卸载脚本（systemd / Docker 两种部署方式都能清）
#
# 用法：
#   sudo bash deploy/uninstall.sh              # 交互确认后卸载（保留 .env 备份）
#   sudo bash deploy/uninstall.sh -y           # 不问，直接卸载
#   sudo bash deploy/uninstall.sh -y --purge-user     # 连系统用户 shenzhou 一起删
#   sudo bash deploy/uninstall.sh -y --no-backup      # 不备份配置，直接删
#   sudo bash deploy/uninstall.sh -y --keep-config    # 保留 /opt/shenzhou-mcp（只停服务）
#
# 说明：默认会把 /opt/shenzhou-mcp/.env 备份到 /root/shenzhou-mcp.env.bak.<时间戳>，
#       因为里面有平台密码和 MCP_AUTH_TOKEN，直接删掉不好找回。
set -euo pipefail

DST_DIR="${DST_DIR:-/opt/shenzhou-mcp}"
RUN_USER="shenzhou"
SERVICE="${SERVICE:-shenzhou-mcp}"
UNIT_PATH="/etc/systemd/system/${SERVICE}.service"
PORT="${MCP_PORT:-8765}"
BAK_DIR="${BAK_DIR:-}"

ASSUME_YES=0
PURGE_USER=0
DO_BACKUP=1
KEEP_CONFIG=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    -y|--yes)          ASSUME_YES=1 ;;
    --purge-user)      PURGE_USER=1 ;;
    --no-backup)       DO_BACKUP=0 ;;
    --keep-config)     KEEP_CONFIG=1 ;;
    -h|--help)
      sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "未知参数: $1（-h 查看用法）" >&2; exit 2 ;;
  esac
  shift
done

if [[ $EUID -ne 0 ]]; then
  echo "请用 root 执行（sudo bash deploy/uninstall.sh）" >&2
  exit 1
fi

# ---------------------------------------------------------------- 现状探测
HAS_SYSTEMD=0
HAS_DOCKER=0
command -v systemctl >/dev/null 2>&1 && [[ -f "$UNIT_PATH" ]] && HAS_SYSTEMD=1
if command -v docker >/dev/null 2>&1; then
  docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "$SERVICE" && HAS_DOCKER=1
fi
if [[ -d "$DST_DIR" ]]; then
  HAS_FILES=1
else
  HAS_FILES=0
fi

echo "检测结果："
echo "  systemd 服务 ${SERVICE}.service : $([[ $HAS_SYSTEMD -eq 1 ]] && echo 存在 || echo 未发现)"
echo "  Docker 容器  ${SERVICE}         : $([[ $HAS_DOCKER -eq 1 ]] && echo 存在 || echo 未发现)"
echo "  部署目录     ${DST_DIR}         : $([[ $HAS_FILES -eq 1 ]] && echo 存在 || echo 未发现)"
echo "  系统用户     ${RUN_USER}         : $(id -u "$RUN_USER" >/dev/null 2>&1 && echo 存在 || echo 未发现)"

if [[ $HAS_SYSTEMD -eq 0 && $HAS_DOCKER -eq 0 && $HAS_FILES -eq 0 ]]; then
  echo "没找到可卸载的东西，退出。"
  exit 0
fi

if [[ $ASSUME_YES -ne 1 ]]; then
  echo
  echo "即将执行："
  echo "  1) 停止并禁用 systemd 服务（如存在），删除 $UNIT_PATH"
  echo "  2) 停止并删除 Docker 容器（如存在）"
  [[ $DO_BACKUP -eq 1 ]] && echo "  3) 备份 $DST_DIR/.env 到 /root/"
  if [[ $KEEP_CONFIG -eq 1 ]]; then
    echo "  4) 保留 $DST_DIR（只停服务）"
  else
    echo "  4) 删除目录 $DST_DIR（含 venv、代码、配置）"
  fi
  [[ $PURGE_USER -eq 1 ]] && echo "  5) 删除系统用户 $RUN_USER"
  echo
  read -r -p "确认继续？输入 yes 执行，其它任意键取消: " REPLY
  [[ "$REPLY" == "yes" ]] || { echo "已取消。"; exit 0; }
fi

# ---------------------------------------------------------------- 备份配置
if [[ $DO_BACKUP -eq 1 && -f "$DST_DIR/.env" ]]; then
  BAK_DIR="${BAK_DIR:-/root}"
  if [[ ! -d "$BAK_DIR" || ! -w "$BAK_DIR" ]]; then
    BAK_DIR="/var/backups"
    mkdir -p "$BAK_DIR"
  fi
  TS="$(date +%Y%m%d-%H%M%S)"
  BAK="$BAK_DIR/shenzhou-mcp.env.bak.$TS"
  cp -p "$DST_DIR/.env" "$BAK"
  chmod 600 "$BAK"
  echo "==> 已备份配置到 $BAK"

  # 凭据库（员工 → 下游账号映射）与主密钥必须一并备份，否则需要全部重新绑定
  for item in credentials.json credentials.key; do
    if [[ -f "$DST_DIR/data/$item" ]]; then
      cp -p "$DST_DIR/data/$item" "$BAK_DIR/shenzhou-mcp.$item.bak.$TS"
      chmod 600 "$BAK_DIR/shenzhou-mcp.$item.bak.$TS"
      echo "    已备份 $item 到 $BAK_DIR/shenzhou-mcp.$item.bak.$TS"
    fi
  done
fi

# ---------------------------------------------------------------- 停 systemd
if [[ $HAS_SYSTEMD -eq 1 ]]; then
  echo "==> 停止并禁用 ${SERVICE}"
  systemctl stop "$SERVICE" 2>/dev/null || true
  systemctl disable "$SERVICE" 2>/dev/null || true
  rm -f "$UNIT_PATH"
  systemctl daemon-reload
  systemctl reset-failed "$SERVICE" 2>/dev/null || true
  echo "    已删除 $UNIT_PATH"
fi

# 兜底：即便没有 unit 文件，也清掉可能残留的同名进程
if pgrep -f "${DST_DIR}/server.py" >/dev/null 2>&1; then
  echo "==> 发现残留进程，终止之"
  pkill -f "${DST_DIR}/server.py" || true
  sleep 1
  pkill -9 -f "${DST_DIR}/server.py" 2>/dev/null || true
fi

# ---------------------------------------------------------------- 停 Docker
if [[ $HAS_DOCKER -eq 1 ]]; then
  echo "==> 停止并删除容器 ${SERVICE}"
  docker stop "$SERVICE" >/dev/null 2>&1 || true
  docker rm -f "$SERVICE" >/dev/null 2>&1 || true
  if docker image inspect shenzhou-mcp:1.0.0 >/dev/null 2>&1; then
    read -r -p "是否同时删除镜像 shenzhou-mcp:1.0.0？(y/N) " ANS || ANS="n"
    [[ "$ANS" =~ ^[Yy]$ ]] && docker rmi shenzhou-mcp:1.0.0 >/dev/null 2>&1 && echo "    镜像已删除"
  fi
fi

# ---------------------------------------------------------------- 删目录
if [[ $KEEP_CONFIG -eq 1 ]]; then
  echo "==> 按 --keep-config 要求保留 $DST_DIR"
elif [[ -d "$DST_DIR" ]]; then
  echo "==> 删除目录 $DST_DIR"
  rm -rf "$DST_DIR"
fi

# ---------------------------------------------------------------- 删用户
if [[ $PURGE_USER -eq 1 ]]; then
  if id -u "$RUN_USER" >/dev/null 2>&1; then
    echo "==> 删除系统用户 $RUN_USER"
    userdel "$RUN_USER" 2>/dev/null || true
    # 该用户是 no-create-home 的系统账号，一般不残留家目录；有则一并清掉
    [[ -d "/home/$RUN_USER" ]] && rm -rf "/home/$RUN_USER"
  else
    echo "==> 用户 $RUN_USER 不存在，跳过"
  fi
else
  echo "==> 保留系统用户 $RUN_USER（如需删除：userdel $RUN_USER）"
fi

# ---------------------------------------------------------------- 防火墙
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  if firewall-cmd --list-ports 2>/dev/null | grep -q "${PORT}/tcp"; then
    read -r -p "是否关闭防火墙端口 ${PORT}/tcp？(y/N) " ANS || ANS="n"
    [[ "$ANS" =~ ^[Yy]$ ]] && firewall-cmd --remove-port="${PORT}/tcp" --permanent >/dev/null && firewall-cmd --reload >/dev/null && echo "    端口 ${PORT}/tcp 已关闭"
  fi
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  if ufw status 2>/dev/null | grep -q "${PORT}/tcp"; then
    read -r -p "是否关闭防火墙端口 ${PORT}/tcp？(y/N) " ANS || ANS="n"
    [[ "$ANS" =~ ^[Yy]$ ]] && ufw delete allow "${PORT}/tcp" >/dev/null && echo "    端口 ${PORT}/tcp 已关闭"
  fi
fi

# ---------------------------------------------------------------- 收尾自检
echo
echo "==> 卸载完成，自检："
systemctl list-unit-files 2>/dev/null | grep -q "^${SERVICE}" && echo "  [警告] systemd 单元仍存在" || echo "  [OK] systemd 单元已清除"
[[ -d "$DST_DIR" ]] && echo "  [提示] 目录仍保留：$DST_DIR" || echo "  [OK] 部署目录已删除"
command -v docker >/dev/null 2>&1 && { docker ps -a --format '{{.Names}}' | grep -qx "$SERVICE" && echo "  [警告] 容器仍存在" || echo "  [OK] 容器已清除"; }
curl -s --max-time 2 "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1 && echo "  [警告] ${PORT} 端口仍有服务响应（可能被其它程序占用）" || echo "  [OK] ${PORT} 端口已无监听"
echo
echo "别忘了：到 WorkBuddy 企业版后台把「深舟数据采集平台」这个自定义 MCP 连接器停用/删除。"
