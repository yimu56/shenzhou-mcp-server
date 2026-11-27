# 深舟数据采集平台 MCP Server

把「深信服深舟数据采集平台」（MCP Server 侧实测版本 3.0.5.11）封装成 MCP Server，
供 **WorkBuddy 企业版后台 → 自定义 MCP 连接器** 接入。部署形态是 Linux 上的一个常驻
HTTP 服务（streamable-http），企业版后台只需要填一个 URL + 一个 Bearer Token。

平台地址、账号、密码全部通过 `.env` 的 `SZ_BASE_URL` / `SZ_USERNAME` / `SZ_PASSWORD`
配置，仓库内只保留占位符，不含任何真实环境信息。

---

## 1. 从抓包中还原出的关键机制

| 环节 | 实测结论 |
| --- | --- |
| 登录 | `POST /api/v1/users/login`，body `{"username","password"}`，**password 必须先做 RSA 加密** |
| 加密方式 | 前端 `window.rsaPublicKey`（RSA-4096，公钥由首页 HTML 注入） + **PKCS#1 v1.5** + Base64，密文固定 684 字符 |
| 公钥获取 | 不是写死在 JS bundle 里，而是 `GET /` 的 HTML 里 `window.rsaPublicKey='...'`；本服务**每次启动动态抓取**，抓不到才用内置兜底值（兼容平台升级换密钥） |
| 鉴权 | 登录成功后服务端 `Set-Cookie` 下发 `mysession`（gorilla/sessions）+ `ctoken`（JWT），后续接口靠 **Cookie** 鉴权；`Authorization` 头反而无效 |
| 返回结构 | 统一 `{"code":0,"data":...,"message":"OK"}`；`code!=0` 即业务失败；会话失效返回 HTTP 401 |
| 分页参数 | `pageNumber` / `pageSize`（不是 page/pageSize） |
| 存储类型 | `storageType` = `source` / `destination`；`subtype` = `fileStore` / `localDir` / `objectStore`（大小写敏感，写错直接 `10101 请求参数错误`） |
| 坑 1 | `GET /api/v1/operation-logs` 要求 **pageSize 必须是 10 的整数倍**，否则报参数错误（本服务自动向上取整） |
| 坑 2 | `GET /api/v1/alarm-manager/alarms` 传 `type=` 会报参数错误（该版本后端不支持类型过滤），本服务只传实测可用参数 |
| 坑 3 | `GET /api/v1/task-manager/tasks/query-task-history` 四个条件全部必填：`taskScheduleId` + `taskScheduleResult`（`all`/`failed`）+ `orderBy`（`startTime`）+ `direction`（`ASC`/`DESC`）；缺任意一项报 `10101`，只给前两项报 `20306 数据库异常`。工具已按实测组合给出默认值，只需传 `task_id` |
| 新增存储 | `POST /api/v1/storage-manage/storages`，body `{storageId:"",name,remarks,storageType,subtype,userScope,userIds,content}`；前端在创建前会先 `POST /api/v1/storage-manage/storages/connection` 试连 |
| 敏感字段加密 | CIFS 的 `password`、S3 的 `secretKey` 与登录密码用同一把公钥加密后提交（密文同为 684 字符），平台只存密文 |
| 坑 4 | `DELETE /api/v1/storage-manage/storages` 的 `storageIds` **必须放 JSON body**，放 query 报 `10102 获取请求参数错误` |
| 存储 content 结构 | 源端文件存储只支持 CIFS（自动带 `protocolVersion`），NFS 仅目标端；对象存储 `content.type` 固定 `S3`，`agreement` 取 `http`/`https` |

> 说明：接口从平台前端 bundle（Vite 构建，入口 `assets/index.*.js` + 42 个按需 chunk，共约 1.5 MB）里
> 提取，并对真实平台逐个验证。共整理出 **98 个接口**（方法 × 路径，含 8 个文件下载/上传类接口），
> 完整清单见下方「接口全景」。写操作请求体字段均来自前端组件源码，非猜写。

### 接口全景（98 个接口）

除 `/version` 外，所有路径都相对 baseURL `/api/v1`；GET 的 `params` 走查询串，
POST/PUT/DELETE 的 `params`/`data` 走 JSON body。`●` = 已封装成 MCP 工具，`○` = 仅通过
`sz_api_call` 透传（字段提示见「说明」列）。

| 方法 | 路径 | 说明 | 封装 |
| --- | --- | --- | --- |
| GET | `/version` | 版本/构建号（无 code 包裹，直接返回 JSON） | ● |
| GET | `/` | 首页 HTML，注入 `window.rsaPublicKey` | ●(内部) |
| POST | `/users/login` | 登录，body `{username,password(RSA)}` | ●(内部) |
| POST | `/users/logout` | 登出 | ●(内部) |
| GET | `/users` | 当前登录用户信息 | ● |
| GET | `/users/list` | 账号列表（分页） | ● |
| GET | `/users/base-list` | 账号精简清单 | ● |
| POST | `/users` | 新建账号 | ○ |
| PUT | `/users/{id}` | 更新单个账号 | ○ |
| DELETE | `/users/{id}` | 删除账号 | ○ |
| GET | `/users/ad-import/groups` | AD 域组清单 | ● |
| GET | `/users/ad-import/users` | AD 域用户清单 | ● |
| GET | `/users/ad-import/group-users` | 指定组的用户（需 domain/group 参数） | ○ |
| POST | `/users/ad-import/users` | 导入 AD 用户 | ○ |
| POST | `/users/verify` | 校验用户/密码（登录页调用） | ○ |
| GET | `/qrcode` | 登录二维码 | ○ |
| POST | `/qrcode/verify` | 二维码扫码验证 | ○ |
| GET | `/task-manager/tasks` | 任务列表（分页/过滤） | ● |
| POST | `/task-manager/tasks` | 新建任务 | ○ |
| PUT | `/task-manager/tasks` | 更新任务 | ○ |
| DELETE | `/task-manager/tasks` | 删除任务 | ○ |
| GET | `/task-manager/tasks/query-task-count` | 任务数量统计 | ● |
| GET | `/task-manager/tasks/{id}/query-task-info` | 任务详情 | ● |
| GET | `/task-manager/tasks/query-task-history` | 执行历史（四参必填，见坑 3） | ● |
| POST | `/task-manager/tasks/action/run` | 立即运行，body `{taskIds:[...]}` | ● |
| POST | `/task-manager/tasks/actionTask` | 批量任务动作（启动/停止/删除） | ○ |
| POST | `/task-manager/tasks/bound-agent-offline` | 绑定 Agent 离线标记 | ○ |
| POST | `/task-manager/batch-tasks` | 批量任务（跨任务操作） | ○ |
| GET | `/task-manager/strategy` | 备份策略列表 | ● |
| POST | `/task-manager/strategy` | 新建策略 | ○ |
| PUT | `/task-manager/strategy/{strategyId}` | 更新策略 | ○ |
| DELETE | `/task-manager/strategy` | 删除策略 | ○ |
| GET | `/storage-manage/storages` | 存储列表（需 storageType+subtype） | ● |
| POST | `/storage-manage/storages` | 新建存储 | ● |
| DELETE | `/storage-manage/storages` | 删除存储，body `{storageIds:[...]}` | ● |
| GET | `/storage-manage/storages/{storageId}` | 存储详情 | ● |
| GET | `/storage-manage/storages/overview` | 存储总览 | ● |
| GET | `/storage-manage/storages/base-list` | 存储精简清单（需 storageType） | ● |
| GET | `/storage-manage/storages/local-dir-list` | 本地目录清单 | ● |
| GET | `/storage-manage/storages/{deviceId}/list-directories` | 列 Agent 目录 | ● |
| POST | `/storage-manage/storages/connection` | 测试存储连通性 | ● |
| POST | `/storage-manage/storages/{id}/connection` | 按 ID 试连 | ○ |
| POST | `/storage-manage/batch-storages` | 批量存储操作 | ○ |
| GET | `/agent/agent-manager` | Agent 列表 | ● |
| PUT | `/agent/agent-manager` | 更新/重命名 Agent，body `{agentId,newAgentName}` | ● |
| DELETE | `/agent/agent-manager` | 删除 Agent，body `{agentIds:[...]}` | ● |
| GET | `/agent/agent-manager/overview` | Agent 概览 | ● |
| PUT | `/agent/agent-manager/assign` | 分配 Agent，body `{agentIds:[...]}` | ● |
| POST | `/agent/agent-manager/upgrade` | 升级 Agent，body `{agentIds:[...]}` | ● |
| GET | `/agent/config-manager` | Agent 全局配置 | ● |
| PUT | `/agent/config-manager` | 更新 Agent 全局配置 | ○ |
| GET | `/agent/installer-manager` | 安装包信息 | ● |
| PUT | `/agent/installer-manager` | 更新安装包 | ○ |
| DELETE | `/agent/installer-manager` | 删除安装包 | ○ |
| GET | `/agent/installer-manager/download` | 下载安装包（文件） | ○ |
| GET | `/agent/get-logs` | 下载 Agent 日志（文件，body `{agentId}`） | ○ |
| GET | `/alarm-manager/alarm/overview` | 告警概览 | ● |
| GET | `/alarm-manager/alarm/count` | 告警计数 | ● |
| GET | `/alarm-manager/alarms` | 告警明细 | ● |
| PUT | `/alarm-manager/alarms` | 标记已处理，body `{alarmIds:[...],view}` | ● |
| DELETE | `/alarm-manager/alarms` | 删除告警（按时间范围） | ○ |
| GET | `/alarm-manager/ignore` | 忽略规则 | ● |
| POST | `/alarm-manager/ignore` | 新建忽略规则 | ○ |
| GET | `/alarm-manager/ignore-object` | 可忽略对象 | ● |
| GET | `/alarm-manager/same-alarms` | 同源告警 | ● |
| GET | `/alarm-manager/notice` | 邮件通知配置 | ● |
| POST | `/alarm-manager/notice` | 更新通知配置 | ○ |
| GET | `/alarm-manager/email-server` | SMTP 配置 | ● |
| POST | `/alarm-manager/email-server` | 更新 SMTP | ○ |
| POST | `/alarm-manager/email-sample` | 发送测试邮件 | ● |
| GET | `/compress-manager/strategy` | 压缩策略列表 | ● |
| POST | `/compress-manager/strategy` | 新建压缩策略 | ○ |
| PUT | `/compress-manager/strategy` | 更新压缩策略 | ○ |
| DELETE | `/compress-manager/strategy` | 删除压缩策略 | ○ |
| GET | `/compress-manager/images` | 压缩图片列表 | ○ |
| DELETE | `/compress-manager/images` | 删除压缩图片 | ○ |
| POST | `/compress-manager/images/upload` | 上传压缩图片（multipart） | ○ |
| GET | `/compress-manager/images/download` | 下载压缩图片（文件） | ○ |
| GET | `/compress-manager/images/preview` | 预览压缩图片 | ○ |
| GET | `/tag-manager/strategy` | 标签策略列表 | ● |
| POST | `/tag-manager/strategy` | 新建标签策略 | ○ |
| PUT | `/tag-manager/strategy` | 更新标签策略 | ○ |
| DELETE | `/tag-manager/strategy` | 删除标签策略 | ○ |
| POST | `/tag-manager/strategy/auto-tag` | 自动打标签 | ○ |
| GET | `/operation-logs` | 操作日志（pageSize 须 10 的倍数） | ● |
| DELETE | `/operation-logs` | 删除日志，body `{ids:[...]}` | ● |
| POST | `/operation-logs/export` | 导出日志（返回 blob 文件） | ○ |
| GET | `/operation-logs/{id}` | 日志详情 | ● |
| GET | `/settings/global-setting` | 全局设置 | ● |
| GET | `/settings/platform-name` | 平台名称 | ● |
| POST | `/settings/platform-name` | 修改平台名称，body `{platformName}` | ● |
| GET | `/settings/platform-adders` | 平台地址清单 | ● |
| GET | `/settings/ad-auth` | AD 域认证配置 | ● |
| GET | `/settings/ad-auth/dns` | AD 域 DNS | ● |
| POST | `/settings/ad-auth/dns` | 设置 AD 域 DNS | ○ |
| POST | `/settings/ad-auth/join` | 加入 AD 域 | ○ |
| POST | `/settings/ad-auth/leave` | 离开 AD 域 | ○ |
| PUT | `/settings/ad-auth/account` | 更新 AD 账号 | ○ |

---

## 2. 目录结构

```
shenzhou-mcp/
├── server.py              # MCP Server 主体：41 个工具 + 鉴权装配 + /healthz
├── app/client.py          # 深舟 API 客户端：RSA 登录、Cookie 会话、401 自动重登
├── app/auth.py            # 鉴权层：令牌载体识别、静态/员工令牌、身份缓存、401 诊断
├── app/credentials.py     # 加密凭据库：平台用户 → 下游账号（XOR + HMAC，原子写）
├── app/pool.py            # 按身份池化下游客户端 + 模块级 client 代理
├── app/ownership.py       # 归属校验：userScope/userInfos，越权拒绝并列出可用项
├── app/audit.py           # 审计日志：一次工具调用一行
├── app/credctl.py         # 凭据库管理 CLI（add/list/enable/disable/remove/import/menu）
├── data/                  # 凭据库与主密钥（700，运行时生成，已在 .gitignore）
├── requirements.txt       # 已锁定实测版本（mcp 精确锁 1.30.0）
├── .env.example           # 配置模板（只有占位值，复制为 .env 后填写）
├── .gitignore             # 忽略 .env / __pycache__ 等
├── ruff.toml              # 静态检查配置（只启用核心规则）
├── LICENSE                # MIT License（版权署名 yimu56）
├── .github/workflows/ci.yml   # CI：语法检查 + ruff + 十一个离线单测（3.12 / 3.13）
├── Dockerfile / docker-compose.yml
├── deploy/
│   ├── install.sh         # 一键安装（建用户 + venv + systemd + 生成 token）
│   ├── uninstall.sh       # 一键卸载（systemd / Docker 都能清，自动备份 .env）
│   ├── doctor.sh          # 自检：直接打印 URL/Token + 逐项检查配置与连通性
│   ├── fix-crlf.sh        # 换行符修复（Windows 上编辑过脚本时用）
│   └── shenzhou-mcp.service
└── tests/
    ├── smoke_test.py          # 端到端冒烟测试（MCP 客户端 → 真平台）
    ├── test_client.py         # 客户端离线单测（假 Session，不联网）
    ├── test_create_storage.py # 新增存储离线单测（假 client）
    ├── test_delete_storage.py # 删除存储离线单测（假 client）
    ├── test_write_actions.py  # 写操作离线单测（任务运行/告警处理/Agent 管理/日志删除等，假 client）
    ├── test_task_history.py   # 任务历史参数组合离线单测（假 client）
    └── test_auth.py           # 鉴权层离线单测（假 HTTP，不联网）
```

---

## 3. 部署到 Linux MCP Server

### 方式 A：一键脚本（推荐，systemd 常驻）

```bash
# 把整个 shenzhou-mcp 目录上传到 Linux，例如 /root/shenzhou-mcp
# 若从 Windows 上传过并改过脚本，先修一次换行（包内脚本本身已是 LF）：
#   bash /root/shenzhou-mcp/deploy/fix-crlf.sh
sudo bash /root/shenzhou-mcp/deploy/install.sh
# 然后按提示修改 /opt/shenzhou-mcp/.env（至少确认 SZ_BASE_URL / SZ_PASSWORD）
sudo systemctl restart shenzhou-mcp
journalctl -u shenzhou-mcp -f        # 看日志
curl http://127.0.0.1:8765/healthz   # 应返回 {"ok":true,...}
```

脚本会自动：建 `shenzhou` 系统用户 → 部署到 `/opt/shenzhou-mcp` → 建 venv 装依赖 →
生成随机 `MCP_AUTH_TOKEN` 写进 `.env` → 生成启动包装器 `run.sh` → 装并启动 `shenzhou-mcp.service`。

- `run.sh` 是启动入口（systemd 的 `ExecStart` 指向它）：有 `.venv` 就用 `.venv/bin/python`，
  没有就回退系统 `python3`，因此 venv 建不起来时服务依然能跑。
- venv 创建失败（Debian/Ubuntu 常见的缺 `ensurepip`）时，脚本会自动 `apt/dnf/yum` 装
  `python3.X-venv` 并重试；仍失败则改用 `pip --break-system-packages` 直接装到系统 Python。
- 重复执行是安全的：已存在的 `.env`（含 token）不会被覆盖，但会自动修复两类历史问题——
  CRLF 行尾、以及被拼进值里的行内注释（如 `MCP_PATH=/mcp# 说明`，python-dotenv 会把它整串当值）。
- **安装结束会直接打印真实 `URL` 和 `Token`**（不再输出 `$(grep ...)` 这类占位），可直接复制到企业版后台。

### 自检（不用手工翻配置）

```bash
sudo bash /opt/shenzhou-mcp/deploy/doctor.sh
```

一次性给出：配置文件是否健康（CRLF、行内注释污染、`MCP_PATH` 合法性、token 长度、凭据是否仍是占位值）、
venv/Python 版本、服务是否 active、`/healthz` 是否通、MCP 端点鉴权是否生效、深舟平台是否可达，
最后打印可直接复制的 URL 与 Token。会自动识别 `streamable-http` 与 `sse` 两种传输，退出码 0 表示全通过。

### 方式 B：Docker

```bash
cd shenzhou-mcp
cp .env.example .env && vi .env        # 改平台地址/密码/token
docker compose up -d --build
docker compose logs -f
```

### 方式 C：手动（已有 Python 3.10+）

```bash
cd shenzhou-mcp
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env && vi .env
python server.py
```

### 放行端口

```bash
firewall-cmd --add-port=8765/tcp --permanent && firewall-cmd --reload   # CentOS/RHEL
ufw allow 8765/tcp                                                      # Ubuntu
```

> 关键前提：**MCP Server 必须能直连 `SZ_BASE_URL` 指向的平台地址**（同一个内网或已放通路由）。
> 部署后先在服务器上 `curl -k "$SZ_BASE_URL/version"` 验证连通性。

---

## 4. 在 WorkBuddy 企业版后台发布

1. 进入企业版后台 → **连接器 / MCP 管理** → 新增「自定义 MCP（HTTP）」。
2. 填写：

   | 字段 | 值 |
   | --- | --- |
   | 名称 | 深舟数据采集平台 |
   | 类型 | HTTP / Streamable HTTP |
   | URL | `http://<MCP Server IP>:8765/mcp` |
   | 请求头 | `Authorization: Bearer <MCP_AUTH_TOKEN>` |

   > `Authorization` 的 scheme 大小写不敏感；若后台不方便设置该头，也可改用 `X-API-Key: <token>`。

3. 保存后后台会拉取工具列表，正常应看到 **41 个工具**（都以 `sz_` 开头）。
4. 若后台只支持 SSE，把 `.env` 里 `MCP_TRANSPORT=sse`，URL 改成 `http://<IP>:8765/sse` 后重启。

> 企业版后台若强制要求 HTTPS，可在前面挂一层 Nginx 反代并加证书：
> `location /mcp { proxy_pass http://127.0.0.1:8765/mcp; proxy_http_version 1.1; proxy_set_header Connection ""; proxy_buffering off; proxy_read_timeout 3600s; }`

### 鉴权方式

服务同时支持两条通道，按顺序判定，任一条通过即放行：

| 顺序 | 通道 | 载体 | 用途 | 开关 |
| --- | --- | --- | --- | --- |
| 1 | 静态令牌 | `Authorization: Bearer <MCP_AUTH_TOKEN>`、裸 `Authorization`、`X-API-Key`、`X-MCP-Token`、`?token=` | 运维、冒烟、灰度期旧连接器 | `ALLOW_STATIC_TOKEN=1`，切换完成后置 `0` |
| 2 | 员工 access_token | `X-Oneid-Access-Token`（WorkBuddy 自建应用免授权实测头）、`X-Access-Token`、`X-Auth-Token`、`Authorization: Bearer <员工令牌>` | 员工按自身身份访问 | 填齐 `WB_ACCOUNT_ID` / `WB_CLIENT_ID` / `WB_CLIENT_SECRET` 即开启 |
| 3 | 都没配置 | — | 保持原行为（无鉴权） | 启动时打 WARNING |

- `Basic` / `Digest` / `Negotiate` 等 scheme 一律拒绝，不会被当成令牌。
- 员工令牌校验：`POST {WB_OAUTH_BASE}/authz/oidc/v2/{WB_ACCOUNT_ID}/introspect`，要求 `active=true` 且 `tid` 等于 `WB_TENANT_ID`（默认取 `WB_ACCOUNT_ID`）；随后 `GET .../userinfo` 取 `alias_id` / `username` / `email` / `sub`。
- 校验结果按 `sha256(token)` 缓存（默认 300s、容量 1024）；失败结果缓存 30s，避免错误令牌反复打身份服务。
- 身份**逐请求**解析，不写入 MCP 会话；调用 `sz_whoami` 可随时确认当前身份。
- 静态令牌在灰度期仍映射到 `.env` 里的下游账号（当前为 admin），员工令牌的下游凭据映射在后续阶段接入。

401 会自证原因：

```json
{"error":"unauthorized","reason":"introspect-inactive","carrier":"oneid","mode":"static+employee","hint":"令牌未通过 introspect（inactive 或用户不存在）"}
```

同时日志打一行诊断（头值已打码）：

```text
401 POST /mcp carrier=oneid mode=static+employee reason=introspect-inactive ua='WorkBuddy/1.0' headers=[accept=***(len=96), x-oneid-access-token=***(len=64)]
```

常见 `reason`：`no-token`（没带令牌）、`static-disabled`（静态令牌已关）、`introspect-inactive`（令牌过期或无效）、`tenant-mismatch`（企业 ID 不一致）、`introspect-error`（服务到 `oauth2.account.tencent.com` 不通）。

### 卸载 / 回滚

```bash
sudo bash /opt/shenzhou-mcp/deploy/uninstall.sh      # 交互确认，默认先备份 .env
```

脚本会自动探测实际部署形态（systemd 单元 / Docker 容器 / 裸跑进程）并对应清理：

| 动作 | 说明 |
| --- | --- |
| 备份 `.env` | 默认复制到 `/root/shenzhou-mcp.env.bak.<时间戳>`（含平台密码与 MCP token，权限 600；`/root` 不可写时落到 `/var/backups`） |
| 停服务 | `systemctl stop/disable` + 删除 unit + `daemon-reload`；顺带杀掉残留的 `server.py` 进程 |
| 清容器 | `docker stop/rm -f`，可选是否删镜像 `shenzhou-mcp:1.0.0` |
| 删目录 | 删除 `/opt/shenzhou-mcp`（含 venv、代码、配置） |
| 删用户 | 默认保留 `shenzhou` 账号，加 `--purge-user` 才删 |
| 防火墙 | 交互式询问是否关闭 8765 端口（firewalld / ufw 自动识别） |

常用参数：

```bash
sudo bash deploy/uninstall.sh -y                  # 全自动，不询问
sudo bash deploy/uninstall.sh -y --no-backup      # 不备份直接删（谨慎）
sudo bash deploy/uninstall.sh -y --keep-config    # 只停服务，保留 /opt/shenzhou-mcp
sudo bash deploy/uninstall.sh -y --purge-user     # 连系统用户一起删
```

脚本结尾会自检并打印 systemd 单元 / 目录 / 容器 / 端口 的清理结果。**最后别忘了去企业版后台把「深舟数据采集平台」这个连接器停用或删除**，否则后台会一直报连不上。

---

## 5. 工具清单（41 个）

所有工具返回的都是一个 JSON 对象：`ok=true` 表示成功，`ok=false` 表示失败并一定带 `error`
（可能还有 `code` / `paramsSent` / `stage`）。模型的系统提示词里也写明了这条约定，避免把
平台报错当成正常数据继续推断。

| 工具 | 说明 |
| --- | --- |
| `sz_system_info` | 版本/构建号/平台名 + 当前登录账号与角色（连通用它自检） |
| `sz_whoami` | 当前 MCP 调用者身份：鉴权模式、令牌载体、alias_id/username/email/sub（联调排障） |
| `sz_dashboard` | 总览看板：任务统计 + 存储概览 + Agent 在线 + 告警汇总（一次拿全） |
| `sz_list_tasks` | 任务列表（分页/关键字/排序/调度状态与结果过滤） |
| `sz_task_count` | 任务数量统计（运行中/等待/失败/压缩前后容量） |
| `sz_task_detail` | 按任务 ID 查详情 |
| `sz_task_history` | 任务执行历史（按任务 ID 查，支持只看失败；参数组合见坑 3） |
| `sz_run_task` | **立即运行任务**（手动触发，body `{taskIds:[...]}`） |
| `sz_list_strategies` | 备份策略列表 |
| `sz_list_storages` | 存储列表（source/destination × fileStore/localDir/objectStore） |
| `sz_storage_overview` | 存储总览（绑定/在线状态计数） |
| `sz_storage_options` | 已配置存储精简清单 + 本地目录清单（取 ID 用） |
| `sz_storage_detail` | 按存储 ID 查完整配置详情 |
| `sz_list_directories` | 列出 Agent 上某目录下的子目录（构造本地目录存储用） |
| `sz_create_storage` | **新增存储**（CIFS/NFS/S3；密码与 secretKey 自动 RSA 加密，支持可选试连 + dry_run） |
| `sz_delete_storage` | **删除存储**（按 ID 或名称；支持 dry_run 演练、绑定任务保护、force 强删） |
| `sz_list_agents` | Agent 列表 |
| `sz_agent_overview` | Agent 在线/离线数量 |
| `sz_agent_config` | Agent 全局配置（日志上传/保留/配额/自动升级） |
| `sz_agent_installer` | Agent 安装包版本信息 |
| `sz_agent_assign` | **分配 Agent 给任务**（body `{agentIds:[...]}`） |
| `sz_agent_upgrade` | **触发 Agent 在线升级**（body `{agentIds:[...]}`） |
| `sz_agent_delete` | **删除 Agent**（body `{agentIds:[...]}`） |
| `sz_agent_rename` | **重命名 Agent**（body `{agentId, newAgentName}`） |
| `sz_alarm_summary` | 告警汇总（未处理总数 + 三级明细） |
| `sz_list_alarms` | 告警明细列表（状态/等级/视图过滤） |
| `sz_mark_alarms` | **标记告警已处理**（body `{alarmIds:[...], view}`） |
| `sz_test_email` | **发送测试告警邮件**（验证 SMTP 配置） |
| `sz_alarm_ignore_config` | 忽略规则 + 可忽略对象 + 同源告警 |
| `sz_alarm_notify_config` | 邮件通知 + SMTP 配置（密码脱敏） |
| `sz_policies` | 压缩策略 + 标签策略 |
| `sz_operation_logs` | 操作审计日志（pageSize 自动对齐 10 的倍数） |
| `sz_operation_log_detail` | 按 ID 查单条操作日志详情 |
| `sz_delete_operation_logs` | **删除操作日志**（body `{ids:[...]}`） |
| `sz_list_users` | 账号列表（本地 + AD 导入） |
| `sz_global_settings` | 全局设置 + 平台名称 + 平台地址 |
| `sz_set_platform_name` | **修改平台名称**（body `{platformName}`） |
| `sz_ad_auth` | AD 域认证配置 + DNS |
| `sz_ad_groups` | AD 域组清单（导入 AD 用户用） |
| `sz_ad_users` | AD 域用户清单（导入 AD 用户用） |
| `sz_api_call` | **通用 REST 透传**：GET/POST/PUT/DELETE 任意 `/api/v1/**`，覆盖未封装的读写接口 |

### 写操作怎么用

已封装的写工具（字段均来自前端 bundle 实测）：`sz_create_storage`、`sz_delete_storage`、
`sz_run_task`、`sz_mark_alarms`、`sz_test_email`、`sz_agent_assign`、`sz_agent_upgrade`、
`sz_agent_delete`、`sz_agent_rename`、`sz_delete_operation_logs`、`sz_set_platform_name`。
其余写接口（新建任务/策略/账号、AD 加域、压缩图片上传等）建议走 `sz_api_call`，路径与
body 字段见第 1.2 节接口全景：

```json
// 测试存储连通性（按 ID，或对完整报文试连）
{"method":"POST","path":"/api/v1/storage-manage/storages/connection","body":{"storageIds":["<id>"]}}

// 批量任务动作（启动/停止/删除，具体字段以任务详情为准）
{"method":"POST","path":"/api/v1/task-manager/tasks/actionTask","body":{...}}

// 删除告警（按时间范围）
{"method":"DELETE","path":"/api/v1/alarm-manager/alarms","body":{...}}
```

**新增存储**用 `sz_create_storage`。抓包里 CIFS 的 `password` 与 S3 的 `secretKey` 是前端用
`window.rsaPublicKey` 加密后提交的（JSEncrypt 默认 PKCS#1 v1.5，4096 位密钥 → 684 字符密文），
工具内部用同一个公钥做同样加密，**传明文即可**，返回体里也只回显密文长度：

```json
// 目标端对象存储（对应抓包里的对象存储示例）
{"storage_type":"destination","subtype":"objectStore","name":"EDS",
 "address":"10.0.1.10:12001","bucket_name":"shenzhou",
 "access_key":"<access-key>","secret_key":"<明文>","agreement":"http"}

// 目标端 NFS
{"storage_type":"destination","subtype":"fileStore","name":"NFS-池","fs_type":"NFS","share_path":"10.0.1.10:/data"}

// 源端 CIFS（自动补 protocolVersion，默认 3.0）
{"storage_type":"source","subtype":"fileStore","name":"源端CIFS","address":"10.0.1.11",
 "share_name":"share","user_name":"admin","password":"<明文>"}
```

**默认不试连**（`test_connection=false`）：平台在「创建前」调用 `/storages/connection` 时只接受
自己的报文形态，本工具的 payload 未必被接受，一旦被拒就会把可用的存储误判成不可用。
需要预检时显式传 `test_connection=true`：若平台只报参数校验错误（`10101`/`10102`），工具会跳过
试连继续创建，并在返回体顶层给出 `connectionWarning`；只有真正的连接失败才会中止。
`dry_run=true` 只看将要提交的报文（密钥已脱敏）。
本地目录（localDir）依赖 Agent 的 `deviceID` 与目录清单，需要用 `content` 参数透传平台结构。

**删存储**同样用封装工具，不要手搓 `sz_api_call`（`storageIds` 放 query 会报 `10102 获取请求参数错误`，
必须放 body）：

```json
// 1) 先演练，只看命中谁
{"name":"EDS","dry_run":true}

// 2) 确认后真删（按 ID 最稳）
{"storage_ids":["<storage-id>"]}
```

`sz_delete_storage` 的几条保护：同名多命中时返回候选清单而不删；ID 不存在则整体中止；
已绑定任务的存储（`taskBound=1`）默认拒绝，需显式 `force=true`。

不放心就让 AI 只在只读模式下干活：`.env` 里设 `SZ_READ_ONLY=1`，`sz_api_call` /
`sz_create_storage` / `sz_delete_storage` 都会被拦下（只允许 GET）。

---

## 6. 多用户隔离（身份 → 凭据 → 归属）

### 6.1 分层职责

| 层 | 文件 | 职责 | 不做什么 |
| --- | --- | --- | --- |
| 认证 | `app/auth.py` | 识别令牌载体、校验员工令牌、逐请求给出身份 | 不查业务数据 |
| 凭据 | `app/credentials.py`、`app/pool.py` | 身份 → 下游账号，按身份池化客户端 | 不做权限判断 |
| 归属 | `app/ownership.py` | 读/写前确认资源属于当前账号 | 不改平台数据 |
| 审计 | `app/audit.py` | 一次工具调用一行 | 不记录明文令牌 |

### 6.2 绑定员工与下游账号

匹配键顺序固定：`alias_id → username → email → sub`，大小写不敏感，命中即用。命令在部署目录执行：

```bash
cd /opt/shenzhou-mcp
sudo -u shenzhou .venv/bin/python -m app.credctl add --user 'yimu56' --sz-user test
sudo -u shenzhou .venv/bin/python -m app.credctl list
sudo -u shenzhou .venv/bin/python -m app.credctl disable --user yimu56
sudo -u shenzhou .venv/bin/python -m app.credctl remove --user yimu56
sudo -u shenzhou .venv/bin/python -m app.credctl import --csv users.csv   # platform_user,sz_username,password[,base_url,note]
sudo -u shenzhou .venv/bin/python -m app.credctl                          # 交互式菜单
```

- 密码默认交互输入（不回显、不进 shell 历史）；脚本场景用 `--password-stdin`。
- 保存前默认真实登录一次下游验证，失败不落库；`--force` 可强制保存。
- 未绑定用户调用任何工具会返回 `reason=credential-not-bound`，`hint` 里是可直接执行的 `credctl add` 命令。
- 凭据库每次调用重读文件，改映射不需要重启服务。

### 6.3 落盘与加密

- `data/credentials.json`（600）：每条记录独立 16 字节随机 nonce，密文为 HMAC-SHA256 派生密钥流 XOR，
  再追加 16 字节截断 HMAC；AAD 绑定「平台用户 + 下游用户名」，抄错行会校验失败而不是静默串号。
- 主密钥在 `data/credentials.key`（600）或环境变量 `SZ_CRED_KEY`（hex/base64）。
- 写入先写临时文件再 `os.replace`，并发写不会写坏；root 执行 CLI 后会把文件属主纠正为数据目录属主。
- 备份/迁移必须同时带上 `credentials.json` 与 `credentials.key`，缺一个就要全部重新绑定。

### 6.4 客户端池

池键为 `下游地址|下游账号`，不同身份绝不共用实例；上限 `SZ_CRED_POOL_SIZE`（默认 32，LRU）。
静态令牌（运维、灰度）继续使用 `.env` 里那套凭据，行为与改造前一致。

### 6.5 归属校验

- `userScope=all` 或缺省 → 共享，任何账号可见；
- `userScope=specified` → 要求当前 `userId` / `username` 出现在 `userInfos` 里。
- 员工身份下：删除存储前校验归属，越权直接拒绝并列出可用项；新建存储未限定范围时自动收窄为「仅本人」，
  结果里给 `scopeNote`；普通账号（role≠1）不能创建 `all` 范围的存储。
- `sz_api_call` 的存储删除同样先校验。
- `SZ_OWNERSHIP_MODE=off` 可整体关闭（仅用于回滚）。
- 任务归属字段在空库上无法验证（当前任务数为 0），暂只校验存储，拿到真实任务后按同一套逻辑补。

### 6.6 审计

每次工具调用一行，含平台用户、身份来源、下游账号、耗时、来源 IP；失败追加 `error=`，未绑定追加 `binding=`：

```text
AUDIT tool=sz_operation_logs user=yimu56 source=employee downstream=test ok=true ms=42 ip=10.0.0.9
AUDIT tool=sz_dashboard user=nobody source=employee downstream=- ok=false ms=1 ip=10.0.0.9 error='平台用户 nobody 未绑定深舟下游账号' binding=credential-not-bound
```

### 6.7 迁移五步（灰度）

1. 部署新版，旧连接器与静态令牌保持不动；确认 `/healthz`、`sz_system_info`、`sz_whoami` 与改造前一致。
2. 企业版后台新建「自建应用免授权」连接器，可见范围先限 2–3 个测试账号；MCP 侧用 `credctl add` 把这些人绑到各自下游账号。
3. 双账号验收：两人分别调用 `sz_whoami` 与 `sz_operation_logs`，数据与审计 `user=` 必须不同；
   用 A 的身份传 B 的资源 ID 应被拒绝并列出 A 可用项。
4. 逐步扩大可见范围，观察审计行与 401 诊断（`reason=tenant-mismatch` / `introspect-inactive` 等）。
5. 全量后 `.env` 设 `ALLOW_STATIC_TOKEN=0` 并重启，旧连接器下架；回滚只需改回 `1`。

### 6.8 存量数据

- 改造前由 admin 服务账号写入、`userScope=all` 的资源（如现有 EDS 存储）继续全员可见，不做归属改写。
- 需要「只看自己的」时，由管理员在平台把该资源改为指定用户，或新资源统一走「自动收窄为本人」。
- 平台操作日志本身按账号过滤，历史记录不会迁移归属；审计日志是新增的本地记录，从升级当天开始。

### 6.9 回滚

| 需求 | 操作 | 是否重启 |
| --- | --- | --- |
| 只退回静态令牌 | `ALLOW_STATIC_TOKEN=1` | 是 |
| 只关掉归属校验 | `SZ_OWNERSHIP_MODE=off` | 是 |
| 完全回退代码 | `git revert <commit>` | 是 |

凭据库是独立文件，回退代码不影响；重新升级后映射仍然有效。

---

## 7. 验证

```bash
# 服务器本地
curl http://127.0.0.1:8765/healthz
curl -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8765/mcp   # 无 token 应 401

# 端到端（MCP 客户端 → MCP Server → 真平台）
python tests/smoke_test.py http://127.0.0.1:8765/mcp <MCP_AUTH_TOKEN>

# 客户端离线单测（假 Session，不联网）：RSA 加密、公钥抓取/兜底、登录、401 重登
python tests/test_client.py

# 删除存储的离线单测（假 client，不连平台、不会删任何东西）
python tests/test_delete_storage.py

# 写操作的离线单测（任务运行/告警处理/Agent 管理/日志删除/平台名/测试邮件，假 client）
python tests/test_write_actions.py

# 新增存储的离线单测（假 client，不连平台、不会创建任何东西）
python tests/test_create_storage.py

# 任务历史的离线单测（假 client，锁定实测可用的参数组合）
python tests/test_task_history.py

# 鉴权层离线单测（假 HTTP，校验载体优先级、令牌缓存、401 诊断、身份注入）
python tests/test_auth.py

# 凭据库：加密往返、防篡改、原子写、查找优先级、未绑定提示、CSV 导入
python tests/test_credentials.py

# 客户端池：池键隔离、静态/员工分支、A/B 交替 10 次、重启无残留
python tests/test_pool.py

# 归属校验：userScope 可见性、越权拒绝列出可用项、创建范围收紧
python tests/test_ownership.py

# 审计日志：一行一调用、字段齐全、失败摘要截断
python tests/test_audit.py

# 多身份隔离验收：未绑定报错、交替调用不串数据、重启不继承旧客户端
python tests/test_isolation.py
```

十一个离线测试不依赖平台，共 110 项断言，本机（Python 3.14 + mcp 1.30.0）已全部通过；
`.github/workflows/ci.yml` 会在 Python 3.12 / 3.13 上跑语法检查、`ruff check .` 与同一组测试。
冒烟测试需要能连到真实平台，会打印 41 个工具并真实调用 `sz_system_info` / `sz_dashboard` /
任务 / 存储 / 告警 / 日志；改动 `client.py` 后建议在真机跑一次。

---

## 8. 排错

| 现象 | 原因 / 处理 |
| --- | --- |
| `sz_*` 返回 `{"ok":false,"code":10101,"error":"请求参数错误"}` | 平台对参数极敏感：大小写、枚举值、pageSize 倍数都可能触发。看返回里的 `paramsSent` 对照第 1 节 |
| 登录失败: 用户名不存在或密码错误 | `.env` 里 `SZ_PASSWORD` 是**明文**（加密由服务内部完成），检查账号是否被锁；若还是模板值 `change-me`，说明安装后没改配置 |
| 启动即报 `未配置平台地址（环境变量 SZ_BASE_URL）` | `.env` 里 `SZ_BASE_URL` 为空或仍是示例值，改成实际地址后重启 |
| `sz_create_storage` 报 `stage: connection` | 试连接口不接受本工具报文。默认已关闭试连（`test_connection=false`）；若手工开了试连，按返回里的 `hint` 关掉即可 |
| `The virtual environment was not created successfully because ensurepip is not available` | 缺 `python3.X-venv`。手工执行 `apt install -y python3.14-venv`（按报错提示的版本号）后重跑；新版脚本会自动尝试安装 |
| 安装时 apt 报 `E: dpkg was interrupted, you must manually run 'dpkg --configure -a'` | 上一次包管理操作未完成，`python3-venv` 装不上、venv 也建不起来。新版 `install.sh` 会自动修 `dpkg` 中断状态后重试；旧版需手工 `sudo dpkg --configure -a` 再重跑 |
| `sz_list_storages` 返回空列表，但平台页面上有存储 | 该工具默认只查「源端 + 文件存储」一种组合；平台按 `storageType`+`subtype` 严格过滤，目标端对象存储需传 `storage_type=destination`、`subtype=objectStore`，或用 `sz_storage_overview` 看总数 |
| `bash: : invalid option nameet: pipefail` / `$'\r': command not found` | 脚本被 Windows 换行污染（CRLF）。执行 `sed -i 's/\r$//' deploy/*.sh` 或 `bash deploy/fix-crlf.sh` 后重试 |
| 安装结束回显里出现 `$(grep ^MCP_AUTH_TOKEN ...)` 或 `/mcp` 访问 404 | `.env` 的值被行内注释污染（`#` 前无空格）。旧版脚本的回显 bug + 该污染叠加所致；重跑新版 `install.sh` 会自动修复，或手工 `sed -i -E 's|^([A-Za-z_]+=[^#[:space:]]+)[[:space:]]*#.*$|\1|' /opt/shenzhou-mcp/.env` 后 `systemctl restart shenzhou-mcp` |
| `pip install` 卡住或超时 | 服务器无外网：配内网镜像 `pip config set global.index-url https://pypi.tuna.tsinghua.edu.cn/simple`（或公司源）后重跑安装 |
| 连不上平台 | 服务器上 `curl -k "$SZ_BASE_URL/version"` 通不通；必要时 `SZ_USE_ENV_PROXY=1` 走代理 |
| 企业版后台提示 401 | 先看响应体的 `reason`：`no-token` 表示没带令牌；`static-disabled` 表示静态令牌已关；`introspect-inactive` 表示员工令牌过期/无效；`tenant-mismatch` 表示企业 ID 不一致；`introspect-error` 表示服务到身份服务不通。服务日志里同时有一行 `401 ... carrier=... headers=[...]` 诊断（头值已打码） |
| 后台拉不到工具 | 确认后台能访问到该 IP:端口；确认 `/mcp` 路径正确；Docker 部署注意端口映射 |
| 工具返回 `reason=credential-not-bound` | 当前员工没有绑定下游账号。按返回里的 `hint` 执行 `credctl add --user '<平台用户>' --sz-user '<深舟账号>'`，无需重启 |
| `reason=credential-disabled` | 该映射被 `credctl disable` 停用，执行 `credctl enable --user ...` 恢复 |
| `reason=store-tampered` | 凭据库被改坏或主密钥不匹配。确认 `SZ_CRED_KEY` / `credentials.key` 与写入时一致；必要时重新 `credctl add` |
| `reason=scope-shared` / `scope-not-mine` | 普通账号试图创建全员可见或授权他人的存储。改由管理员创建，或让代理自动收窄为本人 |
| 删除存储提示「无权删除」并列出可用项 | 归属校验生效：该存储 `userScope` 未包含当前账号。换用自己名下的存储，或由管理员调整范围 |
| 创建存储报 `10101 请求参数错误` | 存储名不能以下划线开头（实测 `__probe__` 被拒，正常名字可通过）；其次检查 `storage_type`/`subtype` 拼写 |
| 创建存储报 `10207 目标端连通性校验失败` | 平台在创建时会真实探测目标端，填不可达地址（如 10.9.9.9）必然失败；先用平台页面确认连通性或改用可达地址 |
| 会话频繁过期 | 平台默认会话 30 天；服务内置 401 自动重登，无需人工干预 |

## 9. 安全建议

- **必须**配置鉴权：`MCP_AUTH_TOKEN`（32 位以上随机串）或 `WB_*` 员工令牌通道，两者都没有时 `/mcp` 对内网裸奔。
- 员工令牌接入完成后，把 `ALLOW_STATIC_TOKEN=0` 并重启，静态令牌立即失效；回滚只需改回 `1`，不用改代码。
- `WB_CLIENT_SECRET` 只写部署机 `.env`（600），不要提交到仓库、不要贴进工单或聊天记录。
- 凭据库目录 `/opt/shenzhou-mcp/data`（700）里的 `credentials.json` 与 `credentials.key` 必须一起备份、
  一起保管；密钥单独泄漏或丢失都要重新绑定全部员工。`data/` 已在 `.gitignore` 中。
- 真实平台地址、账号密码、对象存储 AccessKey 只写在部署机的 `.env` 里；仓库中的
  `.env.example` 只有占位值，`.gitignore` 已忽略 `.env` 与 `__pycache__`。发布或共享代码前
  确认没有把 `.env`、截图、日志一并带出。
- 平台账号建议不要用超级管理员，可在深舟平台单独建一个只读/运维账号给 MCP 用。
- `SZ_VERIFY_TLS=false` 只是适配自签证书；若要严格校验，把平台证书导入系统信任库后置 true。
- 服务本身不落盘任何平台数据，登录凭据只在内存（Cookie 会话），日志里不打印密码。
- `sz_create_storage` / `sz_delete_storage` 是写操作：建议先 `dry_run=true`，或给 MCP 配一个非管理员账号；不常用就临时 `SZ_READ_ONLY=1` 关掉写能力。
- `sz_create_storage` 会回显脱敏后的报文，日志与返回值里不会出现明文密码/密钥。

---

## 10. 许可与免责

- 本项目以 **MIT License** 发布，版权归 yimu56 所有，许可全文见 [LICENSE](LICENSE)。
- 本项目为非官方第三方工具，与深信服科技股份有限公司无隶属、合作或背书关系；
  「深信服」「深舟」等名称与商标归各自权利人所有。
- 平台接口由前端 bundle 与抓包结果还原，仅建议用于自有或已获授权的环境；
  平台升级可能导致接口失效、参数校验收紧或账号被锁，使用方需自行评估并承担相应风险。
- 写操作（`sz_create_storage` / `sz_delete_storage` / `sz_api_call`）作用于真实平台，
  建议先 `dry_run=true` 演练或临时 `SZ_READ_ONLY=1` 收紧权限。
