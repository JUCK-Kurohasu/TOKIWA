> 🌐 [日本語](Installation) · [English](Installation-en) · **中文** · [Español](Installation-es)

# 安装与运维（Docker Compose）

这是用于长期运行、接近生产环境的配置。一个 Docker 镜像中包含了服务器（API + Web UI + 后台作业）以及
Gate、Agent、模拟器的全部角色。如果只是在本机试用，[快速开始](Quick-Start-zh) 更简单。

## 要求

- Docker Engine **25 及以上**、Docker Compose **v2.24 及以上**
- x86_64 或 arm64（arm64 上的构建尚未验证）
- 内存：实验环境规模下约 512 MB 起

## 安装

```bash
git clone https://github.com/JUCK-Kurohasu/TOKIWA.git tokiwa && cd tokiwa
cp .env.example .env     # 只取消注释需要的行
make up                  # = docker compose -f deploy/compose.yaml --env-file .env up -d --build --wait
```

1. 在 <http://localhost:8788/setup> 创建第一个管理员。页面要求输入的 **Setup code**（设置码）可在启动日志（`docker compose -f deploy/compose.yaml logs tokiwa`，会输出包含设置码的 URL）中找到，或通过
   `docker compose -f deploy/compose.yaml exec tokiwa cat /data/setup-code` 查看（仅可使用一次。使用 CLI 时：
   `docker compose -f deploy/compose.yaml exec tokiwa tokiwa user create admin --role admin`。密码以交互方式输入）。
2. 如需使用 LLM，在 `.env` 中写入 `ANTHROPIC_API_KEY=...`（未设置时以模拟 LLM 运行）。
3. 默认只在 `127.0.0.1:8788` 上公开。若要对局域网公开，可在 `.env` 中设置 `TOKIWA_BIND=0.0.0.0`，但
   **不要在没有 TLS 的情况下公开**，请在前面放置后文所述的反向代理。

> ⚠️ **不要用空值启用设置**（空字符串的含义因设置项而异）。不使用的项目请保持注释状态。
> 签名密钥 `TOKIWA_SERVER__SECRET_KEY` 未设置（或为空）时会在首次启动时自动生成；自行设置时需要至少 32 个字符。

编写 `.env` 后请检查（报告拼写错误和不会传给服务器的变量；没有问题时显示 `ok`）：

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/.env:/tmp/.env:ro" tokiwa:local config check-env /tmp/.env   # make up 之后（镜像已存在）
```

### 单独用 docker 运行

```bash
make docker              # docker build -f deploy/Dockerfile -t tokiwa:local .
docker run -d --name tokiwa --init -p 127.0.0.1:8788:8788 -v tokiwa-data:/data tokiwa:local
```

### 默认加固措施（compose）

只读根文件系统（仅 `/data` 和 `/tmp` 可写）、删除全部 capabilities、
`no-new-privileges`、非 root 用户（uid/gid 10001）、日志轮转（10 MB × 5）。
另外还设置了进程数上限（`pids_limit: 512`）。PostgreSQL 只保留启动过程所需的 capabilities（CHOWN、DAC_OVERRIDE、FOWNER、SETUID、SETGID），
并启用 `no-new-privileges`。默认未设置内存和 CPU 上限（过低会导致 TOKIWA 在遭受攻击时崩溃）。
如需设置，请根据主机在 `.env` 中设置 `TOKIWA_MEM_LIMIT` / `TOKIWA_CPUS`（服务器）和 `TOKIWA_GATE_MEM_LIMIT` / `TOKIWA_GATE_CPUS`（Gate）（例如 `2g` / `2`）。
实验环境（`lab/compose.yaml`）中的 TOKIWA 各服务和 victim 也采用相同的加固。

### 密钥的传递方式

整个 `.env` 不会传给任何容器。tokiwa 服务器只获得 `.env` 中设置的 **服务器读取的变量**（`TOKIWA_*` 设置、`ANTHROPIC_API_KEY`、`*_FILE`、代理变量等）；PostgreSQL 管理员密码、Gate 的令牌和 Compose 自身的变量不会传给它。列表之外的变量（例如自定义名称的邮件密码）请写入仓库根目录的 `server.env`。
接收攻击流量的 Gate 容器只获得它所用的 `TOKIWA_GATE__*` 等变量（不持有 JWT 签名密钥、LLM API 密钥或数据库密码）。

环境变量可以通过 `docker inspect` 看到，因此 API 密钥等也可以通过文件传递。`TOKIWA_<设置>_FILE=<路径>`
（例如 `TOKIWA_LLM__ANTHROPIC_API_KEY_FILE`、`TOKIWA_DATABASE__URL_FILE`，或 `ANTHROPIC_API_KEY_FILE`）会从文件读取值。
使用 Compose secrets 的示例见 `deploy/compose.secrets.example.yaml`。请让容器用户（uid 10001）能读取这些文件，
并从 `.env` 中删除相同的值（两者同时设置时服务器不会启动）。详见 `docs/deploy.md` §5。

```bash
cp deploy/compose.secrets.example.yaml deploy/compose.secrets.yaml
install -d -m 700 secrets && (umask 077 && "${EDITOR:-vi}" secrets/anthropic_api_key)
sudo chown 10001:10001 secrets/anthropic_api_key
docker compose -f deploy/compose.yaml -f deploy/compose.secrets.yaml --env-file .env up -d
```

## 用同一镜像运行其他角色

如果容器的第 1 个参数是 `serve gate agent sim eval intel user token version` 之一，就会作为 `tokiwa` 命令执行。

```bash
# 传感器用 API 令牌（仅显示一次）
docker compose -f deploy/compose.yaml exec tokiwa tokiwa token create gate-1 --scope ingest --scope gate

# Gate（compose 的 gate profile。在 .env 中设置 TOKIWA_GATE__INGEST_TOKEN 和 TOKIWA_GATE__UPSTREAM）
docker compose -f deploy/compose.yaml --env-file .env --profile gate up -d

# 主机传感器（为了查看主机的端口和进程，使用 host 的 PID / 网络命名空间）
# 令牌通过权限为 600 的 env 文件 /etc/tokiwa/agent.env 传入（内容为一行 TOKIWA_AGENT__INGEST_TOKEN=tkw_...）
docker run -d --name tokiwa-agent --pid host --network host -e TOKIWA_HEALTHCHECK_URL=none \
  --env-file /etc/tokiwa/agent.env -v /var/log/nginx:/var/log/nginx:ro tokiwa:local agent run
```

- **不要像 `--token tkw_...` 这样通过命令行参数传递 API 令牌。** 同一主机上的其他用户可以通过 `ps` 看到参数，
  Docker 管理员也可以通过 `docker inspect` 看到。Gate 请使用 `--token-file`（文件变化时会重新读取），Agent 请使用环境变量
  `TOKIWA_AGENT__INGEST_TOKEN`（`--env-file` 或 compose 的 `.env`）。具体步骤见 `docs/deploy.md` §4。
- 没有 HTTP 的角色（agent / sim）需要加上 `TOKIWA_HEALTHCHECK_URL=none`。Gate 的健康检查地址是
  `http://127.0.0.1:8080/__tokiwa/health`。
- Agent 读取其他用户的进程信息时，可能需要相当于 root 的权限（镜像以非 root 运行）。
  如果目的是监控主机，直接安装在主机上会更简单。详情请参阅 [接入传感器](Sensors-zh)。

## 切换到 PostgreSQL

**生产环境推荐使用 PostgreSQL**（随附 compose 的 `postgres` profile；什么都不设置时使用 SQLite）。SQLite 的写入是串行的，因此在负载下会发生写入冲突（`database is locked`），**LLM 的审计记录可能缺失**（TOKIWA 会把写入失败的行暂存在内存中并重试，并把其费用计入每日预算，但能暂存的数量有上限，进程崩溃时会丢失；见 [LLM 设置与成本](LLM-zh) 的“审计记录的缺失与预算”）。SQLite 适用于实验环境到小规模、单进程的场景。在 `.env` 中设置以下内容后执行 `make up`。

```bash
COMPOSE_PROFILES=postgres
POSTGRES_USER=tokiwa
POSTGRES_PASSWORD=<openssl rand -hex 24 的输出>
TOKIWA_DB_APP_PASSWORD=<另一个值>
TOKIWA_DATABASE__URL=postgresql+asyncpg://tokiwa_app:${TOKIWA_DB_APP_PASSWORD}@postgres:5432/tokiwa
```

- 服务器以专用角色 `tokiwa_app` 连接：它是数据库的所有者，但不是 superuser（新卷初始化时自动创建；`POSTGRES_USER` 是管理员，不会传给服务器）。已初始化的卷请参见 `docs/deploy.md` §8。
- 表会在启动时自动创建。PostgreSQL 不会暴露到主机（仅在 compose 网络内可访问）。
- 从 SQLite 到 PostgreSQL 的 **数据迁移工具目前还没有**（需要从新的数据库开始）。

## 部署在反向代理之后

- 请 **在域名（或子域名）的根路径下公开**。尚不支持在 `/tokiwa/` 这类子路径下提供服务。
- 设置 `TOKIWA_SERVER__BASE_URL=https://tokiwa.example.internal`（用于通知中的链接等）。
- 实时更新（SSE：`/api/v1/stream`）需要 **关闭缓冲并延长超时**。
  界面连接时在 URL 中携带的是 60 秒内有效、仅能使用一次的票据（`?ticket=`），而不是登录令牌（JWT）。为稳妥起见，不要在代理的访问日志中记录此路径（见下例中的 `access_log off;`）。
- 如果代理位于其他主机 / 其他容器，请设置 `FORWARDED_ALLOW_IPS=<代理的 IP/CIDR>`。

nginx 示例：

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name tokiwa.example.internal;
    client_max_body_size 32m;                  # 用于传感器发来的摄取批次（与 server.max_ingest_body_bytes 一致）

    location /api/v1/stream {
        access_log off;                        # URL 中带有一次性票据（?ticket=）
        proxy_pass http://127.0.0.1:8788;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 1h;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    location / {
        proxy_pass http://127.0.0.1:8788;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Caddy 示例：

```caddyfile
tokiwa.example.internal {
    reverse_proxy 127.0.0.1:8788 {
        flush_interval -1
    }
}
```

如果在代理上叠加 SSO 等认证：传感器使用的 `/api/v1/ingest/events` 和 `/api/v1/gate/policy`
通过 API 令牌认证，因此请将这些路径排除在外，或者让传感器经由内部网络直接访问 :8788。

## 备份与恢复

SQLite 部署下，`tokiwa backup create --out DIR` 一条命令即可取得数据库（通过在线备份 API 得到一致的副本）、`secret.key`、`deception.key`、（若有）`gate-policy-signing.key`、`gate-policy-signing-mldsa65.key`、`llm.key`、`audit-subject.key`（`tokiwa data purge|export` 审计哈希所用的密钥，#236）和清单（版本、SHA-256），并检查 `integrity_check` 与用户数。用 `tokiwa backup verify DIR` 验证，用 `tokiwa backup restore DIR` 恢复（**须先停止服务器**。有用户的 DB 不加 `--force` 不会被覆盖，即使覆盖，原文件也会保留为 `*.before-restore-*`）。详见 [CLI](CLI-zh) 的“tokiwa backup”和 `docs/deploy.md` §7。**该备份中包含明文的 JWT 签名密钥、欺骗（Deception）的密钥环以及密码和令牌的哈希。** 文件权限为 600、目录为 700，但 TOKIWA 不会加密，因此把备份移出主机之前请先加密。PostgreSQL 部署下不备份 DB（除非加 `--keys-only`，否则拒绝），请使用 `pg_dump`。以下是手动完成同样操作的步骤。

需要保存的是 **数据库** 和 **签名密钥 `secret.key`** 这两样（都位于 `/data`）。丢失 `secret.key` 会导致
已登录的会话失效（API 令牌是数据库中的哈希值，因此不受影响）。
请同时保存欺骗功能的密钥环 `deception.key`（同样位于 `/data`）。丢失后，诱饵中的伪造凭据和金丝雀的值会改变，攻击者已经拿到的值将不再被检测到（[欺骗（Mirage）](Deception-zh)）。

请同时保存 Gate 的策略签名密钥 `gate-policy-signing.key`（同样位于 `/data`，在首次下发策略时创建）。丢失后，已固定公钥的 Gate 会拒绝该服务器，直到你给它新的公钥（[接入传感器](Sensors-zh) 的“策略签名”）。

SQLite 使用 WAL 模式，因此不要在运行中直接复制文件，而应使用在线备份 API。

```bash
C="docker compose -f deploy/compose.yaml"
$C exec -T tokiwa python -c "import sqlite3; s=sqlite3.connect('/data/tokiwa.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d); d.close(); s.close()"
mkdir -p backups
$C cp tokiwa:/data/backup.db  "backups/tokiwa-$(date +%F).db"
$C cp tokiwa:/data/secret.key "backups/secret-$(date +%F).key"
$C cp tokiwa:/data/deception.key "backups/deception-$(date +%F).key"
$C cp tokiwa:/data/gate-policy-signing.key "backups/gate-policy-signing-$(date +%F).key"
$C exec -T tokiwa rm /data/backup.db
```

恢复时在停止状态下替换文件。

```bash
$C stop tokiwa
$C cp backups/tokiwa-YYYY-MM-DD.db  tokiwa:/data/tokiwa.db
$C cp backups/secret-YYYY-MM-DD.key tokiwa:/data/secret.key
$C cp backups/deception-YYYY-MM-DD.key tokiwa:/data/deception.key
$C cp backups/gate-policy-signing-YYYY-MM-DD.key tokiwa:/data/gate-policy-signing.key
$C run --rm --entrypoint sh tokiwa -c 'rm -f /data/tokiwa.db-wal /data/tokiwa.db-shm'
$C start tokiwa
```

使用 PostgreSQL 时，请使用 `pg_dump -Fc` / `pg_restore`，并另行保存 `secret.key`、`deception.key` 和 `gate-policy-signing.key`。

## 升级

```bash
git pull
make up                  # 重新构建并替换（保留 /data 卷）
```

数据库带有 schema 版本。需要更新的 schema 时，服务器 **不会启动**，并给出提示：
`the database schema is at revision 0001, this TOKIWA needs 0002 ... run tokiwa db upgrade`。此时：

```bash
# 先备份（见上文“备份与恢复”）
docker compose -f deploy/compose.yaml --env-file .env stop tokiwa
docker compose -f deploy/compose.yaml --env-file .env run --rm --no-deps tokiwa db upgrade
make up
```

- 若要在启动时自动迁移，在 `.env` 中设置 `TOKIWA_DATABASE__AUTO_UPGRADE=true`。
- 引入版本管理之前的数据库（早于本版本的 TOKIWA）会在首次启动时自动升级到最新版本（无需手动操作）。
- **无法降级**。要回到旧版 TOKIWA，请从迁移前的备份恢复（旧版 TOKIWA 会拒绝由新版迁移过的数据库）。

## 开发与运维辅助命令（make）

| 命令 | 内容 |
|---|---|
| `make dev` | 同时启动 API（:8788，自动重载）和 UI（:5173） |
| `make test` / `make lint` / `make build` | 测试 / Lint / UI 构建 |
| `make up` / `make down` / `make logs` | `deploy/compose.yaml` 的启动、停止、日志 |
| `make lab` | 启动实验环境（`lab/compose.yaml`） |
| `make seed` | 向本地服务器投放演示用的合成事件（发送目标仅限 localhost） |
| `make docker` / `make docker-smoke` | 镜像构建 / 冒烟测试 |
