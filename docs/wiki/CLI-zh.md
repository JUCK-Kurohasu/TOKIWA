> 🌐 [日本語](CLI) · [English](CLI-en) · **中文** · [Español](CLI-es)

# CLI 参考

所有操作都通过 `tokiwa` 命令进行。从源码使用时，在 `backend/` 目录中执行 `uv run tokiwa ...`；
使用 Docker 镜像时为 `tokiwa ...`（或将子命令名作为容器的参数）。
各命令的最新选项可以通过 `--help` 查看。

| 命令 | 内容 |
|---|---|
| `tokiwa version` | 显示版本 |
| `tokiwa serve` | 服务器（API、UI、摄取、后台作业） |
| `tokiwa user` | 用户管理 |
| `tokiwa token` | 传感器用 API 令牌 |
| `tokiwa gate` | 反向代理型传感器 |
| `tokiwa agent` | 主机传感器、日志转发 |
| `tokiwa intel` | 漏洞情报源 |
| `tokiwa sim` | 实验环境用流量模拟器 |
| `tokiwa eval` | 评估框架 |
| `tokiwa data` | 删除 / 导出指定 IP 或会话的数据 |
| `tokiwa backup` | 备份、验证和恢复 SQLite 数据库与密钥文件 |

> ⚠️ 直接访问数据库的命令（`user`、`token`、`intel` 等）必须在与服务器 **相同的设置**（相同的当前目录，
> 或相同的 `TOKIWA_DATABASE__URL`）下执行。默认数据库路径 `./data/tokiwa.db` 是相对路径。

## tokiwa serve

```bash
tokiwa serve [--host HOST] [--port 8788] [--reload] [--no-jobs]
```

| 选项 | 说明 |
|---|---|
| `--host` / `--port` | 监听（默认为配置值，端口 8788） |
| `--reload` | 代码变更时自动重启（开发用） |
| `--no-jobs` | 不启动定时作业（情报同步、过期处理等） |

API 文档位于 `http://<server>:8788/api/docs`，健康检查为 `/api/v1/health`。
API 文档（`/api/docs`、`/api/openapi.json`）无需认证即可访问。`TOKIWA_ENV=prod`（Docker 镜像的默认值）时
默认关闭，其他情况（例如 `uv run tokiwa serve` 默认的 `dev`）下开启。若在 `server.expose_docs`（环境变量
`TOKIWA_SERVER__EXPOSE_DOCS`）中写入 `true` / `false`，则以该值为准。健康检查无需认证，但只有已登录时才返回版本号。

## tokiwa user create

```bash
tokiwa user create <username> [--role admin|analyst|viewer]
```

会以交互方式询问密码（隐藏输入，需输入 2 次）。角色默认为 `analyst`。
如果已存在同名用户，会显示错误信息并退出（退出码 1）。创建操作会以 `user.create`（操作者 `cli`）记录在审计日志中。
也可用于一个管理员都没有时的恢复（`--role admin`）。

## tokiwa user reset-password

```bash
tokiwa user reset-password <username>
```

以交互方式询问新密码（隐藏输入，需输入 2 次）并进行设置。该用户已有的登录全部失效，审计日志中会记录 `user.password_reset`（操作者 `cli`，不记录密码）。忘记管理员密码时使用。

## tokiwa token create

```bash
tokiwa token create <name> [--scope ingest] [--scope gate] [--sensor-id ID ...] [--dataset PATTERN ...] \
                    [--allowed-cidr CIDR ...] [--expires-in-days N]
```

默认作用域 **仅为** `ingest`。Gate 用的令牌需显式指定 `--scope ingest --scope gate`（`gate` 作用域可以读取包含诱饵路径、金丝雀值和封禁列表的 Gate 策略，只应授予 Gate）。令牌（`tkw_...`）**仅显示一次**。
`--sensor-id` / `--dataset`（可重复）把令牌绑定到传感器 ID 和 dataset（[接入传感器](Sensors-zh)）。
`--expires-in-days N` 可设置有效期（默认永不过期）。过期的令牌返回 401。
`--allowed-cidr`（可重复。如 `10.0.4.0/24`、`192.0.2.7`）限制可使用该令牌的客户端地址；范围外的请求返回 403。客户端是服务器看到的对端（在反向代理之后即代理本身）；只有当 `FORWARDED_ALLOW_IPS` 信任该代理时，才使用 `X-Forwarded-For` 中的客户端。

## tokiwa token list / revoke / rotate

```bash
tokiwa token list [--all]                                  # 列表（不显示密钥；--all 包含已吊销）
tokiwa token revoke <id|name>                              # 立即吊销
tokiwa token rotate <id|name> [--grace-hours 24] [--expires-in-days N]   # 签发新令牌（只在标准输出显示一次）
```

`list` 还会显示最后一次被接受的客户端地址（`LAST_IP`）和来源限制（`SOURCES`，无限制时为 `any`）。

无需管理员登录（忘记密码、事件处理中）也可以在服务器主机上停用令牌。每次操作都以 actor `cli` 记入审计日志。
`rotate` 签发名称、作用域和绑定都相同的新令牌，并让旧令牌在 `--grace-hours`（默认 24 小时，0 表示立即吊销）内继续有效。
Gate 会在令牌文件变化时自动重新读取，因此把新令牌写入文件即可无需重启完成切换。名称对应多个有效令牌时请指定 id。

## tokiwa config show

```bash
tokiwa config show [--changed] [-s SECTION] [--db] [--json] [--check]
```

显示实际生效的设置及其来源（密钥显示为 `<set>`）。详见 [配置参考](Configuration-zh)。

```bash
tokiwa config check-env .env          # 报告 .env 中的拼写错误，以及 Compose 不会传给服务器的变量（有问题时退出码 1）
tokiwa config server-env [--write]    # deploy/compose.yaml 传给服务器的变量列表（--write 更新该文件）
```

`deploy/compose.yaml` 不会把整个 `.env` 传给服务器，只传服务器读取的变量。列表之外的名称不会到达服务器，也不会出现在启动时的配置警告中，因此修改 `.env` 后请运行 `check-env`（[安装](Installation-zh)）。

## tokiwa db status / upgrade

```bash
tokiwa db status [--json]      # 数据库的 schema 版本和未应用的迁移（不做任何修改）
tokiwa db upgrade              # 执行未应用的迁移（请先备份）
```

数据库带有 schema 版本，版本较旧时服务器拒绝启动（先备份，再 `db upgrade`）。引入版本管理之前的数据库会在启动时自动升级到最新版本。由更新的 TOKIWA 迁移过的数据库始终拒绝启动（不支持降级）。`status` 的退出码为 0（最新/空）、1（有未应用迁移/未纳入版本管理）、2（过新/缺少部分）。`tokiwa db revision -m "..."` 面向开发者（创建迁移脚本）。

## tokiwa backup create / verify / restore

`tokiwa backup create --out DIR [--keys-only]` 会在 `DIR/tokiwa-backup-<UTC 时间>/` 中生成：SQLite 数据库（使用在线备份 API，运行中也保持一致；单个文件，不含 `-wal`/`-shm`）、`secret.key`、`deception.key`、（若有）`gate-policy-signing.key`、`gate-policy-signing-mldsa65.key`（#244 混合签名）、`llm.key`、`audit-subject.key`（#236：`tokiwa data purge|export` 审计日志中对象哈希所用的密钥，首次 purge / export 后才会存在），以及 `manifest.json`（创建时间、版本、schema 版本、用户数、各文件的 SHA-256）。创建后会检查 `PRAGMA integrity_check` 且用户数 > 0；失败则不会留下备份。`tokiwa backup verify BACKUP_DIR` 只检查清单中的哈希、`integrity_check` 和用户数，不做任何更改。`tokiwa backup restore BACKUP_DIR [--force] [--keys-only]` 会先验证再恢复。

- **其中包含明文的秘密**（DB 中有 JWT 签名密钥、欺骗（Deception）的密钥环、Gate 的策略签名密钥，以及密码和 API 令牌的哈希）。文件权限为 600、目录为 700，CLI 不会显示其内容，但 TOKIWA 不会加密。把备份移出主机之前请先加密。清单中的哈希用于发现意外（例如复制到一半被截断），不能用于发现篡改。
- 恢复 **须先停止服务器**。如果目标 DB 中已有用户，或旁边存在 `-shm`/`-wal`（正在运行或曾崩溃），不加 `--force` 会被拒绝（退出码 2）。即使加了 `--force`，被替换的 DB 和密钥也会保留为 `*.before-restore-<时间>`。密钥文件会被改为权限 600。如果恢复出的 DB 版本较旧，请执行 `tokiwa db status` / `db upgrade`。
- PostgreSQL 部署下不备份 DB，除非加 `--keys-only`，否则 `create` 会拒绝（避免把仅含密钥的备份误当作完整备份）。DB 请用 `pg_dump` / `pg_restore`（`docs/deploy.md` §7）。把 SQLite 备份恢复到 PostgreSQL 部署也会被拒绝（`--keys-only` 只恢复密钥）。
- 退出码：0 成功 / 1 错误（如验证失败） / 2 拒绝（需要 `--force`、PostgreSQL、疑似服务器正在运行）。

## tokiwa data purge / export / audit-lookup

```bash
tokiwa data purge  [--ip IP | --cidr 203.0.113.0/24] [--session ID] [--before 2026-11-01] [--yes]   # 默认只显示数量（dry run）
tokiwa data export [--ip IP | --cidr CIDR] [--session ID] [--before ...] [--out subject.jsonl]
tokiwa data audit-lookup --ip IP | --cidr CIDR | --session ID     # 该对象以前是否被 purge / export 过
```

按来源 IP（或 `--cidr` 网络）、行为者会话或时间范围，批量删除或导出已保存的数据（个人的查阅 / 删除请求、误导入的客户数据等）。条件以 AND 组合（`--ip` 与 `--cidr` 二选一）。范围（#236 起扩大）：

- `events`、`actor_sessions`、`deception_trips`：删除行。
- `alerts`：保留行（安全事件与其关联）。来源 IP 即对象时，`source_ip` 置为 NULL 并清空 `details`；`entities` 中匹配的条目被删除；标题、说明、LLM 判定（triage）和标签中的对象替换为 `[purged]`。
- `incidents`：删除 `source_ips` 中匹配的条目；标题、摘要、LLM 分析和标签中的对象替换为 `[purged]`（保留行）。
- Copilot 会话和消息：消息正文、工具结果（`blocks`）和会话标题中的对象替换为 `[purged]`。
- 访问日志（`access_log`）：替换 `filters`（筛选时输入的值）和 `target` 中的对象。日志不保存查看者的客户端地址（只记录用户名），因此其中没有其他内容需要删除。
- `llm_calls`：只清空提示词和响应正文（费用记录保留）。正文也会在 `retention.llm_calls_body_days`（默认 7 天）后自动删除（#236 的“正文短期保留”已实现）。

自由文本的匹配方式：用 `ipaddress` 解析形似 IP 的词元再比较。IPv4 映射的 IPv6 和展开写法的 IPv6 视为同一地址，`10.0.0.1` 不会匹配 `10.0.0.10`（也能处理 `1.2.3.4:8080` 这种带端口的写法）。会话 ID 按完整词元精确匹配。**找不到的内容**：其他写法的 IP（十六进制、整数、八进制、URL 编码）、IPv6 区域 ID（`fe80::1%eth0` 中的 `%eth0` 会保留）、base64 或压缩数据内部。只指定 `--before` 时没有可查找的对象，这些文本类表不会改动（由保留期限清理）。dry run 按表、按字段显示数量，不做任何更改。`export` 列出同样的行（文本类表只含包含对象的字段），输出 JSONL（每行一条 `{"table": ..., "row": {...}}`），`--out` 文件权限为 600。

**审计日志不再以明文保存对象**（#236）。`data.purge` / `data.export`（含 dry run，actor 为 `cli`）只记录对象的种类、`HMAC-SHA256(密钥, "<种类>:<规范化的值>")` 的前 32 位十六进制数以及数量。密钥是数据目录中的 `audit-subject.key`（首次使用时以 600 自动创建；与 `secret.key` 分开，更换 JWT 密钥不受影响；包含在 `tokiwa backup` 中）。`tokiwa data audit-lookup` 计算同样的哈希，并列出匹配的执行记录（时间、操作、数量）。CIDR 按原字符串计算，因此用 `--cidr` 做过的操作无法用 `--ip` 找到。密钥丢失（未从备份恢复）后就无法再匹配。#236 之前以明文写入的条目不会被改写（审计日志是完整性记录），请用 `retention.audit_days` 让旧条目过期。`--out` 的路径也不会被记录。

**不在范围内**：对象仅作为目的地（`dest_ip`）出现的事件、其他事件正文中的提及、`response_actions`（封锁等执行记录及批准人）、待发送的通知（`notify_outbox`）、审计日志和备份。显示时的 IP 假名化尚未实现（将在 P10 的策略 ADR 中决定）。

## tokiwa retention run / status / vacuum

用于确认和手动执行按保留期限的自动删除（[配置参考](Configuration-zh) 中的 `retention.*`）。`tokiwa retention run --dry-run` 只显示会删除多少条，不做任何更改（加 `--pressure` 还可查看磁盘空间紧张时采用较短保留期的结果）。不加 `--dry-run` 则不等待启动后的延迟，立即删除（未关闭的事件（incident）、处于提议中或生效中的响应、欺骗（Deception）触发的证据、审计日志均不会删除；操作会以 actor `retention` 记入审计日志）。`tokiwa retention status` 显示可用空间和上次运行的结果；`tokiwa retention vacuum --yes` 把 SQLite 的空间归还给操作系统（需要与 DB 同样大小的空闲空间，运行期间会锁定写入；不加 `--yes` 则只做确认）。定期任务的首次删除被推迟，以避免在更新之后立刻执行。

## tokiwa gate policy-key

显示服务器策略签名的 **公钥**（要固定（pin）到 Gate 上的值；在服务器主机 / 容器上运行；没有密钥时会创建）。`--json` 输出 JSON。

```bash
tokiwa gate policy-key [--json] [--mldsa]
```

加上 `--mldsa` 还会创建用于混合签名的 ML-DSA-65 密钥（`gate-policy-signing-mldsa65.key`，权限 600）并显示 `mldsa65:<指纹>`（不加时，已有的密钥会显示，没有则不创建）。
在 Gate 上同时固定两者：`ed25519:<密钥>,mldsa65:<指纹>`。在无法使用 ML-DSA 的环境会报错退出（Ed25519 密钥会先显示）。`tokiwa backup` 也会备份 ML-DSA 密钥。详见 [传感器](Sensors-zh)。

## tokiwa gate derive-key

`tokiwa gate derive-key` 会显示用于 `deception.gate_derive_key` 的新随机密钥（64 位十六进制）。加上 `--fingerprint` 则显示该进程中已配置密钥的指纹（密钥 HMAC 的前 8 位；不会显示密钥本身），可用来在服务器和各个 Gate 之间比对（不一致时 Gate 不会下发诱饵。[欺骗防御](Deception-zh)）。

同一命令也可用来生成 `gate.credential_ref_key`（按凭据区分同一 IP 后面的用户）的密钥。这两项设置请使用**不同的密钥**（相同的值会被 Gate 拒绝），后者只提供给 Gate。`--fingerprint` 只查看 `deception.gate_derive_key`；`gate.credential_ref_key` 的指纹显示在各个 Gate 的 `/__tokiwa/health` 中。

## tokiwa gate spool status / purge

用于查看和清除 Gate 的磁盘退避（服务器不可用期间事件的存放处；**明文**，保存的是脱敏之后的事件）。请用与 Gate 相同的用户运行
（Docker 中：`docker compose --profile gate exec gate tokiwa gate spool status`）。

```bash
tokiwa gate spool status [--sensor-id ID] [--spool-dir DIR] [--json]
tokiwa gate spool purge  [--scope others|own|all] [--sensor-id ID] [--spool-dir DIR] [--yes]
```

- `status` 只读，显示分段数、待发送事件数（行数）、字节数、最早的时间、权限、所有者、剩余磁盘空间，以及同一位置的其他 `gate-spool-*`（其他 `sensor_id` 或以前运行的残留）。**不会输出事件内容**。
- `purge` **在加上 `--yes` 之前什么都不删**，只列出将要删除的内容（演练）。默认的 `--scope others` 只处理残留，`own` 处理本 Gate 自己的退避（先停止 Gate），`all` 两者都处理。
  只删除名为 `spool-<10 位数字>.jsonl` 的文件，目录中有其他文件时目录会保留。被删除的事件从未送达服务器，无法恢复。
- 存放位置、权限和下线清理的步骤见 `docs/gate.md` 第 4 节（尚未实现静态加密）。

## tokiwa gate run

```bash
tokiwa gate run --upstream http://127.0.0.1:3000 [--listen 0.0.0.0:8080] [--server http://127.0.0.1:8788] \
  [--token-file PATH] [--trust-forwarded-for] ...
```

| 选项 | 默认 | 说明 |
|---|---|---|
| `--upstream` | 配置值 | 转发目标的 URL |
| `--listen` | `0.0.0.0:8080` | 监听 `host:port` |
| `--server` | 配置值 | TOKIWA 服务器的 URL |
| `--token` / `--token-file` | — | API 令牌（推荐使用环境变量 `TOKIWA_GATE__INGEST_TOKEN` 或文件；文件在变化时和收到 401 时重新读取） |
| `--sensor-id` | `gate-1` | 记录到事件中的传感器 ID |
| `--capture-body-bytes` | 4096 | 捕获请求体的前多少字节 |
| `--trust-forwarded-for` | off | 从 `X-Forwarded-For` 确定来源（仅限可信的 LB 之后；在 `gate.trusted_proxies` 中列出其地址） |
| `--policy-refresh` | 5 | 策略拉取间隔（秒） |
| `--batch-size` / `--flush-interval` | 100 / 1.0 | 发送的批次 |
| `--upstream-timeout` | 30 | 上游的读写超时（秒） |
| `--max-queue` | 10000 | 内存中待发送队列的上限。超过一半就转存到磁盘，超过上限时从最旧的开始丢弃 |
| `--spool-max-mb` / `--spool-dir` | 256 / `<data_dir>/gate-spool-<sensor-id>` | 待发送队列转存到磁盘的上限（MiB；0 表示仅用内存）和存放位置 |
| `--inflight-report-seconds` | 15 | 响应迟迟没有结束的请求，在结束之前只通报 1 次所需经过的秒数（0 表示关闭） |
| `--preserve-host` / `--rewrite-host` | preserve | Host 请求头是原样发送，还是改写为上游的值 |
| `--access-log` | off | uvicorn 的访问日志 |
| `--log-level` | 配置值 | 日志级别 |

## tokiwa agent

```bash
tokiwa agent run  [--server-url URL] [--nginx PATH ...] [--caddy PATH ...] [--suricata PATH ...] [--zeek-dir PATH ...]
tokiwa agent once [--print] [--max-events 1000] ...
```

| 选项 | 说明 |
|---|---|
| `--server-url` | TOKIWA 服务器的 URL |
| `--token` | API 令牌（推荐使用环境变量 `TOKIWA_AGENT__INGEST_TOKEN`） |
| `--sensor-id` | 传感器 ID（默认为主机名） |
| `--interval` | 主机传感器的采集间隔（秒） |
| `--host-sensor / --no-host-sensor` | 采集监听端口和连接 |
| `--connections / --no-connections` | 报告新的 TCP 连接 |
| `--nginx` / `--caddy` / `--suricata` / `--zeek-dir` | 要接入的日志（可多次指定） |
| `--from-beginning / --from-end` | 从何处开始读取日志（默认：末尾） |
| `once --print` | 只采集一次，不发送，而是显示 JSON（用于检查运行情况） |

## tokiwa intel

```bash
tokiwa intel sync [-s kev] [-s nvd]   # 执行 1 次同步（默认：所有已启用的数据源）
tokiwa intel status                   # 各数据源的同步状态
tokiwa intel show CVE-2021-44228 [--json]   # 显示 1 条已整合的记录（CVE / GHSA / JVNDB 的 ID）
```

## tokiwa sim

```bash
tokiwa sim profiles
tokiwa sim run      [--profile mixed] [--target http://localhost:8080] [--sessions N] [--seed 1] \
                    [--time-scale 1.0] [--spread 60] [--max-requests 2000] [--max-rps 50] \
                    [--spoof-xff] [--record FILE.jsonl] [--loop] [--i-own-this-target]
tokiwa sim generate --out FILE.jsonl [--profile mixed] [--sessions N] [--seed 1] [--start ISO8601] [--spread 1800] [--no-canary] \
                    [--benign-ratio 0.9] [--credential-refs]
tokiwa sim ingest   [--server http://localhost:8788] [--token-file PATH] [--profile mixed] [--batch-size 200]
```

| 子命令 | 内容 |
|---|---|
| `profiles` | 列出 profile |
| `run` | 向实验环境的目标（Gate）实际发送流量 |
| `generate` | 不使用网络，生成带标签的数据集（seed 相同则生成相同的文件） |
| `ingest` | 将合成事件直接发送到摄取 API（无需 Gate） |

`--profile` 的指定方式如 `ai_agent`、`ai_agent,scanner`、`ai_agent=2,benign_browser=5`、`mixed`、`ci`（CI 评估用数据集：每个 AI 保留（holdout）配置 30 个会话）。
`--time-scale` 小于 1 时会更快结束，但请求的节奏会改变，也会影响 AI 判定所用的特征。
`--benign-ratio r`（`generate`）保持攻击会话不变，补充良性会话，使良性占整体的比例为 `r`（0 到 1 之间；`0.99` 表示良性 99%，即 10 个攻击会话对应 990 个良性会话）。补充的良性会话来自 `100.64.0.0/10` 中互不相同的地址。
`--credential-refs`（`generate`）会像设置了 `gate.credential_ref_key` 的 Gate 一样附加凭据引用标签。用相同的 `seed` 分别生成带该选项和不带该选项的数据集并回放，即可比较区分同一 IP 后面用户的效果。

## tokiwa eval

```bash
tokiwa eval run --dataset FILE.jsonl [--llm mock|live] [--budget-usd N] [--out DIR] \
                [--compare PREV] [--fail-on-regression] [--allow-mismatch] [--speed 0] [--json]
tokiwa eval compare <current> <previous> [--fail-on-regression] [--allow-mismatch]
tokiwa eval import-artex <source> --out FILE.jsonl [--host HOST] [--session LABEL] [--source-ip IP] \
                         [--since T] [--until T] [--split-gap-minutes N]
tokiwa eval info FILE.jsonl
tokiwa eval sweep --param KNOB [--value V ...] | --all  [--set KNOB=V ...] [--sessions 30] [--seed 7] [--out DIR]
tokiwa eval check-tolerances RUN_DIR [--print-measured]
tokiwa eval multiseed [--profile ci] [--seeds 7,8,9|7-11] [--benign-ratio R] [--jobs N] [--out DIR]
tokiwa eval sweep-ratio [--ratio R ...] [--attack-mix name=count,...] [--seed 7] [--out DIR]
tokiwa eval ablate --dataset FILE.jsonl [--variant NAME ...] [--list] [--jobs N] [--out DIR]
```

| 选项 | 说明 |
|---|---|
| `--llm` | `mock`（免费、离线，默认）或 `live`（使用已配置的提供商。**会产生费用**） |
| `--budget-usd` | 使用 `--llm live` 时 **必填**。本次运行的费用上限 |
| `--max-sessions` | 回放的会话数上限（按配置分层抽样；0 = 不限制）。默认在 mock 下不限制，`--llm live` 下为 60 |
| `multiseed` | 用多个 seed 运行同一组混合数据，将主要指标的平均值 ± SD（样本标准差）、合并后的 x / n 及 95% 区间写入 `seeds.md`（附 seed 数） |
| `sweep-ratio` | 固定攻击会话，把良性比例依次提高到 0.5 / 0.9 / 0.95 …，输出精确率和召回率（`ratio-sweep.md`） |
| `ablate` | 逐个去掉由 UA 和请求头得到的特征并回放，输出各特征对 AI 判定的贡献（`ablation.md`）。`--list` 列出各变体 |
| `--out` | 输出位置（默认 `eval/runs/<UTC 时间>`） |
| `--compare` / `--fail-on-regression` | 与上次结果比较 / 若指标变差则以退出码 1 结束。两次运行的条件（数据集 sha256、LLM 提供商、启用的检测器、已加载的 Sigma 规则数、阈值、批处理设置）不同时视为“不可比较”，退出码为 3 |
| `--allow-mismatch` | 即使条件不同也进行比较并判定是否变差（差异以警告显示） |
| `--speed` | 0 = 最快，1 = 实时，10 = 10 倍速 |
| `--enable-detector` / `--disable-detector` | 强制启用 / 禁用检测器 |
| `--keep-work` | 保留评估用的临时数据库 |
| `import-artex --since` / `--until` | 只导入该时间段内的 ARTEX 记录（unix 秒或 ISO 8601；无时区偏移时视为 UTC） |
| `import-artex --split-gap-minutes` | 按主机，在记录中断 N 分钟以上处拆分为新的会话（使用不同的源 IP）。默认不拆分 |
| `--drain-timeout` | 回放结束后等待排队中的分诊的秒数（默认 mock 600 / live 900） |
| `sweep` | 每次只改变 `ai_agent` 的一个行为，测量 AI 判定的敏感度（`parallelism`、`think_median`、`browser_ua`、`spec_rate`、`nl_rate`、`nl_vocab`、`canary_rate`、`mutate`、`discovery`、`idor`；`--set` 为每个点追加固定的项）。见 [实验环境与评估](Lab-and-Evaluation-zh) |
| `check-tolerances` | 将 CI 评估数据集（`--profile ci`）的运行结果与各配置的容许范围及活动级 medium+ 检测下限比较（越界时退出码 1） |
