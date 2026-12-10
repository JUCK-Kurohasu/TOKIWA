> 🌐 [日本語](Troubleshooting) · [English](Troubleshooting-en) · **中文** · [Español](Troubleshooting-es)

# 故障排除

## 启动与登录

**在浏览器中打开时显示 404 / 只能看到 API**
UI 尚未构建，或者没有设置提供 UI 的目录。执行 `cd frontend && npm run build` 之后，
附加 `TOKIWA_SERVER__STATIC_DIR=../frontend/dist` 启动服务器。开发期间也可以使用 `make dev`（UI 在 :5173）。
使用 Docker 镜像时，请检查是否覆盖了 `TOKIWA_SERVER__STATIC_DIR`（默认 `/app/frontend/dist`）。

**首次启动时出现的是登录界面，而不是管理员注册界面**
首次的管理员注册界面（/setup）只会在该服务器从未完成过初始设置时显示（设置过一次后，即使所有用户都被删除也不会再显示）。请先确认状态。

```bash
curl -s http://localhost:8788/api/v1/auth/status
```

- `{"setup_required":false,...}` → 数据库中已经有用户（以前设置过的数据仍然保留）。
  请使用该账户登录，或按下面“想完全重置”的步骤清除数据，或按上面的步骤创建另一个管理员。
- `{"setup_required":true,...}` → 请在浏览器中重新打开 `http://localhost:8788/`。旧版本的 UI 在直接打开 `/login` 时，
  即使需要初始设置也会停留在登录界面（现在会跳转到 /setup）。
- 无法连接 → 服务器没有运行（`cd backend && uv run tokiwa serve`）。旧版本的 UI 在无法连接 API 时也会显示登录界面
  （现在会显示 **Cannot reach the server**（无法连接到服务器））。

**初始设置界面提示“missing or wrong setup code”**
创建第一个管理员需要服务器启动时写入日志和 `data/setup-code`（Docker 中为 `/data/setup-code`）的一次性设置码。
请打开日志中 `TOKIWA is not set up yet ...` 一行里的 URL，或将该文件的内容填入 **Setup code**（设置码）栏。如果文件不存在，尝试设置时会重新生成并输出到日志。
在其他人无法访问的主机上，可以用 `TOKIWA_AUTH__SETUP_CODE_REQUIRED=false` 关闭此功能（[配置参考](Configuration-zh)）。

**一个管理员都没有了（启动日志中出现“no user has the admin role”）**
在与服务器相同的设置下执行 `uv run tokiwa user create <名称> --role admin` 创建管理员（Docker 中为 `docker compose ... exec tokiwa tokiwa user create ...`）。

**登录时提示“too many failed attempts”（429）**
同一用户名和来源 IP 失败 5 次（`auth.login_max_failures`），或同一来源 IP 失败 30 次（`auth.login_max_failures_per_ip`）后，在旧的失败移出 15 分钟时间窗（`auth.login_lockout_minutes`）之前，即使密码正确也会被拒绝。
请等待，或从其他终端（来源 IP）登录。失败和成功会以 `auth.login.failure` / `auth.login.success` 记录在审计日志（**Settings → System**）中（附带来源 IP，不记录密码）。

**忘记了管理员密码**
在与服务器相同的设置下执行 `uv run tokiwa user reset-password <用户名>` 并设置新密码（Docker 中为 `docker compose ... exec tokiwa tokiwa user reset-password <用户名>`）。
该用户已有的登录会失效。如果因登录失败而被暂时拒绝（429），约 15 分钟后会解除。

**重启后被登出**
签名密钥（`data/secret.key`）可能已丢失。请检查数据目录是否已持久化。

**修改的设置没有生效（仍在使用默认值）**
查看启动日志中以 `config:` 开头的 WARNING（会按名称指出未知键、拼写错误的环境变量、找不到的配置文件）。
`tokiwa config show --changed` 可显示实际生效的值及其来源（环境变量 / 配置文件 / 默认值）（[配置参考](Configuration-zh)）。
在 Docker 中挂载了 `tokiwa.yaml` 却显示 `config: ...: is a directory` 时，说明主机上的文件路径有误。

## 传感器与摄取

**已经经过 Gate，但事件没有到达**
1. 检查 Gate 的日志中是否出现摄取相关的 401 / 403 错误（令牌错误、作用域不足、已吊销）。
   令牌需要同时具备 `ingest` 和 `gate` 两个作用域。
2. 检查 `--server` 是否为能够访问到 TOKIWA 服务器的 URL。
3. 在运行 Gate 的主机上执行 `curl http://127.0.0.1:8080/__tokiwa/health`，可以看到发送统计
   （已发送、已丢弃等）。

**用 `tokiwa token create` 创建的令牌显示“invalid token”**
命令和服务器可能在使用不同的数据库。默认数据库路径（`./data/tokiwa.db`）是相对路径，因此请
在与服务器相同的目录（`backend/`）、相同的环境变量下执行。在 Docker 中请使用
`docker compose ... exec tokiwa tokiwa token create ...`。

**摄取返回 403 “API token is not allowed from this address”**
令牌设有来源限制（`--allowed-cidr`），而请求的客户端地址在范围之外。在反向代理之后，服务器看到的客户端是代理：请把代理地址加入范围，或通过 `FORWARDED_ALLOW_IPS` 信任代理，以 `X-Forwarded-For` 中的客户端判定。最后一次被接受的地址见 `tokiwa token list` 的 `LAST_IP`（UI：**设置 → API 令牌**）。

**出现告警 “Ingest token '…' started sending …”（`sensor.token_anomaly`）**
某个摄取令牌发送了异常的量、从未发送过的 dataset 或新的传感器 ID。被盗的令牌可以写入任意源 IP 的事件（导致无辜地址被封禁），请检查持有该令牌的传感器，若无法解释请用 `tokiwa token rotate` 更换。代理重启后补发积压数据也会被视为“量的激增”。用 `--sensor-id` / `--dataset` / `--allowed-cidr` 约束令牌后，这类事件根本不会被接受。

**出现告警 “… has not been heard from for N min”（`system.sensor_silent`）**
一个曾经被使用过的 `ingest` / `gate` 令牌，已超过 `selfmon.silence_minutes`（默认 15 分钟）没有被使用。原因可能是持有该令牌的代理或 Gate 已停止、到服务器的路径中断，或者换成了别的令牌。令牌名称在告警正文中，最后的连接来源在 `details.last_used_ip`（以及 `tokiwa token list` 的 `LAST_IP`）。如果是有意停止的传感器，请吊销该令牌或加入 `selfmon.silence_exclude`。典型的误报：服务器长时间停止之后（启动后 3 分钟内不检查）、一个令牌被多个传感器共用（只要有一台在运行就算“存活”，反而漏掉其他的）、旧版代理无法发送心跳（没有升级到支持的 TOKIWA；在只有日志的安静站点上看起来像是沉默）。

**出现告警 “LLM budget at …”（`system.llm_budget`）或 “Triage backlog …”（`system.triage_backlog`）**
最近 24 小时的费用已超过 `llm.daily_budget_usd` 的 50 / 80 / 100 %（达到 100 % 时 LLM 调用会被拒绝，分诊（研判）改为基于规则的判断；检测不会停止），或者等待判定的告警正在积压。请查看 LLM 页面的费用、`triage.min_severity_for_llm` 以及告警是否激增。`system.llm_audit_gap` 表示调用的审计行没能写入 DB（预算数字比实际偏低），请查看 `/api/v1/health/ready` 和 DB 的剩余空间。这些告警不受通知渠道最低严重级别的限制，都会被通知（`notify.system_alerts_ignore_min_severity`，默认 true）。阈值等见 `selfmon.*`（[配置参考](Configuration-zh)）。

**出现告警 “Deception is off: …”（`system.deception_config`）**
服务器的 `deception.gate_derive_key`（或 `deception.gate_derive_old_keys`）已设置但无法使用（不是十六进制、短于 16 字节）。在修复之前，Gate 不会收到诱饵和 AI 金丝雀。请换成用 `tokiwa gate derive-key` 生成的密钥，或取消该设置（[欺骗防御](Deception-zh)）。修复后，下一次检查（每 60 秒）会重新启用该告警。设置 `TOKIWA_STRICT_CONFIG=1` 时，处于这种状态的服务器不会启动。

**Prometheus 访问 `/api/v1/metrics` 返回 401 / 403**
需要管理员创建的 **`metrics` 范围（scope）的令牌**（`tokiwa token create prometheus --scope metrics`，或 UI 的 **设置 → API 令牌**）。登录用的 JWT 以及 `ingest` / `read` 范围的令牌都无法读取（401 / 403）。`metrics_path` 为 `/api/v1/metrics`，令牌通过 `Authorization: Bearer` 传递。

**所有访问看起来都来自同一个 IP（负载均衡器的 IP）**
如果 Gate 位于负载均衡器之后，请设置 `--trust-forwarded-for`（`TOKIWA_GATE__TRUST_FORWARDED_FOR=true`）。 请将 LB 的地址列入 `gate.trusted_proxies`（`TOKIWA_GATE__TRUSTED_PROXIES='["10.0.0.0/8"]'`）。否则直接访问 Gate 的客户端也能冒充来源 IP。
**仅在可信的负载均衡器之后** 使用。在其他环境中，来源 IP 会被伪造。

**WebSocket 无法使用了**
Gate v0.1 不支持 WebSocket（返回 501）。请让 WebSocket 的路径不经过 Gate 进行路由。

**Sigma 规则从不产生告警**
检查启动日志中是否有 `sigma rule dir ... not found` 或 `sigma: no valid rule file` 的 ERROR。登录后的 UI 每 30 秒调用一次 `/api/v1/health`，可以在浏览器开发者工具（网络）中查看其响应（使用 curl 时，把 `/api/v1/auth/login` 返回的 `access_token` 作为 `Authorization: Bearer` 发送）。如果 `checks.sigma.status` 为 `degraded`，说明找不到规则目录，或一条有效规则也没有读到（管理员还能看到查找过的路径）。请用绝对路径设置 `detection.sigma_rule_dirs`（`TOKIWA_DETECTION__SIGMA_RULE_DIRS`）。未登录时 `/health` 始终返回 `{"status": "ok"}`，以免向监控或攻击者暴露内部状态。

## 处置

**已批准但没有封禁**
- Gate 拉取策略的间隔默认为 5 秒。请稍等片刻后再检查。
- 检查处置的状态是否变为 `failed`。如果与受保护对象（`response.protected_cidrs`）或服务器自身的 IP
  重叠，会在执行前的再次校验中失败。
- 检查封禁对象的 IP 是否与 Gate 看到的来源 IP 一致（位于负载均衡器之后时，请参阅上面的条目）。

**检测到了却没有处置提案**
当所有证据事件都是低信任（`ingest.trust=low`：来自无 gate scope 令牌的 `gate.*` / `deception.*`）时，不会创建规则、LLM 或策略的提案（审计 #40：普通摄取令牌也能写入任意源 IP）。审计日志会记录 `response.propose_dropped_low_trust`。请给 Gate 使用 `--scope ingest --scope gate` 的令牌。人员仍可手动提案，但不会被自动批准。

**审批请求的通知没有送达 Slack 等**
即使渠道返回 429、超时或 5xx，审批请求也会保存在发送队列中并重发（最长 `notify.outbox_give_up_hours` = 24 小时）。管理员可以通过 API `GET /api/v1/notify/outbox` 查看重发中（`pending`）和已放弃（`failed`）的通知，以及渠道和最后的错误。如果 `failed` 项的 `last_error` 是 `HTTP 404` / `HTTP 401`，请修正渠道的 URL 或令牌（重发也无法解决）。`destination refused` 表示触发了发送目标的限制（`notify.allowed_hosts` / `notify.block_private_destinations`）。即使通知没有送达，待批准的提议也会显示在界面的“Response”（处置）页面中。同一活动（campaign）的审批请求会在 `notify.proposal_group_seconds` 内合并为一封。

**待批准的处置太多**
相同类型、相同对象的提议会合并为 1 个，但会按来源分别创建。请提高交给 LLM 的最低严重级别
（`triage.min_severity_for_llm`），或者拒绝明显不需要的提议。误报较多的检测器可以在
**Rules → Detectors**（检测规则 → 检测器）中禁用。

## LLM

**没有使用 LLM（返回的是模拟应答）**
在 **LLM → Settings**（LLM → 设置）的 **Current status**（当前状态）中检查提供商及其是否可用。为 `auto` 时，若没有 Anthropic 的 API 密钥则为 `mock`。
请检查是否在服务器启动前设置了 `ANTHROPIC_API_KEY`，或是否已在 UI 中输入密钥，并执行 **Connection test**（连接测试）。
如果“Current status”（当前状态）显示正在使用 mock，或连接测试结果为 `mock`、延迟 0–1 ms、费用 $0，说明提供方被设置为 `mock`。请切换为 `auto` 或 `Anthropic` 并保存。

**Copilot 因“400 … too many optional parameters”失败**
这是 Anthropic 拒绝了 strict 工具定义（每个请求最多 24 个可选参数）。当前版本在超出限制时会自动以非 strict 方式发送（工具输入仍会在服务器端校验）。如使用旧版本，请更新。

**LLM 分诊（研判）中途停止了**
可能已用完每日预算（`llm.daily_budget_usd`，默认 $5）。当天会切换为基于规则的判定。
请在 **LLM → Usage**（LLM → 用量）中检查。

**LLM 拒绝了应答（refusal）**
模型安全功能导致的拒答（refusal）被视为正常行为。该告警会回退到基于规则的判定。
可以在 **LLM → Call log**（LLM → 调用记录）中检查状态。

## 漏洞情报

**同步失败**
需要从运行 TOKIWA 的环境向各服务（NVD、CISA、FIRST、OSV、JVN、GitHub 等）发起出站通信。
NVD 没有 API 密钥时获取速率限制较严格，GitHub 也是有令牌时更稳定。
由于提供方改版，JVN 可能无法获取（尚未验证）。

## Docker

**`PermissionError: /data/...` 或“/data is not writable”**
容器以 uid 10001 运行。使用 bind mount 时，请用
`sudo chown -R 10001:10001 <dir>` 修改主机端目录的属主（使用命名卷时会自动设置正确）。

**容器变为 `unhealthy`**
用 `docker inspect --format '{{json .State.Health}}' <container>` 检查原因。没有 HTTP 的角色（agent / sim）请设置
`TOKIWA_HEALTHCHECK_URL=none`，Gate 请设置 `http://127.0.0.1:8080/__tokiwa/health`。

**在反向代理之后实时更新停止**
请关闭 SSE（`/api/v1/stream`）的缓冲，并延长读取超时（参见 [安装与运维](Installation-zh) 中的 nginx 示例）。

## 数据

**想完全重置（从头开始）**
⚠️ 事件、告警、用户、API 令牌和签名密钥都会被删除。之后需要为传感器重新创建并配置令牌。

```bash
# 从源码运行时：先停止服务器
rm -rf backend/data            # 如果修改过 TOKIWA_SERVER__DATA_DIR / TOKIWA_DATABASE__URL，则删除对应位置

# Docker Compose（deploy/compose.yaml）：-v 会同时删除卷（tokiwa-data、postgres-data）
docker compose -f deploy/compose.yaml down -v && make up

# 实验环境（lab/compose.yaml）：实验用令牌也会重新创建
docker compose -f lab/compose.yaml down -v && docker compose -f lab/compose.yaml up --build -d
```

使用外部 PostgreSQL 时，请删除并重新创建数据库。重启后打开 UI 会进入初始设置界面。
浏览器中残留的旧登录信息会因为签名密钥变化而失效（如有需要可清除站点数据）。

**旧数据消失了 / 担心旧数据会被删除**
超过保留期限（`retention.*`）的数据默认会被自动删除。启动后 60 分钟内（`retention.initial_delay_minutes`）不会删除，并把计划删除的条数以 WARNING 级别写入启动日志。事先确认请用 `tokiwa retention run --dry-run`；要停止请设置 `retention.enabled=false`；要延长保留请调大 `retention.events_days` 等（0 = 不限期）。未关闭的事件（incident）等的证据以及审计日志不会被删除。详见 [部署与运维指南](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md) 的“13. 容量规划与保留”。

**磁盘快满了 / DB 很大**
用 `GET /api/v1/health/ready`（需要登录）和 `tokiwa retention status` 确认剩余空间。剩余空间低于 5 % 时，新事件将不带原始 body 和 header 保存（标签 `storage_degraded`），低于 10 % 时清理会切换为较短的保留期。SQLite 即使删除数据文件也不会缩小，所以在可以停止服务时运行 `tokiwa retention vacuum --yes`。PostgreSQL 请设置 `retention.max_db_mb`，并用 `VACUUM FULL` / `pg_repack` 归还空间。

**Gate / 代理的日志中出现 HTTP 503 或 429（`Retry-After`）**
503 出现在 DB 无法写入（磁盘已满、等待锁、连接中断）时，429 出现在设置了 `server.ingest_events_per_second` / `ingest_bytes_per_second` 并超出时。发送方会保留事件，等待 `Retry-After` 指定的时间（上限 300 秒）后重发。503 持续出现时，请查看上面的“磁盘快满了”。

**升级后出现错误**
v0.1 没有 Schema 的自动迁移。请通过发布说明或 `HANDOFF.md` 检查 Schema 的变更，
必要时从备份中恢复。


## 启动时因 “the database schema is at revision …” 而停止

数据库的 schema 版本与本 TOKIWA 不匹配（审计 #162）。根据消息区分：

- **`this TOKIWA needs …`**（数据库较旧）：先备份，运行 `tokiwa db upgrade` 后再启动（Docker：`docker compose -f deploy/compose.yaml --env-file .env run --rm --no-deps tokiwa db upgrade`）。若要在启动时自动迁移，设置 `TOKIWA_DATABASE__AUTO_UPGRADE=true`。
- **`which this TOKIWA does not know`**（数据库较新）：旧版 TOKIWA 打开了由新版迁移过的数据库。请运行新版本，或从迁移前的备份恢复（不支持降级）。
- **`missing parts of the schema`**：缺少表、列或索引——手工修改过的数据库或迁移遗漏的缺陷。请从备份恢复并在 Issue 中报告。

`tokiwa db status`（不做任何修改）可查看当前版本和未应用的迁移。

## 启动时因 “database ... has no users” 而停止

已安装（存在 `<data_dir>/installed`）但数据库为空时，TOKIWA 拒绝启动（审计 #160）。常见原因：不含 `-wal` 文件恢复的 `tokiwa.db`、拼错的
`TOKIWA_DATABASE__URL`、因工作目录不同而解析出的相对路径。请确认启动日志中 `data_dir=` 与 `database=` 的解析后路径，并指向正确的数据库。仅在有意从空库开始时设置 `TOKIWA_ALLOW_EMPTY_DB=1`。

---

如果问题仍未解决，请在 [Issue](https://github.com/JUCK-Kurohasu/TOKIWA/issues) 中附上执行的命令、日志（**隐去机密信息**）和环境信息告知我们。
