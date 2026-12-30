> 🌐 [日本語](Configuration) · [English](Configuration-en) · **中文** · [Español](Configuration-es)

# 配置参考

## 配置的传递方式与优先级

越靠上的优先级越高。

1. **环境变量** `TOKIWA_*`（嵌套层级用 `__` 连接。例如：`TOKIWA_LLM__DAILY_BUDGET_USD=10` → `llm.daily_budget_usd`）
2. **YAML 文件**：由 `TOKIWA_CONFIG` 指定的路径（默认为当前目录下的 `tokiwa.yaml`，可以不存在。`TOKIWA_CONFIG` 指定的文件不存在或是目录时，启动时记录 WARNING。`TOKIWA_CONFIG=`（空）表示不读取 YAML）
3. **默认值**（`backend/src/tokiwa/config.py`）

此外，以下 2 项可以 **在运行时从 Web UI 覆盖**，其值保存在数据库中。

- LLM 设置（**LLM → Settings**（LLM → 设置））：提供商、模型、预算、输出语言、API 密钥等
- 检测器的启用 / 禁用（**Rules → Detectors**（检测规则 → 检测器））

**在界面中保存的值，对该项优先于环境变量和 YAML**（数据库中的值优先）。重启或恢复数据库后仍然有效。
启动时，与静态设置不同的 LLM 项的名称会以 WARNING 记录到日志（不记录值）。在 LLM → Settings 的“在此保存的覆盖”中
可以确认哪些项来自数据库，通过 **重置所有覆盖**（`DELETE /api/v1/llm/config`，仅管理员，记录审计）可以恢复为静态设置。
如需通过环境变量 / YAML 固定 LLM 设置（例如强制 `TOKIWA_LLM__PROVIDER=mock`，使任何内容都不发送到外部 LLM），请设置
`TOKIWA_LLM__ALLOW_UI_OVERRIDE=false`（`llm.allow_ui_override`，默认 true）。此时数据库中的覆盖会被忽略，来自界面的更改
（`PUT /api/v1/llm/config`）返回 409。该设置本身无法在界面中更改。

在 Docker Compose（`deploy/compose.yaml`）中，`.env` 里 **只有服务器读取的变量** 会传给服务器容器（不传整个 `.env`：服务器不会拿到 PostgreSQL 管理员密码或 Gate 的令牌）。要传其他变量，请写入 `server.env`。`tokiwa config check-env .env` 会报告拼写错误以及不会传给服务器的变量（[安装](Installation-zh)）。在本地直接运行 `tokiwa serve` 时，
不会自动读取 `.env`。

### 书写注意事项

- **列表和字典用 JSON 书写**：`TOKIWA_DETECTION__DISABLED_DETECTORS='["web.scanner_ua"]'`
- **不要设置空值**（空字符串的含义因设置项而异）。空的 `TOKIWA_SERVER__SECRET_KEY=` 会被视为未设置，使用 `data_dir/secret.key` 中自动生成的密钥。自行设置时需要至少 32 个字符，过短时服务器无法启动。
- 建议机密信息（API 密钥、密码）通过环境变量而不是 YAML 传递。

### 检查配置（拼写错误、实际生效的值）

拼写错误的设置会被忽略，该项保持默认值。为便于发现，启动时将以下情况记录为 **WARNING**（只记录名称和路径，不记录值）：

- YAML 中的未知键（`llm.providr` → `did you mean llm.provider?`；键区分大小写）
- 不对应任何设置项的 `TOKIWA_*` 环境变量（`TOKIWA_LLM__PROVIDR`，或把 `__` 写成一个 `_` 的 `TOKIWA_LLM_PROVIDER` 等）
- `TOKIWA_CONFIG` 指定的文件不存在或是目录（Docker 的 bind mount 在源文件不存在时会创建目录）

设置 `TOKIWA_STRICT_CONFIG=1` 后，存在上述问题时拒绝启动。`TOKIWA_ENV=prod`（Docker 镜像的默认值）时，仅配置文件本身的问题（YAML 中的未知键、`TOKIWA_CONFIG` 指向的文件不存在或是目录）默认就会拒绝启动（设置 `TOKIWA_STRICT_CONFIG=0` 可改回只警告）。`TOKIWA_*` 环境变量的问题仍然只警告，因为 CI 和 Kubernetes 的 Service 也会自动添加这类变量。`dev` / `test` 下默认只警告。Compose、健康检查和实验环境脚本使用的非设置变量
（`TOKIWA_BIND`、`TOKIWA_HEALTHCHECK_URL` 等）以及邮件通知的密码变量不在检查范围内。`tokiwa serve` 的启动日志还会以 INFO 输出一行：
读取的配置文件、`data_dir`、数据库（密码已遮蔽）和 LLM 提供方。

用 `tokiwa config show` 查看实际生效的值及其来源（`env` / `file` / `default`，加 `--db` 时还有在界面中保存的 `ui`）。
密钥显示为 `<set>`，URL 中的密码、查询参数以及 Webhook URL 的路径会被隐藏。

```bash
tokiwa config show                       # 全部设置项及来源
tokiwa config show --changed -s llm      # 仅显示与默认值不同的 llm.*
tokiwa config show --db                  # 同时反映界面中保存的 LLM 覆盖值（ui）
tokiwa config show --check               # 发现问题时退出码为 1（部署前检查）
docker compose -f deploy/compose.yaml exec tokiwa tokiwa config show
```

### YAML 示例

```yaml
# tokiwa.yaml
server:
  base_url: https://tokiwa.example.internal
llm:
  daily_budget_usd: 10
  output_language: ja
triage:
  min_severity_for_llm: high
response:
  protected_cidrs: ["127.0.0.0/8", "::1/128", "10.0.0.0/24"]
  default_ttl_minutes: 30
deception:
  labyrinth_enabled: true
```

## 主要配置项

### 全局、服务器、数据库

| 键 | 默认 | 说明 |
|---|---|---|
| `env` | `dev` | `dev` / `prod` / `test`（环境变量 `TOKIWA_ENV`；Docker 镜像使用 `prod`）。`prod` 时 API 文档默认不公开，配置文件有问题则拒绝启动 |
| `log_level` | `INFO` | 日志级别 |
| `server.host` / `server.port` | `0.0.0.0` / `8788` | 监听 |
| `server.base_url` | `http://localhost:8788` | 用户访问的 URL（用于通知中的链接等） |
| `server.cors_origins` | `["http://localhost:5173"]` | 仅在从其他源提供 UI 时需要。不使用 Cookie，因此 credentials 模式关闭（JWT 放在 Authorization 头中。#232） |
| `server.static_dir` | 无 | 已构建的 UI（`frontend/dist`）。指定后在 `/` 下提供 |
| `server.data_dir` | `./data` | 数据的保存位置（签名密钥等） |
| `server.secret_key` | 自动生成 | 登录（JWT）的签名密钥（至少 32 个字符）。未设置或为空时生成并保存到 `data_dir/secret.key`（权限 0600）。它不用于加密在界面中填入的 LLM API 密钥（自 2026-12-09 起使用专用的 `data_dir/llm.key`），因此轮换它不需要重新填入这些密钥 |
| `server.token_ttl_minutes` | 720 | 登录的有效时间 |
| `auth.setup_code_required` | `true` | 初始设置（创建第一个管理员）时要求输入启动日志和 `data_dir/setup-code` 中的一次性设置码 |
| `server.max_body_bytes` | 1048576（1 MiB） | 请求体上限，超过返回 413。适用于除摄取（ingest）以外的所有 API |
| `server.security_headers` | `true` | 为所有响应添加 CSP、`X-Frame-Options: DENY`、`nosniff` 和 `Referrer-Policy: no-referrer`。仅当代理自行设置策略或定制的 UI 与 CSP 不兼容时设为 `false` |
| `server.expose_docs` | 自动 | 是否无需认证即可访问 API 文档（`/api/docs`、`/api/openapi.json`）。未设置时，`env=prod` 下不公开，其他情况下公开。写入 `true` / `false` 则以该值为准 |
| `server.max_ingest_body_bytes` | 33554432（32 MiB） | `/api/v1/ingest/` 的请求体上限。超过的批次返回 413，Gate / 代理会**丢弃**该批次；增大 `batch_size` 时请一并调高 |
| `server.ingest_events_per_second` / `server.ingest_bytes_per_second` | 0 / 0（不限制） | **每个令牌** 的 ingest 上限（events/秒、bytes/秒。令牌桶，按 worker）。超出时返回 429 + `Retry-After`。默认 OFF（因为故障恢复后的代理 / Gate 会一次性发送缓冲）。即使一个批次一次就超过突发量，也会以赤字接受，并让发送方等待偿还时间（#231） |
| `server.ingest_burst_seconds` | 10 | 上述桶的大小（速率 × 秒） |
| `server.ingest_retry_after_seconds` | 30 | DB 无法写入时 ingest 返回的 503 的 `Retry-After`（秒）。Gate 会读取 429 / 503 的 `Retry-After`（上限 300 秒）并等待（#171） |
| `auth.login_max_failures` | 5 | 同一用户名 × 来源 IP 的登录失败达到此次数后，暂时拒绝（429）。0 表示禁用 |
| `auth.login_max_failures_per_ip` | 30 | 单个来源 IP 的失败次数上限（不区分用户名，防密码喷洒）。0 表示禁用 |
| `auth.login_lockout_minutes` | 15 | 上面两项的统计时间窗（分钟）。旧的失败移出时间窗后解除 |
| `auth.password_hash_concurrency` | 4 | 同时计算的密码哈希（scrypt）数量 |
| `database.url` | `sqlite+aiosqlite:///./data/tokiwa.db` | PostgreSQL 为 `postgresql+asyncpg://user:pass@host/db` |
| `database.auto_upgrade` | false | 在启动时执行未应用的 schema 迁移（默认服务器会停止并等待 `tokiwa db upgrade`，以便先备份）。引入版本管理之前的数据库无论此设置如何都会自动升级 |

### LLM（`llm.*`）

请参阅 [LLM 设置与成本](LLM-zh)。主要项：`provider`、`anthropic_api_key`（或环境变量 `ANTHROPIC_API_KEY`）、
`openai_base_url` / `openai_api_key`、`model_fast` / `model_deep`、`daily_budget_usd`、`output_language`、`redaction.*`。

### 检测（`detection.*`）

| 键 | 默认 | 说明 |
|---|---|---|
| `disabled_detectors` | `[]` | 要禁用的检测器 ID |
| `sigma_rule_dirs` | 根据包的位置解析（源码中为 `<仓库>/rules/sigma`，Docker 镜像中为 `/app/rules/sigma`） | Sigma 规则的存放位置。与启动时的工作目录无关。目录不存在时在启动时记录 ERROR 日志。指定相对路径时依次在工作目录、`backend/` 中查找 |
| `dedup_window_seconds` | 300 | 合并相同告警的时间窗口（从最后一次命中起算的滑动窗口） |
| `dedup_max_merge_seconds` | 86400 | 从首次发现起超过此秒数（默认 1 天）后，即使指纹相同也生成新告警（0 = 不设上限）。新告警会重新分诊（medium 及以上调用 1 次 LLM）并重新通知。对持续攻击每天重复通知的削减由通知侧负责（已知影响） |
| `web.fingerprint_split` | none | 设为 `severity` / `signature` 时，Web 签名告警按最重命中的严重级别 / 按签名拆分（侦察和攻击会成为不同的告警；告警数量会增加） |
| `llm_app_paths` | `/api/chat`, `/v1/chat/completions`, `/chat` | 作为提示注入监控对象的 HTTP 路径 |
| `session_idle_timeout_seconds` | 1800 | 在此时间内没有访问则视为另一个会话 |
| `campaigns_enabled` / `campaign_prefix_v4` / `campaign_prefix_v6` | true / 24 / 64 | 将来自同一前缀、访问同一主机、同类客户端的流量归为一个活动（campaign，ADR-0008）。用于 Web 告警去重、安全事件关联和处置提案聚合，不用于 AI 判定 |
| `asn_csv_files` / `asn_attribution` | 未设置 / 空 | ASN 显示（Issue #250）。您放置的 IP→ASN CSV 文件路径列表（IP2Location LITE ASN 格式），以及 UI 在数据旁显示的署名行。TOKIWA 既不内置也不下载 ASN 数据，数据的许可由运维方负责。无法读取时不会阻止启动，只在日志中记录 ERROR，ASN 保持为空。ASN 仅用于显示，不用于关联、合并事件或作为处置依据 |
| `prefix_rotation_enabled` / `prefix_rotation_window_seconds` / `prefix_rotation_min_addresses` | true / 600 / 16 | 同一 IPv6 /64 中不同的地址在窗口内达到此数量及以上时，视为在轮换地址（自动化的迹象），触发检测 `net.prefix_rotation`（启用后为 low，达到 4 倍为 medium；默认是观察模式，为 info，见下一行）。在容纳大量主机的 /64（企业内网、共享主机托管）中可能误报，请调高阈值或加入许可列表。事件的 `source.ip_prefix`（IPv4 /24、IPv6 /64）由服务器端添加，发送端的值会被丢弃 |
| `prefix_rotation_observe_only` | true | 观察模式。阈值并非实测值，因此默认情况下 `net.prefix_rotation` 的所有告警均为 info（不创建事件，不生成建议，也不进行 LLM 分诊；告警本身会保留）。`details.severity_if_enforced` 记录“若启用则为 low / medium”，并附加标签 `observe_only`。确认数值合适后设为 `false`（low / medium） |
| `ai_agent_threshold` | 0.7 | 判定为 AI 智能体的 AI 评分阈值 |
| `max_future_skew_seconds` | 120 | 允许传感器时钟超前的秒数。时间戳比这更靠后的事件改用接收时间，并加上标签 `clock_skew` 和标注 `ingest.original_timestamp`（原始时间）；审计日志 `ingest.clock_skew` 每个令牌每 10 分钟最多记录一次。过去的时间戳（延迟或重发的事件）保持不变 |
| `sensor_clock_window_seconds` | 600 | 取每个传感器、每个 dataset 的时钟偏差（事件时间 − 接收时间）最大值的窗口。供 `GET /api/v1/sensors/status` 和检测 `sensor.clock_skew` 使用。在内存中、按 worker，重启后清空 |
| `sensor_clock_alert_enabled` | true | 是否使用时钟偏差检测 `sensor.clock_skew` |
| `sensor_clock_alert_after_seconds` | 300 | 偏差持续超过 `max_future_skew_seconds` 之后到发出告警的秒数（服务器的时钟） |
| `sensor_clock_alert_behind` | true | 落后方向（时钟落后，或传输延迟；服务器无法区分）是否也以低严重级别发出。超前方向是确定的，所以总会发出 |
| `token_monitor_enabled` / `token_monitor_window_seconds` | true / 300 | 按摄取令牌监视行为（审计 #40）。按窗口统计事件数、dataset 和传感器 ID，与平时不同时发出告警 `sensor.token_anomaly`（无源 IP，不会产生处置提案） |
| `token_monitor_warmup_windows` | 12 | 观察这么多个窗口后才开始判定（此前只学习）。状态在内存中，重启后重新学习 |
| `token_monitor_spike_factor` / `token_monitor_min_events` | 10 / 1000 | 一个窗口的事件数达到平均值的这个倍数且不少于这个数量时视为“量的激增”（medium）。停机后补发积压的代理也会触发，请先检查代理。首次出现的 dataset（来自无 gate scope 令牌的 `gate.*` / `deception.*` 为 high）和首次出现的传感器 ID 以 medium 报告 |
| `max_live_sessions` | 4096 | 内存中保留的会话数上限。满了以后先淘汰只有 1 个请求的低分会话，带有 AI 判定、金丝雀或诱饵证据的会话最后淘汰。淘汰过多时输出 WARNING 日志（大量只发 1 个请求的客户端可能重置会话特征）；正常负载下也出现时请调大 |
| `fp_suppress_hours` | 168 | 将告警标记为“误报”后，在此时间内抑制同一问题（相同规则、匹配内容、路径和来源 IP）的再次出现：再次出现只累加到原告警的计数，不产生新告警、LLM 分诊或通知。出现新的签名或严重级别升高时照常告警。设为 0 则不自动抑制。抑制的列表和解除通过 API `GET/POST /api/v1/alert-suppressions` |
| `allowlist_max_hours` | 720 | 声明已授权的漏洞扫描或负载测试来源 CIDR 的许可列表（由管理员通过 API 创建，必须指定期限）的最长期限。许可列表内的告警只以 info 记录，不进入分诊、通知、事件或处置建议 |
| `web.*` | — | Web 类速率检测的阈值（连续错误、登录失败、洪泛等） |
| `web.max_inspect_chars` / `web.inspect_tail_chars` / `web.max_params` / `web.max_headers` / `web.max_json_leaves` / `web.max_json_depth` / `web.max_multipart_parts` | 8192 / 4096 / 64 / 64 / 128 / 16 / 32 | Web 签名检测的检查上限。超出数量上限的参数、请求头、JSON 值和 multipart 部分不会被丢弃，而是合并在一起检查。单个值检查开头的 `max_inspect_chars` 个字符加结尾的 `inspect_tail_chars` 个字符（不超过两者之和时检查全部），中间部分不检查（防止在前面堆砌普通文字把载荷挤出检查范围；`inspect_tail_chars=0` 时只检查开头）。达到上限时记录在告警的 `details.inspection_truncated` 和标签 `inspection-truncated` 中，若中间部分是填充物（同一字符的重复、空的虚设元素），则触发 `web.inspection_evasion`（low）。CPU 用量与检查长度成正比（约 1 ms / KiB）。Gate 的 `gate.capture_field_chars` / `gate.capture_tail_chars` 请设为不小于这些值 |
| `web.inspect_custom_headers` / `web.extra_framing_headers` | true / `[]` | 应用自定义的请求头（X-Tenant-Id 等）也作为 SQLi、XSS、路径遍历、命令注入的检查对象。Accept、Sec-*、If-*、追踪类等框架性请求头不检查；在 `extra_framing_headers` 中添加名称（末尾 `*` 表示前缀匹配）可以排除更多。设为 false 恢复以前的行为（只检查 User-Agent、Referer、X-Forwarded-* 等） |
| `web.max_decode_rounds` | 8 | 对一个值重复进行 URL / HTML / JS 解码的最大次数（应对多重编码；值不再变化时即停止） |
| `web.header_count_low` / `web.header_count_medium` | 40 / 64 | 一个请求的请求头行数超过该值时，以 low / medium 发出 `web.header_anomaly`（用于发现通过大量添加请求头把检测所需的请求头挤出捕获范围的手法）。浏览器通常为 10～25 行，CDN 或负载均衡器每经过一层会增加几行。正常请求触发时请调高。设为 0 关闭该级别 |
| `web.api_signal_window_seconds` | 600 | API 型攻击的弱检测（权限类字段名）在判断“同一来源刚刚出现过其他 API 攻击形态”时所计入的时间（秒） |
| `web.nosql_operators` / `web.nosql_credential_fields` / `web.nosql_generic_severity` | 25 个运算符 / 18 个密码、令牌类字段名 / low | NoSQL 运算符注入（`$ne`、`$regex`、`$where` 等）的检测。识别的运算符、视为凭据的字段名，以及运算符单独出现时的严重级别（low / medium）。运算符在 REST 的常规语法中也会使用，因此单独出现为 low；与凭据字段或登录类路径组合时为 high / medium |
| `web.mass_assignment_fields` / `web.mass_assignment_severity` | role、isAdmin、permissions 等 15 个 / low | 当 POST / PUT / PATCH 的请求体或参数中带有“修改自身权限的字段”（mass assignment）时的检测。只看字段名，因此管理界面的正常操作也可能触发，默认为 low；只有在同一请求带有 NoSQL 运算符、原型污染等其他 API 攻击迹象，或同一来源刚刚出现过这类迹象时才升为 medium。请把自家 API 使用的名称从列表中去掉 |
| `web.graphql_max_batch` / `web.graphql_max_aliases` | 20 / 15 | GraphQL 数组批处理（一个请求中打包的操作数）以及单个操作内给同一字段起的别名数量的阈值。超出时触发 `web.graphql_abuse`（包含登录等操作为 high，否则为 medium）。用于检测把多次登录尝试打包进一个请求以规避速率限制的手法。默认值是估计值而非实测值，请根据自家客户端实际的批量数调整 |
| `web.redirect_params` / `web.redirect_trusted_hosts` | next、redirect_to、returnUrl、continue 等 24 个 / `[]` | 开放重定向（`?next=//evil.example/` 等）检测所查看的参数名，以及允许作为重定向目标的主机。与请求的 Host 相同的主机始终允许。当 Host 被反向代理改写，或按设计通过 SSO 跳回其他域名时，请把该域名加入 `redirect_trusted_hosts`。单独的 `url=` 默认不在检查范围内（分享对话框等场景中外部 URL 属于正常情况） |
| `web.host_allowed` | `[]` | 本应用接受的主机名（完全匹配或上级域名。例如 `example.com` 也包含 `login.example.com`）。设置后，当 `Host` 或 `X-Forwarded-Host` 的值在此之外时，触发 `web.host_header_poisoning`（密码重置投毒等）。即使留空，当直接到达 Gate 的请求（未经可信代理）在 `X-Forwarded-Host` 中声称了与 Host 不同的名称时也会触发。如果前置代理没有列入 `gate.trusted_proxies`，经过该代理的所有请求都会命中，所以请将其设为可信代理，或在此列表中填入自家的主机名 |
| `web.bola_window_seconds` / `web.bola_min_ids` / `web.bola_min_ids_mixed` / `web.bola_denied_statuses` | 300 / 30 / 12 / [403, 404] | ID 顺序枚举（依次访问 `/api/orders/1000` 到 `1059`，探测对他人对象的访问 = BOLA / IDOR）的检测。同一来源（按活动 → 会话 → IP 的顺序）在同一 URL 形态下，于窗口（秒）内按顺序尝试 `min_ids` 个以上不同的 ID，或 403/404 与成功混杂地尝试 `min_ids_mixed` 个以上时，触发 `web.bola`（medium；403 较多时为 high。但 high 仅限已登录 = 带 Cookie 或 Authorization 请求头的情况，Gate 观测到既无 Cookie 也无 Authorization 的访问，其严重度为 `web.bola_unauthenticated_severity`（默认 low）；来自访问日志的事件最高为 medium）。位于同一 NAT 后的用户按一个来源计数。默认值是估计值而非实测值 |
| `web.bola_unauthenticated_severity` | `low` | 完全没有携带凭据请求头的调用方（仅 Gate 事件；不会为 high）进行 ID 枚举时的严重度。`info` = 可枚举路径主要是公开目录的组织（不创建事件），`low` = 默认，`medium` = 有无需登录即返回个人信息的 API（连续编号的发票 URL 等未认证 IDOR）的组织 |
| `web.bola_exclude_path_regex` / `web.bola_max_tracked` | `""` / 4096 | `web.bola` 不计数的 URL（正则表达式，不区分大小写；用于排除公开目录的爬取等本来就会按顺序访问的地方），以及内存中保留的（来源, URL 形态）的最大数量 |
| `web.upload_dangerous_extensions` | php 系列、phtml、phar、jsp 系列、asp/aspx 系列、cfm、shtml 等 27 个 | 文件上传（multipart 文件名）中视为“服务器可能执行”的扩展名（不带点、小写）。`shell.php`、`a.jpg.phtml`、`a.php.jpg`、`.htaccess` 等会触发 `web.dangerous_upload`（high）。如果面向开发者的文件管理界面会放置 `Default.aspx` 等文件，请去掉相应扩展名 |

### 分诊（研判）与关联（`triage.*`）

| 键 | 默认 | 说明 |
|---|---|---|
| `auto_triage` | true | 自动对告警进行 LLM 分诊 |
| `min_severity_for_llm` | `medium` | 交给 LLM 的最低严重级别 |
| `escalate_confidence_below` | 0.6 | 轻量模型的置信度低于此值时升级到高级模型 |
| `escalate_severity` | `high` | 此严重级别及以上升级到高级模型 |
| `max_concurrent` | 4 | 同时分诊数 |
| `incident_window_minutes` | 60 | 将告警归并到同一安全事件的时间窗口 |
| `max_evidence_events` | 25 | 传给 LLM 的证据事件最大数量 |
| `evidence_block_chars` / `evidence_event_max_chars` | 40000 / 4000 | 传给 LLM 的全部证据事件的字符数预算，以及单个事件的上限。预算按条数均分，因此即使某个事件因请求头名称等而膨胀，其他事件的 path / query / body 也不会被截断。放不下的事件既不会出现在提示词里，也不会成为 LLM 可引用的证据 ID。网关的输入上限较小时会自动缩小 |
| `campaign_min_ips` | 4 | 证据中同一活动的地址达到此数量时，封禁等处置以前缀提议一次（不会自动批准） |
| `sweep_max_per_run` / `sweep_interval_seconds` | 20 / 60 | 每次按严重程度从高到低重新处理未获判定的告警（重启、处理中途停止）的数量与间隔（0 表示关闭）。积压数见 `/api/v1/system/info` 的 `triage_backlog` |
| `block_requires_corroboration` / `corroboration_window_hours` | true / 24 | `block_ip` 提议（无论来自 LLM 还是规则判定）需要佐证：欺骗防御 / AI 金丝雀触发、行为者判定为 `automated_scanner` 或 `ai_agent`，或攻击告警跨越 **两个以上不同路由**（route key）。没有佐证则降级为 `rate_limit`，理由中注明“无佐证”（分析员仍可手动创建封禁）。告警数量或规则种类数不算佐证。路由按该来源（若为活动则为其成员地址）在最近 `corroboration_window_hours` 小时内的告警以及事件的告警统计。设为 `false` 则恢复“仅 1 条 critical 也提议 `block_ip`” |
| `no_proposal_cidrs` | `[]` | 会被检测和记录但 **永不产生处置提议** 的来源范围（CIDR / IP 列表）。默认为空：内部来源也可能是真正的横向移动，因此默认不排除 RFC 1918。分析员仍可手动提议 |

### 处置（`response.*`）

| 键 | 默认 | 说明 |
|---|---|---|
| `auto_approve_enabled` / `auto_approve_actions` | false / `[]` | 自动批准（两项设置都需要） |
| `auto_approve_llm_proposals` | false | 设为 `true` 时，LLM 的提议（`proposed_by=llm`）也可被自动批准。默认等待人工批准 |
| `auto_approve_cooldown_minutes` | 1440 | 人工拒绝或撤销后，同类型 + 同目标在此时间（分钟）内不会被自动批准（0 表示禁用） |
| `default_ttl_minutes` / `max_ttl_minutes` | 60 / 10080 | TTL 的默认值和上限 |
| `protected_cidrs` | `127.0.0.0/8`, `::1/128` | 绝不作为处置对象的范围 |
| `shared_cidrs` | `100.64.0.0/10`、RFC 1918、`fc00::/7` | 可能被大量用户共享的范围（运营商级 NAT、企业 NAT、代理）。对重叠目标的处置绝不自动批准并附带警告（人工仍可批准）。不内置 CDN / 云出口范围，如有需要请添加提供商最新公布的范围 |
| `gate_silence_minutes` / `enforcement_grace_seconds` | 10 / 60 | 不再获取策略的 Gate 由检测 `sensor.gate_silent` 通知；封禁执行后超过此秒数 Gate 仍对封禁对象返回 2xx/3xx 时由 `response.block_not_enforced` 通知（0 表示关闭） |
| `protect_server_addresses` | true | 保护服务器自身的 IP |
| `block_private_targets` | false | 禁止以私有地址为对象（保护管理网络） |
| `default_rate_limit_rpm` / `default_tarpit_delay_ms` | 60 / 2000 | 速率限制、tarpit 的默认值 |
| `nftables_enabled` | false | 使用 nftables 封禁 |
| `webhook_urls` / `webhook_allowed_hosts` / `webhook_block_private` | `{}` / `[]` / true | 作为处置的 Webhook 的发送目标与 SSRF 防护 |

### 欺骗防御（`deception.*`）、情报（`intel.*`）

请参阅 [欺骗防御（Mirage）](Deception-zh) 和 [漏洞情报](Threat-Intel-zh)。

| 键 | 默认 | 说明 |
|---|---|---|
| `deception.gate_derive_key` | 未设置 | 设置后，蜜罐令牌（honey token）和金丝雀的值会从 Gate 策略中移除，改由 Gate 自行派生（审计 #233）。至少 16 字节的十六进制。通过环境变量或 `TOKIWA_DECEPTION__GATE_DERIVE_KEY_FILE`，把同一个值同时交给 **服务器和所有 Gate**。未设置期间，启动日志和 `/api/v1/health` 会发出警告 |
| `deception.gate_derive_old_keys` | 未设置 | 旧密钥（以逗号或空格分隔）。仅服务器端使用。轮换前已下发的值仍会被检测到 |
| `deception.canary_styles` | `["instruction", "discovery"]` | 使用的隐藏文本类型。`instruction` = 写给 AI 智能体的指令（遵循即几乎可断定为 AI），`discovery` = 不要求任何事的开发备忘（被使用时为 high，仅凭此不判定为 AI）。环境变量为 `TOKIWA_DECEPTION__CANARY_STYLES`（JSON 列表）。详见 [欺骗防御](Deception-zh) |
| `deception.canary_per_response` | true | 在每个响应中改变插入 HTML 的隐藏文本的类型、措辞和值，这样当值被使用时可以追溯到读到它的响应。false 则使用一份固定的文本和值（例如正在监视页面变化时）。无论如何设置，已分发的值都会继续被检测。详见 [欺骗防御](Deception-zh) |
| `deception.html_injection_exclude_paths` | `[]` | 不注入隐藏文本的路径前缀（`/docs/` 表示目录，`/feed` 为字符串前缀；以 `/` 开头，不能含 `*`、`?`、`#` 或空白，单独的 `/` 会被拒绝）。按 Gate 规范化后的请求路径匹配，匹配的页面既不改写也不缓冲。刻意不提供“仅排除搜索爬虫”（User-Agent 只是自我声明）。环境变量为 `TOKIWA_DECEPTION__HTML_INJECTION_EXCLUDE_PATHS`（JSON 列表） |
| `deception.link_preview_passive` | true | 当仅以 URL（路径、查询）为证据的诱饵 / 蜜标 / 迷宫触发，由不带 `Sec-Fetch-*` 且 User-Agent 自称链接预览机器人的客户端获取时，视为“被动”（medium，不断定为 AI）。User-Agent 是自我声明，客户端可借此把 critical 降为 medium。false 为原有行为（critical） |

### Gate（`gate.*`）、Agent（`agent.*`）

| 键 | 默认 | 说明 |
|---|---|---|
| `gate.upstream` | `http://127.0.0.1:3000` | 转发目标 |
| `gate.listen_host` / `gate.listen_port` | `0.0.0.0` / 8080 | 监听 |
| `gate.server_url` | `http://127.0.0.1:8788` | TOKIWA 服务器 |
| `gate.server_ca_file` / `gate.verify_tls` | 无 / true | 签发服务器证书的 CA 的 PEM（只信任它，而不是公共 CA；Gate 不读取 `SSL_CERT_FILE`）/ 是否验证证书（false 仅用于测试） |
| `gate.server_client_cert` / `gate.server_client_key` | 无 | 双向 TLS 用的客户端证书和密钥（在同一个 PEM 中时可省略密钥） |
| `gate.policy_public_key` / `gate.policy_public_key_file` | 无 | 固定（pin）服务器的策略签名密钥（`ed25519:...`。多个以逗号分隔，文件中每行一个密钥）。设置后，拒绝没有签名或密钥不同的策略。用 `tokiwa gate policy-key` 取出。再加上 `mldsa65:<指纹>` 则要求 Ed25519 和 ML-DSA-65 **两个** 签名都通过（混合） |
| `gate.allow_insecure_server` | false | 抑制对非回环地址使用明文 `http://`（或 `verify_tls=false`）时的启动警告（设置 `TOKIWA_STRICT_CONFIG=1` 时通常会拒绝启动）。仅在链路属于私有网络（compose 网络、VPN）时使用 |
| `gate.ingest_token` | 无 | API 令牌（scope: ingest + gate） |
| `gate.token_file` | 无 | 保存 API 令牌的文件。变化时和收到 401 时重新读取（轮换时无需重启）。可读时优先于 `ingest_token` |
| `gate.capture_body_bytes` | 4096 | 捕获请求体的前多少字节 |
| `gate.capture_field_chars` / `gate.capture_tail_chars` | 8192 / 4096 | 路径、查询、请求头的值（以及请求体）保留的开头 / 结尾字符数。超出时省略中间部分，并在标签 `gate:truncated` 和标注 `gate.truncated` 中记录省略的量。请设为与服务器的检查范围（`detection.web.max_inspect_chars` / `inspect_tail_chars`）相同的值。与 `llm.redaction.max_field_chars` 无关 |
| `gate.capture_omit_fields` | `[]` | **不保存其值的字段名称**（例如 `["name","tel","address"]`）。按表单、查询、JSON、multipart 中的名称，指定被保护应用中存放姓名、电话号码、住址等的字段。事件中只保留名称和值的形态（`[REDACTED:field:le16:digit-symbol]`），转发给上游的请求不变。不区分大小写、`_` 和 `-`，`address` 也包含其下的所有字段。`user[tel]`、`na*` 这样的写法会在启动时报错。具有攻击形态的值会为检测而保留。限制请参阅 [数据处理](Data-Handling-zh) |
| `gate.credential_ref_key` | 未设置 | 设置后，Gate 会在事件中附加请求凭据（会话 Cookie、`Authorization`、API 密钥）的**带密钥引用**，服务器就能分别判定同一 IP 后面的用户（不会发送凭据的值）。适用于许多人在同一 NAT 后面使用相同脚本的网站。十六进制，至少 16 字节：用 `tokiwa gate derive-key` 生成**专用密钥**，通过环境变量或 `TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE` 传入。同一网站前面的**所有 Gate 使用相同的密钥**，**不要提供给服务器**（与 `deception.gate_derive_key` 相同的值会被拒绝）。引用是可以把同一个人的请求关联起来的假名，另请参阅 [数据处理](Data-Handling-zh) |
| `gate.credential_ref_cookies` | `[]` | 追加用于此功能的会话 Cookie 名称（例如 `["my_session"]`）。`PHPSESSID`、`JSESSIONID`、`sessionid`、`connect.sid` 等已内置。不要填写值会随每次响应变化的 Cookie |
| `gate.trust_forwarded_for` | false | 信任 `X-Forwarded-For` |
| `gate.max_request_headers` | 100 | 请求头行数超过此值的请求不转发给上游，返回 431（0 表示不限制） |
| `gate.max_request_header_bytes` | 65536（64 KiB） | 请求头总大小（名称、值，每行另计 4 字节）超过此值的请求不转发给上游，返回 431（0 表示不限制）。如果使用大型 Cookie 的正常请求被拒绝，请调高 |
| `gate.forward_client_headers` | `[]` | 默认会移除的 `X-Real-IP`、`Forwarded`、`CF-Connecting-IP`、`X-Original-URL` 等请求头中，要原样转发给上游的那些（仅限前置的可信代理所添加的） |
| `gate.protected_paths` | `[]` | 上游上真实存在但绝不能被提供的文件（真实的 `/.env`、`/.git/` 等）。精确路径，或以 `*` 结尾的前缀（`["/.env", "/.git/*"]`）。对匹配的请求及其写法变体，Gate 自己返回 404（被封禁或限速的客户端得到与其他路径相同的 403 / 429），并且不会转发到上游。与服务器策略无关。`/`、`/*` 这类会匹配整个站点的条目会给出警告并被忽略（设置 `TOKIWA_STRICT_CONFIG=1` 时拒绝启动） |
| `gate.not_found_status` / `not_found_body_file` / `not_found_content_type` / `not_found_headers` | `404` / 未设置 / 未设置 / `{}` | 由运维者决定受保护路径（`protected_paths`）和 deceive 通用 404 的响应（用来贴近上游自己的 404）。状态码为 200 或 400–499（不提供 3xx）；正文文件不超过 64 KiB；响应头不能是 `Set-Cookie`、逐跳头、`Content-Length`、`Content-Type`、`Content-Encoding`、`Date` 及 `Cache-Control` 系列。不可用的值或缺失／为空／过大的文件会**拒绝启动**。全部未设置则与以前一样使用内置 404。仅限 Gate 本地（不在服务器策略中）。响应时间的差异仍然存在（未测量） |
| `gate.cdn_no_store` | false | 用于在 Gate 前面放置 CDN 的情形。对于 Gate 自己带有 `Cache-Control: no-store` 的响应（封禁的 403、deceive 的 404、诱饵、上游故障的 502 等），再附加 `CDN-Cache-Control: no-store` 和 `Surrogate-Control: no-store`（适用于 CDN 的设置会覆盖 `Cache-Control` 的情况）。诱饵自身带有 `Cache-Control` 时不附加。没有 CDN 时，这些响应头会到达用户，成为识别出这是 Gate 响应的线索，因此默认为 false |
| `gate.tarpit_max_concurrent` / `gate.tarpit_max_per_client` | 256 / 8 | tarpit 同时挂起的请求上限（总计 / 同一 IP）。超出的请求返回 429。0 表示不限制 |
| `gate.trusted_proxies` | `[]` | 读取其 `X-Forwarded-For` 的对端（前置 LB / CDN 的 IP / CIDR）。为空时保持旧行为（信任所有对端）并警告 |
| `gate.body_idle_timeout_seconds` / `gate.body_total_timeout_seconds` | 15 / 120 | 请求体的空闲 / 总时间上限。超出返回 408。0 表示不限制 |
| `gate.max_requests_per_client` | 64 | 同一来源 IP 正在处理的请求数上限。超出返回 429。0 表示不限制。在 LB 之后需要 `trust_forwarded_for` + `trusted_proxies`（否则所有用户共用一个地址） |
| `gate.inflight_report_seconds` / `gate.inflight_report_max_per_minute` | 15 / 30 | 响应迟迟没有结束的请求，在结束之前只通报 1 次（作为 `gate.health`，标签 `gate:in_progress`）所需经过的秒数，以及每分钟的上限（0 秒表示关闭，上限为 0 表示不限制）。`/__tokiwa/health` 的 `inflight` 中给出处理中的数量和最旧请求已持续的秒数 |
| `gate.spool_max_mb` / `gate.spool_dir` | 256 / 无（`<server.data_dir>/gate-spool-<sensor_id>`） | 服务器停止期间，待发送事件超过内存队列（`--max-queue`）的一半后，存放它们的磁盘空间的上限（MiB；0 表示仅用内存）和位置。恢复后按从旧到新的顺序发送 |
| `gate.persist_policy` / `gate.policy_cache_file` / `gate.policy_cache_max_age_hours` | true / 无（`<server.data_dir>/gate-policy-<sensor_id>.json`）/ 168 | 保存获取到的策略，启动时服务器不可达也强制执行 |
| `gate.server_degraded_after_minutes` | 2 | 服务器在这么多分钟内没有确认策略时，Gate 的健康状态（面向运维人员的正文）变为 `degraded`（HTTP 仍为 200）。0 表示关闭 |
| `agent.server_url` | `http://127.0.0.1:8788` | TOKIWA 服务器 |
| `agent.ingest_token` | 无 | API 令牌（scope: ingest） |
| `agent.interval_seconds` | 10 | 主机传感器的采集间隔 |
| `agent.nginx_json_logs` / `caddy_json_logs` / `suricata_eve_logs` / `zeek_log_dirs` | `[]` | 要接入的日志 |
| `agent.verify_tls` | true | 校验服务器的 TLS 证书 |
| `agent.send_cmdline` | false | 发送进程的命令行（机密在发送前遮盖，但遮盖基于启发式规则）。默认只发送名称、可执行文件和用户。随附的检测器和 Sigma 规则不使用命令行。若要使用自编的 Sigma 规则（`process.cmdline`）、命令行中蜜罐令牌的匹配或调查界面，请设为 true |
| `agent.max_connections_per_cycle` | 1000 | 每个周期发送的新连接上限（超出部分顺延到下一个周期） |
| `agent.log_timezone` | 无 | 不带偏移的日志时间的时区（`Asia/Tokyo`・`+09:00`・`UTC`）。未设置时视为 UTC 并警告 |
| `agent.health_report_seconds` | 300 | 报告无法读取的行／时间的最短间隔（`agent.health` 事件） |
| `agent.persist_positions` / `agent.positions_file` | true / 无（`<server.data_dir>/agent-positions-<sensor_id>.json`） | 发送成功后保存各日志的读取位置，重启后从该处继续读取（不会遗漏停止期间的行）。同时保存文件大小和开头 4 KiB 的哈希（旧格式的文件也可以照常读取） |
| `agent.retry_after_max_seconds` | 120 | 等待服务器在 429 / 503 上附带的 `Retry-After`（秒或 HTTP-date）的时间上限。没有该头时与以前一样使用指数退避 |
| `agent.poison_after_failures` | 3 | 同一批次连续多少个周期因 5xx（502/503/504 除外）失败后，将其一分为二以查找出问题的那 1 条。找到的“毒事件”会被**丢弃**（不会转存到磁盘），只通过 `agent.health` 报告 ID、类型、dataset 和大小。0 = 不拆分 |
| `agent.log_stats_seconds` | 60 | 通过 `agent.health`（`health.type=stats`）发送每个日志源的行数、错误数、漏读字节数和滞后的间隔。0 = 不发送 |
| `agent.heartbeat_seconds` | 60 | 在没有任何要发送的内容（服务器没有接受任何内容）的情况下经过这么多秒，就发送不带正文的 `POST /api/v1/ingest/heartbeat`，告知服务器自己仍然存活（使 `system.sensor_silent` 能区分“安静”的传感器和“已停止”的传感器）。发送停滞期间（失败、`Retry-After` 期间）不发送。0 = 不发送。旧服务器返回 404，每隔 1 小时重新确认 |
| `agent.log_catchup_max_polls` | 20 | 日志有未读内容时，不等待 `log_poll_seconds` 而连续读取的最大次数（发送堵塞期间会等待）。0 = 始终等待 |
| `agent.log_lag_alert_bytes` | 67108864（64 MiB） | 当报告的日志滞后（文件大小 − 读取位置）达到该值以上时，产生检测 `sensor.log_lag`（服务器端）。0 = 禁用 |

### 数据保留与容量（`retention.*`）

超过保留期限的数据**默认会被自动删除**（#80）。`0` 表示不限期。详细说明、容量规划和首次运行的注意事项见 [部署与运维指南](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md) 的“13. 容量规划与保留”（默认值是初步估计，请按运维情况调整）。

| 键 | 默认 | 说明 |
|---|---|---|
| `retention.enabled` | true | 整个定期清理的开关 |
| `retention.events_days` | 30 | 事件的保留天数（`timestamp` 和 `ingested_at` 都已过期的会被删除） |
| `retention.events_body_days` | 0 | 清空早于该天数的事件的原始 body、header 和 `raw`（0 = 禁用；保留记录行） |
| `retention.actor_sessions_days` | 30 | actor 会话 |
| `retention.llm_calls_body_days` / `retention.llm_calls_days` | 7 / 90 | 清空 `llm_calls` 正文的天数 / 删除记录行本身的天数 |
| `retention.alerts_days` / `retention.incidents_days` | 180 / 180 | 告警 / 已关闭的事件单（incident） |
| `retention.audit_days` | 0 | 审计日志。**默认不删除**。即使空间紧张也不会缩短 |
| `retention.deception_trips_days` / `retention.access_log_days` | 0 / 0 | 触发（trip）历史 / 读取访问记录（默认不删除） |
| `retention.interval_minutes` | 60 | 清理的间隔 |
| `retention.initial_delay_minutes` | 60 | 进程启动后到首次清理的等待时间。这段时间内只在日志中输出计划删除的条数 |
| `retention.batch_size` / `retention.pause_ms` / `retention.max_run_seconds` | 1000 / 50 / 600 | 每次删除的行数 / 批次之间的等待 / 单次运行的时间上限 |
| `retention.pressure_free_percent` | 10 | 空闲空间低于该值时，切换为 `retention.pressure_*` 的较短保留期（先削减正文和 body） |
| `retention.pressure_events_days` / `retention.pressure_events_body_days` / `retention.pressure_actor_sessions_days` | 7 / 1 / 7 | 空间紧张时的事件、事件正文和会话 |
| `retention.pressure_llm_calls_body_days` / `retention.pressure_llm_calls_days` | 1 / 30 | 空间紧张时的 `llm_calls` |
| `retention.max_db_mb` | 0（禁用） | DB 大小上限（MiB）。PostgreSQL 下应用看不到磁盘剩余空间，因此请设置此项或 `disk_path` |
| `retention.disk_path` | 无 | 测量剩余空间的路径（默认是 SQLite 文件所在的目录） |
| `retention.degraded_free_percent` | 5 | 空闲空间低于该值时进入**降级模式**：新事件不带原始 body、header 和 `raw` 保存，并附上标签 `storage_degraded`（检测和告警继续；0 = 禁用） |
| `retention.ready_ingest_window_seconds` / `retention.ready_ingest_min_requests` / `retention.ready_ingest_failure_ratio` | 300 / 5 / 0.2 | `GET /api/v1/health/ready` 查看 ingest 失败率所用的时间窗、最少请求数和阈值 |

未关闭的事件单、处于提议中或生效中的处置，以及欺骗（Deception）触发的证据，在任何设置下都不会被删除。

### 自监控（`selfmon.*`）

TOKIWA 自身的异常（传感器沉默、LLM 预算、分诊（研判）积压）会变成内部告警 `system.*`（#79）。详细说明、局限和 Prometheus 的设置见 [部署与运维指南](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md) 的“14. 应监控的指标与自监控”。默认值是初步估计（还没有实际运行的数据）。`system.*` 告警不受通知渠道最低严重级别的限制，会通知到所有已启用的渠道（`notify.system_alerts_ignore_min_severity`）。

| 键 | 默认 | 说明 |
|---|---|---|
| `selfmon.enabled` | true | 整个自监控任务的开关（启动 3 分钟后开始，每隔 `selfmon.check_interval_seconds` 运行） |
| `selfmon.check_interval_seconds` | 60 | 任务的间隔（下限 10） |
| `selfmon.silence_minutes` | 15 | 曾经被使用过的 `ingest` / `gate` 令牌超过这个时间没有被使用，就产生 `system.sensor_silent`（中）。0 = 禁用 |
| `selfmon.silence_horizon_hours` | 24 | 沉默超过该时间的令牌视为已被撤除，不再报告（0 = 不限） |
| `selfmon.silence_exclude` | 无 | 不报告沉默的令牌（名称的 fnmatch 或 ID 的列表） |
| `selfmon.budget_thresholds` | [0.5, 0.8, 1.0] | 最近 24 小时的费用与 `llm.daily_budget_usd` 的比例。向上越过时产生 1 条 `system.llm_budget`（50 % info、80 % 中、100 % 高）。为空 = 禁用 |
| `selfmon.budget_rearm_margin` | 0.05 | 已报告的阈值在比例降到“阈值 − 该值”以下之前不会重新武装（比例来回波动时不会连续触发） |
| `selfmon.backlog_alert_count` / `selfmon.backlog_alert_age_minutes` | 100 / 30 | 等待判定的告警达到该数量，或最旧的达到该分钟数时，产生 `system.triage_backlog`（中）。0 表示禁用该条件 |
| `selfmon.backlog_rearm_ratio` | 0.5 | 两者都降到各自阈值的该倍数以下之前不会重新武装 |

### 通知（`notify.*`）、Copilot（`copilot.*`）

| 键 | 默认 | 说明 |
|---|---|---|
| `notify.default_webhook_url` | 无 | 无需在界面中注册即可使用的默认 Webhook |
| `notify.default_min_severity` | `high` | 默认 Webhook 的最低严重级别 |
| `notify.system_alerts_ignore_min_severity` | true | 将自监控告警（`system.*`，无源 IP）不受渠道最低严重级别的限制，通知到所有已启用的渠道（沉默的传感器自己不会产生告警）。false 时与其他告警一样遵循渠道的最低严重级别 |
| `notify.public_ui_url` | 无 | 通知中包含的 UI 链接地址 |
| `notify.language` | `both` | 通知的语言 |
| `notify.dedup_minutes` | 10 | 抑制相同通知的时间 |
| `notify.max_per_minute` / `notify.max_concurrent_sends` | 20 / 4 | 每个渠道每分钟告警／安全事件通知的上限（超出部分在 1 分钟后汇总为一条摘要发送；审批请求不受限；0 表示不限制）与并发发送数 |
| `notify.include_summary` | false | 在通知中包含 LLM 写的文字（安全事件摘要、处置理由），带“未验证”标注并去除 URL（#229） |
| `notify.include_source_ip` | true | 在通知中包含来源 IP 和 IP / CIDR 处置目标（false 时显示 `(hidden)`） |
| `notify.allowed_hosts` / `notify.block_private_destinations` | `[]` / true | 发送目标的限制（SSRF 防护） |
| `notify.smtp_password_envs` | `[]` | 邮件 `password_env` 可额外使用的环境变量名（默认可用 `TOKIWA_NOTIFY_SMTP_*` / `TOKIWA_SMTP_PASSWORD*`） |
| `notify.smtp_allowed_hosts` / `notify.smtp_block_private` | `[]` / false | SMTP 发送目标的限制（考虑到内部中继，默认不拒绝私有地址） |
| `notify.smtp_allow_plaintext_auth` | false | 允许不使用 TLS 的 SMTP 认证 |
| `notify.outbox_enabled` | true | 把没有送达的审批请求保存在 DB 中并重发（false = 与以前一样只输出警告日志） |
| `notify.outbox_give_up_hours` | 24 | 放弃重发并标记为 `failed` 之前的时间 |
| `notify.outbox_initial_backoff_seconds` / `notify.outbox_max_backoff_seconds` | 30 / 3600 | 重发间隔的初始值（之后每次加倍，带 ±20 % 的抖动）及其上限 |
| `notify.outbox_retention_days` | 30 | 删除已发送、已放弃、已取消的行之前的天数 |
| `notify.proposal_group_seconds` | 60 | 在第一条之后的这么多秒内，同一活动（campaign）（没有则为同一事件（incident））的审批请求合并为 1 封发送（0 = 不合并；默认值是暂定的） |
| `copilot.enabled` | true | Copilot（AI 助手） |
| `copilot.tier` | `deep` | 使用的模型层级 |
| `copilot.max_tool_iterations` | 8 | 单次提问中使用工具的最大次数 |
| `copilot.min_role` | `analyst` | 创建会话和发送消息所需的最低角色（`viewer` / `analyst` / `admin`）。一次提问最多调用 8 次 deep 层级，且日预算全局共用，因此默认不允许 viewer |
| `copilot.messages_per_minute` | 6 | 每个用户每分钟可发送的消息上限（0 表示不限）。超出时返回 429 |
| `copilot.messages_per_day` | 0 | 每个用户每天（从 UTC 0 点起）可发送的消息上限（0 表示不限）。按已保存的消息计数，因此在多个 worker 和重启之间共享。超出时返回 429 |
| `copilot.link_allowed_domains` | `.nvd.nist.gov` `.cve.org` `.cve.mitre.org` `.attack.mitre.org` `.cwe.mitre.org` `.capec.mitre.org` `.cisa.gov` `.jvn.jp` `.osv.dev` `.first.org` | 回答中的 https 链接可以点击的域名。`example.com` 只表示该主机，`.example.com` 表示该域名及其所有子域名（格式与 `notify.allowed_hosts` 相同）。管理员可在 Copilot 界面于运行时覆盖（以覆盖值为准；“恢复默认”会回到此值） |
| `copilot.block_tool_result_urls` | true | 同一会话的工具结果（遥测）中出现过的 URL，即使在允许的域名上，指向它的链接也不可点击 |

所有配置项都在 `backend/src/tokiwa/config.py` 中。Docker 用的示例请参阅仓库根目录下的 `.env.example`。
