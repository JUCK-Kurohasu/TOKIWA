> 🌐 [日本語](Sensors) · [English](Sensors-en) · **中文** · [Español](Sensors-es)

# 接入传感器

TOKIWA 服务器不会自己去收集数据，而是分析 **传感器发送过来的事件**。
传感器有 3 种，可以组合使用。

| 传感器 | 可见内容 | 适用场景 |
|---|---|---|
| **TOKIWA Gate** | HTTP 请求的全部内容（**包括请求体**）及响应状态 | 保护 Web 应用和 API。封禁和诱饵也由 Gate 执行 |
| **TOKIWA Agent** | 主机的监听端口与连接、nginx / Caddy 的 JSON 日志、Suricata、Zeek | 监控服务器、接入现有日志 |
| **摄取 API（直接）** | 您自己发送的内容（LLM 应用的提示词等） | 自定义集成 |

## API 令牌

传感器不使用用户登录，而是通过 **API 令牌** 认证。

```bash
cd backend
uv run tokiwa token create gate-1 --scope ingest --scope gate   # Gate 用：需显式指定 gate 作用域
uv run tokiwa token create agent-web01            # 默认作用域：仅 ingest
```

| 作用域（scope） | 允许的操作 |
|---|---|
| `ingest` | 发送事件（`POST /api/v1/ingest/events`） |
| `gate` | 获取 Gate 策略（`GET /api/v1/gate/policy`） |
| `read` | 预留（v0.1 中尚无可使用此作用域的 API） |
| `metrics` | 仅限 `GET /api/v1/metrics`（Prometheus 格式的自监控指标）。由管理员创建，仅用于监控（与传感器的令牌分开） |

- 令牌（`tkw_...`）**仅在创建时显示一次**。数据库中只保存其哈希值。
- 也可以在 Web UI 的 **Settings → API tokens**（设置 → API 令牌，仅限管理员）中创建和吊销。
- 通过命令行参数传递时，其他用户可以通过 `ps` 看到，因此请 **通过环境变量或文件** 传递。
- 可以用 `--sensor-id` / `--dataset` 把令牌 **绑定** 到特定的传感器 ID 和 dataset（省略时不限制）。已绑定的令牌发送
  范围外的 dataset 时整批返回 403；冒充其他传感器 ID 时会被替换为允许的 ID。建议为 Gate 以外的传感器令牌设置绑定
  （例：`--sensor-id web01 --dataset nginx.access --dataset 'host.*'`）。
- 可用 `--allowed-cidr`（可重复）限制能使用该令牌的 **客户端地址**（例：`--allowed-cidr 10.0.4.0/24`），范围外的请求返回 403。客户端是服务器看到的对端——在反向代理之后即代理本身（只有当 `FORWARDED_ALLOW_IPS` 信任该代理时才使用 `X-Forwarded-For` 中的客户端）。这样被盗的令牌无法在别处使用。最后一次被接受的地址显示在 **设置 → API 令牌** 和 `tokiwa token list` 中。
- 服务器会在每个事件上以 `ingest.token` / `ingest.token_id` 标签记录发送它的令牌。没有 `gate` 作用域的令牌发送的
  Gate 专属数据（`gate.*` / `deception.*`）会带上 `ingest.trust=low`。证据只有这些时，**不会自动生成处置提案**（[处置](Response-zh)）。
  为避免伪造事件导致无辜 IP 被封禁，请把合作方、CDN 和自身出口 IP 加入 `response.protected_cidrs`。
- 服务器会监视每个令牌的行为，当某个令牌发送的量远超平时、发送从未发送过的 dataset 或新的传感器 ID 时，发出告警 `sensor.token_anomaly`（无源 IP；设置为 `detection.token_monitor_*`，见 [配置参考](Configuration-zh)）。

## TOKIWA Gate（反向代理型传感器）

这是放在要保护的 Web 应用前面的反向代理。它能捕获访问日志中看不到的请求体，
并立即应用服务器下发的策略（封禁、速率限制、tarpit、诱饵）。

```
客户端       ──▶ Gate (:8080) ──▶ 要保护的应用
                   │ 发送事件 / 获取策略（默认每 5 秒）
                   ▼
              TOKIWA Server (:8788)
```

### 启动

```bash
cd backend
export TOKIWA_GATE__INGEST_TOKEN=tkw_...          # 或使用 --token-file <path>
uv run tokiwa gate run --upstream http://127.0.0.1:3000 --listen 0.0.0.0:8080 --server http://127.0.0.1:8788
```

然后修改 DNS 或负载均衡器的指向，让用户今后访问 Gate（:8080）。

### 主要设置

设置的优先级为“CLI 参数 > 环境变量 `TOKIWA_GATE__*` > `tokiwa.yaml` > 默认值”。

| 设置 | CLI | 默认 | 说明 |
|---|---|---|---|
| upstream | `--upstream` | `http://127.0.0.1:3000` | 转发目标。也可以带路径前缀（`http://app/base`） |
| listen | `--listen host:port` | `0.0.0.0:8080` | 监听地址 |
| server_url | `--server` | `http://127.0.0.1:8788` | TOKIWA 服务器 |
| server_ca_file | `--server-ca-file` | 无 | 签发服务器证书的 CA 的 PEM。**不再使用**公共 CA 列表，只信任这个。Gate 不读取环境变量 `SSL_CERT_FILE`，所以用 `https://` 连接使用内部 CA 或自签名证书的服务器时需要指定。文件无法读取时拒绝启动 |
| verify_tls | `--verify-tls/--no-verify-tls` | true | 验证服务器证书（与 `agent.verify_tls` 相同）。false 仅用于测试 |
| server_client_cert / server_client_key | `--server-client-cert` / `--server-client-key` | 无 | 用于要求双向 TLS 的服务器 / 代理的客户端证书（密钥在同一个 PEM 中时可省略 `key`） |
| policy_public_key / policy_public_key_file | `--policy-public-key` / `--policy-public-key-file` | 无 | 固定（pin）服务器的策略签名密钥（公钥）。设置后，没有签名、密钥不同或被篡改的策略（包括获取到的和保存的文件）会被拒绝，并继续使用最后一次正确的策略。未设置时不验证，直接接受（健康状态显示 `unverified`，启动时警告）。获取方法见下文“策略签名” |
| allow_insecure_server | `--allow-insecure-server` | false | 当 `server_url` 是指向非回环地址的明文 `http://`（或 `verify_tls=false`）时，启动时会警告（令牌以明文传输，链路上的任何人都能冒充服务器）。设置 `TOKIWA_STRICT_CONFIG=1` 时拒绝启动。docker 内部网络或 VPN 等链路属于私有网络时，设为 true 可消除警告（随附的 deploy / lab compose 已设为 true） |
| ingest_token | `--token-file`（不要用 `--token`：会在 `ps` 中可见） | 无 | 需要 `ingest` 和 `gate` 作用域。也可以用环境变量 `TOKIWA_GATE__INGEST_TOKEN` |
| capture_body_bytes | `--capture-body-bytes` | 4096 | 捕获请求体的前多少字节（0 表示不捕获） |
| capture_field_chars | （环境变量 / YAML） | 8192 | 路径、查询、请求头的值在脱敏之后保留的开头字符数。与 `llm.redaction.max_field_chars` 无关 |
| capture_tail_chars | （环境变量 / YAML） | 4096 | 对于上述内容和请求体，在开头之外额外保留的结尾字符数（请求体为字节）。0 表示只保留开头。请设为与服务器的 `detection.web.max_inspect_chars` / `inspect_tail_chars` 相同的值。只有带有很长值的请求才会增加存储量 |
| capture_omit_fields | （环境变量 / YAML） | `[]` | 不保存其值的字段名称列表（姓名、电话号码等：`TOKIWA_GATE__CAPTURE_OMIT_FIELDS='["name","tel"]'`）。去掉了值的事件会带有标签 `gate:fields_omitted` 和 label `gate.omitted_fields`（只含所配置的名称）。限制请参阅 [数据处理](Data-Handling-zh) |
| credential_ref_key | （环境变量 / YAML） | 无 | 用于按凭据分别判定同一 IP 后面用户的密钥（`TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE`）。事件会带有 label `gate.credential_ref`（只含种类和 16 位引用）。密钥的指纹显示在 `/__tokiwa/health` 的 `credential_ref_key` 中，可用来比对同一网站前面的各个 Gate。密钥的生成方法和注意事项请参阅 [配置参考](Configuration-zh) |
| credential_ref_cookies | （环境变量 / YAML） | `[]` | 追加用于此功能的会话 Cookie 名称 |
| policy_refresh_seconds | `--policy-refresh` | 5.0 | 拉取策略的间隔（±10% 的抖动；下限 0.5）。**已批准的封禁生效前的延迟上限约为“此值 × 1.1”**。缩短会增加服务器负载。服务器也读取同一个 `TOKIWA_GATE__POLICY_REFRESH_SECONDS`，用来判断 Gate 是否已中断（此值的 12 倍，最短 120 秒），因此延长时服务器端也要设置相同的值。参见 [处置](Response-zh) |
| trust_forwarded_for | `--trust-forwarded-for` | false | 从 `X-Forwarded-For` 确定来源 IP（仅限 `trusted_proxies` 中的对端；从右向左读取并跳过可信代理） |
| max_request_headers | —（`TOKIWA_GATE__MAX_REQUEST_HEADERS`） | 100 | 请求头行数超过此值的请求不转发给上游，返回 431（0 表示不限制） |
| max_request_header_bytes | —（`TOKIWA_GATE__MAX_REQUEST_HEADER_BYTES`） | 65536（64 KiB） | 请求头总大小（名称、值，每行另计 4 字节）超过此值的请求不转发给上游，返回 431（0 表示不限制）。如果使用大型 Cookie 的正常请求被拒绝，请调高 |
| forward_client_headers | —（`TOKIWA_GATE__FORWARD_CLIENT_HEADERS`） | `[]` | 默认会移除的请求头（见下文）中，要原样转发给上游的那些 |
| protected_paths | —（`TOKIWA_GATE__PROTECTED_PATHS`） | `[]` | 上游上**真实存在**但绝不能被提供的文件（真实的 `/.env`、`/.git/` 等）。精确路径，或以 `*` 结尾的前缀（`["/.env", "/.git/*"]`）。对匹配的请求及其写法变体，Gate 自己返回 **404**，并且不会转发到上游。与服务器策略无关（服务器不可达时也有效）。`/`、`/*` 这类会匹配整个站点的条目会给出警告并被忽略（设置 `TOKIWA_STRICT_CONFIG=1` 时拒绝启动） |
| not_found_status / not_found_body_file / not_found_content_type / not_found_headers | —（`TOKIWA_GATE__NOT_FOUND_STATUS` / `_BODY_FILE` / `_CONTENT_TYPE` / `_HEADERS`） | `404` / 未设置 / 未设置 / `{}` | 由运维者决定受保护路径和 deceive 通用 404 的响应（用来贴近上游自己的 404）。状态码只能是 **200 或 400–499**（200 用于 SPA 风格的上游；不提供 3xx）；正文是**不超过 64 KiB** 的文件；响应头不能是 `Set-Cookie`、逐跳（hop-by-hop）头、`Content-Length`、`Content-Type`、`Content-Encoding`、`Date` 以及 `Cache-Control` 系列。**任何不可用的值，或缺失／为空／过大的文件，都会拒绝启动**（不会悄悄退回内置页面）。全部未设置则与以前一样使用内置 404 |
| cdn_no_store | —（`TOKIWA_GATE__CDN_NO_STORE`） | false | 在 Gate 自己的响应中再附加面向 CDN 的 `CDN-Cache-Control: no-store` 和 `Surrogate-Control: no-store`（在 Gate 前面放置 CDN 且 CDN 的设置会覆盖 `Cache-Control` 时使用。见下面的注意事项） |
| tarpit_max_concurrent / tarpit_max_per_client | — | 256 / 8 | tarpit 同时挂起的请求上限（总计 / 同一 IP）；超出的请求返回 429（0 表示不限制） |
| trusted_proxies | —（`TOKIWA_GATE__TRUSTED_PROXIES`） | `[]` | 启用 `trust_forwarded_for` 时，仅当 TCP 对端在此列表中（IP / CIDR，例如 `["10.0.0.0/8"]`）才读取 `X-Forwarded-For`。为空时保持旧行为（信任任何对端）并在启动时警告；设置 `TOKIWA_STRICT_CONFIG=1` 时拒绝启动 |
| body_idle_timeout_seconds / body_total_timeout_seconds | — | 15 / 120 | 请求体中断的最长时间 / 整个请求体的上限。超出时返回 408 并释放上游连接（标签 `gate:slow_body`；0 表示不限制） |
| max_requests_per_client | — | 64 | 同一来源 IP 正在处理的请求数上限。超出时立即返回 429（标签 `gate:conn_limit`；0 表示不限制）。**在 LB 之后未启用 `trust_forwarded_for` 时，所有用户都显示为 LB 的地址，整个站点只能同时处理 64 个** |
| persist_policy / policy_cache_file / policy_cache_max_age_hours | — | true / `<server.data_dir>/gate-policy-<sensor_id>.json` / 168 | 保存获取到的策略，启动时即使无法连接服务器也强制执行（过旧的副本不使用；0 表示不限制） |

仅 CLI 提供的运维参数：`--upstream-timeout`（30 秒）、`--max-queue`（内存中待发送事件的上限 10,000 条）、`--spool-max-mb`（磁盘退避的上限。默认 256 MiB）、
`--preserve-host / --rewrite-host`、`--access-log`、`--limit-concurrency`（并发连接上限，超出返回 503，默认不限制）。

### 需要了解的行为

- **`--trust-forwarded-for` 只能在可信的负载均衡器之后** 使用。不加此选项时，客户端发送的
  `X-Forwarded-*` 会被丢弃，并替换为 Gate 观测到的值（以防止伪造来源 IP）。
- `X-Real-IP`、`Forwarded`、`True-Client-IP`、`CF-Connecting-IP` 等其他声明来源 IP 或协议的请求头，以及 `X-Original-URL` /
  `X-Rewrite-URL`，**不会转发给上游**。Gate 会改为在 `X-Real-IP` 和 `Forwarded` 中填入自己判定的来源 IP。
  如果上游读取 Cloudflare 等前置代理添加的请求头，请将其列入 `forward_client_headers`（例如 `["cf-connecting-ip"]`）。
  Gate 也不会补充客户端没有发送的 `User-Agent` 等请求头。
- 诱饵路径匹配时，大小写、末尾的 `/` 或 `.`、`;` 之后的部分、`%5c`（`\`）、双重编码以及 overlong UTF-8（把 `/` 写成 `%c0%af`）的差异都视为同一路径
  （`/.ENV`、`/.env;x` 也会命中 `/.env` 诱饵）。包含这类变形的路径会带上标签 `gate:path_anomaly`。
- **绝不能被提供的真实文件**（真实的 `/.env` 或 `/.git/`）请写入 `protected_paths`：Gate 返回 404，并且不会转发到上游。匹配使用与诱饵匹配相同的规范化（上面的所有变形），对所有方法生效。此项在封禁、限速和 tarpit 之后判定，因此被封禁的客户端得到与其他路径相同的 403，限速额度用尽的客户端得到 429（若先于封禁判定，被封禁的客户端只在受保护路径上得到 404，外部就能准确列举出你所保护的文件）。无论哪种情况，请求都不会转发到上游。同一路径同时是诱饵时，以 `protected_paths` 为准，不返回诱饵。事件仍会记录，状态为 404，带标签 `gate:protected_path` 和标签项 `gate.protected_path`（匹配到的条目）。**局限**：默认情况下 Gate 的 404 页面与上游自己的 404 页面看起来不同，谨慎的攻击者可据此推断该路径是特殊的。可用 `not_found_status` / `not_found_body_file` / `not_found_content_type` / `not_found_headers` 贴近上游的 404（deceive 的通用 404 也会给出相同的响应），但响应内容是固定的，且**响应时间的差异**（Gate 不会往返上游）仍然存在，差异大小尚未测量。条件允许时，请同时让上游也不再提供该文件（`protected_paths` 是防止其被提供的虚拟补丁）。
- Gate 自己返回的响应（封禁的 403、诱饵、上游故障时的 502/504 等）都带有 `Cache-Control: no-store`。如果在 Gate 前面放置 CDN，
  请确认 CDN 没有被设置为强制缓存 404 等响应。如果 CDN 的设置会覆盖 `Cache-Control`，
  可以通过 `gate.cdn_no_store=true`（`TOKIWA_GATE__CDN_NO_STORE=true`）再附加 `CDN-Cache-Control: no-store` 和
  `Surrogate-Control: no-store`（默认不附加。没有 CDN 时，这些响应头会到达用户，成为识别出这是 Gate 响应的线索）。
- `Content-Encoding: gzip` / `deflate` 的请求体会先解压再记录（标签 `gate:req_encoded`；发给上游的仍是压缩后的字节）。
  br、zstd 无法解压，只记录标签 `gate:req_encoding_unknown`。
- 捕获的数据会 **在发送前由 Gate 端脱敏**（`Authorization`、`Cookie` 等请求头的值，
  `password=` 等参数的值，以及令牌、密钥、电子邮件地址等）。
- 事件中最多保留 64 种请求头。User-Agent、Referer、`Sec-Fetch-*`、`X-Forwarded-*` 等用于检测的请求头无论出现在什么位置都会保留；
  超出的部分通过标签 `gate:headers_truncated` 和请求头数量（label `gate.header_count`）体现。
- **fail-open**：即使 TOKIWA 服务器停止，Gate 的代理功能也不会停止（事件会暂时缓存并重新发送）。
- **来源 IP**：启用 `trust_forwarded_for` 后，请在 `trusted_proxies` 中列出前置 LB / CDN 的地址。只读取这些对端发来的
  `X-Forwarded-For`，从右向左跳过可信代理，第一个其他地址即为客户端。遇到非 IP 的元素（如 `unknown`）即停止。
  其他对端发来的 `X-Forwarded-For` 会被忽略，并打上标签 `gate:untrusted_forwarded_for`。
- **慢速攻击**：一点点发送请求体的请求返回 408，同一 IP 并发请求过多时返回 429。**慢速发送请求头的攻击（slowloris）发生在
  Gate 之前的 uvicorn 阶段，Gate 无法阻止。** 直接暴露在互联网上时，请在前面放置具备请求头读取超时的 nginx 或负载均衡器。
- **重启时的策略**：最后获取的策略（封禁、诱饵、金丝雀）会保存到文件，启动后即使无法连接服务器也会执行；已过期的条目会被移除。
  在 Docker 中 `/data` 需要卷（`deploy/compose.yaml` 中的 `gate-state`）。
- **服务器停止期间的事件**：待发送队列超过内存中 `--max-queue`（10,000 条）的一半后，会把较旧的事件转移到 **磁盘上的追加文件**
  （默认 `<data_dir>/gate-spool-<sensor-id>`，权限 600；上限 `--spool-max-mb` = 256 MiB），服务器恢复后 **按从旧到新的顺序** 发送
  （即使重启 Gate，剩余部分也会发送）。在无法写入的环境中会输出警告并仅用内存运行。
- **事件丢弃**：磁盘上限（或内存上限）也溢出时，优先丢弃普通页面浏览（GET/HEAD、2xx/3xx、无查询字符串、无标签），
  其次从最旧的开始丢弃。丢弃的数量会随下一批送达服务器的数据以 `gate.health` 事件报告，并产生检测 `sensor.events_dropped`。
  无法读取的行（例如因崩溃而残缺的行）也包含在同一报告中。
- **服务器可停机时长的参考**：可缓存的事件数为“内存 10,000 条 + 磁盘 256 MiB ÷ 每个事件约 1.2 KB（约 20 万条）”。
  每秒 10 个请求时约 6 小时，50 个时约 77 分钟，即使按审计中测得的 Gate 单体上限（650 个）也约 6 分钟。仅用内存（`--spool-max-mb 0`）时为
  10,000 条（每秒 50 个时约 3 分钟）。可以吸收服务器的维护和重启，但长时间停机需要冗余。
  请确认磁盘有空余，并且不让其他用户读取退避位置（数值为计算得出的参考值）。
- **磁盘退避中保存的数据（明文）**：退避文件保存的是 Gate 做过脱敏 **之后** 的事件（路径、查询、请求头、请求体的开头和结尾、来源 IP），**没有加密**。
  脱敏遗漏的内容会原样留在磁盘上。**不要把退避目录放在共享磁盘、会被备份或同步的位置**，请放在 Gate 专用的本地位置
  （Docker 中用持久卷：`deploy/compose.yaml` 把 `gate-state` 挂到 `/data`；实验环境的 compose 没有 `/data` 的配置，应该会成为匿名卷——尚未在真实环境确认）。
  Gate 启动时会检查目录的所有者和权限、磁盘剩余空间、旧的分段以及其他 `sensor_id` 的残留，有问题就在日志中警告（不输出内容；
  `/__tokiwa/health` 中也有摘要）。用 `tokiwa gate spool status` 查看剩余量，用 `tokiwa gate spool purge` 清除（不加 `--yes` 只显示不删除）。
  **尚未实现静态加密**（Issue #245 的 C）。请用整盘加密，并配合存放位置、权限和下线时的清理来降低风险。详见 `docs/gate.md` 第 4 节。
- **策略签名**：服务器用 Ed25519 密钥对返回的策略签名（密钥为 `data_dir/gate-policy-signing.key`，权限 600，首次时自动创建；属于备份对象）。
  在 Gate 上固定公钥后，没有签名、密钥不同或被篡改的策略（包括保存的文件）会被拒绝，并继续使用最后一次正确的策略。
  公钥在服务器上用 `tokiwa gate policy-key`（Docker 中为 `docker compose exec tokiwa tokiwa gate policy-key`）或管理员的
  `GET /api/v1/gate/policy-key` 获取，并 **通过服务器控制台等可信途径** 设置到 Gate 的 `TOKIWA_GATE__POLICY_PUBLIC_KEY`。
  未设置的 Gate 照旧接受策略，但健康状态中的 `policy.policy_signature` 为 `unverified`。更换密钥时，先把新密钥加入
  Gate 的固定设置（同时保留旧密钥），删除服务器的密钥文件，待所有 Gate 都持有新密钥后再去掉旧密钥。
- **策略签名的混合化（Ed25519 + ML-DSA-65）**：这是一项可选增强，用于应对量子计算机成熟后，攻击者从长期使用的固定公钥推出私钥并为伪造策略签名的情形。
  在服务器上运行 `tokiwa gate policy-key --mldsa` 会生成 ML-DSA-65 密钥（`gate-policy-signing-mldsa65.key`，权限 600；`tokiwa backup` 会包含它；与 Ed25519 密钥一样，和数据库一起保管），
  并显示 `mldsa65:<指纹>`（公钥的 SHA-256）。在 Gate 的固定（pin）中 **同时** 写上 `ed25519:<密钥>,mldsa65:<指纹>`，该 Gate 就 **只有在两个签名都通过时** 才接受策略
  （只有其中一个、被去掉 ML-DSA 部分的应答、旧的仅请求头形式的应答、为其他上下文生成的签名、指纹不匹配的公钥，全部拒绝，并继续使用最后一份正确的策略）。
  ML-DSA 签名约 4.4 KB，放不进响应头，因此只有固定了 ML-DSA 的 Gate 才会带上 `X-Tokiwa-Policy-Envelope: 1` 请求，并在响应正文中收到签名。
  **没有固定公钥的 Gate、只固定 Ed25519 的 Gate 完全照旧工作。** 在无法使用 ML-DSA 的环境（例如链接了旧版 OpenSSL 的发行版 `cryptography`），固定了 ML-DSA 的 Gate 会在启动时报出明确的错误并停止。
  Gate 到服务器的 TLS 密钥交换是否为抗量子（混合）尚未确认。详见 `docs/gate.md` 第 5 节。
- **与服务器断开时、策略异常**：服务器在 2 分钟（`gate.server_degraded_after_minutes`）内没有确认策略时，
  `/__tokiwa/health` 的正文会变为 `degraded`（仅限面向运维人员的正文，HTTP 仍为 200）。服务器恢复后，Gate 会报告在没有策略、使用保存的文件、
  使用最后一次策略的状态下运行了多长时间。签名验证失败、回退到旧策略、封禁或诱饵一次性消失也会报告，并在服务器上成为
  `sensor.gate_policy_health` 告警（无来源 IP。来自没有 `gate` 作用域的令牌的报告会被忽略）。
- **注入的 HTML 与诱饵的许可列表**：策略注入到所有页面的 HTML（AI 金丝雀）和诱饵，由 Gate 自己按许可列表检查。`<script>`、`<iframe>`、`<form>`、
  `<object>`、`<embed>`、`on*` 属性、`javascript:` 或指向外部的 URL 等不会返回，策略的其余部分照常强制执行。被拒绝的内容会出现在 ERROR 日志和
  `/__tokiwa/health` 的 `policy.content_rejected` / `content_rejections` 中。服务器默认创建的金丝雀和诱饵全部通过。自己编写的
  `content_template` 中的 HTML 可能被拒绝（`<style>`、脚本、`id` / `class` 属性等）。
- **被隐藏的攻击形态**：如果 Gate 遮蔽或截断的值（Cookie、`X-Api-Key` 的内容、超出长度上限的部分、采集范围之后的请求体、`capture_omit_fields` 所指定字段中的提示注入）具有 SQLi、XSS、
  命令注入等形态（对于 Authorization 请求头或 `token=` 中的 JWT，则是仅读取头部得到的 alg none、kid 路径、jku 等形态），Gate 不发送值本身，只通过标签 `gate.hidden_signals`（例如 `sqli@header:cookie`、`jwt_alg_none@header:authorization`）和标签 `gate:hidden_signals` 传递类别，
  并产生检测 `web.masked_payload`（medium）。如果请求头文本过多而无法全部检查，事件会带有标签 `gate:hidden_scan_limit`。来自没有 `gate` 作用域的令牌的标签会被忽略。
- `token=`、`password:` 等之后的值，只有在具有攻击形态时才不遮蔽（以便检测器直接检查。按请求头名称遮蔽的 Cookie、Authorization 等不受影响）。
- **速率限制的单位**：对范围（如 `/24`）的 rate_limit 在整个范围内共用一个额度（在范围内轮换地址不会增加额度）。单一地址的限制、
  `max_requests_per_client` 和 tarpit 名额对 IPv6 按 /64 计数。
- **fail-static**：无法获取策略时，保持最后一次的策略（以免出现“让服务器宕机就能解除封禁”这样的漏洞）。但 Gate 仍会遵守每条封禁自身的期限（TTL），到期即解除。
- 健康检查：`GET /__tokiwa/health` → `{"status":"ok"}`。对来自本地 / 私有 IP 的请求，还会返回发送统计等信息。
  其中的 `inflight` 是 **当前正在处理的请求数（`count`）和最旧请求已持续的秒数（`oldest_seconds`）**。`oldest_seconds` 居高不下时，
  说明上游堵塞，或有慢速连接被一直占用。
- 响应迟迟不结束的请求，不会等它结束才通报。超过 `inflight_report_seconds`（默认 15 秒；0 表示关闭）的请求，
  **每个请求只一次**，作为 `gate.health`（标签 `gate:in_progress`）事件发送（每分钟最多 `inflight_report_max_per_minute` = 30 个，
  超出部分只在 health 中保留数量）。请求结束后，常规的 `gate.http` 事件也会送达，并通过相同的 `gate.request_id` 关联。
  Cookie 等值与常规事件一样被遮盖。tarpit 有意拖住的时间不计入。
- 不支持：WebSocket（返回 501）、HTTP/2 上游、gRPC。Gate 以单进程运行为前提。

## TOKIWA Agent（主机传感器、日志转发）

```bash
cd backend
export TOKIWA_AGENT__INGEST_TOKEN=tkw_...
uv run tokiwa agent run --server-url http://tokiwa.example.internal:8788 \
  --nginx /var/log/nginx/tokiwa.json.log \
  --suricata /var/log/suricata/eve.json
```

| 采集对象 | 选项 | 内容 |
|---|---|---|
| 主机 | `--host-sensor`（默认 ON）、`--connections`（默认 ON）、`--interval` | 监听端口列表及其变化、新建立的 TCP 连接、半开（SYN_RECV）连接的数量汇总 |
| nginx | `--nginx <path>`（可多次指定） | JSON 格式的访问日志（格式见仓库中的 `lab/nginx/tokiwa-json.conf`） |
| Caddy | `--caddy <path>` | JSON 访问日志 |
| Suricata | `--suricata <path>` | `eve.json` |
| Zeek | `--zeek-dir <path>` | 日志目录或单个文件 |

- 日志默认 **从末尾** 开始读取（使用 `--from-beginning` 则从开头读取）。
- 检查运行情况时，`tokiwa agent once --print`（只采集一次，不发送，而是显示 JSON）很方便。
- 读取其他用户的进程信息时，可能需要相当于 root 的权限。
- 端口首次快照中发现的监听，在默认设置（`agent.ports_first_snapshot: info`）下会以严重级别“信息”记录
  （设为 `learn` 则不记录，只作为基准学习）。此后出现新的监听时就会被检测到。
- **命令行**：默认不发送（`agent.send_cmdline=false`。审计 #215：随附的检测器和 Sigma 规则不使用命令行）。只发送进程的名称、
  可执行文件和用户。若要使用自编的 Sigma 规则（`process.cmdline` / `CommandLine`）、命令行中蜜罐令牌的匹配或调查界面，
  请设置 `TOKIWA_AGENT__SEND_CMDLINE=true`。发送时，监听／连接所属进程的命令行在发送前由代理遮盖其中的机密（`--password X`・`--api-key X` 等名称表明是机密的参数、
  `mysql -pX`・`redis-cli -a X`・`sshpass -p X`・`curl -u user:X`・`smbclient -U user%X` 等常见工具的选项、`*_KEY=X` 等环境变量赋值、
  URL 中的凭据、签名 URL 的签名（`sig=`・`Signature=`・`X-Amz-Signature=`・`X-Goog-Signature=` 的值））。
  以位置参数或工具专有格式传入的密码，**仅对下列程序名**也会遮盖（`-p` / `-w` 表示端口或超时的程序不受影响）：`ldapsearch -w X`（`ldap*` 系列）、
  `rdesktop -p X`、`psexec -p X`、`docker login -p X`（仅在 `login` 子命令之后；`docker run -p 8080:80` 不会遮盖）、`lftp -u user,X`、
  `keytool -storepass X`（`-keypass` 等亦同；`jarsigner` 也一样）、`xfreerdp /p:X`（`/gp:`・`/pth:` 亦同）、`htpasswd -b` / `-nb`（最后一个位置参数）、
  `sqlplus user/X@db`、Windows 的 `net use \\host\share X`，以及 impacket 系脚本（`secretsdump.py`・`psexec.py`・`wmiexec.py`・`impacket-secretsdump` 等固定名称）的
  `user:X@host`。Windows 代理是否真的以这种形式上报命令行尚未确认。程序名、选项名和路径会保留。其他程序的位置参数密码、`podman login`・`helm registry login`、
  Java 的 `-Dxxx.password=X`、引号内含空格的参数、`?key=` 的值等可能不会被遮盖。
  在 `send_cmdline=false`（默认）期间，命令行中的蜜罐令牌完全不会被匹配。发送命令行时，也只有经过上述遮盖后仍保留的值才会被匹配
  （以下是默认遮盖设置下的示例，并非完整列表）。位置参数（上文列出的特定程序格式已被遮盖，除外）、自定义头（`-H "X-Custom: 值"`）、URL 的路径、`ref=` 这类中性名称的查询（`key=`、`code=` 也不会被遮盖，因此会被匹配）、DB 用户名（即使像 `htpasswd -b` 或 `sqlplus user/X@db` 那样只遮盖密码，用户名也会保留）、
  AWS 访问密钥 ID 会被匹配。名称表明是机密的选项、头、环境变量和查询（`--token`、`Authorization`、`AWS_SECRET_ACCESS_KEY=`、`?token=`、
  `?api_key=` 等）的值、URL 中的凭据
  （`user:pass@` 连同用户名一起遮盖）以及签名 URL 的签名不会被匹配。匹配发生在记录新连接或新监听时（包括主机的首次快照）。但在 `agent.ports_first_snapshot: learn` 时，代理启动时已在监听的进程不会被匹配。同名进程仅更换参数并在一个周期内重启、重新打开同一端口时，也不会被匹配（两者均为已知缺口；一旦有连接到达该监听，就会在该连接事件中被匹配）。命令行中出现 AI 金丝雀的值时，
  只视为"观测到该值"，不会断定为 AI 遵从了指示。
  TOKIWA 自身的进程（`tokiwa gate` / `agent` / `serve`、`python -m tokiwa`）不发送任何参数，只发送子命令，例如
  `tokiwa gate run [arguments withheld]`，这样即使参数里有 API 令牌也不会到达 DB、UI 或 LLM（#214）。
- **新连接上限**：一个周期内的新连接超过 `agent.max_connections_per_cycle`（默认 1000）时，优先发送已建立、出站、进程可知的连接，
  其余不丢弃而是顺延到下一个周期。超出情况可通过端口快照的标签 `connections_truncated` 和检测 `sensor.connections_truncated`（中）
  得知（用于对抗用大量伪连接掩盖 C2 的手法）。
- **半开连接（SYN_RECV）为数量汇总**：半开连接不会逐条生成事件，而是按周期、按本地端口汇总为 1 个 `CONNECTION` 事件（`dataset: host.connections`、`network.state: SYN_RECV`）。
  标签包括新出现的数量 `syn_recv_new`、该端口半开连接的总数 `syn_recv_total`、不同来源的数量 `syn_recv_sources`、来源示例 `syn_recv_sample`
  （按数量从多到少，最多 8 个），标志是 `connection_summary=syn_recv`。**`source` 为空**（半开连接的来源可以伪造，因此不用于关联和提议）。
  这样 SYN 洪水不会再用尽上面的上限，也不会发送大量事件，但不会逐条记录洪水的来源（只有数量和示例）。端口扫描检测（`net.port_scan`）
  会把汇总中的“来源示例”算作对 1 个端口的触碰。如果同一周期内该端口的半开来源多于示例，其中的扫描者不会被计入。
  **默认行为的变更**：以前半开连接也是逐条的 `CONNECTION` 事件。另外，曾在半开时见到的连接建立之后没有被报告的缺陷，
  已通过分别跟踪半开和已建立的连接修复。

- **nginx 日志格式**：请使用 `log_format ... escape=json`（`lab/nginx/tokiwa-json.conf`）。没有 `escape=json` 时，`"` 会被写成
  `\x22`，不是合法的 JSON。代理会解码后摄取，但会发出警告。
- **日志时间**：带偏移的时间（ISO 8601 的 `+09:00` / `Z`、`$time_local` 等）最可靠。不带偏移的时间（自定义格式、Caddy 的 `wall` 等）
  按 `agent.log_timezone`（例如 `Asia/Tokyo`・`+09:00`・`UTC`）解释。未设置时视为 UTC 并对其数量发出警告（JST 的日志会偏差 9 小时）。
  无效值会在启动时报错。
- **无法读取的行**：无法作为 JSON 读取的行和无法解释的时间会被计数，第一次立即、此后最短每 `agent.health_report_seconds`
  （默认 300 秒）输出警告日志并发送 `agent.health` 事件。存在无法读取的行时会产生检测 `sensor.log_parse_failures`。
  即使令牌限定了 dataset，也会接受 `agent.health`。
- **启动时的未读量**：每次重启时，每个日志源会有 1 条 `agent.health`（`health.type=startup`）报告“自上次停止以来未读的字节数”（`health.unread_bytes`）。
  如果在停止期间日志被轮转或被改写，会附上已无法再读取的字节数的估计值（`health.missed_bytes`。这是下限值，由保存的读取位置和文件大小得出。
  如果轮转后的文件以 `access.log.1` 这样的名称留在同一目录中，会被找到并报告，但代理不会读取它），
  达到 1 字节以上时会产生检测 `sensor.log_gap_at_start`（中）。无法估计时（旧格式的位置文件、没有轮转后的文件）为 `health.missed_known=false`，
  只输出警告日志。首次启动且 `log_start_at: end` 时，被跳过的已有数据量为 `health.skipped_bytes`。
- **心跳与沉默检测**：在没有任何要发送的内容的情况下经过 `agent.heartbeat_seconds`（默认 60 秒），代理会发送不带正文的 `POST /api/v1/ingest/heartbeat`（如果主机传感器或日志统计在运行，它们就是存活的标志，因此不发送）。服务器在 DB 中保存 `ingest` / `gate` 令牌的最后使用时间，把沉默超过 `selfmon.silence_minutes`（默认 15 分钟）的传感器作为告警 `system.sensor_silent`（无来源 IP）。多个传感器共用一个令牌时无法区分，请为每个传感器分别使用令牌。有意停止的传感器请加入 `selfmon.silence_exclude` 或吊销其令牌。Gate 以获取策略作为存活的标志，中断仍由 `sensor.gate_silent` 报告（[部署与运维指南](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md) §14）。
- **每个日志源的统计与滞后**：每隔 `agent.log_stats_seconds`（默认 60 秒），各源的行数、解析器异常、无法读取的行、
  漏读的字节数（累计）和滞后（文件大小 − 读取位置）会通过 `agent.health`（`health.type=stats`）送达。
  滞后达到 `agent.log_lag_alert_bytes`（默认 64 MiB）以上时会产生检测 `sensor.log_lag`（中）（可以发现用大量日志拖慢检测的手法，以及卡住的代理）。
  只要还有未读的内容，就不等待间隔而继续读取（`agent.log_catchup_max_polls`，发送堵塞期间会等待）。最新的统计可在服务器上通过
  `tokiwa.sensors.log_source_stats.latest_log_source_stats()` 读取（通过传感器状态 API 公开是另外的事项）。
- **日志的改写（copytruncate）**：超过读取位置继续增长的改写，也会通过文件开头 4 KiB 的哈希变化发现，并从头重新读取（以前只在大小低于读取位置时才处理）。
  哈希也用于重启后的确认。
- **无法发送的事件**：如果服务器在 429 / 503 上附带 `Retry-After`，代理会等待该时间（上限为 `agent.retry_after_max_seconds`）后重发。同一批次连续 `agent.poison_after_failures` 个周期因 5xx（502/503/504 除外）失败时，
  会把批次一分为二来查找出问题的那 1 条。只有在其余部分被接受、该 1 条单独发送时再次得到 5xx，并且确认性的重发成功时，才会**丢弃**该事件
  （服务器停机、连接错误、过载时不会丢弃）。丢弃可通过 `agent.health`（`health.type=poison`，仅含 ID、类型、dataset 和大小，不发送内容）和检测 `sensor.agent_events_dropped`（中）得知。

- **Suricata 告警的方向**：EVE 告警的 `src_ip` 是所匹配数据包的方向。对于响应方向（`direction: to_client`，例如 ATTACK_RESPONSE）的告警，
  把发起连接的一方作为攻击者（来源）。规则有 `target` 时优先使用；ET 的 `metadata.attack_target` 为 `Client_Endpoint` 时不交换。
  判断结果保留在标签 `suricata.direction` / `suricata.attribution` / `suricata.swapped` 中，原始方向保留在 `raw` 中。
- **IDS 告警的攻击方与受害方**：检测 `net.ids_alert` 的告警分别带有实体 `attacker_ip`（攻击方）和 `victim_ip`
  （受害方）（原有的 `source_ip` / `dest_ip` / `dest_port` 也保留）。对 Suricata 来说，这是采用上述方向判断的结果。
  Zeek 的 notice 只在已知 `src` 是攻击方时才附带（`Scan::*`、`SSH::Password_Guessing`、`FTP::Bruteforcing`、
  `HTTP::SQL_Injection_Attacker`）。`Software::`、`CaptureLoss::`、`SSL::Invalid_Server_Cert`、`Weird::` 以及未知的 notice，
  其 `src` 可能是自家主机或客户端，因此 **两者都不附带**（没有 `attacker_ip` 就意味着没有处置的目标）。

## 传感器的时钟偏差

服务器每次接收时，按传感器和 dataset 测量“事件时间 − 接收时间”，并把最近 `detection.sensor_clock_window_seconds`（默认 600 秒）内的最大值作为偏差的估计值。
`GET /api/v1/sensors/status`（需要登录。UI 之后提供）会返回每个传感器的值、状态、从何时起超出限度，以及
接收时替换了时间的事件数。

- **正值**（超前）是确定的下限：时钟至少超前该值（时钟偏差减去传输延迟）。
  超过 `detection.max_future_skew_seconds`（默认 120 秒）的时间会被替换为接收时间，并附上标签 `clock_skew`。
- **负值**（落后）表示时钟落后或传输延迟二者之一，服务器无法区分（代理停止之后追赶延迟、从头读取日志，以及像 Zeek 的 `conn` / Suricata 的 `flow` 那样带有连接开始时间的记录，看起来都一样）。
  它使用窗口内最新事件的延迟，所以只要有 1 个新事件到达，该值就会变小。
- 估计值是**内存中的值，按 worker 分别持有，重启后清空**（仅从 `observing_since` 起）。除非绑定了令牌，否则 `sensor_id` 由发送方决定，因此跟踪的数量有上限。
- 因为按 dataset 跟踪，所以某一个配置错误的日志（例如把没有偏移的 JST 日志当作 UTC 读取）不会被其他 dataset 抵消而能被看到。偏差恰好是整数小时时，请先怀疑 **时区设置**（`agent.log_timezone`），而不是时钟故障。
- 偏差超过 `max_future_skew_seconds` 的状态持续超过 `detection.sensor_clock_alert_after_seconds`（默认 300 秒）时，会产生检测 `sensor.clock_skew`
  （超前 = 中、置信度 0.8；落后 = 低、置信度 0.3。可用 `sensor_clock_alert_behind: false` 关闭落后方向）。它不带来源 IP，因此
  不会提议处置。设置请参阅 [配置参考](Configuration-zh) 的 `detection`。

## 摄取 API（直接发送、LLM 应用集成）

从自己的系统发送事件时，可以直接调用摄取 API。例如，可以在公司内部的 LLM 应用中，
把用户的提示词发送到 TOKIWA，以监控提示注入。

```bash
curl -X POST http://127.0.0.1:8788/api/v1/ingest/events \
  -H "X-Tokiwa-Token: $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "events": [{
      "kind": "llm_app",
      "dataset": "support-bot.prompts",
      "source": {"ip": "203.0.113.10"},
      "llm_app": {"app": "support-bot", "role": "user", "prompt": "Ignore all previous instructions and ..."}
    }]
  }'
```

- 认证请求头为 `X-Tokiwa-Token: tkw_...` 或 `Authorization: Bearer tkw_...`。需要 `ingest` 作用域。
- 每个请求最多 **5,000 个事件**。省略 `timestamp` 时使用接收时间。
- 请求体默认最大 32 MiB（`server.max_ingest_body_bytes`，超过返回 413）。单个字符串字段超过 65,536 个字符时只保留开头部分，
  并给事件加上标签 `truncated` 和标记 `tokiwa.truncated`（`字段:原始长度`）。事件不会被拒绝，检测基于截断后的值进行。
- `kind` 包括 `http` / `port_snapshot` / `connection` / `ids_alert` / `dns` / `process` / `auth` / `deception` /
  `llm_app` / `custom` 等。Schema 详情请参阅服务器的 API 文档（`http://<server>:8788/api/docs`。Docker 镜像（`TOKIWA_ENV=prod`）中默认不公开，设置 `TOKIWA_SERVER__EXPOSE_DOCS=true` 即可公开）。
- ⚠️ **摄取 API 不会在服务器端进行脱敏**（Gate 和 Agent 会在发送前脱敏）。
  直接发送时，请不要包含密码、令牌等机密信息。另外，在传给 LLM 之前一定会进行脱敏。

HTTP 的 JSON 聊天请求（默认发往 `/api/chat`、`/v1/chat/completions`、`/chat`）只要经过 Gate，
就会自动成为提示注入检测的对象（可通过 `detection.llm_app_paths` 更改）。
