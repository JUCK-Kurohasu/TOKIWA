> 🌐 [日本語](Data-Handling) · [English](Data-Handling-en) · **中文** · [Español](Data-Handling-es)

# 数据处理

本页汇总 **TOKIWA 接收什么、保存什么、向外部发送什么、保留多久、谁能查看**。
内容基于 v0.1.0 的代码和默认值。无法从代码中确认的内容标注为“未确认”。

> ⚠️ **要点（使用默认值时）**
> - Gate 最多保存请求体的前 4,096 字节。秘密值、电子邮件地址和卡号会被遮盖，但
>   **姓名、住址、出生日期、登录 ID 等不会被遮盖**（日本的电话号码和 My Number 在格式匹配时会被遮盖）。
> - 设置 LLM 的 API 密钥后，`medium` 及以上的告警和安全事件会连同证据事件的摘录一起
>   **自动发送给外部的 LLM 提供商**。
> - **自动删除默认启用**（事件 30 天、LLM 正文 7 天等；审计日志不会被删除。请注意更新后的首次删除）。
> - 包括 `viewer` 在内的所有角色都能查看包含请求体的原始事件。
>
> 有关个人数据处理的法律判断，请由部署 TOKIWA 的组织自行作出。本页汇总的是供判断参考的事实。

## 收集与保存

### 脱敏在传感器端进行

- Gate 和 Agent 会 **在把事件发送给服务器之前，在各自的进程中** 进行脱敏。所用的设置是传给该进程的
  `llm.redaction.*`（各项见 [LLM 设置与成本](LLM-zh)）。
- 服务器会 **原样保存** 收到的事件（接收时不会再次脱敏）。修改服务器端的 `llm.redaction.*`，
  不会改变从 Gate / Agent 收到的事件的保存内容。
- 自行发送到接收 API（`POST /api/v1/ingest/events`）的事件也不经脱敏直接保存。请在发送端进行脱敏。
- 单个字段会按 `llm.redaction.max_field_chars`（默认 2,048 个字符）截断（日志类传感器和传给 LLM 的输入）。Gate 另行处理：路径、查询、请求头的值在脱敏之后保留开头 `gate.capture_field_chars`（默认 8,192）加结尾 `gate.capture_tail_chars`（默认 4,096）个字符，请求体保留开头 `gate.capture_body_bytes`（默认 4,096）加结尾 `gate.capture_tail_chars` 个字节（省略的中间部分的量记录在标签 `gate:truncated` 和 label `gate.truncated` 中）。

### 各传感器收集的项目

| 传感器（dataset） | 保存的内容 | 遮盖的内容 | 不保存的内容 |
|---|---|---|---|
| **Gate**（`gate.http`） | 来源 / 目标的 IP 与端口、方法、Host、路径、查询、请求头（最多 64 种；用于检测的请求头无论位置都会保留）及其顺序、User-Agent、Referer、Content-Type、**文本类请求体的前 `gate.capture_body_bytes`（默认 4,096）字节，以及较长请求体的结尾 `gate.capture_tail_chars`（默认 4,096）字节**、请求体大小、状态码、响应大小与 Content-Type、处理时间、凭据的带密钥引用（仅在设置了 `gate.credential_ref_key` 时）、插入页面的隐藏文本中值的一部分（10 个随机字符，用于追溯值是在哪个响应中被读到的，见 [欺骗防御](Deception-zh)） | `llm.redaction.sensitive_headers` 中请求头的值（`Authorization`、`Cookie` 等）、`gate.capture_omit_fields` 所指定字段的值（默认不指定），以及下文“会被遮盖”的项目 | 响应正文、响应头（Content-Type 除外）、二进制请求体（只记录大小）、超过 64 种的请求头（只保留标签 `gate:headers_truncated` 和请求头数量）、每个请求合计 64 K 字符内放不下的请求头值（从最长的开始省略，只保留其长度） |
| **Gate 的诱饵响应**（`gate.deception`） | 与上面相同的 HTTP 内容再记录一条（包括输入到诱饵登录表单中的值） | 同上 | 同上（这些请求不会转发给受保护的应用） |
| **nginx / Caddy**（`nginx.access` / `caddy.access`） | 来源 IP 与端口、方法、Host、路径、查询、日志中包含的请求头、状态码、大小、处理时间、原始日志行（`raw`，脱敏后，最多 4 KB） | 请求头的值（同上）、`password`、`token`、`cookie` 等键的值、认证用户名（nginx `remote_user`、Caddy `user_id`），以及下文“会被遮盖”的项目 | 请求体（访问日志中不包含） |
| **Zeek**（`zeek.conn` / `zeek.http` / `zeek.notice`） | 连接（IP、端口、字节数、状态）、HTTP（路径、查询、UA、Referer、状态码）、notice、原始行（`raw`，最多 4 KB） | `password`、`username` 等键的值，以及下文“会被遮盖”的项目 | 上述 3 种以外的日志 |
| **Suricata**（`suricata.eve`） | `alert` / `http` / `flow` / `dns` 记录（IP 与端口、HTTP 的路径、查询和请求头、DNS 的查询名与应答）、原始 EVE 记录（`raw`，最多 4 KB） | 请求头的值、按键名遮盖，以及下文“会被遮盖”的项目 | `tls`、`fileinfo`、`stats` 等其他类型。如果 EVE 配置为输出载荷（payload），其内容可能在 4 KB 范围内进入 `raw` |
| **主机传感器**（`host.ports` / `host.connections`） | 主机名、主机 IP（最多 32 个）、OS、监听套接字、新的 TCP 连接（双方的 IP 与端口），以及相应进程的名称、可执行文件、OS 用户名，仅在 `agent.send_cmdline=true` 时还有命令行（最多 512 个字符） | 命令行中的机密（`password=...` 形式、`--password X`・`--api-key X` 等名称表明是机密的参数、`mysql -pX`・`redis-cli -a X`・`curl -u user:X` 等常见工具的选项、`*_KEY=X` 等环境变量赋值） | 默认（`agent.send_cmdline=false`）下完全不发送命令行（设为 true 时遮盖后发送；作为位置参数传入的密码仅对 [Sensors](Sensors-zh) 中列出的程序（如 `htpasswd -b`、`sqlplus user/X@db`）遮盖，其他情况可能不会被遮盖） |
| **接收 API**（直接发送） | 所发送事件的全部内容 | **无**（服务器不做脱敏） | — |
| **欺骗防御的触发记录** | 被触碰的资产、来源 IP、事件 ID、路径、方法、UA、陷阱值（TOKIWA 生成的伪造值）以及该值出现的字段名 | — | —（删除资产后触发记录仍会保留） |

### 会被遮盖与不会被遮盖的内容

被遮盖的值会替换为 `[REDACTED:<类型>]`。

| 会被遮盖 | 不会被遮盖（示例） |
|---|---|
| 私钥、JWT、主要服务的 API 密钥 / 令牌格式（Anthropic、OpenAI、AWS、GitHub、Slack、Google，以及 TOKIWA 自身的 `tkw_...`）、`Bearer` / `Basic` 认证的值 | 姓名、住址、出生日期、日本以外的电话号码、免费电话 / 导航拨号（0120 等） |
| 紧跟在 `password=`、`token=`、`secret=`、`api_key=`、`auth=`、`session=` 等之后的 3 个字符以上的值（`passphrase`、`otp`、`cvv`、`cvc`、`pin`（仅当它是完整名称时）、`credential(s)`、`sessid`、`PHPSESSID`、`JSESSIONID`、`connect.sid`、`ASP.NET_SessionId` 同样适用。带引号的值连同空格整体遮盖，因截断而缺少结尾引号的值遮盖到末尾。`code`、`sig` 是通用名称，不在范围内；`X-Amz-Credential=` 是密钥 ID，不在范围内。前面带分隔符的单词的名称，如 `access_token=`、`client_secret=`、`db_password=`，也在范围内；没有分隔符、从单词中间开始的名称，如 `xtoken=`，以及正文中的 `Your password: must ...` 不在范围内） | 登录 ID（`username=` 等的值）、2 个字符以下的密码 |
| 嵌入 URL 的凭据（`https://user:pass@...`） | 放在路径中的令牌（`/reset/<令牌>`）、未知格式的 API 密钥（Stripe 等） |
| 通过 Luhn 校验的卡号（也包括 `4111.1111.1111.1111` 这样以点分隔的） | IPv6 地址（`mask_ips` 只针对 IPv4） |
| 电子邮件地址（`mask_emails`，默认 ON；以 `%40`、全角 `＠`、全角字母或 IDN 域名书写的也包括） | 事件中的来源 / 目标 IP 字段（即使开启 `mask_ips` 也不在范围内） |
| 字符串中的 IPv4 地址（`mask_ips`，默认 OFF） | |
| 日本的电话号码（固定电话、手机 060/070/080/090、IP 电话 050，有无连字符均可，`+81` 形式；`mask_phones`，默认 ON）。`+81` 形式在表单或 URL 中写成 `%2B81…` 时也会被遮盖。路径中的数字（`/users/0312345678`）和以 0 开头的 ID 不在范围内 | |
| My Number（12 位且校验位匹配；`mask_my_number`，默认 ON；其他 12 位 ID 约有 1/11 的概率被误遮盖） | |
| 结尾 `END` 行被截断的私钥（从 `BEGIN` 遮盖到字符串末尾） | |
| 以表单或 URL 编码（`%XX`、代表空格的 `+`）、JSON 字符串转义、访问日志的 `\xHH` 或全角字符书写的上述任何内容，最多嵌套 4 层也包括在内（例如表单字段里的 JSON 中的密码）；`match_encoded`，默认 ON | 其他编码（如 Base64）中的值。解开转义后才能找到的值中，与攻击载荷重叠的部分（为检测而保留） |
| 在 Gate 中，`gate.capture_omit_fields` 所指定名称的字段的值（默认不指定。姓名、住址等没有固定形式的个人数据用它来停止保存） | 即使是所指定的字段：具有攻击形态的值、路径中的值、XML 元素的内容、CSV |

### 服务器内数据被复制的位置

同一份个人数据会在检测和分诊过程中被复制到多张表中。处理删除或披露请求时，需要检查以下全部内容。

| 表 | 可能包含个人数据的项目 |
|---|---|
| `events` | 事件整体（上表中的内容，包括 `raw`） |
| `alerts` | 来源 IP、标题、`entities`（路径、Host、参数名）、`details` 中的匹配片段（Web 类检测最多 200 个字符）、分诊结果 |
| `incidents` | 来源 IP 列表、LLM 写的摘要（最多 4,000 个字符）、分诊结果 |
| `actor_sessions` | 来源 IP、User-Agent、行为特征量 |
| `llm_calls` | 传给 LLM 的输入（已脱敏，最多 100,000 个字符）和应答。提供商为 `mock` 时也会记录 |
| `copilot_messages` | 与 Copilot（AI 助手）的对话及工具结果（包括事件请求体的前 300 个字符等） |
| `deception_trips` | 上表中的触发记录 |
| `response_actions` | 处置的目标 IP 和理由（包括 LLM 写的文字） |
| `audit_log` | 操作者的用户名、对象、详情 |
| `users` | TOKIWA 的用户名、密码哈希、最后登录时间 |
| `notification_channels` | 通知收件人的电子邮件地址、SMTP 用户名、Webhook 的 URL |
| `settings_kv` | 在界面中输入的 LLM API 密钥（明文） |

### 减少收集

```bash
# 传给 Gate 进程
export TOKIWA_GATE__CAPTURE_BODY_BYTES=0   # 不保存请求体（只记录大小）。与 --capture-body-bytes 0 相同
export TOKIWA_GATE__CAPTURE_OMIT_FIELDS='["name","tel","address"]'   # 只不保存这些名称的字段的值
# 增加值会被整体遮盖的请求头（默认的 7 个也要重新列出）
export TOKIWA_LLM__REDACTION__SENSITIVE_HEADERS='["authorization","cookie","set-cookie","proxy-authorization","x-api-key","x-auth-token","x-csrf-token","x-forwarded-user"]'

# 传给 Agent 进程
export TOKIWA_AGENT__CONNECTIONS=false     # 不发送新的 TCP 连接
export TOKIWA_AGENT__HOST_SENSOR=false     # 不发送监听端口和进程信息
```

- **`gate.capture_omit_fields`** 填写被保护应用的表单、查询、JSON、multipart 中存放个人数据的字段名称。保存的只有名称、长度区间和字符种类，
  例如 `name=[REDACTED:field:le8:latin]`（转发给应用的请求不变）。
  - **写法**：只写名称的一个部分。`tel` 适用于 `user[tel]`、`user.tel` 和 JSON 的 `{"user":{"tel":...}}`，`address` 也包含其下的所有字段。
    不区分大小写、`_` 和 `-`。`user[tel]`、`na*` 这样不可能匹配的写法会在启动时报错。
  - **具有攻击形态的值会保留**（SQLi、XSS 等）。检测读取的是服务器所保存的值，如果某个字段总是为空，就会成为攻击者的藏身之处。
    反过来说，TOKIWA 不认识的形态的攻击，在所指定的字段中无法检测。请只指定确实需要的字段。
  - **指定 LLM 应用的 `message` 等字段时**：提示注入只传递类别，不保留值。检测会从 `llm_app.prompt_injection` 变为 `web.masked_payload`（medium）。
  - **不适用于**：路径中的值（`/users/yamada`）、XML 元素的内容、CSV、直接写在 GraphQL 查询语句中的参数、名称本身就是值的列表
    （`{"name":"tel","value":"..."}`）、其他传感器和摄取 API 的事件，以及在指定之前已经保存的事件。
- **`gate.credential_ref_key`**（默认未设置）会使保存的内容增加一项。凭据的值仍像以前一样被遮盖，但事件中会保存它的带密钥引用（如 `cookie:<16 位十六进制>`）。
  虽然无法从中还原凭据的值，但它是**可以把同一个人的请求关联起来的假名**，因此请作为个人数据处理，保留期限和访问权限与事件相同。
  - 只有 Gate 持有密钥。即使服务器的数据库被读取，没有密钥也无法逐个尝试弱密码。请不要把密钥放在服务器、代码仓库或备份中。
  - 更换密钥后，新的引用不再与旧引用对应（过去事件中的引用会保留）。
- 如果把 `deception.canary_header`（默认 `X-Debug-Auth`）加入 `sensitive_headers`，将无法检测 AI 金丝雀。
- 请不要在 nginx 的 `log_format` 中加入 Cookie、Authorization 或请求体（见 `lab/nginx/tokiwa-json.conf` 中的注释）。
- 开启 `mask_ips` 可能影响检测和处置提议，请先在测试环境中确认后再使用（影响范围未确认）。
- 为 Gate 加上 `--access-log`（默认 OFF）时，uvicorn 标准的访问日志（客户端地址和请求行）会输出到标准输出。该日志不经过 TOKIWA 的脱敏。

## 向外部发送

### 发送目标一览

| 发送目标 | 时机 | 发送的内容 | 停止方法 |
|---|---|---|---|
| LLM 提供商：自动分诊 | 创建 `triage.min_severity_for_llm`（默认 `medium`）及以上的告警时；创建安全事件时，以及其严重程度、攻击阶段等发生变化时 | 告警 / 安全事件的内容（标题、说明、来源 IP、entities）、最多 `triage.max_evidence_events`（默认 25）条证据事件的摘录、AI 会话的特征量、相关漏洞 | `triage.auto_triage=false`，或不使用外部提供商（见下文） |
| LLM：手动分诊 | `analyst` 及以上的用户在界面或 API 中执行时（与 `auto_triage` 和最低严重程度无关，都会执行） | 同上 | 不使用外部提供商 |
| LLM：Copilot | 用户提问时 | 问题、对话历史、只读工具的结果（事件的路径、查询、UA、请求体前 300 个字符、告警、安全事件、资产等） | `copilot.enabled=false` |
| LLM：漏洞建议（advisory） | 发现与资产匹配的漏洞时，以及定期执行时 | 漏洞信息，匹配资产的名称、类型、重要程度和软件 | `intel.enabled=false` |
| LLM：Web 调研 | 每隔 `intel.research_interval_hours`（默认 12）小时，仅在提供商不是 `mock` 时 | 调研主题、资产的软件列表（厂商、产品、版本）。搜索在提供商一侧进行 | `intel.research_enabled=false` |
| 通知渠道（Webhook / Slack / Discord / 电子邮件） | 创建告警和安全事件时、安全事件严重程度上升时、提出处置时 | 见下文“通知中包含的内容” | 禁用或删除渠道、取消 `notify.default_webhook_url`、`notify.notify_action_proposals=false` |
| 处置 `webhook` / `notify` | 仅在该处置被批准时 | 处置的 ID、类型、目标 IP、TTL、安全事件 / 告警的 ID | 不批准；不设置 `response.webhook_urls` |
| 漏洞情报源 | 每隔 `intel.sync_interval_minutes`（默认 360）分钟 | **只有查询**：时间范围（NVD、JVN、GHSA）、CVE ID（EPSS）、资产软件的生态系统、包名和版本（OSV）。不发送遥测数据 | `intel.enabled=false`，或 `intel.sources.<名称>=false` |

### 发送给 LLM 的证据内容

分诊时，只从每条证据事件中提取以下项目发送。原始日志行（`raw`）不会发送。

- ID、时间、类型、来源 / 目标的 IP 与端口、主机名、会话 ID、标签
- HTTP：方法、Host、路径、查询、状态码、大小、Content-Type、部分请求头（User-Agent、Referer、Origin、
  Accept 系列、`X-Forwarded-For` 等 13 种）及请求头顺序（名称每个最多 64 个字符，最多 30 个）、**请求体的前 512 个字符**。
  超出单个事件字符数预算（`triage.evidence_block_chars` / `evidence_event_max_chars`）的事件，会缩短请求头、请求体等后再发送
- 非 HTTP：除 `raw`、标签等之外的事件内容（包括主机传感器的命令行等）

发送前，服务器会再用自身的 `llm.redaction.*` 脱敏一次，并包裹在“不可信数据”的块中（带有每次调用随机后缀的标签）。
提供商一侧的保存期限和使用条件取决于各提供商的条款（TOKIWA 无法控制；具体内容未确认）。

### 不向外部 LLM 发送

```bash
# 传给服务器
export TOKIWA_LLM__PROVIDER=mock               # 不向外部发送（LLM 的判定改由模拟和规则给出）
export TOKIWA_TRIAGE__AUTO_TRIAGE=false        # 完全不做自动分诊（llm_calls 的记录也会减少）
export TOKIWA_COPILOT__ENABLED=false           # 停用 Copilot
```

- **默认情况下界面设置优先于环境变量**。如果在 **LLM → Settings**（LLM → 设置）中保存了提供商，即使用环境变量设为 `mock`，
  也会使用界面中的设置。要固定“不向外部发送”，请同时传入 `TOKIWA_LLM__ALLOW_UI_OVERRIDE=false`（只能通过环境变量或配置文件设置）：
  界面中的保存会被拒绝，数据库中已有的覆盖也会被忽略（启动时以警告列出项目名）。**LLM → Settings** 的“Current status”（当前状态）
  会显示实际在用的提供商和被覆盖的项目。脱敏设置（`llm.redaction.*`）无法在界面中修改。
- 使用 `mock` 时分诊仍会运行，其输入会保存在 `llm_calls` 中（不会向外部发送）。因超出预算而未发送的调用，
  其输入也会被记录。
- 使用在组织内部运行的 OpenAI 兼容服务器（`llm.provider=openai_compat`），可以把发送目标限制在组织内部（[LLM 设置与成本](LLM-zh)）。
- 在服务器上设置 `mask_ips=true` 后，预计 LLM 将无法给出处置的目标 IP，因而不会由 LLM 生成封禁等提议
  （根据代码推断，实际行为未确认）。

### 通知中包含的内容

| 通知 | 包含的内容 |
|---|---|
| 告警 | 标题（最多 200 个字符）、说明（最多 600 个字符）、来源 IP、类别、规则 ID、AI 评分 |
| 安全事件 | 标题、来源 IP（正文中 5 个，Webhook 的 `data` 中最多 20 个）、行为者类型、AI 评分、告警数、攻击阶段、**摘要（最多 600 个字符，仅当 `notify.include_summary=true` 时）** |
| 处置的审批请求 | 处置类型、目标 IP、TTL、提议者、**理由（最多 500 个字符，仅当 `notify.include_summary=true` 时）** |

- 不包含事件的请求体、查询和请求头。但告警的标题和说明中可能含有路径、参数名等攻击者可控字符串的片段。
- 安全事件的摘要和处置的理由可能是 LLM 在分诊时写的文字。由于 LLM 可能写入证据中的个人信息，默认不包含在通知中（`notify.include_summary=true` 时包含；真实 LLM 中发生的频率未确认）。
  包含时会明确标注为“AI 要約（未検証）/ AI summary (unverified)”（由 LLM 作答时；规则判定则为“自動生成の要約（未検証）/ Generated summary (unverified)”）或“理由（AI・未検証）/ Reason (AI, unverified)”，其中的 URL（`https://...`、`www....`）会被替换为 `[URL removed]`（包括 Webhook 在内的所有发送目标。#229）。
- 设置 `notify.include_source_ip=false` 后，来源 IP 和 IP / CIDR 处置目标显示为 `(hidden)`（也会从 Webhook 的 `data` 中移除）。
- 在 Slack、Discord 和邮件中，正文里的 URL 会改为不可点击的形式（`hxxps://`），Discord 的格式（链接、强调）会被禁用。

## 保留期限

- **自动删除默认启用**（`retention.*`，[配置参考](Configuration-zh)）。默认值（初步估计，请按环境调整）：
  事件 30 天、actor 会话 30 天、LLM 调用记录的正文（输入和响应）7 天、记录行本身 90 天、告警和已关闭的事件单（incident）180 天。
  **审计日志、欺骗（Deception）的触发历史和读取访问记录默认不删除**（0 = 不限期）。
  未关闭的事件单、处于提议中或生效中的响应，以及作为欺骗触发证据的事件和告警，即使超过期限也不会删除。
- **更新后旧数据会被删除**：启动后 60 分钟内不会删除，并在日志中输出计划删除的条数。事先确认请用 `tokiwa retention run --dry-run`。
- 磁盘空闲空间变少时，会先以较短的保留期削减正文和 body；进一步减少时，新事件将不带原始 body 和 header 保存（标签 `storage_degraded`；[#171](https://github.com/JUCK-Kurohasu/TOKIWA/issues/171)）。
- 已删除的数据可能在备份、SQLite 文件内的空闲页以及 PostgreSQL 的 dead tuple 中保留一段时间（要把空间归还给操作系统，请使用 `tokiwa retention vacuum` 等）。
- 特定 IP 地址、AI 会话或某一时间点之前的数据，可用 CLI `tokiwa data purge` 删除（见下文“应对数据主体的请求”）。
- 界面和 API 只能删除用户、API 令牌、规则、资产、欺骗资产、Copilot 对话、端口基线和通知渠道。
- 删除 Copilot 对话后，该对话中产生的 LLM 调用记录（`llm_calls`）仍会保留。删除欺骗资产后，触发记录仍会保留。
- 无法连接服务器期间，Gate 和 Agent 会把事件暂存在 **内存** 中（Gate 默认最多 10,000 条，Agent 最多 50,000 条；不写入磁盘）。
- 数据保存在 `database.url` 指定的数据库中（默认 `./data/tokiwa.db`）。TOKIWA 新建的 SQLite 文件和数据目录仅所有者可访问（0600 / 0700），
  登录签名密钥 `secret.key` 也是 0600（已存在的文件和目录的权限不会更改）。数据库备份中也包含同样的数据。

## 谁能查看

### 按角色（API 权限）

[Web UI 指南](Web-UI-zh) 中的角色表说明的是各角色“能执行的操作”。各角色能读取哪些数据由 API 权限决定，如下所示
（界面上不显示的项目也可以通过 API 获取）。

| 数据 | `viewer` | `analyst` | `admin` |
|---|:-:|:-:|:-:|
| 原始事件（请求体、查询、头部值、`raw`、主机进程的命令行） | 打码¹ | ✅ | ✅ |
| 事件的来源、目标、方法、主机、路径、状态码、User-Agent | ✅ | ✅ | ✅ |
| AI 会话（来源 IP、User-Agent；会话内的事件按第一行处理） | ✅ | ✅ | ✅ |
| 告警（含 `details` 中的匹配内容；证据事件按第一行处理）、事件单（摘要、分诊结果） | ✅ | ✅ | ✅ |
| 欺骗触发记录（令牌值对 viewer 打码）、处置列表（目标 IP、理由） | ✅ | ✅ | ✅ |
| LLM 调用列表（用途、费用、状态；不含输入和响应正文²） | ✅ | ✅ | ✅ |
| 使用 Copilot（其工具可搜索事件等） | —³ | ✅ | ✅ |
| LLM 调用的输入和响应正文 | — | — | ✅ |
| 其他用户的 Copilot 对话、读取访问记录（`GET /api/v1/audit/access`） | — | — | ✅ |
| 审计日志、用户列表、通知渠道设置 | — | — | ✅ |

- ¹ 对 `viewer`，查询、请求体、头部值（User-Agent、Host、Content-Type、Accept、Content-Length 以外）、Referrer 的查询部分、
  `raw`、Gate 以外传感器的日志行、命令行和 LLM 应用的提示词会被替换为 `[redacted: analyst role required]`。
  路径仍然可见（如果应用会把个人数据放进路径，请注意）。
- ² 对被拒绝的对话，列表的 `error` 字段会包含模型输出的前 500 个字符。
- ³ 默认 `copilot.min_role: analyst`；改为 `viewer` 后 viewer 也可使用。每个用户每分钟最多发送 `copilot.messages_per_minute` 条（默认 6）；`copilot.messages_per_day` 还可设置每日上限（默认 0 = 不限）。无权使用的用户在侧边栏中看不到 Copilot。
- 实时推送（`GET /api/v1/stream`）会向所有已登录用户发送告警（含 `details`）、事件单和处置的内容，
  以及欺骗触发（来源 IP）。事件只发送数量，不发送 LLM 调用的输入和响应。
- **读取访问记录**：事件、AI 会话、告警和事件单的列表与详情，欺骗触发的列表，LLM 调用详情，Copilot 工具执行会记录到 `access_log`
  （谁、哪个视图、什么条件、多少条；同一用户以同一条件的重复读取每 5 分钟合并为一行）。
  管理员可在 **设置 → Read access（读取访问记录）** 中查看。默认不删除（`retention.access_log_days` = 0；设置后从最旧的行开始删除）。
  正常停止时也会写出最后一个时间窗的计数，但被强制终止时，最后一个时间窗内新增的部分可能丢失。
  登录成功与失败、登出以及首次设置会记入审计日志。

### TOKIWA 之外能查看的人

- 能读取数据库文件及其备份的人（OS 用户、备份管理员）
- LLM 提供商（已发送的范围）
- 通知目标服务（Slack、Discord、邮件服务器、Webhook 接收方）及这些渠道的成员
- 运行 Gate / Agent 的主机的管理员（在事件发送前留在内存中期间）

## 应对数据主体的请求

特定 IP 地址、AI 会话或时间范围的数据，可在服务器主机上用 CLI 导出和删除（界面和 API 中没有此功能）。

- **查找**：事件可按来源 IP（`GET /api/v1/events?source_ip=...`）或路径、User-Agent 的部分匹配（`q=`）筛选。
  没有按请求体或查询内容搜索的 API。
- **导出**：`tokiwa data export --ip 203.0.113.7 --out subject.jsonl`（也可用 `--cidr` / `--session` / `--before` 缩小范围；输出文件为 0600）。
- **删除**：`tokiwa data purge --ip 203.0.113.7` 只按表、按字段显示将更改多少条（dry run）。加上 `--yes` 才会实际执行。
  - 事件、AI 会话和欺骗触发记录按行删除。
  - 告警和安全事件保留行。结构化字段中去除对象（删除 `source_ips` / `entities` 中匹配的条目，清除告警的 `source_ip` 和 `details`）；标题、摘要、LLM 分析文本等自由文本中的对象替换为 `[purged]`。
  - Copilot 会话和消息（含工具结果）以及访问日志中的筛选条件同样被替换。
  - `llm_calls` 保留费用记录，只清除输入和响应正文（正文中出现该 IP 的行，以及相关告警的行；正文默认也会在 7 天后自动清除）。
  - 自由文本中的 IP 会先解析再比较，因此 IPv4 映射的 IPv6 和展开写法也能找到（`10.0.0.1` 不会与 `10.0.0.10` 混淆）。十六进制、整数等其他写法找不到。
  - 导出和删除（包括 dry run）会以 `data.export` / `data.purge` 记入审计日志，但**不会以明文写入 IP 或会话 ID**（使用带密钥的哈希）。用 `tokiwa data audit-lookup --ip 203.0.113.7` 可确认“该 IP 以前是否被删除或导出过”。#236 之前以明文写入的条目不会被改写，请用 `retention.audit_days` 让其过期。
- **无法以此删除的内容**：不能按 IP 和会话以外的标识（如登录 ID）搜索或删除。仅作为目的地 IP 出现的事件、
  处置措施的执行记录（`response_actions`）、待发送的通知、审计日志、数据库备份以及用户另行保存的内容不在范围内。
  必要时请直接检查数据库（见上文“服务器内数据被复制的位置”），手动编辑数据库前请先停止服务器并备份。
  显示时的 IP 假名化尚未实现（将在 P10 的策略 ADR 中决定）。
- **已发送到外部的内容**：发送给 LLM 提供商或通知目标的内容无法从 TOKIWA 撤回。

## 运维人员应确认的要点

适用哪些法律法规、需要做什么，应由部署 TOKIWA 的组织负责判断，必要时请与专业人士确认。
以下是一般性要点的列表，并不完整。

- **使用目的**：是否需要明确、告知或公布将受保护应用的用户数据（表单输入、IP 地址等）用于安全监控。
- **最小化收集**：是否需要保存请求体（`gate.capture_body_bytes`）？哪些字段可以不保存（`gate.capture_omit_fields`）？日志格式或请求头中是否有不必要的项目？
- **向外部提供**：发送给 LLM 提供商或通知服务属于委托处理、向第三方提供还是向境外转移？接收方的保存期限和二次使用条件如何？
- **保留期限**：保留多少天。确定默认的保留期限（`retention.*`）是否足够，并决定如何处理审计日志等默认不删除的内容。
- **访问权限**：把 `viewer` 及以上权限授予谁。在不记录查看行为的前提下进行管理。
- **安全管理**：数据库文件及其备份的权限与加密。在界面中输入的 API 密钥会以明文保存在数据库中。
- **数据主体的请求**：收到披露、更正、删除、停止使用等请求时的流程和期限。
- **发生泄露时**：根据本页掌握哪些表、哪些外部发送目标存有数据。
- **员工监控**：主机传感器或 Gate 记录员工的通信或操作时的内部规定与告知。
- **欺骗防御**：诱饵和 AI 金丝雀的措辞与部署位置（[欺骗防御（Mirage）](Deception-zh)）。

## 相关页面

- [LLM 设置与成本](LLM-zh)：提供商和脱敏设置
- [接入传感器](Sensors-zh)：Gate 和 Agent 的设置
- [配置参考](Configuration-zh)
- [Web UI 指南](Web-UI-zh)：角色与界面
