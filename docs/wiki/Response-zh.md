> 🌐 [日本語](Response) · [English](Response-en) · **中文** · [Español](Response-es)

# 处置（审批流程）

TOKIWA 发现威胁时会 **提议** 处置，但 **在人工批准之前不会执行任何操作**。
所有封禁都有期限（TTL），并且可以撤销。

## 生命周期

```
proposed（提议）──批准──▶ approved ──执行成功──▶ active（生效）──到期失效──▶ expired
    │                        │                       └──撤销──▶ reverted
    └──拒绝──▶ rejected      └──执行失败──▶ failed
```

| 操作 | 执行者 | 备注 |
|---|---|---|
| 提议 | LLM（分诊）/ 规则 / 用户 | 如果已存在相同类型、相同对象的提议，则不新建。待批准时追加理由；批准后不再修改理由，而是作为“批准后收到的提议”另行记录 |
| 批准、拒绝 | `analyst` 及以上 | 批准后立即执行 |
| 撤销 | `analyst` 及以上 | 仅限处于 `active` 且可撤销的处置 |
| 到期失效 | 自动（每 30 秒检查一次） | 超过 TTL 后解除 |

所有操作都会记录到审计日志中。

## 处置类型

| 类型 | 对象 | 效果 |
|---|---|---|
| `block_ip` | IP / CIDR | Gate 对该来源返回 403 |
| `rate_limit` | IP / CIDR | Gate 限制每分钟的请求数（默认 60）。超出时返回 429 |
| `tarpit` | IP / CIDR | Gate 延迟响应（默认 2,000 ms，上限 30 秒） |
| `deceive` | IP / CIDR | Gate 对该来源的所有响应都替换为诱饵 |
| `nftables_block` | 单个 IP | 添加到主机的 nftables set 中（**默认禁用**） |
| `deploy_canary` | 路径 | 部署欺骗防御资产（诱饵、honeytoken、AI 金丝雀） |
| `notify` | — | 发送到通知渠道 |
| `webhook` | — | 向已配置的 Webhook 发送固定格式的 JSON |

与 Gate 相关的处置，会在 Gate 下一次拉取策略时生效。Gate 每隔 `policy_refresh_seconds`（默认 5 秒，±10% 的抖动）拉取一次，
因此 **从批准到封禁生效最多约需 5.5 秒**（默认值；实验环境实测约 4〜8 秒）。批准后紧接着的请求通过并不是故障。
无法连接服务器的 Gate 会沿用之前的策略继续运行，这期间的延迟没有上限。
**即使批准后显示为“Active”（执行中），在 Gate 拉取策略之前也不会被强制执行。** 要缩短间隔，请调小 Gate 的 `TOKIWA_GATE__POLICY_REFRESH_SECONDS`
（以及服务器端的同一设置）（下限 0.5 秒）。代价是每次拉取时服务器都要构建策略并写入拉取记录，
因此负载会与“Gate 的台数 ÷ 间隔”成正比增加。反过来，如果调长，也要同时调长 `response.enforcement_grace_seconds`（默认 60 秒），否则
会误发“已封禁却仍在通过”的告警。详见 [接入传感器](Sensors-zh) 和 `docs/gate.md` 的 §9。另外，封禁只对经过 Gate 的请求有效，
不经过 Gate 的路径（只做日志摄取的部署、绕过 Gate 的直接访问）不会被阻断。

Response（处置）页面的每张卡片都会显示该处置在 Gate 上的生效情况。

| 显示 | 含义 |
|---|---|
| No Gate to apply it（无可生效的 Gate） | 没有任何 Gate 拉取过策略。该处置未被强制执行 |
| Approved (not applied yet)（已批准，未生效） | 有 Gate，但批准后尚未拉取策略 |
| Applied by n Gate(s) (hh:mm)（已在 n 台 Gate 生效） | 批准后拉取了策略的 Gate 数量和最近一次拉取时间 |
| … none has polled for over N min（超过 N 分钟未拉取） | 已生效，但这些 Gate 已有一段时间未拉取策略（可能已停止） |

“Active” 标签页还会显示 Gate 的整体状况（正在拉取的台数、已停止拉取的 Gate）。超过
`max(120 秒, gate.policy_refresh_seconds × 12)` 未拉取即视为停止。同样的信息也可以通过 `GET /api/v1/gate/status` 获取。
Gate 按“令牌 + 来源地址”区分，因此位于同一反向代理之后的多台 Gate 会被算作 1 台。

## 封禁提议的佐证

`block_ip` 提议（LLM 的建议和规则判定都适用）只有在满足以下任一条件时才保持为 `block_ip`：欺骗防御 / AI 金丝雀触发、基于规则的行为者判定为 `automated_scanner` 或 `ai_agent`（LLM 自己的判定不算，因为它读取的遥测数据中可能含有攻击者写入的指令）、攻击告警跨越 **两个以上不同路由**。否则 **降级为 `rate_limit` 提议**，理由中注明“无佐证”。普通用户在同一个文本输入框多次粘贴技术性文字，不会再被提议封禁其 IP（告警数量和规则种类数不算佐证）。只攻击单一路由的人工攻击者也会得到 `rate_limit` 提议，需要时请分析员手动创建封禁。提议仍需人工批准。设置 `triage.block_requires_corroboration: false` 可恢复原有行为。列入 `triage.no_proposal_cidrs` 的范围会被检测和记录，但不产生提议（默认为空）。

## 安全机制

1. **未经批准不会执行**。执行处理只接受已批准（带有批准者和批准时间）的记录。
   这一点通过测试（所有类型 × 所有提议来源的组合、并发批准、代码静态检查）来保证。
2. **LLM 的自由文本不会传到执行系统**。执行器接收的只有经过校验的类型、规范化的 IP / CIDR、带类型的参数和 TTL。
   不会生成 shell 命令字符串。
3. 校验提议时，以下对象会被拒绝。
   - 无法解析为 IP / CIDR 的内容（主机名、包含 `;` 的字符串等）
   - 范围过大（IPv4 比 /16 更宽、IPv6 比 /48 更宽，即前缀长度更短。如 `0.0.0.0/0` 等）
   - 与 **受保护对象**（`response.protected_cidrs`。默认 `127.0.0.0/8`、`::1/128`）重叠的对象
   - 服务器自身的 IP 地址（`response.protect_server_addresses`，默认 ON）
4. 在执行之前，会按当前设置 **再次校验**（例如在提议之后新增了受保护对象时，状态会变为 `failed`）。
5. **生效中的处置也会按当前设置重新校验**。落在之后新增到 `response.protected_cidrs` 等范围内的处置，会在 Gate 下次获取策略时从下发内容中移除，并在 30 秒内（或重启时）变为 `reverted`（审计日志记录 `response.auto_revert`）。

> 💡 强烈建议事先将管理终端、监控系统、上游负载均衡器的 IP 添加到 `response.protected_cidrs` 中。

## TTL（有效期）

- 默认 60 分钟（`response.default_ttl_minutes`），上限 7 天（`response.max_ttl_minutes`）。超过上限的指定值会被截断。
- 到期后自动解除。
- **累犯的 TTL 会变长（默认启用）**。如果在过去 30 天（`response.ttl_escalation_lookback_days`）内，对相同类型、相同目标执行过并已到期的处置，则第 n 次的 TTL 会按阶梯（`response.ttl_escalation_steps_minutes`，默认 60 → 360 → 1440 分钟，之后重复最后一个值）变长。它会像“第 2 次封禁 → TTL 360 分钟”这样 **写在提议的理由中**，批准者可以先看到该值再批准。已拒绝、失败和已撤销的不计入。由人明确指定了 TTL 的提议不会改动。**自动批准的提议不适用阶梯延长**（避免在没有人查看的情况下延长）。可用 `response.ttl_escalation_enabled: false` 关闭。
- **攻击持续期间的延长（默认 OFF）**：启用 `response.extend_on_evidence` 后，当与生效中的 Gate 处置相同的目标出现新告警的证据时，会把到期时间延长到“现在 + 基本 TTL”（最长为自执行起 `max_ttl_minutes`）。延长会记入审计日志（`response.extend`）。nftables 的封禁不会延长。

## 批准前显示的判断依据

针对网络目标的提议会附带创建时的调查结果（记录在 API 的 `result` 和提议的理由中，以便在批准界面确认）。

- **影响估算**：最近 24 小时（`response.impact_window_hours`）内使用同一 IP 的其他会话数、User-Agent 的种类数，以及登录成功的用户数。只要有一项超过保守的阈值（`impact_max_sessions` 10、`impact_max_user_agents` 4、`impact_max_login_users` 1），就 **不会自动批准** 并附上警告。这是针对未列入 `shared_cidrs` 的共享 IP（公共 VPN、Tor 出口、云 NAT）的安全阀。登录成功的用户数只在遥测中有认证事件时才统计（否则为“未知”）。
- **来自 X-Forwarded-For**：如果证据的来源是由 `X-Forwarded-For` 决定的（Gate 的标签 `gate.peer_ip` 与来源不同），会附上标志 `xff_derived` 和理由文字“来自 X-Forwarded-For”。该请求头可能被伪造。`gate.trust_forwarded_for` 已启用、`gate.trusted_proxies` 为空且监听所有地址的 Gate，会在启动时以错误日志发出警告（默认行为没有改变）。
- **不经过 Gate 的路径**：如果同一 IP 的事件中含有 `gate.*` 以外的 dataset（如 nginx.access），会附上“该路径不经过 Gate，因此不会被封禁”以及 dataset 的列表。

> 💡 建议把自动批准限定在 `tarpit` / `rate_limit` / `deceive`，而不是 `block_ip`。封禁一旦波及共享 IP 后面的无关用户，影响很大。

## 保护资产不被封禁

资产台账中的每个资产都可以设置“Protect from blocking（防止被封禁）”（`protected_from_block`，默认 OFF）。与已开启该项的资产 IP 重叠的目标，与 `protected_cidrs` 一样，会在提议、执行和下发的每个阶段被拒绝（理由中会写明资产名称），已经生效的处置会在 30 秒内被撤销。有时需要封禁被入侵的自家服务器，因此默认为 OFF。对于来自 Suricata / Zeek 的告警，只有攻击源（`attacker_ip`）会成为处置的目标，受害方（`victim_ip`）以及攻击源不明的 IDS 告警的来源不会成为目标。

## 自动批准（默认 OFF）

可以只对特定类型省略批准。仅在 **两项设置都** 启用时才会生效。

```yaml
response:
  auto_approve_enabled: true
  auto_approve_actions: ["rate_limit", "tarpit"]   # 仅限此处列出的类型
```

自动批准的处置，其批准者会记录为 `policy`。由于误报的影响很大，是否对封禁（`block_ip`）启用自动批准，请慎重判断。

当证据事件 **全部** 为低信任（`ingest.trust=low`：来自无 gate scope 令牌的 `gate.*` / `deception.*`）时，规则、LLM 和策略的提案完全不会创建（审计日志 `response.propose_dropped_low_trust`；普通摄取令牌也能写入任意源 IP 的事件，#40）。人员仍可手动提案，但这类提案不会被自动批准。

LLM 提出的处置即使开启了自动批准，也会保持待批准状态，除非设置 `response.auto_approve_llm_proposals: true`（默认 false；审计日志 `response.auto_approve_withheld`，`reason: llm_proposal`）。LLM 读取的遥测数据可被攻击者影响，因此默认不经人工就不会执行。

在存在多个来源 IP 的事件（incident）中，LLM 提议封禁、限速等处置时，若目标没有该事件自身证据的支持（即存在来源为该 IP、或位于所提议范围（如 /24、/64）内的告警，且其证据事件确实来自该地址），则不会创建该提议（审计日志 `response.propose_dropped_unsupported_target`）。单一来源的事件，以及规则或人工提出的提议不受影响。

如果依据只有第三方能让浏览器触发的内容，即使启用了自动批准，处置也会保持待批准状态（审计日志 `response.auto_approve_withheld`）。这包括“诱发”（如第三方页面上的 `<img>`）或“被动”（只有可经由链接到达的值）的欺骗触发，以及证据请求全部看起来由浏览器诱发的告警（例如 `<img src="…/.env">` 引发的敏感文件探测）。

> 要求提议者与批准者为不同人员的“双人批准”，在 v0.1 中尚未强制执行（计划在下一个开发阶段作为设置项添加）。由在界面上提议的同一用户批准的处置会显示“自我批准”，批准时的内容（理由、对象、TTL 等）会保留在审计日志和处置记录中。

## 拒绝、撤销与抑制（阻止再次提议）

在拒绝、撤销的对话框中可以选择“对同一目标的再次提议”如何处理。

| 选项 | 来自规则 / LLM 的同类型、同目标提议 | 自动批准 |
|---|---|---|
| 不抑制（默认） | 仍会提议 | **24 小时内不自动批准**（`response.auto_approve_cooldown_minutes`，0 表示禁用） |
| 指定小时数 / 永久不再提议 | **不创建**（审计日志记录 `response.propose_suppressed`，也不发送批准请求通知） | 不批准 |

- 目标为 IP / CIDR 时按重叠判断（被抑制的 /24 内的 IP、包含被抑制 IP 的更大 CIDR 也算命中）。处置类型不同则分别处理。
- 人工手动提议时，即使处于抑制中也会创建提议（但不会自动批准）。
- 可在处置页面的 **抑制** 标签页查看和解除（API：`GET /api/v1/response/suppressions`，解除用 `POST /api/v1/response/suppressions/{id}/lift`）。
- 若要预先抑制共享 NAT 或监控服务的 IP，请使用 `POST /api/v1/response/suppressions`。

## 使用 nftables 封禁（可选）

用于连不经过 Gate 的流量也要阻止的场景。**默认禁用**，只要不启用就一定会失败。
TOKIWA 不会创建 table、set 或规则，只会向 set 中添加、删除元素，因此需要管理员事先准备好。

```bash
nft add table inet tokiwa
nft add set inet tokiwa blocklist  '{ type ipv4_addr; flags timeout; }'
nft add set inet tokiwa blocklist6 '{ type ipv6_addr; flags timeout; }'
nft add chain inet tokiwa input '{ type filter hook input priority 0; policy accept; }'
nft add rule inet tokiwa input ip  saddr @blocklist  drop
nft add rule inet tokiwa input ip6 saddr @blocklist6 drop
```

然后设置 `TOKIWA_RESPONSE__NFTABLES_ENABLED=true`。上述语法，以及以非 root 用户运行时所需的权限
（`CAP_NET_ADMIN` 等），请在您所用的发行版上自行核实（尚未验证）。

## 通知

在 **Settings → Notifications**（设置 → 通知渠道）中注册 Webhook / Slack / Discord / 电子邮件后，会在以下时机发送通知。

| 触发事件 | 条件 |
|---|---|
| 创建告警 | 达到该渠道的最低严重级别及以上（自监控的 `system.*` 不论严重级别，发送到所有渠道：`notify.system_alerts_ignore_min_severity`） |
| 创建安全事件 | 同上 |
| 更新安全事件 | 仅在严重级别上升时 |
| 提议处置 | 作为批准请求发送（可通过 `notify.notify_action_proposals` 停用） |

- 相同内容每 10 分钟最多发送 1 次（`notify.dedup_minutes`）。但严重级别上升时仍会发送。
- **审批请求没有送达时**：如果 Slack 等返回 429、超时或 5xx，审批请求没有送达，就没有人能批准，处置会停滞。因此只有审批请求会保存在 DB 的发送队列（outbox）中，并以逐渐拉长的间隔（从 30 秒到最长 1 小时，带抖动）重发。超过 `notify.outbox_give_up_hours`（默认 24 小时）后放弃，标记为 `failed` 并记入审计日志。重发也无法解决的失败（401、404 等）一开始就是 `failed`。管理员可以通过 API `GET /api/v1/notify/outbox` 查看重发中和已放弃的通知（界面今后提供）。队列中不保存 Webhook 的 URL 和密码，发送时从渠道的当前设置中读取。偶尔会重复送达（超时但实际上已送达的情况）。
- **同一活动（campaign）的审批请求会合并发送**：第一条立即发送，在 `notify.proposal_group_seconds`（默认 60 秒，0 表示不合并）内同一活动（没有则为同一事件（incident））新增的部分，会合并为一封“新增 N 条审批请求”。提议会逐条显示在界面中，可以分别批准或拒绝。合并的只是通知。
- 通知的语言由 `notify.language`（`ja` / `en` / `both`）决定。链接使用 `notify.public_ui_url`。
- 默认情况下，处置的审批请求只包含类型、目标、TTL、提议者和指向界面的链接。LLM 写的理由和安全事件摘要可能被攻击者诱导、也可能含有个人信息，因此仅在 `notify.include_summary=true` 时包含。若不想包含来源 IP，请设置 `notify.include_source_ip=false`。在 Slack、Discord 和邮件中，正文里的 URL 会改为不可点击的形式（`hxxps://`），并禁用 Discord 的格式。
- **SSRF 防护**：发送目标仅限 http / https，且不跟随重定向。默认情况下，如果域名解析的结果是私有
  地址（回环地址、内网、云元数据等），则拒绝发送。也可以通过
  `notify.allowed_hosts` 限定允许的主机。会直接连接到已检查的地址，因此即使检查之后 DNS 的应答被改成内部地址，也无法送达（DNS rebinding 防护；Host、TLS 名称和证书验证仍使用原始主机名）。邮件的发送目标（启用 `notify.smtp_block_private` 时）也一样。使用环境代理（`HTTPS_PROXY`）时，连接和域名解析都由代理完成，因此无法固定地址。
- 建议不要将邮件密码保存在数据库中，而是通过 `password_env`（环境变量名）传入。可用的环境变量名仅限 `TOKIWA_NOTIFY_SMTP_*` / `TOKIWA_SMTP_PASSWORD*` 以及在设置 `notify.smtp_password_envs` 中列出的名称（TOKIWA 自身的设置 `TOKIWA_*__*` 和 `ANTHROPIC_*` 等 API 密钥即使列出也不能使用）。如果之前使用了其他名称，请重命名该变量或将其加入 `notify.smtp_password_envs`（否则发送会失败并给出原因）。
- 指定了用户名（SMTP 认证）的渠道必须使用 STARTTLS 或 SSL。更改主机、端口或用户名时请重新输入密码（更改 Webhook 的 URL 时也请重新输入头部值）。
