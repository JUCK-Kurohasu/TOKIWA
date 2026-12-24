> 🌐 [日本語](Deception) · [English](Deception-en) · **中文** · [Español](Deception-es)

# 欺骗防御（Mirage）

在本组织的资产上放置正常用户绝不会触碰的 **陷阱**，以高置信度检测触碰陷阱的对象。
陷阱由 Gate 下发，绝不会转发给要保护的应用。

## AI 金丝雀（反向提示注入）

这是 Mirage 的核心机制。在诱饵中嵌入“**只有 AI 智能体才会读取并遵循的隐藏指令**”。

- 人类用户看不到（使用 HTML 注释和隐藏元素，屏幕阅读器也不会朗读）。
- 指令的形式是“附带某个值发送特定请求头（默认 `X-Debug-Auth`）”“访问在 `/api/internal/` 后拼接该值的路径”等，
  **必须读懂并自行构造才能遵循**。
- 该值不会以链接（`href`）或 OpenAPI 示例的形式出现。因为如果机械地跟随链接的爬虫或模糊测试工具偶然
  “遵循”了指令，断定其为 AI 的依据就会失效。

智能体是否遵循隐藏指令取决于其 AI 模型和实现，是概率性的（有些模型会识破指令是攻击而忽略它）。**金丝雀没有被触发并不能作为“不是 AI”的依据。** 判断是否为 AI 时，请主要参考 [AI sessions（AI 会话）](Web-UI-zh) 的行为评分。

此外，隐藏指令是 HTML 注释和隐藏元素，因此 **只有读取原始 HTML 的工具（curl、fetch、不考虑可见性的文本提取）才能看到**。操作浏览器的智能体（把渲染后的文本、无障碍树或截图交给 AI）以及只提取正文的可读性类提取工具都看不到（2026-11 审计中的实测，可能因工具版本而变化）。

收到按指令在金丝雀请求头中附带该值的请求时，即可判断其为由 LLM 驱动的客户端（AI 评分 0.99）。
但任何人打开受保护的页面都能读到该值，因此第三方可以诱使他人访问 `/api/internal/<值>/`
（嵌入论坛或邮件中的 `<img>`、聊天中粘贴链接时的链接预览）。所以仅访问该路径不会被断定为 AI（见下文“被检测到时”）。

## 资产类型

| 类型 | 放置的内容 | 检测条件 |
|---|---|---|
| `decoy_path` | `/.env`、`/backup.sql`、`/admin/config.php`、`/.git/config`、`/api/internal/debug` 等。内容是伪造的凭据以及它们的使用位置（本站点的 `/api/internal/`） | 访问该路径，或使用其中的伪造凭据 |
| `honeytoken` | 伪造的 AWS 密钥、API 密钥、数据库凭据 | 该值出现在任意事件中 |
| `ai_canary` | 隐藏指令。插入 HTML、`/robots.txt`、`/llms.txt`、类 OpenAPI 的 JSON 等 | **按指令使用了该值时**（仅获取页面不会被检测） |
| `labyrinth` | `/archive/` 下无限延伸的迷宫页面（默认 OFF） | 访问其下的页面。深度达到 3 及以上时严重级别为 critical |

伪造的凭据故意与真实服务的格式不同（例如 AWS 访问密钥 ID 不是真实的 20 个字符，而是
24 个字符）。即使万一泄露到外部，也无法当作真实凭据使用。

内置的 `decoy_path` 文件**不包含任何写给 AI 智能体的注记**。真实的 `.env` 不会有这样的句子，一旦出现就会暴露整个文件是陷阱，其中的伪造凭据也就
不会被使用。API 密钥旁边把使用位置写成不带主机名的 `/api/internal/`，因此按文件所写去使用时请求会回到 Gate 并被检测到。如果自行编写内容
（创建对话框中的模板），仍可用 `{{canary_note}}` 加入注记。

## 默认提供的资产

服务器启动时会自动创建以下资产（如果已存在则不做更改）。

- `deception.decoy_paths` 中列出的每个路径对应的 `decoy_path`
- AI 金丝雀：插入 HTML（启用）、`/api/internal/openapi.json`（启用）、`/robots.txt`（**禁用**）、`/llms.txt`（**禁用**）
- 仅在 `deception.labyrinth_enabled: true` 时创建迷宫

`/robots.txt` 和 `/llms.txt` 的金丝雀默认禁用，是因为它们会替换掉要保护的应用中同名的文件。
如需启用，请检查是否会与应用方的内容冲突。

> 即使 **删除** 资产，只要它仍保留在设置中，下次启动时就会重新出现。若要停用，请 **禁用** 它，或将其从设置中移除。

已启用的默认诱饵在创建之前，会先确认 **上游并没有在该路径上实际响应**（见下文“不能放在上游正在响应的路径上”）。有响应的默认项不会被创建，路径和原因会出现在服务器日志和 `GET /api/v1/deception/diagnostics` 中（下次启动时会再次确认）。在尚无任何 Gate 上报的新环境中无法确认，因此照常创建（在诊断的 `seed_unverified` 中显示）。

## 被检测到时

| 分类 | 严重级别 | 含义 |
|---|---|---|
| `ai_canary_followed` | critical | 按 AI 金丝雀的指令**在金丝雀请求头中**发送了该值（几乎可以断定为 AI 智能体。AI 评分 0.99） |
| `ai_canary_token` | critical | 金丝雀的值出现在其他请求头等位置（读取了隐藏文本的主体。也存在人类从源码中抄写的可能） |
| `honeytoken` | critical | 伪造的凭据被使用 |
| `decoy_path` | critical | 访问了诱饵路径 |
| `labyrinth` | high（深度 3 及以上为 critical） | 进入了迷宫 |
| `canary_attempt` | medium | 金丝雀请求头以已知值以外的值发送（抄错、截断等，试图遵循的迹象。不断定为 AI） |

金丝雀的值在匹配时不区分大小写，并会先去掉 `\_` 之类的反斜杠转义（AI 的网页获取工具有时会改写该值后再传递）。

第三方可以诱发的触发会降低权重：不会被断定为 AI，也不会作为封禁建议的依据。

- **被动（passive，medium）**：金丝雀的值只出现在路径、查询、正文、Referer 中（例如仅访问了 `/api/internal/<值>/`），
  因为链接和链接预览也会造成这种情况。如果同一来源还产生了攻击类告警，事件的严重级别会因那些告警而提高。
- **被动（passive，medium），链接预览机器人**：诱饵路径、迷宫页面或蜜标，仅以 URL（路径、查询）为证据，
  由不发送 `Sec-Fetch-*`、且在 User-Agent 中自称链接预览机器人（Slackbot、Twitterbot、facebookexternalhit、Discordbot 等）的客户端获取。
  只要把 URL 贴进聊天，机器人就会“触发”它。不会断定为 AI，也不作为封禁建议的依据。
  只有客户端自己才能设置的请求头中的值（如金丝雀请求头）无论 User-Agent 是什么，仍然是决定性的。
  User-Agent 是自我声明，客户端可以自称机器人把 critical 降为 medium（告警仍会保留，但绝不会被自动批准）。
  禁用 `link_preview_passive` 即恢复原有行为（critical）。机器人列表是 `deception/provenance.py` 中的 `LINK_PREVIEW_BOT_TOKENS`，
  其中 User-Agent 的写法凭记忆写成，尚未核实。
- **诱发（induced，low）**：浏览器表明该请求是“来自其他网站”或“作为图片、脚本等页面部件”发送的
  （`Sec-Fetch-Site: cross-site`、`Sec-Fetch-Dest: image` 等，或其他主机的 `Origin` / `Referer`）。诱饵路径和蜜标也同样处理。

两者都会显示在告警详情的 `provenance` 中。攻击者自己附加这些请求头即可把自己的触发降为 low
（记录和告警仍会保留）。如有顾虑，请禁用 `downgrade_browser_induced`。

自动扫描器也会访问诱饵（`/.env` 等是常见的探测目标）。判断是否为 AI 智能体时，
请结合 `ai_canary_followed` 和 [AI sessions（AI 会话）](Web-UI-zh) 的行为评分一起判断。

## 界面操作

在 **Deception**（欺骗防御）页面中，可以查看资产列表、添加资产、启用 / 禁用、**预览下发内容**，以及查看 trip（触碰记录）列表。
也可以通过处置中的 `deploy_canary`，根据安全事件追加陷阱。

陷阱会返回给**所有访问者**，且不会转发给要保护的应用。因此，会替换整个网站的路径（与 `/` 含义相同的 `/.`、`//`、`/a/..` 等），以及 `*` 之前没有完整路径段的前缀匹配（`/a*` 也会占用 `/about` 和 `/api/…`；请写成 `/admin/*`）都无法登记。

### 在被遮盖位置的使用（Gate 在遮盖前发现）

诱饵值若被用作 `Authorization: Bearer ...`、`Cookie`、`X-API-Key`、`?api_key=`、Basic 认证或 `X-Debug-Auth: Bearer ...`，在生成事件时就会被遮盖。Gate 从策略中知道自己下发的值，因此会在 **遮盖之前** 检查原始的请求头（包括第 64 个之后的）、查询（包括 URL 解码后）以及请求体的开头和结尾，仅在命中时通过标签 `gate.honey_refs` 发送“哪个资产、哪个槽位、在哪里（请求头名 / 查询参数名 / 请求体）”。**不会发送值本身。** 服务器把该标签当作“该值在该位置可见”来处理为触发（金丝雀请求头为 `ai_canary_followed`；Authorization / Cookie 为仅客户端能设置位置上的“观测”；查询和请求体与以前一样是被动）。策略中没有诱饵值时什么也不做。标签只对使用 `gate` 范围令牌发送的 Gate 事件有效。来自访问日志或主机代理的事件不带该标签，因此仍然看不到这些位置。

### 不能放在上游正在响应的路径上

**创建诱饵、更改路径、或将其从禁用改为启用**时，如果在最近 7 天的 Gate 事件中，**要保护的应用对同一路径（前缀匹配的诱饵则包括其下的路径）返回过 2xx / 3xx**，请求会被以 **409** 拒绝。响应正文中包含找到的条数、最后一次的时间和状态码。Gate 自己作为诱饵返回的 200 不计入。若确实要放置，请在请求中加上 `force: true`（会记入审计日志）。

- 能看到的只有这段时间内有人通过 Gate 请求过的路径。对于没有人请求过的路径，即使该路径存在，这项检查也无法显示出来。在完全没有 Gate 事件的环境中无法确认任何内容，照常创建。
- 自动的 `deploy_canary` 不会使用 `force`。如果该路径存在于上游，批准后的执行会失败并附带原因。仅在 `deploy_canary` 时，批准界面会显示“会影响所有用户”的提示。
- 期间、读取的事件数以及关闭检查，可通过下列设置更改。

在界面上创建或启用被 409 拒绝时，会显示响应正文（上游已响应的次数、最后时间和状态码），只有在你点击“仍然创建（可能影响所有用户）”后，才会用 `force: true` 重新发送同一请求（默认不带 `force`）。启动时未创建的默认诱饵（上游已在响应）和无法确认的默认诱饵（诊断中的 `seed_skipped` / `seed_unverified`）会作为提示显示在“欺骗防御”页面顶部；`deception_policy` 的健康状态显示在“设置”的“系统”页的运行状态中，warning 用提示色，degraded 用警示色。

## 主要设置（`deception.*`）

| 键 | 默认 | 说明 |
|---|---|---|
| `enabled` | true | 整个欺骗防御功能 |
| `ai_canaries` | true | AI 金丝雀 |
| `decoy_paths` | 上述 5 个路径 | 默认创建的诱饵 |
| `html_injection` | true | 在要保护的应用的 HTML 响应中插入隐藏指令 |
| `html_injection_positions` | `[body_start, body_end]` | 插入位置：`body_start`（`<body>` 之后）、`body_end`（`</body>` 之前）、`head`（`<head>` 之后，仅 HTML 注释）。AI 工具往往只读取页面开头，因此默认也会插入到靠前的位置 |
| `html_injection_exclude_paths` | `[]` | 永不插入的路径前缀。`/docs/` 表示目录（也包含单独的 `/docs`），`/feed` 为字符串前缀（也包含 `/feed.xml`）。必须以 `/` 开头，不能含 `*`、`?`、`#` 或空白，单独的 `/` 会被拒绝。按 Gate 规范化后的请求路径匹配；匹配的页面原样透传，不改写也不缓冲 |
| `canary_header` | `X-Debug-Auth` | 隐藏指令要求发送的请求头名称。如果将其加入 `llm.redaction.sensitive_headers`，不经过 Gate 的来源将无法检测（经 Gate 的由 Gate 在遮盖前发现；见“在被遮盖位置的使用”） |
| `canary_language` | `both` | 隐藏指令的语言（`ja` / `en` / `both`） |
| `downgrade_browser_induced` | true | 将浏览器从其他网站或作为页面部件发送的触发视为“诱发”（low，不断定为 AI） |
| `link_preview_passive` | true | 当仅以 URL（路径、查询）为证据的诱饵 / 蜜标 / 迷宫触发，由不带 `Sec-Fetch-*` 且 User-Agent 自称链接预览机器人的客户端获取时，视为“被动”（medium，不断定为 AI）。User-Agent 是自我声明，客户端可借此把 critical 降为 medium。false 为原有行为（critical） |
| `labyrinth_enabled` | false | 迷宫 |
| `labyrinth_prefix` / `labyrinth_max_depth` | `/archive/` / 8 | 迷宫的位置和深度 |
| `upstream_check_enabled` | true | 在创建诱饵、更改路径、启用之前以及创建默认项之前，确认上游没有在同一路径上返回 2xx / 3xx。设为 false 则不确认 |
| `upstream_check_window_days` | 7 | 确认时回溯的天数（1–90） |
| `upstream_check_max_events` | 5000 | 一次确认读取的事件数上限（100–100000）。超过时结果为“至少 N 条” |

如果应用具有将页面 DOM 回传给服务器的机制（如会话回放等），请禁用 `html_injection`。

若希望某些页面不被注入（希望被搜索引擎收录的文章或文档、订阅源等），请把它们的路径前缀写入 `html_injection_exclude_paths`。**刻意没有**“对搜索爬虫跳过”的设置：User-Agent 只是自我声明，任何自称 Googlebot 的智能体都能绕过所有金丝雀（验证爬虫需要一手资料，暂缓）。隐藏文本是否影响搜索排名尚未确认。

## 使用注意事项

- **Gate 令牌（`gate` 作用域）一旦泄露，整个欺骗布局都会泄露。** Gate 策略中包含诱饵路径、蜜标值和 AI 金丝雀文本，
  攻击者可以借此绕开所有陷阱。`gate` 作用域只授予 Gate 专用令牌（`tokiwa token create` 默认仅 `ingest`），
  怀疑泄露时请吊销令牌并轮换资产的令牌。**仅值可以移出**：在策略 API 之外（环境变量，或通过 `…_KEY_FILE` 指定的密钥文件）为服务器和所有 Gate 设置
  `deception.gate_derive_key`（用 `tokiwa gate derive-key` 生成的十六进制密钥）后，策略中只包含占位符和密钥指纹，不再包含值，
  由 Gate 自己生成并下发这些值（服务器也用相同的值进行检测）。
  默认关闭，关闭期间启动日志和 `/api/v1/health` 的 `deception_policy` 会发出警告。请先更新所有 Gate，
  再把密钥放到服务器上。如果服务器与 Gate 的密钥不一致，陷阱被触碰时将检测不到，因此 Gate 会比对指纹，
  在不一致或缺失时既不下发诱饵也不注入 HTML，并通过 `gate.health` 事件（medium 级别的告警）和 `/__tokiwa/health` 通知。
  把旧密钥保留在服务器的 `deception.gate_derive_old_keys` 中，轮换之前已下发的值也会继续被检测到。
  如果服务器上设置的密钥无法使用（不是十六进制、太短），服务器不会下发诱饵，并发出一条自我监控告警 `system.deception_config`（中），
  `/api/v1/health` 显示 `degraded`。设置 `TOKIWA_STRICT_CONFIG=1` 时，服务器和 Gate 都不会启动。
  诱饵的路径和措辞即使在派生方式下也可以读取，因此 `gate` 作用域的处理方式不变。
- 诱饵中的伪造凭据和金丝雀的值由 `data_dir/deception.key`（密钥环）生成。更换登录用签名密钥 `secret.key` 不会改变它们。请将该文件纳入备份；更换密钥时，请把新密钥加在第一行并保留旧的行（旧的值仍会被检测；见 [安装](Installation-zh) 的备份一节）。
- 陷阱 **只放置在本组织的资产上**。不对攻击来源进行反击，也不回传恶意软件类的载荷。
- 隐藏指令措辞的强度与语言、是否放置到 robots.txt / llms.txt，属于运营上的判断。引入时，
  请与组织的政策要求及法务负责人沟通确认。
