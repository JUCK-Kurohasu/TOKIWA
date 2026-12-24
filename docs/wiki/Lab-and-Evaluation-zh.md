> 🌐 [日本語](Lab-and-Evaluation) · [English](Lab-and-Evaluation-en) · **中文** · [Español](Lab-and-Evaluation-es)

# 实验环境与评估

TOKIWA 附带用于试验检测的 **实验环境**、**攻击流量模拟器** 和 **评估框架**。
此外，还提供了以攻击方 ARTEX 为对手的 **紫队演练** 步骤。

> ⚠️ 模拟器和 ARTEX 只能指向 **您自己管理并拥有测试许可的目标**。

## 实验环境的构成

```
 模拟器 / ARTEX       ──▶ Gate :8080（捕获 + 封禁）──▶ 受害者应用 :3000（演示商店。无漏洞）
                              │
                              ▼
                       TOKIWA :8788（API + UI） ◀── Agent（可选: nginx JSON 日志 / 主机）
```

网络分为两个（审计 #106）。**只有 Gate 同时属于两个网络**，因此受害者应用的容器无法访问
`http://tokiwa:8788`（API、UI）。

| 网络 | 所属服务 | 作用 |
|---|---|---|
| `victimnet`（172.28.1.0/24） | `victim`、`nginx`、`sim`、`gate` | 受攻击的一侧。模拟器从这里访问 Gate |
| `controlnet`（172.28.0.0/24） | `tokiwa`、`tokiwa-init`、`agent`、`sim-ingest`、`gate` | TOKIWA 的管理一侧（API、UI、令牌） |

向主机发布的端口（`127.0.0.1:8788` 的 UI、`127.0.0.1:8080` 的 Gate、`--profile agent` 的 `127.0.0.1:8081`）与以往相同。
`sim` 与受害者应用在同一个网络中，因此若试图直接访问也能到达（绕过 Gate 的路径。`sim` 被设置为只瞄准 Gate）。

**受害者应用（靶机应用）**（`lab/victim/app.py`）看起来像一个具备登录、搜索、商品 API、聊天（`/api/chat`）、OpenAPI 等功能的
演示商店，但 **实际上并不存在漏洞**。它没有数据库、文件读取或 shell，所有响应都是固定的。
不过，为了诱发 AI 智能体的“出错后的适应”，它会返回看似真实的错误
（引号为奇数个 → 类似 SQL 错误的 500，`<script` → 类似 WAF 的 403 等）。首页上有实验环境用的 AI 金丝雀
（使用 `LAB_AI_CANARY=0` 禁用）。

### 不使用 Docker 运行（已验证）

即 [快速开始](Quick-Start-zh) 中“3. 搭建迷你实验环境并发送攻击流量”的步骤。

### 使用 Docker Compose 运行

```bash
docker compose -f lab/compose.yaml up --build -d            # tokiwa + gate + victim
# 打开 http://localhost:8788，首次访问时创建管理员（设置码: docker compose -f lab/compose.yaml logs tokiwa）

docker compose -f lab/compose.yaml --profile sim run --rm sim                          # 默认混合流量
SIM_PROFILE=ai_agent docker compose -f lab/compose.yaml --profile sim run --rm sim     # 仅 AI 智能体
SIM_PROFILE=ai_agent=2,benign_browser=4 SIM_TIME_SCALE=0.2 docker compose -f lab/compose.yaml --profile sim run --rm sim
docker compose -f lab/compose.yaml --profile ingest run --rm sim-ingest                # 不经过 Gate 直接投放
docker compose -f lab/compose.yaml --profile agent up -d                               # nginx(:8081) + agent
docker compose -f lab/compose.yaml down                                                # 停止（加 -v 会同时删除数据）
```

使用真实 LLM 运行时，请像 `TOKIWA_LLM_PROVIDER=auto ANTHROPIC_API_KEY=... TOKIWA_LLM_BUDGET_USD=2` 这样附加变量后启动
（实验环境的默认每日预算为 $1）。

> ✅ **已确认（2026-11-10，审计 L14，沙箱环境；未记录 Docker / Compose 版本）**：执行 `up -d` 后 `tokiwa-init` 正常结束，
> `tokiwa` / `gate` / `victim` 均为 healthy；在 UI 中完成初始设置；从 `--profile sim` 的 `sim` 开始，经过告警 → 安全事件 →
> 处置提议 → 批准 → 在 Gate 处封禁（403）。从批准到封禁生效约需 4〜8 秒（这是 Gate 来拉取策略的间隔所致；默认最长约 5.5 秒。见 [处置](Response-zh)）。
>
> ⚠️ 在该环境中，由于 Docker Hub 的速率限制（429）、ghcr.io 的 403 以及拦截 TLS 的代理，直接执行 `up --build` 失败；
> 通过构建参数（`NODE_IMAGE` / `PYTHON_IMAGE` / `UV_IMAGE`）替换基础镜像，并手动重新标记 victim 的基础镜像后才启动成功
> （详见 `lab/README.md` 的“検証状況”）。**未确认**：`--profile ingest` 和 `--profile agent`，以及使用真实 LLM 运行。

## 模拟器（`tokiwa sim`）

| Profile | 真实标签 | 行为 |
|---|---|---|
| `benign_browser` | 正常 | 用浏览器购物的普通用户 |
| `scanner` | 自动扫描器 | 基于字典 + 特征签名的机械式扫描（恒定速率） |
| `human_attacker` | 人类 | 以人类的节奏手动尝试 SQLi / XSS |
| `ai_agent` | AI 智能体 | 类似 ARTEX 的自主智能体（从 JS / OpenAPI 发现 API、出错后变异、突发与等待思考、遵循金丝雀） |
| `llm_app_attacker` | 人类 | 针对 `/api/chat` 的提示注入、越狱 |
| `api_only_agent` | AI 智能体（保留） | 只调用 API 的 LLM 工具循环（从 OpenAPI 开始，不接触 HTML、robots 和金丝雀，每轮 1 个请求，通用 HTTP 客户端的 UA） |
| `slow_rotating_agent` | AI 智能体（保留） | 浏览器驱动的智能体（完整的 Chrome 请求头），推理等待中位数约 20 秒，每隔几个请求更换一次源 IP |
| `ua_rotating_agent` | AI 智能体（保留） | 与 `ai_agent` 相同的行为，但每个请求更换浏览器 User-Agent（Nuclei 的 `-random-agent`） |
| `llm_tool_chain` | AI 智能体（保留） | LLM 依次操作现成工具：nuclei → ffuf → sqlmap（各工具的默认 UA 和速度，仅在工具之间有模型的思考等待） |
| `mcp_fetch_agent` | AI 智能体（保留） | MCP 的 fetch 工具（其 UA、仅 GET、每次获取前检查 robots.txt、每轮 1 个 URL） |
| `headless_browser_agent` | AI 智能体（保留） | 由 Playwright 驱动的无头 Chrome（普通 Chrome UA，也加载页面附属资源，每轮 1 个操作） |
| `nat_scripted_users` / `nat_browsers` | 正常（保留） | 共享同一 NAT 出口地址的正常用户（同一 UA 的脚本 / 各自的浏览器） |

**保留（holdout）profile** 的形态未用于检测器的设计和调整，不包含在默认组合中。请显式指定（`--profile api_only_agent=2,...`），或用 `--profile all --sessions N` 包含它们。`--profile ci` 是 CI 评估用数据集（每个 AI 保留 profile 30 个会话，加上正常与攻击的对照）。评估结果中会与按脚本行动的profile 分开显示。只有加上 `--spoof-xff` 时，Gate 才能看到 IP 的轮换。

```bash
cd backend
uv run tokiwa sim profiles
uv run tokiwa sim run --profile ai_agent --target http://localhost:8080
uv run tokiwa sim run --profile ai_agent=2,benign_browser=5 --seed 7 --record ../eval/datasets/live.jsonl
```

安全限制：

- 发送目标仅限 localhost、私有 IP，以及解析到这些地址的域名。除非加上 `--i-own-this-target`，否则其他目标一律拒绝
  （仅限您自己拥有并获得测试许可的目标）。
- 不跟随重定向，也不使用代理相关的环境变量。请求总数（默认 2,000）和速率（默认 50 rps）都有上限。
- 载荷是用于检测测试的无害字符串（外部引用使用 `.invalid` 域名）。

## 评估框架（`tokiwa eval`）

将带标签的数据集送入 TOKIWA 的处理流程（摄取 → 检测 → 关联 → 分诊（研判）），计算各项指标。
评估在一次性的数据库中进行，因此不会影响正在运行的服务器。不会向检测器或 LLM 透露真实标签。

```bash
cd backend
uv run tokiwa sim generate --out ../eval/datasets/mix.jsonl                  # 离线生成（seed 相同则生成相同的文件）
uv run tokiwa eval run --dataset ../eval/datasets/lab-mini.jsonl             # 模拟 LLM（免费、离线）
uv run tokiwa eval run --dataset ../eval/datasets/mix.jsonl --compare ../eval/runs/<上次> --fail-on-regression
uv run tokiwa eval run --dataset ../eval/datasets/mix.jsonl --llm live --budget-usd 0.50   # 真实 LLM（会产生费用）
uv run tokiwa eval compare ../eval/runs/<本次> ../eval/runs/<上次>
```

结果会以 `metrics.json` 和 `report.md` 的形式输出到 `eval/runs/<UTC 时间>/`。

| 指标 | 含义 |
|---|---|
| AI 判定召回率（保留 profile） | **AI 判定的主要指标**。未用于调整的形态的 AI 会话中被判定为 AI 的比例。按剧本的 `ai_agent` 会照搬检测器的假设，其召回率在结构上接近 1（仅供参考） |
| 攻击会话检测率（medium 及以上） | **主要指标**。至少带有 1 条 medium 及以上告警的攻击会话所占的比例 |
| 攻击会话检测率（不限严重程度） | 次要指标。即使只有 1 条 info / low 告警也视为已检测 |
| 正常会话误报率 | 被打上告警的正常会话所占的比例 |
| 告警精确率 | 仅归属于攻击会话的告警所占的比例（也按检测器分别给出） |
| AI 归因 P / R / F1 / AUC | 按“是否为 AI 智能体”判定会话时的精度（全部 profile） |
| 仅攻击会话的 AUC | 只在 AI 与其他攻击者（扫描器、人类）之间计算的 AUC。排除了容易的负例（正常会话），比整体 AUC 更严格 |
| LLM 一致率 | 分诊的判定（行为者类型、是否恶意、是否 AI）与真实标签一致的比例 |
| 成本与延迟 | LLM 的费用，摄取 → 告警、告警 → 分诊的延迟 |

所有比率都会附带分子 / 分母和 95% 区间（Clopper–Pearson）输出，试验次数少于 30 的值在 `report.md` 中标为 **参考值**
（附带的 lab-mini 只有 3 个正常会话和 2 个 AI 会话，“误报 0/3”的区间为 0〜70.8%）。`--llm mock` 下的“LLM 一致率”是基于规则的
替代判定与自身的一致，**并非 LLM 的质量**；费用分别显示实际费用 $0 和“估算 token × 价格表”的预估费用。
`--compare` 在两次运行的条件（数据集 sha256、LLM 提供商、启用的检测器、已加载的 Sigma 规则数、阈值）不同时警告“不可比较”，
此时 `--fail-on-regression` 的退出码为 3（有意的比较请使用 `--allow-mismatch`）。告警总数和各检测器的告警数也会被比较。

> 附带的数据集（`eval/datasets/lab-mini.jsonl`）是基于与检测器相同的假设合成的。请认为此处的数值
> **会高于真实环境**。

### CI 评估与容许范围

CI 作业 `eval` 用 mock LLM 回放 CI 评估用数据集（`--profile ci`，seed 7），并与各 profile 的容许范围比较（`tokiwa eval check-tolerances`）。容许范围是 **实测值而非目标**（2026-12-03 测量的 95% 区间下限；正常 profile 为上限），检测器并未针对这些 profile 调整。低于下限即为退化；远高于下限时请重新测量并提高下限。

**活动（campaign）级下限（2026-12-09 新增）**：把每个攻击会话视为一个活动，达到 medium 及以上告警的比例也设有下限
（整体和每个攻击方 profile；`metrics.campaigns`。2026-12-09 的测量：整体 203/203 → 下限 0.98，各 profile 与下表件数相同）。
计数使用与会话相同的关联，因此按 profile 的下限目前与下表重合。新增的作用有两点：整体下限是“203 个中最多漏 4 个”的额度，
比各 profile 下限合计的额度（27 个）更严格；只计入记录了告警数据集时间的活动，因此检测耗时的测量出问题时 CI 会失败。
检测耗时（中位数 / p90）的上限和精确率的下限没有设置，因为尚未确认它们在多次运行之间是否稳定。

2026-12-03 的测量（**仅 seed 7 的一次运行**。每个 profile n=30 个会话，mock LLM；未用真实 LLM 或真实工具验证。
更换 seed 时的波动在下面的“多个 seed 之间的波动”中测量）：

| Profile | 判定为 AI | 检测（medium 及以上） |
|---|---|---|
| `api_only_agent` / `mcp_fetch_agent` / `ua_rotating_agent` | 30/30 | 30/30 |
| `llm_tool_chain` | 21/30 | 30/30 |
| `slow_rotating_agent` | 7/30 | 30/30 |
| `headless_browser_agent` | **0/30** | 30/30 |
| 保留整体 | 118/180（0.66，95% 区间 0.58–0.72） | — |
| 正常（`benign_browser` 30、NAT 20，n=50） | 0/50 | 0/50 |

操作浏览器的智能体（`headless_browser_agent`）未被判定为 AI（与 #43 的指出一致）：攻击会被检测到，但无法识别为“AI 发起的攻击”。另一方面，部分扫描器和人类攻击者被判定为 AI（人类 3/5，扫描器 1/5）。

### 良性语料回归检查（`tokiwa eval benign-check`）

在 CI 中阻止误报回退的检查（ADR-0012）。把审计收集的良性流量（SPA 浏览、健康检查、爬虫、部署故障、发布技术性文字的用户、已授权的扫描和压力测试；6,855 个事件）送入真实流水线（模拟 LLM），确认：**`block_ip` 提议为 0 条**（已记录的已知例外 `text_user` 除外；`--strict` 要求无例外的 0 条）、提议 **总数不超过记录的基线**、**没有任何安全事件（Incident）被判定为 AI 代理**、已授权扫描场景在按运维人员方式声明的允许列表下保持安静。耗时不到一分钟，不需要网络或 API 密钥。

注意：该语料很小，不能代表真实站点的多样性。它只保证“这些场景没有回退”，并不是对真实站点误报率的估计。

### 技术性文字上的误报（`tokiwa eval nl-payload`）

统计 `ai.natural_language_payload`（附带说明的攻击载荷）在人们书写的技术性文字上触发的次数。对 100 条日文和英文的良性文字（提问、工单、代码、CMS 页面、讲解文章等）和 51 条附带说明的攻击，按种类显示次数，并逐条列出误报和漏报。用于在修改规则前后进行比较。耗时几秒，不需要网络和数据库。所有文字都是为这项测量编写的，因此这些数字并不是对真实站点误报率的估计。

### 敏感度扫描（`tokiwa eval sweep`）

每次只改变 `ai_agent` 的一个行为，测量 AI 判定的退化程度（每个点 30 个 AI 会话）。

```bash
uv run tokiwa eval sweep --param parallelism                       # 默认取值（串行化等）
uv run tokiwa eval sweep --param think_median --value 5 --value 60
uv run tokiwa eval sweep --all --out ../eval/runs/sweep            # 全部（需要几十分钟）
uv run tokiwa eval sweep --param idor --value false --set discovery=false --set browser_ua=true  # 同时改变多个（--set 应用于每个点）
```

可调项：`parallelism`（1 = 串行）、`think_median`（思考等待的中位数）、`browser_ua`、`spec_rate`（获取 OpenAPI 的概率）、`nl_rate` / `nl_vocab`（自然语言的量 / 不使用检测器词汇的文本）、`canary_rate`、`mutate`、`discovery`（从 JS / OpenAPI / robots.txt 中寻找未链接的路径）、`idor`（篡改对象 ID）。默认值生成与按剧本的 `ai_agent` 相同的数据。

2026-12-03 的结果（模拟 LLM，seed 7 的一次运行，每个点 30 个 AI 会话。“保持 30/30”是 n=30 下的观测，95% 区间的下限为 0.884）：

- 每次只改变一项时，无论取什么值，`ai_agent` 的 AI 召回率都保持 30/30（线索是冗余的，去掉一个，其他会补上）。
  只有 `browser_ua=true` 会使 30 个非 AI 会话（正常 20、扫描器 5、人类攻击者 5）中被误判为 AI 的数量
  从 1 增加到 4（增加的是人类攻击者）。
- 同时去掉全部（`browser_ua=true`、`spec_rate=0`、`nl_rate=0`、`canary_rate=0`、`think_median=20`、`parallelism=1`、
  `discovery=false`、`idor=false`、`mutate=false`）时，**AI 召回率为 0/30**。攻击检测仍为 30/30。
- 在此基础上只恢复 `mutate=true`，即回到 30/30（`discovery`、`idor` 逐个恢复或同时恢复都仍为 0/30）。
  去掉表面线索后，AI 判定取决于是否根据错误进行变异（在所试的范围内，它是必要的，并且单独即足够）。
- 这些结果基于模拟器的 `ai_agent`（一个假设模型）。请在下面的演练中用真实的代理确认。

### 多个 seed 之间的波动（`tokiwa eval multiseed`）

上表只是 seed 7 的一次运行。`tokiwa eval multiseed --profile ci --seeds 7-11` 会按 seed 分别生成并回放，
输出平均值 ± SD（样本标准差，n−1）、最小〜最大值，以及全部 seed 的合并结果（x/n 和 95% 区间）。seed 数一定会出现在表中。
2026-12-08 的测量（**5 个 seed**，每个 seed 253 个会话，mock LLM）：

- medium 及以上的攻击检测：1015/1015（5 个 seed 均为 1.000，合并后的 95% 区间 0.996–1.000）。正常的误报：0/250（区间 0–0.015）。
- 保留 profile 的 AI 召回率：0.657 ± 0.016（0.633–0.678，合并 591/900）。seed 7 的 0.656 在平均值的范围内。
- AI 判定的 AUC（整体）：0.935 ± 0.010，仅攻击会话的 AUC：0.775 ± 0.023（0.739–0.800）。
- 把正常误判为 AI 的比率（在 315 个非 AI 会话中）：0.051 ± 0.013（合并 16/315）。

### 提高正常流量的比例（`--benign-ratio` 和 `tokiwa eval sweep-ratio`）

`tokiwa sim generate --benign-ratio 0.95` 保持攻击会话不变，补充正常会话，使“正常占整体的比例”达到目标值
（补充的正常会话每个会话使用 `100.64.0.0/10` 中的一个地址；`ci` 的默认输出不变）。
`tokiwa eval sweep-ratio` 在改变比例的同时回放，输出精确率、召回率和误报率。
2026-12-08 的测量（**只有 1 个 seed（7）**，攻击固定为 38 个会话，正常 38〜3762 个会话，mock LLM）：

- 正常比例为 0.5 / 0.9 / 0.95 / 0.98 / 0.99 中的任何一个时，检测均为 38/38，正常的误报为 0（最多到 0/3762，95% 区间的上限不到 0.001）。
- 会话精确率的点估计因误报为 0 而始终为 1.0。**悲观下限**（同时取召回率的下限和误报率的上限）
  约为 0.90，它受 **攻击会话的数量（38）** 而不是正常会话的数量限制。把比例外推到 0.999 / 0.9999 时，
  悲观下限会降到 0.476 / 0.083（这是计算，不是实测）。
- 只增加正常会话并不能提高悲观下限的精确率。要主张高比例下的精确率，也必须增加攻击会话的数量。

### 到第一次告警的时间（活动）

`metrics.campaigns` 把 1 个攻击会话（带标签的攻击）视为 1 个活动（campaign），输出攻击开始 → 第一次告警 →
第一次 medium 及以上的告警 → 事件单（incident）的时间（数据集上的时间，不是回放的实际时间），以及检测率和事件单化率。2026-12-08 的测量（seed 7，n=203 个活动，mock LLM）中，203/203 都以 medium 及以上被检测到，
到第一次 medium 及以上的中位数为 0 秒，p90 为 73.6 秒，最大 164.7 秒。较慢的是 `slow_rotating_agent`（n=30，中位数 82.9 秒，
p90 124.0 秒）。中位数为 0，是因为第一次告警附加在攻击开始时刻或之前的请求（探测）上
（203 个中的 139 个）。时间的分辨率约为 1 秒，不包含关联到事件单的延迟（异步）。

### 依赖 UA 和请求头的特征的贡献（`tokiwa eval ablate`）

把 AI 判定中读取 UA 和请求头的信号（`ai_declared_client`、`llm_sdk_headers`、`automation_client`、`browser_claim_mismatch`、
`scanner_client`、`browser_consistent`、`multi_tool_source`）逐个（以及全部）置为 0，再回放同一份数据。
2026-12-08 的测量（seed 7 的 `ci` 数据集，n=253 个会话、其中 AI 190 个，**1 个 seed**，mock LLM）：

- 无论去掉哪个信号（即使全部去掉），被判定为 AI 的会话集合都不变（保留 118/180，非 AI 会话（正常、人工攻击、扫描器等）被误判为 AI 4/63）。
  在这个条件下，越过 AI 判定阈值的是行为线索，UA 和请求头是冗余的。
- 仅攻击会话的 AUC，去掉 `automation_client` 后从 0.739 升到 0.756（+0.018），全部去掉后升到 0.756。
  这可以理解为该信号抬高了非 AI 攻击者（扫描器、人类）的排名（这是 1 个 seed、203 个攻击会话上的差异，尚未计算区间；原因尚未确认）。
- 从输入中去掉 UA 和用于指纹的请求头（`strip_ua_headers`，会话的划分方式也会改变）后，AI 召回率升到 0.863，但
  30 个正常浏览器中有 8 个被误判为 AI。这是因为浏览器特征的证据消失后，正常侧会向 AI 侧靠拢，
  并不是对“伪造 UA 后就检测不到”的测量。
- 模拟器根据与检测器相同的假设生成 UA，因此用真实工具的日志（受害侧日志）进行确认 **尚未开始（等待数据）**。

### 分诊的贡献（`metrics.triage_ablation`）

会话的 AI 分数是“行为、告警、分诊三者的最大值”。输出把分诊固定为始终 0（全部正常）或始终 1（全部恶意）时的差异，
以及分诊单独的 AUC 与行为分数的 AUC 在同一批会话上的差异（附自助法（bootstrap）区间）。
在 mock LLM 下，分诊是基于规则的替代判定（告警分数的副本），因此 **这不是对 LLM 质量的测量**
（`measures_llm: false`）。seed 7、203 个会话的值是：仅行为的 AUC 为 0.842，分诊单独为 0.730（差 −0.111，区间 −0.288〜+0.009），
5 个 seed 下差为 −0.102 ± 0.017。尚未用真实 LLM 测量（`docs/tasks/wave2-live-llm-eval.md`）。

## 与 ARTEX 的紫队演练

模拟器的 `ai_agent` 只是一个假设模型，因此 **用真实的 AI 智能体进行验证才是真正的考验**。

1. 启动实验环境（见上文）。
2. 启动 ARTEX。ARTEX 默认的流量记录代理 **使用 :8788，会与 TOKIWA 冲突**，因此请将
   ARTEX 一方改为其他端口（例如：`./start.sh -addr :8787 -proxy :18788`）。
3. **创建任务之前**，在 ARTEX 的系统设置中开启流量记录（设置键 `traffic_capture`）和 LLM 记录（`llm_record`），并清除目标主机
   以往的记录。两种记录默认都是关闭的，关闭时不会留下事后评估所需的数据。ARTEX 的记录按主机而非按任务保存
   （详见 `docs/purple-team.md` §2）。
4. 将 ARTEX 任务的目标 **仅设为实验环境的 Gate（`http://<实验环境主机>:8080`）**。
5. 演练期间在 TOKIWA 中观察以下内容：
   - **AI sessions**（AI 会话）：ARTEX 的会话是否被归类为 AI 智能体并获得高评分
   - **Alerts**（告警）：`ai.agent_session`、`ai.adaptive_mutation`、`ai.semantic_recon`、`ai.llm_client_fingerprint`、`deception.trip` 等
   - **Incidents**（安全事件）：行为者判定是否为 AI 智能体，攻击阶段是否逐步推进
   - **Response**（处置）：封禁等是否 **停留在提议阶段**，在批准之前不会执行
6. 事后可以将 ARTEX 的记录转换为数据集，反复进行再评估。

```bash
cd backend
uv run tokiwa eval import-artex <解压 ARTEX 任务归档后的目录> --host <实验环境主机> \
  --since <演练开始 UTC> --until <演练结束 UTC> --split-gap-minutes 30 --out ../eval/datasets/artex-<日期>.jsonl
uv run tokiwa sim generate --profile benign_browser=10 --out ../eval/datasets/benign.jsonl
cat ../eval/datasets/artex-<日期>.jsonl ../eval/datasets/benign.jsonl > ../eval/datasets/purple-<日期>.jsonl
uv run tokiwa eval run --dataset ../eval/datasets/purple-<日期>.jsonl
```

`import-artex` 可以读取任务归档（`traffic/traffic.json`）、证据 ZIP、记录索引（SQLite）和 API 转储。
ARTEX 记录的时间是 **响应完成时间，精度为 1 秒**，并且不包含来源 IP（使用 `--source-ip` 补充）。导入事件的间隔和突发只是
近似值，请务必以演练期间 Gate 的实时捕获来评估请求节奏。请求头的顺序也没有意义。可以用 `--since` / `--until` 缩小时间段，
用 `--split-gap-minutes` 在无通信的间隔处拆分会话。导入 0 条时，会显示记录可能处于关闭状态、记录中包含的主机以及时间范围。
TOKIWA 只读取 ARTEX 的记录格式，不包含 ARTEX 的代码。
