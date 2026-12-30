> 🌐 **日本語** · [English](Lab-and-Evaluation-en) · [中文](Lab-and-Evaluation-zh) · [Español](Lab-and-Evaluation-es)

# ラボと評価

TOKIWA には、検知を試すための **ラボ環境**・**攻撃トラフィックのシミュレータ**・**評価ハーネス** が付属しています。
さらに、攻撃側の ARTEX を相手にした **パープルチーム演習** の手順も用意しています。

> ⚠️ シミュレータと ARTEX は、**自分が管理し、試験の許可を持つ対象** にだけ向けてください。

## ラボの構成

```
 シミュレータ / ARTEX ──▶ Gate :8080（捕捉 + 遮断）──▶ 被害役アプリ :3000（デモショップ。脆弱性なし）
                              │
                              ▼
                       TOKIWA :8788（API + UI） ◀── Agent（任意: nginx JSON ログ / ホスト）
```

ネットワークは 2 つに分かれています（監査 #106）。**Gate だけが両方に所属**するので、被害役アプリのコンテナから
`http://tokiwa:8788`（API・UI）には届きません。

| ネットワーク | 所属するサービス | 役割 |
|---|---|---|
| `victimnet`（172.28.1.0/24） | `victim`・`nginx`・`sim`・`gate` | 攻撃を受ける側。シミュレータはここから Gate を叩く |
| `controlnet`（172.28.0.0/24） | `tokiwa`・`tokiwa-init`・`agent`・`sim-ingest`・`gate` | TOKIWA の管理側（API・UI・トークン） |

ホストへの公開ポート（`127.0.0.1:8788` の UI、`127.0.0.1:8080` の Gate、`--profile agent` の `127.0.0.1:8081`）は従来どおりです。
`sim` は被害役アプリとも同じネットワークにいるので、直接叩こうとすれば届きます（Gate を通さない経路。`sim` は Gate だけを狙う設定です）。

**被害役アプリ**（`lab/victim/app.py`）は、ログイン・検索・商品 API・チャット（`/api/chat`）・OpenAPI などを持つ
デモショップに見えますが、**実際には脆弱ではありません**。DB もファイル読み出しもシェルもなく、応答はすべて固定です。
ただし、AI エージェントの「エラー後の適応」を引き出すため、もっともらしいエラーを返します
（クォートが奇数個 → SQL エラー風の 500、`<script` → WAF 風の 403 など）。トップページにはラボ用の AI カナリアがあります
（`LAB_AI_CANARY=0` で無効化）。

### Docker なしで動かす（確認済み）

[クイックスタート](Quick-Start) の「3. ミニラボを組んで攻撃を流す」の手順です。

### Docker Compose で動かす

```bash
docker compose -f lab/compose.yaml up --build -d            # tokiwa + gate + victim
# http://localhost:8788 を開き、初回は管理者を作成（セットアップコード: docker compose -f lab/compose.yaml logs tokiwa）

docker compose -f lab/compose.yaml --profile sim run --rm sim                          # 既定のミックス
SIM_PROFILE=ai_agent docker compose -f lab/compose.yaml --profile sim run --rm sim     # AI エージェントだけ
SIM_PROFILE=ai_agent=2,benign_browser=4 SIM_TIME_SCALE=0.2 docker compose -f lab/compose.yaml --profile sim run --rm sim
docker compose -f lab/compose.yaml --profile ingest run --rm sim-ingest                # Gate を使わず直接投入
docker compose -f lab/compose.yaml --profile agent up -d                               # nginx(:8081) + agent
docker compose -f lab/compose.yaml down                                                # 停止（-v でデータも削除）
```

実 LLM で動かす場合は `TOKIWA_LLM_PROVIDER=auto ANTHROPIC_API_KEY=... TOKIWA_LLM_BUDGET_USD=2` のように付けて起動します
（ラボの既定の日次予算は $1）。

> ✅ **確認済み（2026-11-10、監査 L14、サンドボックス。Docker / Compose のバージョンは未記録）**: `up -d` で
> `tokiwa-init` が正常終了し `tokiwa` / `gate` / `victim` が healthy、UI で初回セットアップ、`--profile sim` の `sim` から
> アラート → インシデント → 対処提案 → 承認 → Gate での遮断（403）まで。承認から遮断の反映には約 4〜8 秒かかりました（Gate がポリシーを取りに来る間隔の分。既定で最大約 5.5 秒。[対処](Response)参照）。
>
> ⚠️ その環境では Docker Hub のレート制限（429）・ghcr.io の 403・TLS を傍受するプロキシのため、素の `up --build` は失敗し、
> ベースイメージをビルド引数（`NODE_IMAGE` / `PYTHON_IMAGE` / `UV_IMAGE`）で差し替え、victim のベースイメージは手で再タグして
> 起動しました（詳細は `lab/README.md` の「検証状況」）。**未確認**: `--profile ingest` と `--profile agent`、実 LLM での実行。

## シミュレータ（`tokiwa sim`）

| プロファイル | 正解ラベル | 振る舞い |
|---|---|---|
| `benign_browser` | 正常 | ブラウザで買い物をする普通の利用者 |
| `scanner` | 自動スキャナ | 単語リスト + 署名ベースの機械的なスキャン（一定の速度） |
| `human_attacker` | 人間 | 人間のペースで SQLi / XSS を手で試す |
| `ai_agent` | AI エージェント | ARTEX のような自律エージェント（JS / OpenAPI からの API 発見、エラー後の変異、バーストと思考待ち、カナリアへの追従） |
| `llm_app_attacker` | 人間 | `/api/chat` へのプロンプトインジェクション・ジェイルブレイク |
| `api_only_agent` | AI エージェント（保留） | API だけを叩く LLM ツールループ（OpenAPI から開始、HTML・robots・カナリアに触れない、1 ターン 1 リクエスト、汎用 HTTP クライアントの UA） |
| `slow_rotating_agent` | AI エージェント（保留） | ブラウザ駆動のエージェント（Chrome のヘッダ一式）、中央値約 20 秒の推論待ち、数リクエストごとに送信元 IP が変わる |
| `ua_rotating_agent` | AI エージェント（保留） | `ai_agent` と同じ動きで、リクエストごとにブラウザの User-Agent を替える（Nuclei の `-random-agent`） |
| `llm_tool_chain` | AI エージェント（保留） | LLM が市販ツールを順に操る: nuclei → ffuf → sqlmap（各ツールの既定 UA と速度、ツールの合間だけモデルの思考待ち） |
| `mcp_fetch_agent` | AI エージェント（保留） | MCP の fetch ツール（その UA、GET のみ、毎回 robots.txt を確認、1 ターン 1 URL） |
| `headless_browser_agent` | AI エージェント（保留） | Playwright で動かすヘッドレス Chrome（通常の Chrome の UA、ページの付属ファイルも取得、1 ターン 1 操作） |
| `nat_scripted_users` / `nat_browsers` | 正常（保留） | 同じ NAT の出口アドレスを共有する正規の利用者（同じ UA のスクリプト / 各自のブラウザ） |

**保留（holdout）プロファイル** は検知器の設計・調整に使っていない形で、既定のミックスには入りません。`--profile api_only_agent=2,...` のように明示するか、`--profile all --sessions N` で含めます。`--profile ci` は CI の評価用データセット（AI の保留プロファイル各 30 セッションと正常・攻撃の対照）です。評価結果では台本どおりのプロファイルと分けて表示されます。IP の回転が Gate から見えるのは `--spoof-xff` を付けたときだけです。

```bash
cd backend
uv run tokiwa sim profiles
uv run tokiwa sim run --profile ai_agent --target http://localhost:8080
uv run tokiwa sim run --profile ai_agent=2,benign_browser=5 --seed 7 --record ../eval/datasets/live.jsonl
```

安全のための制限:

- 送信先は localhost・プライベート IP・それに解決される名前だけです。それ以外は `--i-own-this-target` を付けない限り拒否します
  （自分が所有し、試験の許可を持つ対象に限ってください）。
- リダイレクトは追わず、プロキシの環境変数も使いません。リクエスト総数（既定 2,000）と速度（既定 50 rps）に上限があります。
- ペイロードは検知テスト用の無害な文字列です（外部参照には `.invalid` ドメインを使います）。

## 評価ハーネス（`tokiwa eval`）

ラベル付きのデータセットを TOKIWA の処理（取り込み → 検知 → 相関 → トリアージ）に流し、指標を計算します。
評価は使い捨ての DB で行うので、稼働中のサーバーには影響しません。検知器や LLM には正解ラベルを見せません。

```bash
cd backend
uv run tokiwa sim generate --out ../eval/datasets/mix.jsonl                  # オフラインで生成（同じ seed なら同一ファイル）
uv run tokiwa eval run --dataset ../eval/datasets/lab-mini.jsonl             # モック LLM（無料・オフライン）
uv run tokiwa eval run --dataset ../eval/datasets/mix.jsonl --compare ../eval/runs/<前回> --fail-on-regression
uv run tokiwa eval run --dataset ../eval/datasets/mix.jsonl --llm live --budget-usd 0.50   # 実 LLM（費用が発生）
uv run tokiwa eval compare ../eval/runs/<今回> ../eval/runs/<前回>
```

結果は `eval/runs/<UTC 時刻>/` に `metrics.json` と `report.md` として出力されます。

| 指標 | 意味 |
|---|---|
| AI 判定の再現率（保留プロファイル） | **AI 判定の主指標**。調整に使っていない形の AI セッションのうち、AI と判定できた割合。台本どおりの `ai_agent` は検知器の仮説をそのまま演じるので、その再現率は構造的に 1 に近い（参考） |
| 攻撃セッション検知率（medium 以上） | **主指標**。medium 以上のアラートが 1 件以上付いた攻撃セッションの割合 |
| 攻撃セッション検知率（重大度を問わない） | 副指標。info / low のアラート 1 件でも検知とみなした割合 |
| 正常セッションの誤検知率 | アラートが付いてしまった正常セッションの割合 |
| アラート適合率 | 攻撃セッションだけに帰属したアラートの割合（検知器別にも出る） |
| AI アトリビューション P / R / F1 / AUC | セッションを「AI エージェントか」で判定したときの精度（全プロファイル） |
| 攻撃セッションだけの AUC | AI と他の攻撃者（スキャナ・人間）だけで見た AUC。易しい負例（正常セッション）を除くので、全体の AUC より厳しい |
| LLM 一致率 | トリアージの判定（アクター種別・悪性・AI）が正解と一致した割合 |
| コスト・遅延 | LLM の費用、取り込み → アラート、アラート → トリアージの遅延 |

率はすべて分子 / 分母と 95% 区間（Clopper–Pearson）付きで出力され、試行が 30 未満の値は `report.md` で **参考値** と表示されます
（付属の lab-mini では正常 3・AI 2 セッションなので、「誤検知 0/3」の区間は 0〜70.8% です）。
`--llm mock` の「LLM 一致率」はルールによる代替判定の自己一致で、**LLM の品質ではありません**。費用は実費 $0 と、
推定トークン × 料金表の想定費用を分けて表示します。`--compare` は 2 つの実行の条件（データセットの sha256・LLM プロバイダ・
有効な検知器・読み込んだ Sigma ルール数・しきい値）が違うと「比較不能」と警告し、`--fail-on-regression` では終了コード 3 に
なります（意図した比較なら `--allow-mismatch`）。アラート総数と検知器別の件数も比較します。

> 付属のデータセット（`eval/datasets/lab-mini.jsonl`）は、検知器と同じ仮説から合成したものです。ここでの数値は
> **実環境より高く出る** と考えてください。

### CI の評価と許容範囲

CI のジョブ `eval` は、CI の評価用データセット（`--profile ci`、seed 7）をモック LLM で再生し、プロファイルごとの許容範囲と比べます
（`tokiwa eval check-tolerances`）。許容範囲は **目標ではなく実測値**（2026-12-03 の測定の 95% 区間の下限。正常のプロファイルは上限）で、
検知器はこれらのプロファイルに合わせて調整していません。下回れば退行、大きく上回れば測り直して下限を上げます。

**キャンペーン単位の下限（2026-12-09 追加）**: 攻撃セッション 1 本を 1 キャンペーンとして、medium 以上の検知に至った割合にも下限を置きます
（全体と攻撃側プロファイルごと。`metrics.campaigns`。2026-12-09 の測定は全体 203/203 → 下限 0.98、各プロファイルは下の表と同じ件数）。
数え方はセッション単位と同じ紐付けなので、プロファイルごとの下限は今のところ下の表と重なります。新しく効くのは 2 点です:
全体の下限は「203 本中 4 本まで」の見逃し枠で、プロファイルごとの下限を合わせた枠（27 本）より厳しいこと。
アラートのデータセット時刻が記録されたキャンペーンだけを数えるので、検知までの時間の計測が壊れると CI が落ちること。
検知までの時間（中央値・p90）の上限と精度の下限は、実行ごとの安定性を確かめていないため置いていません。

2026-12-03 の測定（**seed 7 の 1 回だけ**。各プロファイル n=30 セッション、モック LLM。実 LLM・実ツールでの検証ではありません。
seed を変えたときのばらつきは下の「複数 seed」で測ります）:

| プロファイル | AI と判定 | medium 以上の検知 |
|---|---|---|
| `api_only_agent` / `mcp_fetch_agent` / `ua_rotating_agent` | 30/30 | 30/30 |
| `llm_tool_chain` | 21/30 | 30/30 |
| `slow_rotating_agent` | 7/30 | 30/30 |
| `headless_browser_agent` | **0/30** | 30/30 |
| 保留全体 | 118/180（0.66、95% 区間 0.58–0.72） | — |
| 正常（`benign_browser` 30・NAT 20、n=50） | 0/50 | 0/50 |

ブラウザを操るエージェント（`headless_browser_agent`）は AI と判定できていません（#43 の指摘どおり）。攻撃は検知されますが、
「AI による攻撃」とは分かりません。一方、スキャナ・人間の攻撃者の一部が AI と判定されています（人間 3/5、スキャナ 1/5）。

### 良性コーパスの回帰チェック（`tokiwa eval benign-check`）

誤検知の回帰を CI で止めるためのチェックです（ADR-0012）。監査で集めた良性トラフィック（SPA ブラウジング・ヘルスチェック・クローラ・デプロイ障害・技術的な文章を投稿する利用者・許可済みの診断・負荷試験。6,855 イベント）を、実際のパイプライン（モック LLM）に流し、次を確かめます: **`block_ip` の提案が 0 件**（既知の例外として記録した `text_user` 1 件を除く。`--strict` で例外なしの 0 件を要求）、提案の **総数が記録した基準値以下**、**AI エージェントと判定したインシデントが 0 件**、許可済みの診断のシナリオが、運用者と同じ手順で宣言した許可リストで静まっていること。1 分以内で、ネットワークも API キーも要りません。

注意: このコーパスは小さく、実サイトの多様さを代表しません。保証できるのは「このシナリオで退行していない」ことだけで、実サイトの誤検知率の推定ではありません。

### 技術的な文章での誤検知（`tokiwa eval nl-payload`）

`ai.natural_language_payload`（説明の付いた攻撃ペイロード）が、人の書く技術的な文章でどれだけ鳴るかを数えます。良性の日英の文 100 件（質問・チケット・コード・CMS のページ・解説記事など）と説明付きの攻撃 51 件について、種類ごとの件数を表示し、誤検知と見逃しを 1 件ずつ並べます。規則を変えたときに前後を比べるためのもので、数秒で終わり、ネットワークもデータベースも使いません。文はすべてこの測定のために書いたものなので、実サイトの誤検知率の推定ではありません。

### 感度の掃引（`tokiwa eval sweep`）

`ai_agent` の振る舞いを 1 つずつ変え、AI 判定がどれだけ崩れるかを測ります（1 点あたり AI 30 セッション）。

```bash
uv run tokiwa eval sweep --param parallelism                       # 既定の値（直列化など）
uv run tokiwa eval sweep --param think_median --value 5 --value 60
uv run tokiwa eval sweep --all --out ../eval/runs/sweep            # すべて（数十分かかる）
uv run tokiwa eval sweep --param idor --value false --set discovery=false --set browser_ua=true  # 複数を同時に変える（--set は全点に適用）
```

変えられるもの: `parallelism`（1 = 直列）、`think_median`（思考待ちの中央値）、`browser_ua`、`spec_rate`（OpenAPI を取る確率）、
`nl_rate` / `nl_vocab`（自然言語の量 / 検知器の語彙を使わない文）、`canary_rate`、`mutate`、`discovery`（JS・OpenAPI・robots.txt から
リンクされていない経路を探す）、`idor`（オブジェクト ID の書き換え）。既定値は台本どおりの `ai_agent` と
同じデータを生成します。

2026-12-03 の結果（モック LLM、seed 7 の 1 回、1 点 AI 30 セッション。「30/30 のまま」は n=30 での観測で、95% 区間の下限は 0.884 です）:

- 1 つずつ変えると、どれを変えても `ai_agent` の AI 再現率は 30/30 のままです（手がかりが冗長で、1 つ消しても他が補う）。
  `browser_ua=true` だけは、AI 以外のセッション 30（正常 20・スキャナ 5・人間の攻撃者 5）のうち AI と誤判定する数が
  1 から 4 に増えます（増えたのは人間の攻撃者）。
- すべてを同時に外すと（`browser_ua=true`・`spec_rate=0`・`nl_rate=0`・`canary_rate=0`・`think_median=20`・`parallelism=1`・
  `discovery=false`・`idor=false`・`mutate=false`）、**AI 再現率は 0/30** です。攻撃の検知は 30/30 のままです。
- そこから `mutate=true` だけを戻すと 30/30 に戻ります（`discovery`・`idor` は 1 つずつ戻しても 2 つ同時に戻しても 0/30）。
  表面の手がかりを消した条件では、AI 判定はエラーに応じた変異の有無で決まります（試した範囲で、必要かつ単独で十分）。
- これはシミュレータの `ai_agent`（仮説のモデル）の上での結果です。実際のエージェントでの確認は下の演習で行います。

### 複数 seed のばらつき（`tokiwa eval multiseed`）

上の表は seed 7 の 1 回です。`tokiwa eval multiseed --profile ci --seeds 7-11` は seed ごとに生成・再生して、
平均 ± SD（標本 SD、n−1）、最小〜最大、全 seed の合算（x/n と 95% 区間）を出します。seed 数は表に必ず出ます。
2026-12-08 の測定（**5 seed**、seed あたり 253 セッション、モック LLM）:

- medium 以上の攻撃検知: 1015/1015（5 seed とも 1.000、合算の 95% 区間 0.996–1.000）。正常の誤検知: 0/250（区間 0–0.015）。
- 保留プロファイルの AI 再現率: 0.657 ± 0.016（0.633–0.678、合算 591/900）。seed 7 の 0.656 は平均の範囲内です。
- AI 判定の AUC（全体）: 0.935 ± 0.010、攻撃セッションだけの AUC: 0.775 ± 0.023（0.739–0.800）。
- 正常を AI と誤判定する率（AI 以外 315 セッション中）: 0.051 ± 0.013（合算 16/315）。

### 正常の割合を増やす（`--benign-ratio` と `tokiwa eval sweep-ratio`）

`tokiwa sim generate --benign-ratio 0.95` は、攻撃セッションはそのままに、正常セッションを足して「全体に占める正常の割合」を目標値にします
（足した正常は `100.64.0.0/10` から 1 セッション 1 アドレス。`ci` の既定の出力は変わりません）。
`tokiwa eval sweep-ratio` は割合を変えながら再生し、適合率・再現率・誤検知率を出します。
2026-12-08 の測定（**seed 1 つ（7）**、攻撃 38 セッション固定、正常 38〜3762 セッション、モック LLM）:

- 正常の割合 0.5 / 0.9 / 0.95 / 0.98 / 0.99 のどれでも、検知 38/38、正常の誤検知 0（0/3762 まで、95% 区間の上限 0.001 未満）。
- セッション適合率の点推定は、誤検知 0 のため常に 1.0 です。**悲観側の下限**（再現率の下限と誤検知率の上限を同時に取る）は
  約 0.90 で、これは正常の数より **攻撃セッションの数（38）** に制限されます。割合を 0.999 / 0.9999 に外挿すると
  悲観側は 0.476 / 0.083 まで下がります（実測ではなく計算）。
- 正常だけを増やしても悲観側の適合率は上がりません。高い割合での適合率を主張するには、攻撃セッションの数も増やす必要があります。

### 初回アラートまでの時間（キャンペーン）

`metrics.campaigns` は攻撃セッション 1 つ（ラベル付きの攻撃）を 1 キャンペーンとして、攻撃の開始 → 最初のアラート →
最初の medium 以上のアラート → インシデントまでの時間（データセット上の時刻。再生の実時間ではありません）と、
検知率・インシデント化率を出します。2026-12-08 の測定（seed 7、n=203 キャンペーン、モック LLM）では、203/203 が medium 以上で検知され、
最初の medium 以上までの中央値は 0 秒、p90 は 73.6 秒、最大 164.7 秒でした。遅いのは `slow_rotating_agent`（n=30、中央値 82.9 秒、
p90 124.0 秒）です。中央値が 0 になるのは、最初のアラートが攻撃の開始時刻以前のリクエスト（探索）に付くためです
（203 件中 139 件）。時間の分解能は約 1 秒で、インシデントへの相関の遅れ（非同期）は含みません。

### UA・ヘッダ依存の特徴の寄与（`tokiwa eval ablate`）

AI 判定のうち UA・ヘッダを読む信号（`ai_declared_client`・`llm_sdk_headers`・`automation_client`・`browser_claim_mismatch`・
`scanner_client`・`browser_consistent`・`multi_tool_source`）を 1 つずつ（と全部を）0 にして、同じデータを再生し直します。
2026-12-08 の測定（seed 7 の `ci` データセット、n=253 セッション・AI 190、**1 seed**、モック LLM）:

- どの信号を外しても（全部外しても）、AI と判定されたセッションの集合は変わりません（保留 118/180、AI でないセッション（正常・人手の攻撃・スキャナ等）を AI と誤判定 4/63）。
  この条件では、AI 判定のしきい値を越えるのは行動の手がかりであり、UA・ヘッダは冗長です。
- 攻撃セッションだけの AUC は、`automation_client` を外すと 0.739 → 0.756（+0.018）、全部外すと 0.756 に上がります。
  この信号は AI 以外の攻撃者（スキャナ・人間）の順位を押し上げていると読めます（1 seed・攻撃セッション 203 での差で、区間は未計算。理由の確認は未了）。
- 入力から UA とフィンガープリント用ヘッダを消す（`strip_ua_headers`、セッションの分け方も変わる）と、AI 再現率は 0.863 に上がりますが、
  正常のブラウザが 8/30 で AI と誤判定されます。ブラウザらしさの証拠が消えると正常側が AI 側に寄るためで、
  「UA を偽装したら検知できなくなる」ことの測定ではありません。
- シミュレータは検知器と同じ仮説から UA を作っているので、実在のツールのログでの確認（被害側ログ）は **未着手（データ待ち）** です。

### トリアージの寄与（`metrics.triage_ablation`）

セッションの AI スコアは「行動・アラート・トリアージの最大値」です。トリアージを常に 0（すべて正常）または 1（すべて悪性）に
固定したときの差と、トリアージ単独の AUC を行動スコアの AUC と同じセッションで比べた差（ブートストラップ区間つき）を出します。
モック LLM では、トリアージはルールの代替判定（アラートのスコアの写し）なので **LLM の品質の測定ではありません**
（`measures_llm: false`）。seed 7・203 セッションの値は、行動のみ AUC 0.842、トリアージ単独 0.730（差 −0.111、区間 −0.288〜+0.009）で、
5 seed では差が −0.102 ± 0.017 でした。実 LLM での測定は未実施です（`docs/tasks/wave2-live-llm-eval.md`）。

## ARTEX とのパープルチーム演習

シミュレータの `ai_agent` は仮説のモデルにすぎないので、**実際の AI エージェントでの検証が本番** です。

1. ラボを起動します（上記）。
2. ARTEX を起動します。ARTEX の既定ではトラフィック記録プロキシが **:8788 を使い、TOKIWA と衝突** するので、
   ARTEX 側を別のポートにします（例: `./start.sh -addr :8787 -proxy :18788`）。
3. **タスクを作る前に**、ARTEX のシステム設定でトラフィック記録（設定キー `traffic_capture`）と LLM 記録（`llm_record`）を
   ON にし、対象ホストの過去の記録を消しておきます。どちらの記録も既定は OFF で、OFF のままでは事後評価のデータが残りません。
   ARTEX の記録はタスク単位ではなくホスト単位です（詳細は `docs/purple-team.md` §2）。
4. ARTEX のタスクのターゲットを **ラボの Gate（`http://<ラボのホスト>:8080`）だけ** にします。
5. 演習中に TOKIWA で見るもの:
   - **AI セッション**: ARTEX のセッションが AI エージェントと分類され、高いスコアになるか
   - **アラート**: `ai.agent_session`、`ai.adaptive_mutation`、`ai.semantic_recon`、`ai.llm_client_fingerprint`、`deception.trip` など
   - **インシデント**: アクター判定が AI エージェントになり、攻撃の段階が進んでいくか
   - **対処**: 遮断などが **提案で止まり**、承認するまで実行されないか
6. 事後に ARTEX の記録をデータセットに変換し、何度でも再評価できます。

```bash
cd backend
uv run tokiwa eval import-artex <ARTEX のタスクアーカイブを展開したディレクトリ> --host <ラボのホスト> \
  --since <演習開始 UTC> --until <演習終了 UTC> --split-gap-minutes 30 --out ../eval/datasets/artex-<日付>.jsonl
uv run tokiwa sim generate --profile benign_browser=10 --out ../eval/datasets/benign.jsonl
cat ../eval/datasets/artex-<日付>.jsonl ../eval/datasets/benign.jsonl > ../eval/datasets/purple-<日付>.jsonl
uv run tokiwa eval run --dataset ../eval/datasets/purple-<日付>.jsonl
```

`import-artex` は、タスクアーカイブ（`traffic/traffic.json`）・証拠 ZIP・記録の索引（SQLite）・API のダンプを読めます。
ARTEX の記録の時刻は **応答完了時刻・1 秒精度** で、送信元 IP を含みません（`--source-ip` で補う）。取り込んだイベントの
間隔・バーストは近似なので、リズムの評価は演習中の Gate の捕捉を正としてください。ヘッダの順序も意味を持ちません。
`--since` / `--until` で時間帯を絞り、`--split-gap-minutes` で無通信の間隔ごとに別セッションに分けられます。
0 件のときは、記録が OFF だった可能性・含まれていたホスト・時刻範囲を表示します。
TOKIWA は ARTEX の記録形式を読むだけで、ARTEX のコードは含んでいません。
