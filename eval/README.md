# eval/ — 評価データセットと評価結果

TOKIWA の検知・AI アトリビューション・LLM トリアージを **ラベル付きデータセット** で測るための置き場。
コードは `backend/src/tokiwa/eval/`、CLI は `tokiwa sim ...` / `tokiwa eval ...`。

```
eval/
├── datasets/            ラベル付きデータセット（JSONL）。小さいものだけコミット
│   ├── lab-mini.jsonl   5 プロファイル入りの最小セット（seed 42, 248 events / 8 sessions）
│   └── lab-mini.meta.json   生成条件（seed, mix, generator_version）と集計
└── runs/                `tokiwa eval run` の出力（gitignore 済み）
    └── <UTC ts>/metrics.json, report.md
```

## 使い方（`backend/` で実行）

```bash
uv run tokiwa sim profiles                                      # プロファイル一覧
uv run tokiwa sim generate --out ../eval/datasets/mix.jsonl     # 既定ミックス（16 sessions, seed 1）
uv run tokiwa sim generate --out ../eval/datasets/ai.jsonl --profile ai_agent=5,benign_browser=10 --seed 7
uv run tokiwa eval run --dataset ../eval/datasets/lab-mini.jsonl                 # mock LLM（無料・オフライン）
uv run tokiwa eval run --dataset ... --compare ../eval/runs/<前回> --fail-on-regression
uv run tokiwa eval run --dataset ... --llm live --budget-usd 0.50                # 実 LLM（費用が発生）
uv run tokiwa eval compare ../eval/runs/<今回> ../eval/runs/<前回>
uv run tokiwa eval import-artex <ARTEX traffic> --out ../eval/datasets/artex-x.jsonl --host gate \
    [--since 2026-11-21T09:00:00Z --until 2026-11-21T10:30:00Z] [--split-gap-minutes 30]   # docs/purple-team.md §5
uv run tokiwa eval info ../eval/datasets/lab-mini.jsonl
```

同じ seed・オプションなら生成ファイルはバイト単位で同一（ID も seed から決定的に作る）。

## データセット形式

1 行 1 `Event`（`schemas/events.py`）。正解は `labels`:

| key | 値 |
|---|---|
| `actor` | `benign` / `automated_scanner` / `human` / `ai_agent`（`ActorType`） |
| `profile` | `benign_browser` / `scanner` / `human_attacker` / `ai_agent` / `llm_app_attacker` / `artex`、保留（holdout）の `api_only_agent` / `slow_rotating_agent` |
| `session` | 正解セッション ID（例 `ai_agent-01`） |
| `attack` | `none` / `recon` / `sqli` / `xss` / `path_traversal` / `cmd_injection` / `ssti` / `log4shell` / `idor` / `prompt_injection` / `ai_canary_follow` / `artex` |
| `phase` | プロファイル内の段階（recon / enumerate / exploit / canary ...） |

ハーネスは再生前に `labels`（と `sim:`/`label:`/`truth:` で始まる tag）を **除去** する。検知器や LLM は正解を見ない。

## 評価の流れと指標

`tokiwa eval run` は一時 SQLite（`<out>/work`、終了後削除。`--keep-work` で保持）で、サーバーと同じく
サービスパッケージと `@on_startup` フックを起動（定期ジョブなし）→ イベントを Gate 相当のバッチ（1 秒窓・最大 100 件）で
`pipeline.process_events` に投入 → バスの drain（非同期トリアージ完了）を待ち → alerts / incidents / actor_sessions /
llm_calls を読み戻して採点する。時刻は「最後のイベント = 現在」にずらす（相対時刻＝リズム特徴は保存）。
`--speed 1` で実時間、`--speed 10` で 10 倍速の再生。

| 指標 | 定義 |
|---|---|
| attack session detection rate (medium+) | **主指標**。medium 以上のアラートが 1 件以上帰属した攻撃セッション / 攻撃セッション（プロファイル別も） |
| attack session detection rate | 副指標。重大度を問わずアラートが 1 件以上帰属した攻撃セッション / 攻撃セッション（info/low 1 件でも検知扱い） |
| benign session FPR | アラートが帰属した正常セッション / 正常セッション（全重大度 / medium 以上） |
| event recall | 攻撃ラベルのイベントのうちアラート証拠に含まれた割合（**下限値**: 窓集計型は一部の証拠しか引用しない） |
| benign event FPR | 正常アクターのイベントのうち証拠に含まれた割合 |
| alert precision | 攻撃セッションのみに帰属したアラート / 何らかに帰属したアラート。検知器別にも出す |
| AI attribution P/R/F1/AUC | セッションスコア = max(actor_session.ai_score, alert.ai_score, triage.ai_agent_likelihood)。`detection.ai_agent_threshold` 以上、または sessionizer の分類が `ai_agent` で AI と判定。AUC は Mann–Whitney |
| by generator | `by_generator.<scripted/holdout/artex/other>`: 生成元ごとの medium+ 攻撃検知・AI 判定の再現率・非 AI の AI 誤判定（区間付き）。`scripted` は検知仮説を台本化したプロファイル、`holdout` は調整に使っていないプロファイル、`artex` は ARTEX 取り込み。`ai_attribution.per_profile` にプロファイル別の AI 判定率。`--compare` は生成元別の値も比較する |
| LLM agreement | トリアージ済みアラート/インシデントで actor_type・悪性判定・AI 判定が正解と一致した割合（tier 別件数）。**`--llm mock` ではルール fallback の自己一致で LLM 品質ではない**（`llm.measures_llm=false`、`by_tier` は `rules(mock)`、要求された tier は `by_tier_requested`） |
| cost | `llm_calls` のトークン・USD 合計、アラートあたり / トリアージあたり。mock では実費 $0 に加え `estimated_cost_usd`（mock の推定トークン〔入力 文字数/4・出力 200 固定〕× 料金表 `tokiwa.llm.pricing` + `llm.pricing`。実測ではない目安）と `estimated_cost_by_model_usd` |
| latency | バッチ処理時間（取り込み→アラート）p50/p95、アラート→トリアージ p50/p95（バス観測、無ければ DB の updated_at） |

アラートの正解帰属は `evidence_event_ids` 経由が基本。証拠に正解付きイベントが無い場合のみ `source_ip` で帰属する
（シミュレータはセッションごとに別の送信元 IP を使う）。この「IP フォールバック」で帰属したアラート数を
`alerts.attributed_by_ip_fallback`（検知器別は `per_detector[].ip_fallback`）に出す。NAT・CDN・IP 回転のある実運用では
この帰属は成り立たないので、件数が多いほど帰属系の指標は楽観側。

### 区間と分母（#175）

率はすべて `metrics.json` の `intervals.<指標パス>` に分子 `x`・分母 `n`・95% 区間（`ci_low`/`ci_high`、
**Clopper–Pearson の正確な両側区間**。`tokiwa/eval/stats.py` に Wilson も実装）を持つ。`n < 30` は `reference_only: true`
で、report.md では「参考値」と表示する。lab-mini（正常 3・AI 2 セッション）では「誤検知 0/3」の 95% 区間は 0〜70.8%、
「AI 再現率 2/2」は 15.8〜100% で、点推定だけでは何も言えない。イベント単位の率（event recall / event FPR）は
セッション内で相関するため区間が狭く出すぎる（`clustered: true`）。複数シードの平均±SD・母比率を変えた適合率の曲線・
time-to-first-alert・アブレーションは次の節（#238 / #222 / #239）。

## 複数シード・良性比率・time-to-first-alert・アブレーション（#238 #222 #239）

```bash
uv run tokiwa sim generate --profile ci --seed 7 --benign-ratio 0.9 --out x.jsonl   # 良性が全体の 90%（攻撃セッションはそのまま）
uv run tokiwa sim generate --profile ci --seed 7 --credential-refs --out y.jsonl      # Gate に gate.credential_ref_key を設定した場合のデータ
uv run tokiwa eval multiseed --profile ci --seeds 7-11 --jobs 2                       # 5 シード: seeds.md / seeds.json
uv run tokiwa eval sweep-ratio --ratio 0.5 --ratio 0.9 --ratio 0.95 --seed 7          # ratio-sweep.md（適合率・再現率 vs 良性比率）
uv run tokiwa eval ablate --dataset x.jsonl --jobs 3                                  # UA・ヘッダ特徴を外したアブレーション
uv run tokiwa eval run --dataset x.jsonl --llm live --budget-usd 1 --max-sessions 30  # 実 LLM の小規模評価（手動・既定 OFF）
```

- **`--benign-ratio`**（`sim generate`）: 良性セッションを足して全体の割合を `r` にする。攻撃セッションと元の良性は同じ seed で
  変わらない（ratio を指定しない `ci` データセットはバイト単位で同一）。足した良性は `100.64.0.0/10` から 1 セッション 1 アドレスで、
  /24 がばらける（既存の 3 つのドキュメント用 /24 に数百セッションを詰めると、/24 単位で集計する検知（`web.bola` の campaign 単位など）が
  良性に反応する。それはシミュレータのアドレス設計の副作用で、良性トラフィックの性質ではない）。
- **`--credential-refs`**（`sim generate`、ADR-0009 S3）: 資格情報を持つ要求に、Gate と同じ計算の参照ラベル `gate.credential_ref` を付ける。鍵は
  評価専用の固定値（シミュレータが作った偽の資格情報にしか使わないので秘密ではない）。ラベルを除けば同じ seed の `ci` と同じ内容なので、
  2 つを再生すれば参照の有無だけを比べられる。CI は付けない側（製品の既定）を測る。
- **`eval sweep-ratio`**: 同じ攻撃セッションに良性を増やして再生し、セッション単位の適合率（medium+ のアラートが付いた攻撃 /
  付いた全セッション）・再現率・FPR・アラート適合率・AI の適合率を出す。誤検知 0 だと点推定の適合率はどの比率でも 1.0 になるので、
  再現率の下限と FPR の上限（95% 区間）から出した「悲観値」と、最大の点から良性比率 0.99 / 0.999 / 0.9999 に外挿した適合率
  （再現率・FPR が比率で変わらない仮定の計算。測定ではない）を併記する。
- **`eval multiseed`**: 同じミックスを複数 seed で生成・再生し、主要指標の平均 ± SD（標本 SD、n−1）・最小〜最大・
  プールした x / n と 95% 区間を `seeds.md` に出す（シード数を明記）。1 seed の `eval run` の出力は変わらない。
- **time-to-first-alert**（`metrics.campaigns`、report.md の「Campaigns」）: キャンペーン = 攻撃ラベルのセッション。攻撃開始（最初の
  攻撃ラベルのイベント）から、最初のアラート・最初の medium+ アラート・インシデントに紐づいたアラートまでの **データセット上の時刻** の差。
  分布は検知できたキャンペーンの中央値と p90、検知できなかった割合は別に出す。分解能は再生バッチ（1 秒）で、インシデント化の
  非同期の遅れ（相関ハンドラの処理時間）は含まない（機械の速さに依存するため）。
- **`eval ablate`**（`ablation.py`）: UA・ヘッダ由来の信号（`ai_declared_client` `llm_sdk_headers` `automation_client`
  `browser_claim_mismatch` `scanner_client` `browser_consistent` `multi_tool_source`）を 1 つずつ・全部・UA を読む検知器も止めた
  場合・入力から UA とヘッダを消した場合で再生し、AI 再現率・AI と誤判定された非 AI・medium+ 検知・AUC の差、セッションごとの
  入れ替わり（符号検定）を出す。何を外していないか（セッションのキー、Sigma、相関のアクター推定、トリアージの根拠）は
  `ablation.py` の docstring。実在の AI 攻撃ツールの被害側ログでの検証は **未着手（データ待ち）**。
- **トリアージのアブレーション**（`metrics.triage_ablation`）: AI 判定のスコアは `max(行動, アラート, トリアージ)`。トリアージを
  外した場合・0 に固定（すべて benign）・1 に固定（すべて malicious）した場合と、トリアージ単独の AUC と行動スコアの AUC を
  **同じセッション（トリアージ結果のあるもの）で** 比べた差（ブートストラップ区間付き）を、再生のやり直しなしで計算する。
  `--llm mock` ではトリアージがルール fallback（アラートのスコアのコピー）なので、LLM の評価ではない。
- **実 LLM の小規模評価（#239 (3)）**: `--llm live` は `--budget-usd`（日次予算 = 打ち切り）を必須とし、`--max-sessions`
  （既定 60、プロファイルで層別に間引く。0 で無制限）で費用の上限を二重に掛ける。CI では使わない。手順は
  docs/tasks/wave2-live-llm-eval.md。この環境ではキーとネットワークが無いため **実測は未実施**。

## 回帰比較（要件 7-6）

`--compare` は主要指標を前回の `metrics.json` と比較し、許容幅（率は ±0.02 など、コスト・遅延は相対）を超えて
悪化したものを `regressions` に列挙する。`--fail-on-regression` で CI ゲートにできる。許容幅は
`backend/src/tokiwa/eval/report.py` の `KEY_METRICS` で調整する。

- **アラート量も見る**: `alerts.total`（相対 10%・最低 2 件）と検知器別件数 `alerts.by_detector[<id>]`（相対 20%・最低 2 件）は
  増減どちらも `changed` として回帰扱い。セッション単位の率が 1.0 に張り付いていても、検知器が止まった
  （例: Sigma 全停止で 87 → 68 件）ことを拾うため。medium 以上の攻撃セッション検知率
  `detection.attack_session_rate_medium_plus` も比較対象。
- **比較可能性の確認**: 各実行は `metrics.json` の `comparability` に、データセットの sha256（同一性の基準。
  seed / mix / generator_version は説明用）、LLM プロバイダ、有効な検知器、読み込んだ Sigma ルール数、検知・トリアージ・
  デセプションの設定値（しきい値・窓。パスは含まない）、再生のバッチ設定を記録する。比較する 2 つで 1 つでも違えば
  「NOT COMPARABLE」と差分を表示し、`--fail-on-regression` では終了コード **3** にする（悪化は 1）。
  意図して条件を変えた比較（検知器を 1 つ外した効果を見る等）は `--allow-mismatch` を付ける。
  `comparability` の無い古い `metrics.json` との比較も「比較不能」になるので、ベースラインを取り直す。

## 技術的な文章での誤検知（`eval nl-payload`、#203）

```bash
uv run tokiwa eval nl-payload      # 数秒。ネットワークも DB も使わない
```

`tokiwa/eval/nl_corpus.py` の文を `ai.natural_language_payload` の規則に通し、言語と種類ごとの件数と、誤検知・見逃しを 1 件ずつ表示する。
コーパスは 4 つ: 良性の技術文（60 件）と説明付きの攻撃（35 件）は規則を決めるときに使ったもの、名前に `not seen before` の付く 40 件と 16 件は規則を
固定したあとに書いたもの。**あとの 2 つには規則を合わせない**（合わせた時点で、初めて見る文章での数字ではなくなる。調整に使いたいときは新しい文を書いて
前の 2 つに足す）。件数の上限と下限は `backend/tests/aidetect/test_nl_payload_corpus.py` で固定している。
文はすべてこの測定のために書いたもので、実サイトの誤検知率の推定ではない。

## 保留（holdout）プロファイル

`api_only_agent`（API だけを叩く LLM ツールループ）と `slow_rotating_agent`（ブラウザ駆動・長い推論待ち・送信元 IP の回転）は、
`ai_agent` の台本（JS/robots 偵察・バースト・カナリア追従・自然言語のプローブ値）を **なぞらない** 形で、検知器の設計・調整に
使っていない。`DEFAULT_MIX` には入れていない（既存の seed の生成結果は変わらない）。`--profile all --sessions N` か名前指定で使う。
重みや閾値を台本プロファイルで調整したら、保留プロファイルの値（report.md の「By generator」）で汎化を確かめる。

## 調整できるところ

- プロファイルの振る舞い（間隔分布・バースト幅・変異戦略）: `tokiwa/eval/profiles.py`, `payloads.py`
- 生成ミックス・セッション数: `--profile name=count,...`、既定は `profiles.DEFAULT_MIX`
- 被害アプリのモデル（オフライン）: `tokiwa/eval/virtual.py`（`lab/victim/app.py` と同期。パリティテストあり）
- 指標の許容幅: `report.KEY_METRICS`。AI 判定閾値: `TOKIWA_DETECTION__AI_AGENT_THRESHOLD`

## 既知の限界

- シミュレータのリズム・変異は **仮説のモデル**（docs/tasks/detect-ai.md）。実 AI エージェント（ARTEX）での検証は
  docs/purple-team.md の手順で行うこと。シミュレータで高得点でも実環境の保証にはならない。
- オフライン生成は Gate のデセプション（デコイ応答・HTML 注入カナリア）をモデル化していない。被害アプリ自身の
  ラボ用カナリア（`/api/internal/debug` + `X-Debug-Auth`）のみ。`/api/internal/debug` は既定のデコイパス。
- オフライン再生の DB にはデセプション資産が無いため、カナリアトークン一致による検知は live ラボでのみ評価できる。
