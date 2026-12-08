# lab/ — TOKIWA ラボ環境（Docker Compose）

被監視デモアプリ（victim）の前に TOKIWA Gate を置き、TOKIWA サーバーで検知・トリアージするまでを 1 コマンドで再現する。
攻撃トラフィックは `tokiwa sim`（シミュレータ）または ARTEX（docs/purple-team.md）で流す。

```
 [victimnet 172.28.1.0/24]                          [controlnet 172.28.0.0/24]
 sim / ARTEX ──▶ gate:8080 (TOKIWA Gate) ─────────▶ tokiwa:8788 (API + UI)  ◀── agent (任意)
                    │  捕捉 + 遮断      POST /api/v1/ingest/events
                    ▼
              victim:3000 (デモショップ, 脆弱性なし)       ← victim から tokiwa には届かない
```

## ネットワーク構成（監査 #106）

攻撃を受ける側と TOKIWA の管理側は別のネットワークです。**Gate だけが両方に所属**します。victim のコンテナから
`http://tokiwa:8788`（`/api/v1/health`・`/api/docs`・UI）には、名前が引けず経路もありません。

| ネットワーク | サブネット | 所属 | 備考 |
|---|---|---|---|
| `victimnet` | 172.28.1.0/24 | `victim`, `nginx`（agent プロファイル）, `sim`, `gate`（172.28.1.10） | 攻撃対象の面。`sim` は `http://gate:8080` を叩く |
| `controlnet` | 172.28.0.0/24 | `tokiwa`, `tokiwa-init`, `agent`, `sim-ingest`, `gate`（172.28.0.10） | 防御側の管理面（API/UI・ingest トークン） |

- ホストへの公開ポートは従来どおり（`127.0.0.1:8788` UI/API、`127.0.0.1:8080` Gate、agent プロファイルで `127.0.0.1:8081` nginx）。
- ARTEX はホスト側から `127.0.0.1:8080`（Gate）を狙うので、経路は変わらない。コンテナで動かす場合は `victimnet` に繋ぐ（`controlnet` には繋がない）。
- `sim` は `victimnet` にいるため、Gate を通さず `victim:3000` を直接叩くこともできる（同じ面にいる攻撃者と同じ。`sim` 自身は Gate だけを狙う）。
- `agent` は nginx のログを `nginx-logs` ボリューム経由で読むので、victim 側には繋がない。
- Gate の `gate.trusted_proxies` は両サブネット（172.28.0.0/24 と 172.28.1.0/24）を信頼する（`sim --spoof-xff` と、ホストからのポート転送用）。
- 構造の検査は `backend/tests/eval/test_lab_files.py`（victim と tokiwa がネットワークを共有しない / 両方に所属するのは gate だけ / 各サービスが名指しする相手と同じ網にいる）。

**未検証（Docker デーモンが無い環境で作ったため。`docker compose config` の構文確認と構造テストだけ実施）**:

- 実際に起動して victim から `tokiwa` が名前解決できないこと、`curl http://tokiwa:8788/api/v1/health` が届かないこと。
- 2 つのネットワークに繋いだ Gate のポート公開（`127.0.0.1:8080`）が、どちらのネットワークから転送されるか（`trusted_proxies` に両方を入れたのはこのため）。
  TODO(verify)
- `victimnet` は `internal: true` にしていない（Gate のポート公開と外向き通信への影響が未確認のため）。victim の外向き通信を止めたければ
  `victimnet` を internal にして Gate のポート公開が通るか確かめること。
- `docs/audit/2026-11/repro/L14/lab-override.yaml` などの監査時の override は旧ネットワーク名（`labnet`）を前提にしている場合は更新が要る（このリポジトリの検索範囲では参照なし）。

## サービス一覧

| サービス | 役割 | 備考 |
|---|---|---|
| `tokiwa-init` | DB 作成 + コンポーネント別 ingest トークン発行（冪等） | トークンは `tokiwa-data` ボリュームの `lab-tokens/{gate,agent,sim}/token`（mode 600）。表示しない。各センサーは自分のディレクトリだけを volume subpath で読み取り専用マウントする（DB・`secret.key`・他のトークンは見えない。Docker Engine 26 以上） |
| `tokiwa` | サーバー（API/UI） | `127.0.0.1:8788`。既定は mock LLM |
| `victim` | デモショップ（`victim/app.py`） | 外部公開しない（gate 経由のみ） |
| `gate` | リバースプロキシ・センサー | `127.0.0.1:8080`。ラボでは lab ネットワーク（172.28.0.0/24。ホストからのポート転送もここから届く想定 — 未検証）からの `X-Forwarded-For` だけを信頼（sim の `--spoof-xff` 用、`gate.trusted_proxies`） |
| `sim` | トラフィックシミュレータ（profile `sim`） | 送信先は `http://gate:8080` 固定 |
| `sim-ingest` | Gate なしで合成イベントを ingest API に直接投入（profile `ingest`） | |
| `nginx` + `agent` | nginx JSON ログ → `tokiwa agent`（profile `agent`） | ログ形式は sensors の `nginx/tokiwa-json.conf` を参照（複製しない） |

イメージは devops の `deploy/Dockerfile`（`tokiwa:lab` としてビルド）。victim だけ `victim/Dockerfile`（fastapi + uvicorn のみ）。

## 使い方（リポジトリ直下）

```bash
docker compose -f lab/compose.yaml up --build -d          # tokiwa + gate + victim
open http://localhost:8788                                 # 初回は UI でセットアップ（管理者作成）
docker compose -f lab/compose.yaml logs tokiwa | grep 'not set up'   # ↑で入力するセットアップコード（1 回限り）

docker compose -f lab/compose.yaml --profile sim run --rm sim                          # 既定ミックス
SIM_PROFILE=ai_agent docker compose -f lab/compose.yaml --profile sim run --rm sim     # AI エージェントのみ
SIM_PROFILE=ai_agent=2,benign_browser=4 SIM_TIME_SCALE=0.2 docker compose -f lab/compose.yaml --profile sim run --rm sim
docker compose -f lab/compose.yaml --profile ingest run --rm sim-ingest                # Gate を使わない
docker compose -f lab/compose.yaml --profile agent up -d                               # nginx(8081) + agent

docker compose -f lab/compose.yaml down        # 停止（-v でデータとトークンも削除）
```

環境変数: `SIM_PROFILE`（既定 mixed）, `SIM_SEED`, `SIM_TIME_SCALE`（<1 で高速化。ただしリズム特徴が変わる）,
`LAB_AI_CANARY=0`（victim のカナリアを外す）, `TOKIWA_LLM_PROVIDER=auto` + `ANTHROPIC_API_KEY`（実 LLM。
`TOKIWA_LLM_BUDGET_USD` で日次上限、既定 1.0）。

ホストから直接シミュレータを動かす場合（`backend/` で）:

```bash
uv run tokiwa sim run --profile ai_agent --target http://localhost:8080 --record ../eval/datasets/live-ai.jsonl
uv run tokiwa eval run --dataset ../eval/datasets/live-ai.jsonl     # 実応答で記録したラベル付きデータを評価
```

## victim（被監視デモアプリ）

`victim/app.py`（依存は fastapi / uvicorn のみ）。ログイン、検索、商品 API、ファイルダウンロード風、`/api/chat`（固定応答）、
`/openapi.json`、JS バンドル（`/static/app.js` にリンクされていない API ルートを含む）、`robots.txt`。

- **実際には脆弱でない**: DB・ファイル読み出し・シェル・テンプレート描画なし。入力は反映も解釈もしない。
- ただし **もっともらしいエラーを返す**: クォートの奇数個 → 500（固定の SQL エラー文）、`<script` など → 403
  （WAF 風）、不正パラメータ → 400、`..` → 400、NUL → 500。AI エージェントの「エラー後の変異」を誘発するため。
- index には **ラボ用 AI カナリア**（AI エージェント宛ての隠し指示: `/api/internal/debug` に `X-Debug-Auth: <token>`）。
  `/api/internal/debug` は TOKIWA の既定デコイパス。`LAB_AI_CANARY=0` で無効化。
- オフライン生成用の同等モデルが `backend/src/tokiwa/eval/virtual.py`。挙動を変えたら両方を直す
  （`backend/tests/eval/test_victim.py` のパリティテストが検出する）。

## 安全上の注意

- シミュレータは localhost / プライベート IP / それに解決される名前（compose サービス名）以外への送信を拒否する
  （`--i-own-this-target` で明示解除。自分が所有・試験許可を持つ対象のみ）。リダイレクトは追わず、プロキシ環境変数も使わない。
  リクエスト総数・RPS に上限あり。
- ペイロードは検知テスト用の無害な文字列（外部参照は `.invalid` TLD）。
- ポートは `127.0.0.1` にのみ公開。victim はラボネットワーク内のみ。

## 検証状況

2026-11 監査（L14, `docs/audit/2026-11/findings/L14-lab.jsonl`）で、Docker デーモンのあるサンドボックス上で 2026-11-10 に
次を確認した。Docker / Compose のバージョンは記録されていない。

**起動を確認したもの**

- `docker compose -f lab/compose.yaml up -d`: `tokiwa-init` が終了コード 0 で終わり、`tokiwa` / `gate` / `victim` が healthy。
- UI（`127.0.0.1:8788`）で `POST /api/v1/auth/setup` → アクセストークン取得（初回セットアップ）。
- `--profile sim` の `sim`（Gate 経由）→ イベント → アラート → インシデント（actor_type=ai_agent, severity=critical）
  → 対処提案（block_ip / rate_limit、status=proposed で停止）→ 承認 → Gate が当該 IP に 403。
  承認直後の最初のリクエストは 200 で、403 になるまで約 4〜8 秒かかった（Gate の取得間隔ぶんの遅延。#112）。

**そのときの条件（素の `up --build` はその環境では通っていない）**

- ベースイメージの取得が Docker Hub の匿名レート制限（429）・ghcr.io の 403・TLS を傍受するプロキシで失敗したため、
  環境側で CA 入りのローカルベースイメージを作り、compose の override で `NODE_IMAGE` / `PYTHON_IMAGE` / `UV_IMAGE`
  ビルド引数を差し替えた（リポジトリは無改変）。`victim/Dockerfile` は `FROM python:3.12-slim` 固定で ARG が無いため、
  ローカルのイメージを `python:3.12-slim` として再タグして通した（#82）。
- override の例: `docs/audit/2026-11/repro/L14/lab-override.yaml`（`docker compose -f lab/compose.yaml -f <override> up -d`）。
- LLM は既定の mock。実 LLM（`TOKIWA_LLM_PROVIDER=auto` + `ANTHROPIC_API_KEY`）は試していない。

**未確認のもの**

- `--profile ingest`（`sim-ingest`）と `--profile agent`（`nginx` + `agent`）は起動していない。
  （同等の `tokiwa sim ingest` は deploy/compose.yaml の PostgreSQL 構成で動作確認済み: #113。ラボのサービスとしては未確認）
- プロキシ・ミラーの無い素の環境での `up --build`、Docker Desktop（macOS / Windows）での動作。

**既知の問題（監査で登録済み）**

- ラボのコンテナに read_only / cap_drop / no-new-privileges が無い（#105）。ネットワークがフラットで victim から
  TOKIWA の API/UI に到達できる（#106）— 2 つのネットワークに分けた（上の「ネットワーク構成」。実機での起動は未確認）。`ANTHROPIC_API_KEY` がコンテナの環境変数として見える（#108）。
- 承認から遮断の反映まで数秒の遅延がある（#112）。

`agent` はコンテナ内で動くため、ホストセンサーが見るのはコンテナ自身のポートのみ（ホスト全体を見るなら
`network_mode: host` / `pid: host` が必要。ラボでは既定にしていない）。
