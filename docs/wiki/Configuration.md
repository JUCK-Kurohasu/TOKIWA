> 🌐 **日本語** · [English](Configuration-en) · [中文](Configuration-zh) · [Español](Configuration-es)

# 設定リファレンス

## 設定の渡し方と優先順位

上にあるものほど優先されます。

1. **環境変数** `TOKIWA_*`（ネストは `__` でつなぐ。例: `TOKIWA_LLM__DAILY_BUDGET_USD=10` → `llm.daily_budget_usd`）
2. **YAML ファイル**: `TOKIWA_CONFIG` で指定したパス（既定はカレントディレクトリの `tokiwa.yaml`。既定のファイルは無くてもよいが、`TOKIWA_CONFIG` で指定したファイルが無い・ディレクトリのときは起動時に WARNING。`TOKIWA_CONFIG=`（空）なら YAML を読まない）
3. **既定値**（`backend/src/tokiwa/config.py`）

さらに、次の 2 つは **Web UI から実行時に上書き** でき、その値は DB に保存されます。

- LLM の設定（**LLM → 設定**）: プロバイダ・モデル・予算・出力言語・API キーなど
- 検知器の有効 / 無効（**検知ルール → 検知器**）

**画面で保存した値は、その項目について環境変数・YAML より優先されます**（DB の値が勝つ）。再起動しても、DB を復元しても残ります。
起動時に、静的な設定と異なる LLM の項目名がログに WARNING で出ます（値は出しません）。LLM → 設定の「画面での上書き」で
どの項目が DB から来ているかを確認でき、**上書きをすべてリセット**（`DELETE /api/v1/llm/config`、管理者のみ・監査記録あり）で
静的な設定に戻せます。環境変数・YAML で LLM の設定を固定したいとき（例: 外部の LLM に一切送らないよう `TOKIWA_LLM__PROVIDER=mock` を
強制する）は `TOKIWA_LLM__ALLOW_UI_OVERRIDE=false`（`llm.allow_ui_override`、既定 true）を設定してください。DB の上書きは無視され、
画面からの変更（`PUT /api/v1/llm/config`）は 409 になります。この設定自体は画面からは変えられません。

Docker Compose（`deploy/compose.yaml`）では、`.env` のうち **サーバーが読む変数だけ** がサーバーのコンテナに渡ります
（`.env` 全体は渡しません。PostgreSQL の管理者パスワードや Gate のトークンを持たせないため）。一覧に無い変数を渡したいときは
`server.env` に書きます。`tokiwa config check-env .env` で、綴りの誤りとサーバーに渡らない変数を確認できます（[インストール](Installation)）。
ローカルで `tokiwa serve` を直接動かす場合、`.env` は自動では読み込まれません。

### 書き方の注意

- **リストや辞書は JSON で** 書きます: `TOKIWA_DETECTION__DISABLED_DETECTORS='["web.scanner_ua"]'`
- **空の値で設定しないでください**（空文字は項目によって意味が変わります）。`TOKIWA_SERVER__SECRET_KEY=`（空）は未設定として扱われ、`data_dir/secret.key` の自動生成の鍵が使われます。設定する場合は 32 文字以上が必要で、短いとサーバーが起動しません。
- 秘密（API キー・パスワード）は YAML ではなく環境変数で渡すことを勧めます。

### 設定の確認（綴り誤り・効いている値）

綴りを誤った設定は無視され、その項目は既定値のまま動きます。気づけるよう、起動時に次を **WARNING** でログに出します（値は出さず、名前とパスだけ）。

- YAML の未知のキー（`llm.providr` → `did you mean llm.provider?`。キーは大文字小文字を区別します）
- 設定項目に当たらない `TOKIWA_*` 環境変数（`TOKIWA_LLM__PROVIDR`、`__` を `_` 1 つにした `TOKIWA_LLM_PROVIDER` など）
- `TOKIWA_CONFIG` で指定したファイルが存在しない・ディレクトリ（Docker の bind mount は元のファイルが無いとディレクトリを作ります）

`TOKIWA_STRICT_CONFIG=1` にすると、これらがあるとき起動を拒否します。`TOKIWA_ENV=prod`（Docker イメージの既定）では、設定ファイル自体の問題（YAML の未知のキー、`TOKIWA_CONFIG` のファイルが無い・ディレクトリ）だけは既定で起動を拒否します（`TOKIWA_STRICT_CONFIG=0` で警告だけに戻せます）。`TOKIWA_*` 環境変数の問題は、CI や Kubernetes の Service が自動で足す変数もあるため警告のままです。`dev` / `test` では既定は警告のみです。Compose・ヘルスチェック・ラボのスクリプトが使う
設定以外の変数（`TOKIWA_BIND`・`TOKIWA_HEALTHCHECK_URL` など）とメール通知のパスワード変数は対象外です。`tokiwa serve` の起動ログには、
読み込んだ設定ファイル・`data_dir`・DB（パスワードは伏字）・LLM プロバイダも INFO で 1 行出ます。

効いている値とその出所（`env` / `file` / `default`、`--db` なら画面で保存した `ui`）は `tokiwa config show` で確認できます。
秘密は `<set>` と表示し、URL のパスワード・クエリと Webhook URL のパスは伏せます。

```bash
tokiwa config show                       # 全項目と出所
tokiwa config show --changed -s llm      # 既定から変わった llm.* だけ
tokiwa config show --db                  # 画面で保存した LLM の上書き（ui）も反映
tokiwa config show --check               # 問題があれば終了コード 1（デプロイ前の確認に）
docker compose -f deploy/compose.yaml exec tokiwa tokiwa config show
```

### YAML の例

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

## 主な設定項目

### 全体・サーバー・DB

| キー | 既定 | 説明 |
|---|---|---|
| `env` | `dev` | `dev` / `prod` / `test`（環境変数 `TOKIWA_ENV`。Docker イメージは `prod`）。`prod` では API ドキュメントが既定で非公開になり、設定ファイルの問題で起動を拒否します |
| `log_level` | `INFO` | ログレベル |
| `server.host` / `server.port` | `0.0.0.0` / `8788` | 待ち受け |
| `server.base_url` | `http://localhost:8788` | 利用者が開く URL（通知のリンクなど） |
| `server.cors_origins` | `["http://localhost:5173"]` | UI を別オリジンから配信する場合のみ。Cookie は使わないので credentials モードは無効（JWT は Authorization ヘッダ。#232） |
| `server.static_dir` | なし | ビルド済み UI（`frontend/dist`）。指定すると `/` で配信 |
| `server.data_dir` | `./data` | データの保存先（署名鍵など） |
| `server.secret_key` | 自動生成 | ログイン（JWT）の署名鍵（32 文字以上）。未設定・空なら `data_dir/secret.key`（権限 0600）に生成・保存。画面から入れた LLM の API キーの暗号化には使わない（専用の `data_dir/llm.key`。2026-12-09 から）ので、ローテーションしても入れ直しは不要 |
| `server.token_ttl_minutes` | 720 | ログインの有効時間 |
| `auth.setup_code_required` | `true` | 初回セットアップ（最初の管理者作成）に、起動ログと `data_dir/setup-code` に出る 1 回限りのコードを要求する |
| `server.max_body_bytes` | 1048576（1 MiB） | リクエストボディの上限。超えると 413。インジェスト以外の全 API に適用 |
| `server.security_headers` | `true` | 全応答に CSP・`X-Frame-Options: DENY`・`nosniff`・`Referrer-Policy: no-referrer` を付ける。プロキシで独自ポリシーを付ける場合やカスタム UI で CSP が合わない場合のみ `false` |
| `server.expose_docs` | 自動 | API ドキュメント（`/api/docs`・`/api/openapi.json`）を認証なしで公開するか。未設定なら `env=prod` では公開せず、それ以外では公開する。`true` / `false` を書けばそれが優先 |
| `server.max_ingest_body_bytes` | 33554432（32 MiB） | `/api/v1/ingest/` のボディ上限。超えたバッチは 413 になり、Gate / エージェントはそのバッチを**破棄**する。`batch_size` を大きくする場合は合わせて上げる |
| `server.ingest_events_per_second` / `server.ingest_bytes_per_second` | 0 / 0（無制限） | **トークンごと**の ingest の上限（events/秒・bytes/秒。トークンバケット、ワーカーごと）。超えると 429 + `Retry-After`。既定 OFF（障害復帰後のエージェント / Gate がバッファを一気に送るため）。バッチが 1 回でバーストを超えても、赤字で受け付けて返済時間を待たせる（#231） |
| `server.ingest_burst_seconds` | 10 | 上のバケットの大きさ（レート × 秒） |
| `server.ingest_retry_after_seconds` | 30 | DB が書き込めないとき ingest が返す 503 の `Retry-After`（秒）。Gate は 429 / 503 の `Retry-After`（上限 300 秒）を読んで待つ（#171） |
| `auth.login_max_failures` | 5 | 同じユーザー名 × 送信元 IP のログイン失敗がこの回数に達すると、一時的に拒否（429）。0 で無効 |
| `auth.login_max_failures_per_ip` | 30 | 1 つの送信元 IP からの失敗（ユーザー名を問わない。パスワードスプレー対策）の上限。0 で無効 |
| `auth.login_lockout_minutes` | 15 | 上の 2 つを数える時間窓（分）。古い失敗が窓から外れると解除 |
| `auth.password_hash_concurrency` | 4 | 同時に計算するパスワードハッシュ（scrypt）の数 |
| `database.url` | `sqlite+aiosqlite:///./data/tokiwa.db` | PostgreSQL は `postgresql+asyncpg://user:pass@host/db` |
| `database.auto_upgrade` | false | DB のスキーマが古い版のとき、起動時に移行を実行する（既定は起動を止め、`tokiwa db upgrade` を待つ。先にバックアップを取るため）。版管理の導入前の DB は設定に関係なく自動で上がる |

### LLM（`llm.*`）

[LLM の設定とコスト](LLM) を参照してください。主なもの: `provider`、`anthropic_api_key`（または環境変数 `ANTHROPIC_API_KEY`）、
`openai_base_url` / `openai_api_key`、`model_fast` / `model_deep`、`daily_budget_usd`、`output_language`、`redaction.*`。

### 検知（`detection.*`）

| キー | 既定 | 説明 |
|---|---|---|
| `disabled_detectors` | `[]` | 無効にする検知器の ID |
| `sigma_rule_dirs` | パッケージ位置から解決（ソースでは `<リポジトリ>/rules/sigma`、Docker イメージでは `/app/rules/sigma`） | Sigma ルールの置き場所。起動時の作業ディレクトリには依存しない。見つからないディレクトリは起動時に ERROR ログ。相対パスを指定した場合は作業ディレクトリ → `backend/` の順に探す |
| `dedup_window_seconds` | 300 | 同じアラートをまとめる時間幅（最後のヒットからのスライディング窓） |
| `dedup_max_merge_seconds` | 86400 | 最初に見た時刻からこの秒数（既定 1 日）を超えたら、同じ指紋でも新しいアラートにする（0 = 上限なし）。新しいアラートは再トリアージ（medium 以上は LLM 1 回）・再通知される。続く攻撃の毎日の再通知を間引くのは通知側の仕事（既知の影響） |
| `web.fingerprint_split` | none | `severity` / `signature` にすると、Web 署名アラートを最も重いヒットの重大度 / 署名ごとに分ける（偵察と攻撃が別アラートになる。アラートが増える） |
| `llm_app_paths` | `/api/chat`, `/v1/chat/completions`, `/chat` | プロンプトインジェクションの監視対象とする HTTP パス |
| `session_idle_timeout_seconds` | 1800 | この時間アクセスがなければ別セッションとみなす |
| `campaigns_enabled` / `campaign_prefix_v4` / `campaign_prefix_v6` | true / 24 / 64 | 同じ接頭辞・同じ宛先ホスト・同じ種類のクライアントのアクセスを 1 つのキャンペーンにまとめる（ADR-0008）。Web アラートの重複排除・インシデントの相関・対処提案の集約に使い、AI 判定には使わない |
| `asn_csv_files` / `asn_attribution` | 未設定 / 空 | ASN の表示（Issue #250）。運用者が置いた IP→ASN の CSV（IP2Location LITE ASN 形式）のパスの一覧と、UI がデータの横に出すクレジット行。TOKIWA は ASN データを同梱もダウンロードもしません。データのライセンスは運用者の責任です。読み込めないときは起動を止めずにログへ ERROR を出し、ASN は空のままです。ASN は表示専用で、相関・インシデントの統合・対処の根拠には使いません |
| `prefix_rotation_enabled` / `prefix_rotation_window_seconds` / `prefix_rotation_min_addresses` | true / 600 / 16 | 同じ IPv6 /64 の異なるアドレスが窓の中にこの数以上あれば、アドレスを回している（自動化の兆候）として検知 `net.prefix_rotation`（有効にした場合は low、4 倍で medium。既定は観察モードで info、次の行）。多数のホストが入る /64（社内 LAN・共有ホスティング）では誤検知しうるので、しきい値を上げるか許可リストに入れる。イベントの `source.ip_prefix`（IPv4 /24・IPv6 /64）はサーバー側で付け、送信側の値は破棄する |
| `prefix_rotation_observe_only` | true | 観察モード。しきい値は実測ではないので、既定では `net.prefix_rotation` のアラートはすべて info（インシデントを作らず、提案も LLM トリアージも走らない。アラート自体は残る）。`details.severity_if_enforced` に「有効なら low / medium」を残し、タグ `observe_only` が付く。数値が合うと分かったら `false`（low / medium）にする |
| `ai_agent_threshold` | 0.7 | AI エージェントと判定する AI スコアのしきい値 |
| `max_future_skew_seconds` | 120 | センサーの時計が進んでいても許す秒数。これより未来の時刻のイベントは受信時刻に置き換え、タグ `clock_skew` とラベル `ingest.original_timestamp`（元の時刻）を付ける（監査ログ `ingest.clock_skew` はトークンごとに 10 分に 1 回）。過去の時刻（遅延・再送）はそのまま |
| `sensor_clock_window_seconds` | 600 | センサー・データセットごとの時計のずれ（イベント時刻 − 受信時刻）の最大値を取る窓。`GET /api/v1/sensors/status` と検知 `sensor.clock_skew` が使います。メモリ内でワーカーごと、再起動で空になります |
| `sensor_clock_alert_enabled` | true | 時計のずれの検知 `sensor.clock_skew` を使うか |
| `sensor_clock_alert_after_seconds` | 300 | ずれが `max_future_skew_seconds` を超え続けてからアラートを出すまでの秒数（サーバーの時計） |
| `sensor_clock_alert_behind` | true | 遅れ方向（時計が遅い、または配送が遅れている。サーバーからは区別できない）も低重大度で出すか。進み方向は確実なので常に出ます |
| `token_monitor_enabled` / `token_monitor_window_seconds` | true / 300 | 取り込みトークンごとの振る舞いの監視（監査 #40）。ウィンドウごとに件数・dataset・センサー ID を数え、いつもと違えばアラート `sensor.token_anomaly`（送信元 IP なし = 対処の提案にはつながらない） |
| `token_monitor_warmup_windows` | 12 | この数のウィンドウを見てから判定を始める（それまでは学習のみ）。状態はメモリ上で、再起動で学習し直す |
| `token_monitor_spike_factor` / `token_monitor_min_events` | 10 / 1000 | 1 ウィンドウの件数が平均のこの倍以上、かつこの件数以上で「量の急増」（medium）。止まっていたエージェントが溜まった分を送ったときも鳴るので、まずエージェントを確認する。初めての dataset（Gate スコープの無いトークンの `gate.*` / `deception.*` は high）・初めてのセンサー ID も medium で報告 |
| `max_live_sessions` | 4096 | メモリ上に保持するセッション数の上限。溢れたら 1 リクエストだけの低スコアのセッションから追い出し、AI 判定・カナリア・デコイの証拠があるセッションは最後に回す。追い出しが多いと WARNING ログ（1 リクエストのクライアントの大量送信でセッションの特徴量をリセットされる恐れ）。通常の負荷で出るなら上げる |
| `fp_suppress_hours` | 168 | アラートを「誤検知」にしたとき、同じ指摘（同じルール・一致内容・パス・送信元 IP）の再発を抑制する時間。再発は元のアラートの件数に加算され、新しいアラート・LLM トリアージ・通知は起きない。新しい署名や重大度の上昇は通常どおり発報。0 で自動の抑制なし。抑制の一覧と解除は API `GET/POST /api/v1/alert-suppressions` |
| `allowlist_max_hours` | 720 | 許可済みの脆弱性診断・負荷試験の送信元 CIDR を宣言する許可リスト（admin が API で作成。期間必須）の最長期間。許可リスト中のアラートは info で記録だけされ、トリアージ・通知・インシデント・対処提案には乗らない |
| `web.*` | — | Web 系のレート検知のしきい値（エラーの連発、ログイン失敗、フラッドなど） |
| `web.max_inspect_chars` / `web.inspect_tail_chars` / `web.max_params` / `web.max_headers` / `web.max_json_leaves` / `web.max_json_depth` / `web.max_multipart_parts` | 8192 / 4096 / 64 / 64 / 128 / 16 / 32 | Web 署名検知の検査上限。個数の上限を超えたパラメータ・ヘッダ・JSON の値・multipart のパートは捨てずにまとめて検査する。1 つの値は先頭 `max_inspect_chars` 文字 + 末尾 `inspect_tail_chars` 文字（合計までなら全体）を検査し、その間は検査しない（普通の文章を前置きして押し出す回避を防ぐ。`inspect_tail_chars=0` で先頭だけ）。上限に達するとアラートの `details.inspection_truncated` とタグ `inspection-truncated` に残り、間が詰め物（同じ文字の繰り返し・空のダミー要素）なら `web.inspection_evasion`（low）が出る。検査の長さに比例して CPU を使う（約 1 ms / KiB）。Gate の `gate.capture_field_chars` / `gate.capture_tail_chars` はこれ以上にしておく |
| `web.inspect_custom_headers` / `web.extra_framing_headers` | true / `[]` | アプリ固有のヘッダ（X-Tenant-Id など）も SQLi・XSS・トラバーサル・コマンド注入の検査対象にする。Accept・Sec-*・If-*・トレース系などのフレーミング系ヘッダは対象外で、`extra_framing_headers` に名前（末尾 `*` で前方一致）を足すと除外を増やせる。false で以前の挙動（User-Agent・Referer・X-Forwarded-* などだけ） |
| `web.max_decode_rounds` | 8 | 1 つの値に対する URL / HTML / JS のデコードを繰り返す最大回数（多重エンコード対策。値が変わらなくなった時点で止まる） |
| `web.header_count_low` / `web.header_count_medium` | 40 / 64 | 1 リクエストのヘッダ行数がこれを超えたら `web.header_anomaly` を low / medium で出す（ヘッダを大量に足して検知に要るヘッダを捕捉から押し出す手口の検出）。ブラウザは 10〜25 行程度で、CDN やロードバランサが 1 段ごとに数行足す。正規のリクエストで鳴るなら上げる。0 でその段を無効 |
| `web.api_signal_window_seconds` | 600 | API 型攻撃の弱い検知（権限系フィールド名）が「同じ接続元が直前に別の API 攻撃の形を出した」と数える時間（秒） |
| `web.nosql_operators` / `web.nosql_credential_fields` / `web.nosql_generic_severity` | 演算子 25 種 / パスワード・トークン系 18 種 / low | NoSQL 演算子注入（`$ne` `$regex` `$where` など）の検知。認識する演算子、認証情報とみなすフィールド名、演算子単体のときの重大度（low / medium）。演算子は REST の通常構文でも使われるので単体は low、認証情報フィールドやログイン系パスと組み合わさると high / medium |
| `web.mass_assignment_fields` / `web.mass_assignment_severity` | role, isAdmin, permissions など 15 種 / low | POST / PUT / PATCH の本文・パラメータに「自分の権限を書き換えるフィールド」がある（mass assignment）ときの検知。フィールド名だけを見るので管理画面の正規の操作でも鳴りうるため既定は low で、NoSQL 演算子やプロトタイプ汚染など別の API 攻撃の兆候と同じ要求、または直前に同じ接続元が出していたときだけ medium に上がる。自分の API が使う名前は一覧から外す |
| `web.graphql_max_batch` / `web.graphql_max_aliases` | 20 / 15 | GraphQL の配列バッチ（1 要求に詰めた操作数）と、1 操作内で同じフィールドに付けた別名の数のしきい値。超えると `web.graphql_abuse`（ログイン等の操作を含めば high、それ以外は medium）。ログイン試行を 1 要求に詰めてレート制限を避ける手口の検知。既定値は実測ではなく推定なので、自社クライアントの実際のバッチ数を見て調整する |
| `web.redirect_params` / `web.redirect_trusted_hosts` | next, redirect_to, returnUrl, continue など 24 種 / `[]` | オープンリダイレクト（`?next=//evil.example/` など）の検知で見るパラメータ名と、リダイレクト先として許すホスト。要求の Host と同じホストは常に許す。リバースプロキシで Host が書き換わる構成や、SSO で別ドメインへ戻す設計のときは、そのドメインを `redirect_trusted_hosts` に入れる。素の `url=` は既定の対象外（共有ダイアログなどで外部 URL が普通に来るため） |
| `web.host_allowed` | `[]` | このアプリが受けるホスト名（完全一致または親ドメイン。例 `example.com` は `login.example.com` も含む）。設定すると、`Host` や `X-Forwarded-Host` がこの外の値のとき `web.host_header_poisoning`（パスワードリセット汚染など）が鳴る。空のままでも、Gate に直接届いた要求（信頼プロキシ経由でない）が `X-Forwarded-Host` で Host と違う名前を名乗ったときは鳴る。前段のプロキシを `gate.trusted_proxies` に入れていない構成では、そのプロキシ経由の全要求が該当してしまうので、信頼プロキシに設定するか、この一覧に自社のホスト名を入れる |
| `web.bola_window_seconds` / `web.bola_min_ids` / `web.bola_min_ids_mixed` / `web.bola_denied_statuses` | 300 / 30 / 12 / [403, 404] | ID の連番列挙（`/api/orders/1000`〜`1059` を順に叩く、他人のオブジェクトへのアクセス確認 = BOLA / IDOR）の検知。同じ接続元（キャンペーン → セッション → IP の順）が同じ URL の型で、窓（秒）の間に違う ID を `min_ids` 個以上連番で、または 403/404 と成功が混ざって `min_ids_mixed` 個以上試すと `web.bola`（medium、403 が多ければ high。ただし high はログイン済み = Cookie や Authorization ヘッダ付きのときだけで、Gate が見て Cookie も Authorization も無いアクセスは `web.bola_unauthenticated_severity`（既定 low）。アクセスログ由来は最大 medium）。同じ NAT の利用者は 1 つの接続元として数えられる。既定値は実測ではなく推定 |
| `web.bola_unauthenticated_severity` | `low` | 資格情報ヘッダが 1 つも無い呼び出し元（Gate のイベントのみ。high にはならない）の ID 列挙の重大度。`info` = 公開カタログが中心の組織（インシデントを作らない）、`low` = 既定、`medium` = ログイン無しで個人情報を返す API（連番の請求書 URL など認証なしの IDOR）がある組織 |
| `web.bola_exclude_path_regex` / `web.bola_max_tracked` | `""` / 4096 | `web.bola` が数えない URL（正規表現、大小無視。公開カタログのクロールなど連番で正常に叩かれる場所を除く）と、メモリに持つ（接続元, URL の型）の最大数 |
| `web.upload_dangerous_extensions` | php 系・phtml・phar・jsp 系・asp/aspx 系・cfm・shtml など 27 種 | ファイルアップロード（multipart のファイル名）で「サーバーが実行しうる」とみなす拡張子（ドットなし・小文字）。`shell.php`・`a.jpg.phtml`・`a.php.jpg`・`.htaccess` などで `web.dangerous_upload`（high）が鳴る。開発者向けのファイル管理画面で `Default.aspx` などを置く運用なら、その拡張子を外す |

### トリアージ・相関（`triage.*`）

| キー | 既定 | 説明 |
|---|---|---|
| `auto_triage` | true | アラートを自動で LLM トリアージする |
| `min_severity_for_llm` | `medium` | LLM に回す最低重大度 |
| `escalate_confidence_below` | 0.6 | 軽量モデルの信頼度がこれ未満なら上位モデルへ |
| `escalate_severity` | `high` | この重大度以上は上位モデルへ |
| `max_concurrent` | 4 | 同時トリアージ数 |
| `incident_window_minutes` | 60 | アラートを同じインシデントに束ねる時間幅 |
| `max_evidence_events` | 25 | LLM に渡す証拠イベントの最大数 |
| `evidence_block_chars` / `evidence_event_max_chars` | 40000 / 4000 | LLM に渡す証拠イベント全体の文字数予算と 1 件あたりの上限。予算は件数で公平に分け、ヘッダ名などで 1 件が膨らんでも他のイベントの path / query / body が切り捨てられない。収まらないイベントはプロンプトからも、LLM が引用できる証拠 ID からも外れる。ゲートウェイの入力上限が小さいときは自動で縮む |
| `campaign_min_ips` | 4 | 証拠に同じキャンペーンのアドレスがこの数以上あれば、遮断等を接頭辞 1 件で提案する（自動承認されない） |
| `sweep_max_per_run` / `sweep_interval_seconds` | 20 / 60 | 判定が付かないまま残ったアラート（再起動・処理中の停止）を重大度の高い順に拾い直す件数と間隔（0 で無効）。滞留数は `/api/v1/system/info` の `triage_backlog` |
| `block_requires_corroboration` / `corroboration_window_hours` | true / 24 | `block_ip` の提案（LLM・ルール判定のどちらも）に裏付けを求める。裏付け = デセプション / AI カナリアのトリップ、アクター判定が `automated_scanner` か `ai_agent`、または攻撃のアラートが **2 つ以上の異なる経路**（route key）にまたがること。なければ `rate_limit` に下げ、理由に「裏付けなし」と書く（分析者が手で遮断を作ることは今までどおりできる）。アラートの件数・ルールの種類数は裏付けにしない。経路は、送信元（キャンペーンなら構成アドレス）の過去 `corroboration_window_hours` 時間のアラートとインシデントのアラートから数える。`false` で従来の「critical 1 件でも `block_ip`」に戻る |
| `no_proposal_cidrs` | `[]` | 検知・記録はするが **対処を提案しない** 送信元の範囲（CIDR / IP のリスト）。既定は空: 内部の送信元も本物の横展開でありうるので、RFC 1918 を既定では外さない。分析者が手で提案することはできる |

### 対処（`response.*`）

| キー | 既定 | 説明 |
|---|---|---|
| `auto_approve_enabled` / `auto_approve_actions` | false / `[]` | 自動承認（両方の設定が必要） |
| `auto_approve_llm_proposals` | false | `true` にすると LLM の提案（`proposed_by=llm`）も自動承認の対象になる。既定は人間の承認待ち |
| `auto_approve_cooldown_minutes` | 1440 | 人間が却下・取り消した種類 + 対象は、この時間（分）自動承認しない（0 で無効） |
| `default_ttl_minutes` / `max_ttl_minutes` | 60 / 10080 | TTL の既定と上限 |
| `protected_cidrs` | `127.0.0.0/8`, `::1/128` | 絶対に対象にしない範囲 |
| `shared_cidrs` | `100.64.0.0/10`、RFC 1918、`fc00::/7` | 多数の利用者が共有しうる範囲（CGNAT・社内 NAT・プロキシ）。重なる対象への対処は自動承認せず警告を付ける（人間は承認できる）。CDN・クラウドの出口は同梱しないので、必要なら提供元の最新の公開レンジを追加 |
| `gate_silence_minutes` / `enforcement_grace_seconds` | 10 / 60 | ポリシーを取りに来なくなった Gate を検知 `sensor.gate_silent` で、遮断の実行後この秒数を過ぎても Gate が遮断対象に 2xx/3xx を返した場合を `response.block_not_enforced` で知らせる（0 で無効） |
| `protect_server_addresses` | true | サーバー自身の IP を保護 |
| `block_private_targets` | false | プライベートアドレスを対象にすることを禁止（管理網の保護） |
| `default_rate_limit_rpm` / `default_tarpit_delay_ms` | 60 / 2000 | レート制限・tarpit の既定値 |
| `nftables_enabled` | false | nftables による遮断 |
| `webhook_urls` / `webhook_allowed_hosts` / `webhook_block_private` | `{}` / `[]` / true | 対処としての Webhook の送信先と SSRF 対策 |

### デセプション（`deception.*`）・インテリジェンス（`intel.*`）

[デセプション（Mirage）](Deception) と [脆弱性インテリジェンス](Threat-Intel) を参照してください。

| キー | 既定 | 説明 |
|---|---|---|
| `deception.gate_derive_key` | 未設定 | 設定すると Gate ポリシーからハニートークン・カナリアの値が外れ、Gate が派生させる（監査 #233）。16 バイト以上の 16 進。**サーバーと全 Gate の両方**に同じ値を、環境変数か `TOKIWA_DECEPTION__GATE_DERIVE_KEY_FILE` で渡す。未設定のあいだは起動ログと `/api/v1/health` が警告 |
| `deception.gate_derive_old_keys` | 未設定 | 旧鍵（カンマ・空白区切り）。サーバー側のみ。ローテーション前に配った値を検知し続ける |
| `deception.canary_styles` | `["instruction", "discovery"]` | 使う隠しテキストの型。`instruction` = AI エージェント宛ての指示（従ったら AI とほぼ断定）、`discovery` = 何も頼まない開発メモ風（使われたら high、単独では AI と判定しない）。環境変数は `TOKIWA_DECEPTION__CANARY_STYLES`（JSON リスト）。詳しくは [デセプション](Deception) |
| `deception.canary_per_response` | true | HTML に挿し込む隠しテキストの型・文面・値を応答ごとに変える。値が使われたとき、どの応答で読まれたかをたどれる。false で 1 つの固定の文面と値（ページの変化を監視している場合など）。配布済みの値は false でも検知し続ける。詳しくは [デセプション](Deception) |
| `deception.html_injection_exclude_paths` | `[]` | 隠しテキストを注入しないパスの接頭辞（`/docs/` はディレクトリ、`/feed` は前方一致。`/` で始め、`*`・`?`・`#`・空白は不可、`/` だけも不可）。Gate が正規化した要求パスで照合し、一致したページは加工もバッファもしない。「検索クローラだけ除外」は意図的に無い（UA は自己申告）。環境変数は `TOKIWA_DECEPTION__HTML_INJECTION_EXCLUDE_PATHS`（JSON リスト） |
| `deception.link_preview_passive` | true | URL（パス・クエリ）だけが根拠のデコイ / ハニートークン / 迷路のトリップを、`Sec-Fetch-*` 無しでリンクプレビュー bot を名乗る UA が取得した場合に「受動」（medium、AI と断定しない）にする。UA は自己申告なので critical を medium に下げられる。false で従来どおり（critical） |

### Gate（`gate.*`）・Agent（`agent.*`）

| キー | 既定 | 説明 |
|---|---|---|
| `gate.upstream` | `http://127.0.0.1:3000` | 転送先 |
| `gate.listen_host` / `gate.listen_port` | `0.0.0.0` / 8080 | 待ち受け |
| `gate.server_url` | `http://127.0.0.1:8788` | TOKIWA サーバー |
| `gate.server_ca_file` / `gate.verify_tls` | なし / true | サーバー証明書を発行した CA の PEM（公開 CA の代わりにこれだけを信頼。Gate は `SSL_CERT_FILE` を読まない）/ 証明書検証の有無（false は検証用だけ） |
| `gate.server_client_cert` / `gate.server_client_key` | なし | 相互 TLS 用のクライアント証明書と鍵（同じ PEM なら鍵は省略可） |
| `gate.policy_public_key` / `gate.policy_public_key_file` | なし | サーバーのポリシー署名鍵（`ed25519:...`。複数はカンマ区切り、ファイルは 1 行 1 鍵）のピン留め。あると署名のない・違う鍵のポリシーを拒否する。`tokiwa gate policy-key` で取り出す。`mldsa65:<指紋>` を足すと Ed25519 と ML-DSA-65 の **両方** の署名を要求する（ハイブリッド） |
| `gate.allow_insecure_server` | false | 非ループバックへの平文 `http://`（または `verify_tls=false`）の起動時警告を止める（`TOKIWA_STRICT_CONFIG=1` なら通常は起動拒否）。経路が私的（compose ネットワーク・VPN）なときだけ |
| `gate.ingest_token` | なし | API トークン（scope: ingest + gate） |
| `gate.token_file` | なし | API トークンのファイル。変更時と 401 受信時に読み直す（ローテーション時に再起動不要）。読めれば `ingest_token` より優先 |
| `gate.capture_body_bytes` | 4096 | 捕捉するボディの先頭バイト数 |
| `gate.capture_field_chars` / `gate.capture_tail_chars` | 8192 / 4096 | パス・クエリ・ヘッダ値（とボディ）で残す先頭 / 末尾の文字数。超えた間は省き、`gate:truncated` とラベル `gate.truncated` に省いた量を残す。サーバーの検査範囲（`detection.web.max_inspect_chars` / `inspect_tail_chars`）と同じ値にしておく。`llm.redaction.max_field_chars` とは別 |
| `gate.capture_omit_fields` | `[]` | **値を保存しない項目の名前**（例 `["name","tel","address"]`）。守りたいアプリの氏名・電話番号・住所などの欄を、フォーム・クエリ・JSON・multipart の名前で指定する。イベントには名前と値の形（`[REDACTED:field:le16:digit-symbol]`）だけが残り、上流へ転送する要求は変わらない。大文字小文字・`_`・`-` は区別せず、`address` はその下の項目も含む。`user[tel]` や `na*` のような書き方は起動時にエラー。攻撃の形をした値は検知のために残す。限界は [データの取扱い](Data-Handling) を参照 |
| `gate.credential_ref_key` | 未設定 | 設定すると、Gate が要求の資格情報（セッション Cookie・`Authorization`・API キー）の**鍵付きの参照**をイベントに付け、サーバーが同じ IP の利用者を分けて判定できる（値そのものは送らない）。同じ NAT の後ろで何人もが同じスクリプトを使うサイト向け。16 バイト以上の 16 進で、`tokiwa gate derive-key` で**専用の鍵**を作り、環境変数か `TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE` で渡す。同じサイトの前にある**全 Gate に同じ鍵**を入れ、**サーバーには入れない**（`deception.gate_derive_key` と同じ値は拒否される）。参照は同じ人の要求を結び付けられる仮名なので、[データの取扱い](Data-Handling) も参照 |
| `gate.credential_ref_cookies` | `[]` | 上で使うセッション Cookie の名前の追加（例 `["my_session"]`）。`PHPSESSID`・`JSESSIONID`・`sessionid`・`connect.sid` などは最初から入っている。応答のたびに値が変わる Cookie は書かない |
| `gate.trust_forwarded_for` | false | `X-Forwarded-For` を信頼する |
| `gate.max_request_headers` | 100 | ヘッダ行がこれを超える要求は上流へ転送せず 431 を返す（0 で無効） |
| `gate.max_request_header_bytes` | 65536（64 KiB） | ヘッダの合計の大きさ（名前・値・1 行あたり 4 バイト）がこれを超える要求は上流へ転送せず 431 を返す（0 で無効）。大きな Cookie を使うサイトで正規の要求が断られるなら上げる |
| `gate.forward_client_headers` | `[]` | 既定では除去する `X-Real-IP`・`Forwarded`・`CF-Connecting-IP`・`X-Original-URL` 等のうち、そのまま上流へ渡すもの（前段の信頼できるプロキシが付けるものだけ） |
| `gate.protected_paths` | `[]` | 上流に実在するが配ってはいけないファイル（本物の `/.env`・`/.git/` など）。完全一致のパスか `*` で終わる接頭辞（`["/.env", "/.git/*"]`）。一致する要求とその表記ゆれに Gate 自身が 404 を返し（遮断・レート制限中の相手には他のパスと同じ 403 / 429）、上流へは転送しない。サーバーのポリシーとは無関係。全体に一致する `/`・`/*` は警告して無視（`TOKIWA_STRICT_CONFIG=1` なら起動拒否） |
| `gate.not_found_status` / `not_found_body_file` / `not_found_content_type` / `not_found_headers` | `404` / 未設定 / 未設定 / `{}` | 守るパス（`protected_paths`）と deceive の汎用 404 に Gate が返す応答を運用者が決める（上流の 404 に合わせる用）。ステータスは 200 または 400〜499（3xx は不可）、本文ファイルは 64 KiB まで、ヘッダは `Set-Cookie`・hop-by-hop・`Content-Length`・`Content-Type`・`Content-Encoding`・`Date`・`Cache-Control` 系を除く。使えない値や無い／空／大きすぎるファイルは**起動拒否**。全部未設定なら従来の内蔵 404。Gate のローカル設定（サーバーのポリシーには載らない）。応答時間の差は残る（未測定） |
| `gate.cdn_no_store` | false | Gate の前に CDN を置くとき用。Gate 自身が `Cache-Control: no-store` を付ける応答（遮断の 403、deceive の 404、デコイ、上流障害の 502 など）に `CDN-Cache-Control: no-store` と `Surrogate-Control: no-store` も付ける（CDN の設定が `Cache-Control` を上書きする場合向け）。デコイ自身が `Cache-Control` を持つときは付けない。CDN が無いとこれらのヘッダが利用者に届き、Gate の応答だと見分ける手掛かりになるので既定は false |
| `gate.tarpit_max_concurrent` / `gate.tarpit_max_per_client` | 256 / 8 | tarpit で同時に保持する要求の上限（全体 / 同じ IP）。超えた要求は 429。0 で無制限 |
| `gate.trusted_proxies` | `[]` | `X-Forwarded-For` を読む接続元（前段 LB / CDN の IP・CIDR）。空は従来動作（全接続元を信頼）で警告 |
| `gate.body_idle_timeout_seconds` / `gate.body_total_timeout_seconds` | 15 / 120 | リクエストボディの無通信 / 全体の上限。超えると 408。0 で無制限 |
| `gate.max_requests_per_client` | 64 | 同じ送信元 IP の処理中リクエスト数の上限。超えると 429。0 で無制限。LB の背後では `trust_forwarded_for` + `trusted_proxies` が前提（無いと全利用者が 1 アドレスに見える） |
| `gate.inflight_report_seconds` / `gate.inflight_report_max_per_minute` | 15 / 30 | 応答が終わらない要求を、終わる前に 1 回だけ `gate.health`（タグ `gate:in_progress`）で知らせるまでの秒数と、1 分あたりの上限（0 秒で無効、上限 0 で無制限）。`/__tokiwa/health` の `inflight` に処理中の件数と最古の経過秒数 |
| `gate.spool_max_mb` / `gate.spool_dir` | 256 / なし（`<server.data_dir>/gate-spool-<sensor_id>`） | サーバー停止中にメモリ（`--max-queue`）の半分を超えた送信待ちを置くディスクの上限（MiB。0 でメモリのみ）と場所。復旧後に古い順に送る |
| `gate.persist_policy` / `gate.policy_cache_file` / `gate.policy_cache_max_age_hours` | true / なし（`<server.data_dir>/gate-policy-<sensor_id>.json`）/ 168 | 取得したポリシーを保存し、起動時にサーバー不達でも強制する |
| `gate.server_degraded_after_minutes` | 2 | サーバーがポリシーを確認しない状態がこの分数続くと、Gate のヘルス（運用者向けの本文）が `degraded` になる（HTTP は 200 のまま）。0 で無効 |
| `agent.server_url` | `http://127.0.0.1:8788` | TOKIWA サーバー |
| `agent.ingest_token` | なし | API トークン（scope: ingest） |
| `agent.interval_seconds` | 10 | ホストセンサーの収集間隔 |
| `agent.nginx_json_logs` / `caddy_json_logs` / `suricata_eve_logs` / `zeek_log_dirs` | `[]` | 取り込むログ |
| `agent.verify_tls` | true | サーバーの TLS 証明書を検証する |
| `agent.send_cmdline` | false | プロセスのコマンドラインを送る（秘密は送信前に伏字にするが、推測による）。既定では名前・実行ファイル・ユーザーだけ。同梱の検知器と Sigma ルールはコマンドラインを使わない。自作の Sigma ルール（`process.cmdline`）・コマンドライン中のハニートークンの照合・調査画面で使うなら true |
| `agent.max_connections_per_cycle` | 1000 | 1 周期に送る新しい接続の上限（超過分は次の周期へ） |
| `agent.log_timezone` | なし | オフセットの無いログ時刻のタイムゾーン（`Asia/Tokyo`・`+09:00`・`UTC`）。未設定は UTC とみなして警告 |
| `agent.health_report_seconds` | 300 | 読めなかった行・時刻を報告する最短間隔（`agent.health` イベント） |
| `agent.persist_positions` / `agent.positions_file` | true / なし（`<server.data_dir>/agent-positions-<sensor_id>.json`） | ログをどこまで読んだかを送信成功後に保存し、再起動後はその続きから読む（停止中の行を読み落とさない）。ファイルの大きさと先頭 4 KiB のハッシュも保存する（古い形式のファイルもそのまま読める） |
| `agent.retry_after_max_seconds` | 120 | サーバーが 429 / 503 に付けた `Retry-After`（秒または HTTP-date）を待つ時間の上限。ヘッダが無ければ従来どおり指数バックオフ |
| `agent.poison_after_failures` | 3 | 同じバッチが 5xx（502/503/504 を除く）で何周期続けて失敗したら二分割して原因の 1 件を探すか。見つけた「毒イベント」は**破棄**し（ディスクには退避しない）、`agent.health` で ID・種別・dataset・大きさだけ報告する。0 で分割しない |
| `agent.log_stats_seconds` | 60 | ログソースごとの行数・エラー数・欠落バイト数・遅れを `agent.health`（`health.type=stats`）で送る間隔。0 で送らない |
| `agent.heartbeat_seconds` | 60 | 何も送るものが無いまま（サーバーに何も受け付けられないまま）この秒数が経つと、本文なしの `POST /api/v1/ingest/heartbeat` を送ってサーバーに生存を知らせる（`system.sensor_silent` が「静かな」センサーと「止まった」センサーを区別するため）。送信が止まっている間（失敗・`Retry-After` 中）は送らない。0 で送らない。古いサーバーは 404 で、1 時間おきに再確認 |
| `agent.log_catchup_max_polls` | 20 | ログに読み残しがあるとき、`log_poll_seconds` を待たずに続けて読む回数の上限（送信が詰まっている間は待つ）。0 で常に待つ |
| `agent.log_lag_alert_bytes` | 67108864（64 MiB） | ログの遅れ（ファイルの大きさ − 読み取り位置）がこの値以上と報告されたら検知 `sensor.log_lag` を出す（サーバー側）。0 で無効 |

### データの保持・容量（`retention.*`）

保持期間を過ぎたデータは**既定で自動削除**されます（#80）。`0` は無期限。詳しい説明・サイジング・初回の注意は [デプロイ・運用ガイド](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md) の「13. サイジングと保持」にあります（既定値は最初の見積もりで、運用に合わせて調整してください）。

| キー | 既定 | 説明 |
|---|---|---|
| `retention.enabled` | true | 定期パージ全体のスイッチ |
| `retention.events_days` | 30 | イベントの保持日数（`timestamp` と `ingested_at` の両方が古いものを削除） |
| `retention.events_body_days` | 0 | この日数より古いイベントの生ボディ・ヘッダ・`raw` を空にする（0 で無効。行は残す） |
| `retention.actor_sessions_days` | 30 | アクターセッション |
| `retention.llm_calls_body_days` / `retention.llm_calls_days` | 7 / 90 | `llm_calls` の本文を空にする日数 / 行そのものを消す日数 |
| `retention.alerts_days` / `retention.incidents_days` | 180 / 180 | アラート / クローズ済みインシデント |
| `retention.audit_days` | 0 | 監査ログ。**既定で消さない**。容量逼迫でも短縮されない |
| `retention.deception_trips_days` / `retention.access_log_days` | 0 / 0 | トリップ履歴 / 閲覧ログ（既定で消さない） |
| `retention.interval_minutes` | 60 | パージの間隔 |
| `retention.initial_delay_minutes` | 60 | プロセス起動後、最初のパージまでの待ち。この間は削除予定の件数をログに出すだけ |
| `retention.batch_size` / `retention.pause_ms` / `retention.max_run_seconds` | 1000 / 50 / 600 | 1 回に削除する行数 / バッチ間の待ち / 1 回の実行の上限時間 |
| `retention.pressure_free_percent` | 10 | 空きがこれを下回ると `retention.pressure_*` の短い保持に切り替える（本文・ボディから先に削る） |
| `retention.pressure_events_days` / `retention.pressure_events_body_days` / `retention.pressure_actor_sessions_days` | 7 / 1 / 7 | 容量逼迫時のイベント・イベント本文・セッション |
| `retention.pressure_llm_calls_body_days` / `retention.pressure_llm_calls_days` | 1 / 30 | 容量逼迫時の `llm_calls` |
| `retention.max_db_mb` | 0（無効） | DB サイズの上限（MiB）。PostgreSQL ではアプリからディスクの空きが見えないので、これか `disk_path` を設定する |
| `retention.disk_path` | なし | 空きを測るパス（既定は SQLite ファイルのあるディレクトリ） |
| `retention.degraded_free_percent` | 5 | 空きがこれを下回ると**縮退モード**: 新しいイベントを生ボディ・ヘッダ・`raw` なしで保存し、タグ `storage_degraded` を付ける（検知とアラートは続く。0 で無効） |
| `retention.ready_ingest_window_seconds` / `retention.ready_ingest_min_requests` / `retention.ready_ingest_failure_ratio` | 300 / 5 / 0.2 | `GET /api/v1/health/ready` が ingest 失敗率を見る時間窓・最小リクエスト数・しきい値 |

開いているインシデント・提案中や有効な対処・デセプションのトリップの証拠は、どの設定でも削除されません。

### 自己監視（`selfmon.*`）

TOKIWA 自身の不調（センサーの沈黙・LLM 予算・トリアージ滞留）を内部アラート `system.*` にします（#79）。詳しい説明・限界・Prometheus の設定は [デプロイ・運用ガイド](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md) の「14. 監視すべき指標と自己監視」にあります。既定値は最初の見積もり（実運用のデータはまだ無い）です。`system.*` のアラートは、通知チャネルの最小重大度に関係なく、有効なすべてのチャネルに通知されます（`notify.system_alerts_ignore_min_severity`）。

| キー | 既定 | 説明 |
|---|---|---|
| `selfmon.enabled` | true | 自己監視ジョブ全体のスイッチ（起動の 3 分後から `selfmon.check_interval_seconds` ごと） |
| `selfmon.check_interval_seconds` | 60 | ジョブの間隔（下限 10） |
| `selfmon.silence_minutes` | 15 | 一度でも使われた `ingest` / `gate` トークンがこの時間使われなければ `system.sensor_silent`（中）。0 で無効 |
| `selfmon.silence_horizon_hours` | 24 | これより長く黙っているトークンは撤去済みとみなして報告しない（0 で無制限） |
| `selfmon.silence_exclude` | なし | 沈黙を報告しないトークン（名前の fnmatch か ID の一覧） |
| `selfmon.budget_thresholds` | [0.5, 0.8, 1.0] | `llm.daily_budget_usd` に対する直近 24 時間の費用の比率。上向きに越えたとき `system.llm_budget`（50 % info・80 % 中・100 % 高）を 1 件。空で無効 |
| `selfmon.budget_rearm_margin` | 0.05 | 報告済みのしきい値は「しきい値 − この値」を下回るまで再武装しない（比率が行き来しても連発しない） |
| `selfmon.backlog_alert_count` / `selfmon.backlog_alert_age_minutes` | 100 / 30 | 判定待ちのアラートがこの件数以上、または最古がこの分数以上で `system.triage_backlog`（中）。0 でその条件を無効 |
| `selfmon.backlog_rearm_ratio` | 0.5 | 両方がしきい値のこの倍を下回るまで再武装しない |

### 通知（`notify.*`）・コパイロット（`copilot.*`）

| キー | 既定 | 説明 |
|---|---|---|
| `notify.default_webhook_url` | なし | 画面で登録しなくても使える既定の Webhook |
| `notify.default_min_severity` | `high` | 既定 Webhook の最低重大度 |
| `notify.system_alerts_ignore_min_severity` | true | 自己監視のアラート（`system.*`、送信元 IP なし）を、チャネルの最小重大度に関係なく有効なすべてのチャネルに通知する（沈黙したセンサーは自分ではアラートを出さないため）。false で他のアラートと同じくチャネルの最小重大度に従う |
| `notify.public_ui_url` | なし | 通知に入れる UI のリンク先 |
| `notify.language` | `both` | 通知の言語 |
| `notify.dedup_minutes` | 10 | 同じ通知を抑制する時間 |
| `notify.max_per_minute` / `notify.max_concurrent_sends` | 20 / 4 | チャネルごとの 1 分あたりのアラート・インシデント通知の上限（超過分は 1 分後にダイジェストでまとめて送る。承認依頼は対象外。0 で無制限）と同時送信数 |
| `notify.include_summary` | false | LLM が書いた文（インシデントの要約・対処の理由）を通知に載せる。「AI 要約（未検証）」などのラベル付きで、URL は除く（#229） |
| `notify.include_source_ip` | true | 送信元 IP と IP / CIDR の対処対象を通知に載せる（false で `(hidden)`） |
| `notify.allowed_hosts` / `notify.block_private_destinations` | `[]` / true | 送信先の制限（SSRF 対策） |
| `notify.smtp_password_envs` | `[]` | メールの `password_env` に使える追加の環境変数名（既定で使えるのは `TOKIWA_NOTIFY_SMTP_*` / `TOKIWA_SMTP_PASSWORD*`） |
| `notify.smtp_allowed_hosts` / `notify.smtp_block_private` | `[]` / false | SMTP の送信先の制限（社内リレーを考え、プライベート宛ての拒否は既定 OFF） |
| `notify.smtp_allow_plaintext_auth` | false | TLS なしの SMTP 認証を許可する |
| `notify.outbox_enabled` | true | 届かなかった承認依頼を DB に残して再送する（false で従来どおり警告ログだけ） |
| `notify.outbox_give_up_hours` | 24 | 再送を諦めて `failed` にするまでの時間 |
| `notify.outbox_initial_backoff_seconds` / `notify.outbox_max_backoff_seconds` | 30 / 3600 | 再送間隔の初期値（以後 2 倍ずつ、±20 % のゆらぎ）と上限 |
| `notify.outbox_retention_days` | 30 | 送信済み・諦めた・取り消した行を消すまでの日数 |
| `notify.proposal_group_seconds` | 60 | 同じキャンペーン（なければインシデント）の承認依頼を、最初の 1 件の後この秒数のあいだまとめて 1 通で送る（0 でまとめない。既定値は暫定） |
| `copilot.enabled` | true | コパイロット |
| `copilot.tier` | `deep` | 使うモデルのティア |
| `copilot.max_tool_iterations` | 8 | 1 回の質問でツールを使う最大回数 |
| `copilot.min_role` | `analyst` | 会話の作成・送信に必要な最低ロール（`viewer` / `analyst` / `admin`）。1 回の質問で deep ティアを最大 8 回呼び、日次予算は全体共通のため既定で viewer は不可 |
| `copilot.messages_per_minute` | 6 | ユーザーごとの 1 分あたり送信数の上限（0 で無制限）。超えると 429 |
| `copilot.messages_per_day` | 0 | ユーザーごとの 1 日（UTC の 0 時から）の送信数の上限（0 で無制限）。保存済みのメッセージから数えるので、複数ワーカー・再起動でも共通。超えると 429 |
| `copilot.link_allowed_domains` | `.nvd.nist.gov` `.cve.org` `.cve.mitre.org` `.attack.mitre.org` `.cwe.mitre.org` `.capec.mitre.org` `.cisa.gov` `.jvn.jp` `.osv.dev` `.first.org` | 回答中の https リンクをクリックできるドメイン。`example.com` はそのホストだけ、`.example.com` はそのドメインと全サブドメイン（`notify.allowed_hosts` と同じ書式）。管理者はコパイロット画面から実行時に上書きできる（上書きが優先。「既定に戻す」でこの値に戻る） |
| `copilot.block_tool_result_urls` | true | 同じ会話のツール結果（テレメトリ）に現れた URL へのリンクは、許可ドメイン上でもクリック不可にする |

すべての項目は `backend/src/tokiwa/config.py` にあります。Docker 用の例は、リポジトリ直下の `.env.example` を参照してください。
