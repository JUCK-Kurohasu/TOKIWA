> 🌐 **日本語** · [English](Sensors-en) · [中文](Sensors-zh) · [Español](Sensors-es)

# センサーの接続

TOKIWA サーバーはデータを自分で集めに行かず、**センサーが送ってくるイベント** を分析します。
センサーは 3 種類あり、組み合わせて使えます。

| センサー | 見えるもの | 向いている用途 |
|---|---|---|
| **TOKIWA Gate** | HTTP リクエストの全体（**ボディを含む**）とレスポンスの状態 | Web アプリ・API の保護。遮断・デコイも Gate が実行する |
| **TOKIWA Agent** | ホストの待ち受けポート・接続、nginx / Caddy の JSON ログ、Suricata、Zeek | サーバーの監視、既存ログの取り込み |
| **取り込み API（直接）** | 自分で送ったもの（LLM アプリのプロンプトなど） | 独自の連携 |

## API トークン

センサーはユーザーのログインではなく **API トークン** で認証します。

```bash
cd backend
uv run tokiwa token create gate-1 --scope ingest --scope gate   # Gate 用: gate スコープを明示
uv run tokiwa token create agent-web01            # 既定のスコープ: ingest のみ
```

| スコープ | 許可されること |
|---|---|
| `ingest` | イベントの送信（`POST /api/v1/ingest/events`） |
| `gate` | Gate のポリシー取得（`GET /api/v1/gate/policy`） |
| `read` | 予約済み（v0.1 では、このスコープで使える API はまだありません） |
| `metrics` | `GET /api/v1/metrics`（Prometheus 形式の自己監視指標）だけ。管理者が作り、監視用にだけ使う（センサーのトークンと分ける） |

- トークン（`tkw_...`）は **作成時に一度だけ** 表示されます。DB にはハッシュだけが保存されます。
- Web UI の **設定 → API トークン**（管理者のみ）でも作成・失効できます。
- コマンドライン引数で渡すと `ps` で他のユーザーに見えるので、**環境変数またはファイル** で渡してください。
- `--sensor-id` / `--dataset` でトークンを特定のセンサー ID・dataset に **縛れます**（省略時は無制限）。縛ったトークンが
  範囲外の dataset を送るとバッチごと 403、別のセンサー ID を名乗ると許可された ID に置き換えられます。Gate 以外のセンサーの
  トークンは縛っておくのがおすすめです（例: `--sensor-id web01 --dataset nginx.access --dataset 'host.*'`）。
- `--allowed-cidr`（繰り返し可）でトークンを使える **接続元** を縛れます（例: `--allowed-cidr 10.0.4.0/24`）。範囲外からの要求は 403。
  接続元はサーバーから見た相手で、リバースプロキシの背後ではプロキシです（`FORWARDED_ALLOW_IPS` でプロキシを信頼したときだけ
  `X-Forwarded-For` のクライアント）。盗まれたトークンを別の場所から使えなくなります。最後に受け付けた接続元は **設定 → API トークン**
  と `tokiwa token list` に出ます。
- サーバーはすべてのイベントに、送ってきたトークンを `ingest.token` / `ingest.token_id` ラベルとして記録します。
  `gate` スコープの無いトークンから来た Gate 由来のデータ（`gate.*` / `deception.*`）には `ingest.trust=low` が付き、
  **証拠がそれだけのときは自動の対処提案を作りません**（[対処](Response)）。
  偽造イベントで無実の IP を遮断させられないよう、取引先・CDN・自社の出口 IP は `response.protected_cidrs` に入れておいてください。
- サーバーはトークンごとの振る舞いを監視し、いつもより大幅に多い量・初めての dataset・初めてのセンサー ID を送ってきたら
  アラート `sensor.token_anomaly` を出します（送信元 IP なし。設定は `detection.token_monitor_*`、[設定リファレンス](Configuration)）。

## TOKIWA Gate（リバースプロキシ型センサー）

守りたい Web アプリの前に置くリバースプロキシです。アクセスログでは見えないリクエストボディまで捕捉し、
サーバーが配布するポリシー（遮断・レート制限・tarpit・デコイ）を即座に適用します。

```
クライアント ──▶ Gate (:8080) ──▶ 守りたいアプリ
                   │ イベント送信 / ポリシー取得（既定 5 秒ごと）
                   ▼
              TOKIWA Server (:8788)
```

### 起動

```bash
cd backend
export TOKIWA_GATE__INGEST_TOKEN=tkw_...          # または --token-file <path>
uv run tokiwa gate run --upstream http://127.0.0.1:3000 --listen 0.0.0.0:8080 --server http://127.0.0.1:8788
```

利用者は今後 Gate（:8080）にアクセスするように、DNS やロードバランサの向き先を変えます。

### 主な設定

設定の優先順位は「CLI フラグ > 環境変数 `TOKIWA_GATE__*` > `tokiwa.yaml` > 既定値」です。

| 設定 | CLI | 既定 | 説明 |
|---|---|---|---|
| upstream | `--upstream` | `http://127.0.0.1:3000` | 転送先。パス接頭辞も可（`http://app/base`） |
| listen | `--listen host:port` | `0.0.0.0:8080` | 待ち受けアドレス |
| server_url | `--server` | `http://127.0.0.1:8788` | TOKIWA サーバー |
| server_ca_file | `--server-ca-file` | なし | サーバー証明書を発行した CA の PEM。公開 CA の一覧の**代わりに**これだけを信頼する。Gate は環境変数 `SSL_CERT_FILE` を読まないので、社内 CA・自己署名のサーバーに `https://` で繋ぐときに指定する。ファイルが読めないと起動を拒否する |
| verify_tls | `--verify-tls/--no-verify-tls` | true | サーバー証明書を検証する（`agent.verify_tls` と同じ）。false は検証用だけ |
| server_client_cert / server_client_key | `--server-client-cert` / `--server-client-key` | なし | 相互 TLS を要求するサーバー / プロキシ用のクライアント証明書（鍵が同じ PEM なら `key` は省略可） |
| policy_public_key / policy_public_key_file | `--policy-public-key` / `--policy-public-key-file` | なし | サーバーのポリシー署名鍵（公開鍵）のピン留め。設定すると、署名のない・鍵の違う・改ざんされたポリシー（取得分も保存ファイルも）を拒否して最後の正しいポリシーを使い続けます。未設定は検証せず受け入れ（ヘルスは `unverified`、起動時に警告）。取り出し方は下の「ポリシーの署名」 |
| allow_insecure_server | `--allow-insecure-server` | false | `server_url` が非ループバックへの平文 `http://`（または `verify_tls=false`）だと起動時に警告します（トークンが平文で流れ、経路上の誰でもサーバーになりすませるため）。`TOKIWA_STRICT_CONFIG=1` なら起動を拒否。docker 内部ネットワークや VPN など経路が私的なら true にして止めます（同梱の deploy / lab compose は true） |
| ingest_token | `--token-file`（`--token` は `ps` で見えるので使わない） | なし | スコープ `ingest` と `gate` が必要。環境変数 `TOKIWA_GATE__INGEST_TOKEN` でも可 |
| capture_body_bytes | `--capture-body-bytes` | 4096 | 捕捉するリクエストボディの先頭バイト数（0 で捕捉しない） |
| capture_field_chars | （環境変数 / YAML） | 8192 | パス・クエリ・ヘッダ値で、伏字のあとに残す先頭の文字数。`llm.redaction.max_field_chars` とは別 |
| capture_tail_chars | （環境変数 / YAML） | 4096 | 上の値とボディについて、先頭に加えて残す末尾の文字数（ボディはバイト）。0 で先頭だけ。サーバーの `detection.web.max_inspect_chars` / `inspect_tail_chars` と同じ値にしておく。長い値を持つ要求だけ保存が増える |
| capture_omit_fields | （環境変数 / YAML） | `[]` | 値を保存しない項目の名前のリスト（氏名・電話番号などの欄。`TOKIWA_GATE__CAPTURE_OMIT_FIELDS='["name","tel"]'`）。落としたイベントにはタグ `gate:fields_omitted` とラベル `gate.omitted_fields`（指定した名前だけ）が付く。限界は [データの取扱い](Data-Handling) を参照 |
| credential_ref_key | （環境変数 / YAML） | なし | 同じ IP の利用者を資格情報で分けて判定するための鍵（`TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE`）。イベントにはラベル `gate.credential_ref`（種類と 16 桁の参照だけ）が付く。鍵の指紋が `/__tokiwa/health` の `credential_ref_key` に出るので、同じサイトの前の Gate で揃っているか見比べられる。鍵の作り方と注意は [設定リファレンス](Configuration) を参照 |
| credential_ref_cookies | （環境変数 / YAML） | `[]` | 上で使うセッション Cookie の名前の追加 |
| policy_refresh_seconds | `--policy-refresh` | 5.0 | ポリシーを取りに行く間隔（±10% のゆらぎ。下限 0.5）。**承認した遮断が効くまでの遅延の上限は約「この値 × 1.1」**。短くするとサーバーの負荷が増える。サーバーも同じ `TOKIWA_GATE__POLICY_REFRESH_SECONDS` を読み、Gate が途絶えたかの判定（この値の 12 倍、最短 120 秒）に使うので、長くするときはサーバーにも同じ値を設定する。[対処](Response)参照 |
| trust_forwarded_for | `--trust-forwarded-for` | false | `X-Forwarded-For` から送信元 IP を決める（`trusted_proxies` の接続元からだけ。右から読み、信頼プロキシを飛ばす） |
| max_request_headers | —（`TOKIWA_GATE__MAX_REQUEST_HEADERS`） | 100 | ヘッダ行がこれを超える要求は上流へ転送せず 431（0 で無効） |
| max_request_header_bytes | —（`TOKIWA_GATE__MAX_REQUEST_HEADER_BYTES`） | 65536（64 KiB） | ヘッダの合計の大きさ（名前・値・1 行あたり 4 バイト）がこれを超える要求は上流へ転送せず 431 を返す（0 で無効）。大きな Cookie を使うサイトで正規の要求が断られるなら上げる |
| forward_client_headers | —（`TOKIWA_GATE__FORWARD_CLIENT_HEADERS`） | `[]` | 既定では除去するヘッダ（下記）のうち、そのまま上流へ渡すもの |
| protected_paths | —（`TOKIWA_GATE__PROTECTED_PATHS`） | `[]` | 上流に**実在する**が配ってはいけないファイル（本物の `/.env`・`/.git/` など）。完全一致のパスか `*` で終わる接頭辞（`["/.env", "/.git/*"]`）。一致する要求とその表記ゆれに Gate 自身が **404** を返し、上流へは転送しない。サーバーのポリシーとは無関係（サーバーに繋がらなくても効く）。`/` や `/*` のような全体に一致する項目は警告して無視（`TOKIWA_STRICT_CONFIG=1` なら起動拒否） |
| not_found_status / not_found_body_file / not_found_content_type / not_found_headers | —（`TOKIWA_GATE__NOT_FOUND_STATUS` / `_BODY_FILE` / `_CONTENT_TYPE` / `_HEADERS`） | `404` / 未設定 / 未設定 / `{}` | 守るパスと deceive の汎用 404 に返す応答を運用者が決める（上流の 404 に合わせる用）。ステータスは **200 または 400〜499**（200 は SPA 風の上流向け。3xx は出さない）、本文は **64 KiB まで**のファイル、ヘッダは `Set-Cookie`・hop-by-hop・`Content-Length`・`Content-Type`・`Content-Encoding`・`Date`・`Cache-Control` 系を除く。**使えない値・無い／空／大きすぎるファイルは起動拒否**（黙って内蔵ページに戻さない）。全部未設定なら従来の内蔵 404 |
| cdn_no_store | —（`TOKIWA_GATE__CDN_NO_STORE`） | false | Gate 自身の応答に CDN 向けの `CDN-Cache-Control: no-store`・`Surrogate-Control: no-store` も付ける（Gate の前に CDN を置き、CDN の設定が `Cache-Control` を上書きする場合。下の注意を参照） |
| tarpit_max_concurrent / tarpit_max_per_client | — | 256 / 8 | tarpit で同時に保持する要求の上限（全体 / 同じ IP）。超えた要求は 429（0 で無制限） |
| trusted_proxies | —（`TOKIWA_GATE__TRUSTED_PROXIES`） | `[]` | `trust_forwarded_for` 時、`X-Forwarded-For` を読むのは接続元がここに含まれる場合だけ（IP / CIDR。例 `["10.0.0.0/8"]`）。空は従来動作（どの接続元も信頼）で起動時に警告、`TOKIWA_STRICT_CONFIG=1` なら起動拒否 |
| body_idle_timeout_seconds / body_total_timeout_seconds | — | 15 / 120 | リクエストボディが途切れた時間 / 全体の上限。超えると 408 を返し上流接続を解放（タグ `gate:slow_body`。0 で無制限） |
| max_requests_per_client | — | 64 | 同じ送信元 IP の処理中リクエスト数の上限。超えると即 429（タグ `gate:conn_limit`。0 で無制限）。**LB の背後で `trust_forwarded_for` を使わないと全利用者が LB の 1 アドレスに見え、サイト全体で 64 件になる** |
| persist_policy / policy_cache_file / policy_cache_max_age_hours | — | true / `<server.data_dir>/gate-policy-<sensor_id>.json` / 168 | 取得したポリシーを保存し、起動時にサーバーへ繋がらなくても強制する（古すぎる保存は使わない。0 で無制限） |

CLI だけにある運用ノブ: `--upstream-timeout`（30 秒）、`--max-queue`（メモリ上の送信待ちイベントの上限 10,000 件）、`--spool-max-mb`（ディスク退避の上限。既定 256 MiB）、
`--preserve-host / --rewrite-host`、`--access-log`、`--limit-concurrency`（同時接続の上限。超えると 503。既定は無制限）。

### 知っておくべき挙動

- **`--trust-forwarded-for` は信頼できるロードバランサの背後でのみ** 使ってください。付けないと、クライアントが送った
  `X-Forwarded-*` は捨てられ、Gate が観測した値に置き換えられます（送信元 IP の偽装を防ぐため）。
- `X-Real-IP`・`Forwarded`・`True-Client-IP`・`CF-Connecting-IP` など、送信元 IP・スキームを名乗るほかのヘッダと、`X-Original-URL` /
  `X-Rewrite-URL` は **上流へ渡しません**。代わりに Gate が `X-Real-IP` と `Forwarded` に自分が判定した送信元 IP を付けます。
  Cloudflare などの前段が付けるヘッダを上流が読む場合は、`forward_client_headers` に列挙してください（例: `["cf-connecting-ip"]`）。
  クライアントが送っていない `User-Agent` などを Gate が補うこともありません。
- デコイの照合は大文字小文字・末尾の `/` や `.`・`;` 以降・`%5c`（`\`）・二重エンコード・overlong UTF-8（`%c0%af` を `/` として綴ったもの）の違いを同じパスとみなします
  （`/.ENV` や `/.env;x` も `/.env` のデコイに当たります）。こうした変形を含むパスにはタグ `gate:path_anomaly` が付きます。
- **配ってはいけない実在ファイル**（本物の `/.env` や `/.git/`）は `protected_paths` に書くと、Gate が 404 を返し、上流へ転送しません。判定はデコイの照合と同じ正規化（上の変形すべて）で、全メソッドが対象です。判定は遮断・レート制限・tarpit の後なので、遮断中の相手には他のパスと同じ 403、レート制限の枠切れなら 429 が返ります（先に判定すると、遮断中の相手には守るパスだけ 404 になり、守るファイルの一覧を外から数えられてしまうため）。どちらの場合も上流へは転送しません。同じパスがデコイにも載っていれば `protected_paths` が優先され、デコイは返しません。イベントは残り、status 404・タグ `gate:protected_path`・ラベル `gate.protected_path`（一致した項目）が付きます。**限界**: 既定では Gate の 404 ページは上流自身の 404 ページと違って見え、慎重な攻撃者はそれで特別なパスだと推測できます。`not_found_status` / `not_found_body_file` / `not_found_content_type` / `not_found_headers` で上流の 404 に合わせられますが（deceive の汎用 404 も同じ応答になります）、応答は固定で、**応答時間の差**（Gate は上流へ往復しません）は残ります（差の大きさは未測定）。可能なら上流側でもそのファイルを配らないようにしてください（`protected_paths` は配られてしまうのを防ぐ仮想パッチです）。
- Gate 自身が返す応答（遮断の 403、デコイ、上流障害の 502/504 など）には `Cache-Control: no-store` を付けます。Gate の前に CDN を
  置く場合は、CDN が 404 などを強制的にキャッシュする設定になっていないか確認してください。CDN の設定が `Cache-Control` を
  上書きする場合は、`gate.cdn_no_store=true`（`TOKIWA_GATE__CDN_NO_STORE=true`）で `CDN-Cache-Control: no-store` と
  `Surrogate-Control: no-store` も付けられます（既定は付けません。CDN が無いとこれらのヘッダが利用者に届き、Gate の応答だと
  見分ける手掛かりになるため）。
- `Content-Encoding: gzip` / `deflate` の要求ボディは展開してから記録します（タグ `gate:req_encoded`。上流には圧縮したまま送ります）。
  br・zstd は展開できず、タグ `gate:req_encoding_unknown` だけが残ります。
- 捕捉したデータは **送信前に Gate 側でマスク** されます（`Authorization` や `Cookie` などのヘッダ値、
  `password=` などのパラメータ値、トークン・鍵・メールアドレスなど）。
- イベントに残すリクエストヘッダは 64 種類までです。User-Agent・Referer・`Sec-Fetch-*`・`X-Forwarded-*` など検知に使うヘッダは
  位置に関係なく必ず残し、超えた分はタグ `gate:headers_truncated` とヘッダ数（label `gate.header_count`）で分かるようにします。
- **fail-open**: TOKIWA サーバーが止まっても、Gate のプロキシは止まりません（イベントは一時的に溜めて再送します）。
- **送信元 IP**: `trust_forwarded_for` を有効にしたら `trusted_proxies` に前段の LB / CDN のアドレスを列挙してください。列挙した接続元からの
  `X-Forwarded-For` だけを右から読み、信頼するプロキシの分を飛ばした最初のアドレスを送信元にします。IP でない要素（`unknown` など）が
  あればそこで止めます。列挙外の接続元が `X-Forwarded-For` を送ってきた場合は無視し、タグ `gate:untrusted_forwarded_for` を付けます。
- **低速攻撃**: ボディを少しずつ送る要求は 408、同じ IP からの同時要求が多すぎる場合は 429 で切ります。**ヘッダを少しずつ送る攻撃
  （slowloris）は Gate より手前の uvicorn の段階で起きるため Gate では防げません**。インターネットに直接出す場合は、ヘッダの読み取り
  タイムアウトを持つ nginx やロードバランサを前に置いてください。
- **再起動時のポリシー**: 最後に取得したポリシー（遮断・デコイ・カナリア）をファイルに保存し、起動直後にサーバーへ繋がらなくても
  それを強制します。期限の過ぎた項目は外します。Docker では `/data` にボリュームが要ります（`deploy/compose.yaml` の `gate-state`）。
- **サーバーが止まっている間のイベント**: 送信待ちがメモリ上の `--max-queue`（10,000 件）の半分を超えると、古いものから **ディスクの追記ファイル**
  （既定は `<data_dir>/gate-spool-<sensor-id>`、権限 600。上限 `--spool-max-mb` = 256 MiB）へ移し、サーバーが戻ったら **古い順に** 送ります
  （Gate を再起動しても残りは送られます）。書き込めない環境では警告を出してメモリだけで動きます。
- **イベントの破棄**: ディスクの上限（またはメモリの上限）もあふれると、まず普通のページ閲覧（GET/HEAD・2xx/3xx・クエリなし・タグなし）から、
  次に古いものから捨てます。捨てた件数は次にサーバーへ届く送信で `gate.health` イベントとして報告し、検知 `sensor.events_dropped` が出ます。
  読み取れなかった行（クラッシュで欠けたものなど）も同じ報告に含まれます。
- **サーバーが止まっていてよい時間の目安**: 溜められる件数は「メモリ 10,000 件 + ディスク 256 MiB ÷ 1 イベント約 1.2 KB（約 20 万件）」。
  1 秒に 10 件の要求なら約 6 時間、50 件なら約 77 分、監査で測った Gate 単体の上限（650 件）でも約 6 分です。メモリだけ（`--spool-max-mb 0`）なら
  10,000 件ぶん（50 件/秒で約 3 分）です。サーバーの保守・再起動は吸収できますが、長時間の停止には冗長化が要ります。
  ディスクに空きがあることと、退避先を他のユーザーに読ませないことを確認してください（数値は計算上の目安）。
- **ディスク退避の保存データ（平文）**: 退避ファイルには、Gate が伏字にした**後**のイベント（パス・クエリ・ヘッダ・ボディの先頭と末尾・送信元 IP）が
  **暗号化なしで** 入ります。伏字の取りこぼしがあればそのまま残ります。**共有ディスク・バックアップ・同期の対象に置かず**、Gate 専用のローカルな場所
  （Docker では永続ボリューム。`deploy/compose.yaml` は `gate-state` を `/data` に使います。ラボの compose には `/data` の指定が無く、匿名ボリュームになるはず — 実機は未確認）に置いてください。
  Gate は起動時にディレクトリの所有者・権限・ディスクの空き・古いセグメント・別の `sensor_id` の残骸を見て、問題があればログに警告します（内容は出しません。
  `/__tokiwa/health` に要約も出ます）。残っている量は `tokiwa gate spool status`、撤去は `tokiwa gate spool purge`（`--yes` を付けるまでは表示だけ）で。
  **保存時の暗号化は未実装** です（Issue #245 の C）。ディスク全体の暗号化と置き場所・権限・撤去で手当てしてください。詳細は `docs/gate.md` §4。
- **ポリシーの署名**: サーバーはポリシーを Ed25519 鍵で署名して返します（鍵は `data_dir/gate-policy-signing.key`、権限 600、初回に自動作成。バックアップ対象）。
  Gate に公開鍵をピン留めすると、署名のない・違う鍵の・改ざんされたポリシー（保存ファイルも）を拒否し、最後の正しいポリシーを使い続けます。
  公開鍵はサーバーで `tokiwa gate policy-key`（Docker なら `docker compose exec tokiwa tokiwa gate policy-key`）か、管理者の
  `GET /api/v1/gate/policy-key` で取り、**サーバーのコンソールなど信頼できる経路で** Gate の `TOKIWA_GATE__POLICY_PUBLIC_KEY` に設定します。
  設定しない Gate は従来どおり受け入れますが、ヘルスの `policy.policy_signature` は `unverified` になります。鍵を入れ替えるときは、先に新しい鍵を
  Gate のピン留めに足し（旧鍵も残す）、サーバーの鍵ファイルを削除し、全 Gate が新鍵を持ってから旧鍵を外します。
- **ポリシー署名のハイブリッド化（Ed25519 + ML-DSA-65）**: 量子計算機が現実になったときに、長く使う公開鍵から秘密鍵を求められて偽のポリシーに署名される事態に備える、任意の追加です。
  サーバーで `tokiwa gate policy-key --mldsa` を実行すると ML-DSA-65 の鍵（`gate-policy-signing-mldsa65.key`、権限 600。`tokiwa backup` の対象。Ed25519 の鍵と同じく DB と組で保管します）ができ、
  `mldsa65:<指紋>`（公開鍵の SHA-256）が表示されます。Gate のピン留めに `ed25519:<鍵>,mldsa65:<指紋>` と **両方** を書くと、その Gate は **両方の署名が通ったときだけ** ポリシーを受け入れます
  （片方だけ・ML-DSA を剥がした応答・従来のヘッダ形式の応答・別の文脈で作られた署名・指紋の合わない公開鍵はすべて拒否し、最後の正しいポリシーを使い続けます）。
  ML-DSA の署名は約 4.4 KB で応答ヘッダに入らないため、ML-DSA を固定した Gate だけが `X-Tokiwa-Policy-Envelope: 1` を付けて要求し、本文に署名を同梱した形式で受け取ります。
  **ピン留めのない Gate・Ed25519 だけの Gate は何も変わらず動きます**。ML-DSA を使えない環境（古い OpenSSL にリンクした配布パッケージの `cryptography` など）では、ML-DSA を固定した Gate は起動時に分かるエラーで止まります。
  Gate → サーバーの TLS の鍵交換が耐量子（ハイブリッド）かどうかは未確認です。詳細は `docs/gate.md` §5。
- **サーバーと繋がらないとき・ポリシーの異常**: サーバーがポリシーを確認しない状態が 2 分（`gate.server_degraded_after_minutes`）続くと、
  `/__tokiwa/health` の本文が `degraded` になります（運用者向けの本文だけ。HTTP は 200 のまま）。サーバーが戻ると、ポリシーなし・保存ファイル・
  最後のポリシーで動いた時間を報告します。署名の検証失敗・古いポリシーへの巻き戻り・遮断やデコイの一括消失も報告し、サーバーでは
  `sensor.gate_policy_health` のアラートになります（送信元 IP なし。`gate` スコープの無いトークンからの報告は無視）。
- **挿入 HTML・デコイの許可リスト**: ポリシーが全ページに挿入する HTML（AI カナリア）とデコイは、Gate 自身が許可リストで検査します。`<script>` `<iframe>` `<form>`
  `<object>` `<embed>`、`on*` 属性、`javascript:` や外部への URL などは返さず、ポリシーの残りはそのまま強制します。拒否した内容は ERROR ログと
  `/__tokiwa/health` の `policy.content_rejected` / `content_rejections` に出ます。サーバーが既定で作るカナリア・デコイは全部通ります。自分で書いた
  `content_template` の HTML が拒否されることがあります（`<style>`、スクリプト、`id` / `class` 属性など）。
- **隠された攻撃の形**: Gate がマスクや長さの上限で隠した値（Cookie・`X-Api-Key` の中身、上限を超えた部分、取り込み範囲より後ろの本文、`capture_omit_fields` の項目に入ったプロンプトインジェクション）に
  SQLi・XSS・コマンド注入などの形（Authorization や `token=` の JWT は、ヘッダ部だけを読んだ alg none・kid のパス・jku 等の形）があれば、値は送らずに種類だけをラベル `gate.hidden_signals`（例 `sqli@header:cookie`、`jwt_alg_none@header:authorization`）とタグ
  `gate:hidden_signals` で伝え、検知 `web.masked_payload`（medium）が出ます。ヘッダが多すぎる・長すぎるために一部を調べられなかったときは、タグ `gate:hidden_scan_limit` が付きます。`gate` スコープの無いトークンから来たラベルは無視します。
- `token=` や `password:` などの後ろの値は、攻撃の形をしている場合だけ伏字にしません（検知器がそのまま検査できるように。ヘッダ名で伏字にする
  Cookie・Authorization などは対象外）。
- **レート制限の単位**: 範囲（`/24` など）の rate_limit は範囲全体で 1 つの予算です（範囲内でアドレスを回しても増えない）。単一アドレスの
  制限・`max_requests_per_client`・tarpit の枠は、IPv6 では /64 ごとに数えます。
- **fail-static**: ポリシーが取れないときは最後のポリシーを維持します（サーバーを落として遮断を外させる、という抜け道を作らないため）。ただし各遮断の期限（TTL）は Gate 側でも守り、期限を過ぎたものは外します。
- ヘルスチェック: `GET /__tokiwa/health` → `{"status":"ok"}`。ローカル／プライベート IP からは送信統計なども返します。
  その中の `inflight` は **いま処理中の要求の数（`count`）と最も古い要求の経過秒数（`oldest_seconds`）** です。`oldest_seconds` が
  大きいまま減らないときは、上流が詰まっているか、遅い接続を握られています。
- 応答が終わらないままの要求は、終わるのを待たずに知らせます。`inflight_report_seconds`（既定 15 秒。0 で無効）を超えた要求を
  **1 件につき 1 回だけ**、`gate.health`（タグ `gate:in_progress`）のイベントとして送ります（1 分あたり最大 `inflight_report_max_per_minute` = 30 件。
  超えた分は数だけ health に残ります）。要求が終わると通常の `gate.http` イベントも届き、同じ `gate.request_id` で結び付けられます。
  Cookie などの値は通常のイベントと同じく伏字です。tarpit で意図して止めている時間は数えません。
- 未対応: WebSocket（501 を返します）、HTTP/2 の上流、gRPC。Gate は単一プロセス前提です。

## TOKIWA Agent（ホストセンサー・ログ転送）

```bash
cd backend
export TOKIWA_AGENT__INGEST_TOKEN=tkw_...
uv run tokiwa agent run --server-url http://tokiwa.example.internal:8788 \
  --nginx /var/log/nginx/tokiwa.json.log \
  --suricata /var/log/suricata/eve.json
```

| 収集対象 | オプション | 内容 |
|---|---|---|
| ホスト | `--host-sensor`（既定 ON）、`--connections`（既定 ON）、`--interval` | 待ち受けポートの一覧と変化、新しい確立済み TCP 接続、半開き（SYN_RECV）接続の件数サマリ |
| nginx | `--nginx <path>`（複数可） | JSON 形式のアクセスログ（形式はリポジトリの `lab/nginx/tokiwa-json.conf`） |
| Caddy | `--caddy <path>` | JSON アクセスログ |
| Suricata | `--suricata <path>` | `eve.json` |
| Zeek | `--zeek-dir <path>` | ログディレクトリまたは単一ファイル |

- ログは既定で **末尾から** 読み始めます（`--from-beginning` で先頭から）。
- 動作確認には `tokiwa agent once --print`（1 回だけ収集し、送信せずに JSON を表示）が便利です。
- 他ユーザーのプロセス情報を読むには root 相当の権限が必要になる場合があります。
- ポートの初回スナップショットで見つかった待ち受けは、既定（`agent.ports_first_snapshot: info`）では重大度「情報」として
  記録されます（`learn` にすると記録せずに基準として覚えるだけ）。以後、新しい待ち受けが現れると検知されます。
- **コマンドライン**: 既定では送りません（`agent.send_cmdline=false`。監査 #215: 同梱の検知器と Sigma ルールはコマンドラインを
  使わないため）。送るのはプロセスの名前・実行ファイル・ユーザーだけです。自作の Sigma ルール（`process.cmdline` / `CommandLine`）、
  コマンドライン中のハニートークンの照合、調査画面で使うなら `TOKIWA_AGENT__SEND_CMDLINE=true` にします。送る場合、待ち受け・接続の
  プロセスのコマンドラインは送信前にエージェント側で秘密を伏字にします
  （`--password X`・`--api-key X` など名前で分かる引数、`mysql -pX`・`redis-cli -a X`・`sshpass -p X`・`curl -u user:X`・
  `smbclient -U user%X` など代表的なツールのオプション、`*_KEY=X` などの環境変数代入、URL 中の資格情報、署名付き URL の署名（`sig=`・`Signature=`・`X-Amz-Signature=`・`X-Goog-Signature=` の値））。
  位置引数や独自形式でパスワードを渡す次の形も、**そのプログラム名のときだけ**伏字にします（`-p` / `-w` がポートや秒数の
  プログラムには影響しません）: `ldapsearch -w X`（`ldap*` 系）・`rdesktop -p X`・`psexec -p X`・`docker login -p X`
  （`login` サブコマンドのときだけ。`docker run -p 8080:80` は伏字にしません）・`lftp -u user,X`・
  `keytool -storepass X`（`-keypass` なども。`jarsigner` も）・`xfreerdp /p:X`（`/gp:`・`/pth:` も）・`htpasswd -b` / `-nb`
  （最後の位置引数）・`sqlplus user/X@db`・Windows の `net use \\host\share X`・impacket 系スクリプト
  （`secretsdump.py`・`psexec.py`・`wmiexec.py`・`impacket-secretsdump` など決まった名前）の `user:X@host`。
  Windows のエージェントがこの形のコマンドラインを実際に送るかは未確認です。プログラム名・
  オプション名・パスは残します。上記以外のプログラムの位置引数のパスワード、`podman login`・`helm registry login`、Java の `-Dxxx.password=X`、
  引用符の中に空白を含む引数、`?key=` の値など、伏字にならないものがあります。
  コマンドライン中のハニートークンは、`send_cmdline=false`（既定）の間は一切照合されません。送る場合も、照合はこの伏字のあとに
  残った値にだけ掛かります（既定の伏字設定での例で、網羅ではありません）。位置引数（上に挙げたプログラム固有の形は伏字なので除く）・独自ヘッダ（`-H "X-Custom: 値"`）・URL の
  パス・`ref=` のような中立な名前のクエリ（`key=`・`code=` も伏字にしないので照合されます）・DB ユーザー名（`htpasswd -b` や `sqlplus user/X@db` のように、
  パスワードだけが伏字になる形でもユーザー名は残ります）・AWS アクセスキー ID は照合されます。秘密を表す名前のオプション・ヘッダ・
  環境変数・クエリ（`--token`・`Authorization`・`AWS_SECRET_ACCESS_KEY=`・`?token=`・`?api_key=` など）の値、URL 中の資格情報
  （`user:pass@` はユーザー名ごと伏字）、署名付き URL の署名は照合されません。
  照合は新しい接続・新しい待ち受けを記録したとき（ホストの初回スナップショットを含む）に掛かります。ただし
  `agent.ports_first_snapshot: learn` のときは、エージェント起動時から待ち受けていたプロセスは照合されません。同じ名前のプロセスが引数だけ変えて
  1 周期以内に再起動し、同じポートを開き直した場合も照合されません（どちらも既知の穴。待ち受けに接続が来れば、その接続イベントで照合されます）。
  コマンドラインに AI カナリアの値が
  あっても「値を観測」の扱いで、AI が指示に従ったとは断定しません。
  TOKIWA 自身のプロセス（`tokiwa gate` / `agent` / `serve`、`python -m tokiwa`）は引数を一切送らず、`tokiwa gate run [arguments withheld]`
  のようにサブコマンドだけを送ります（引数に API トークンが載っていても DB・UI・LLM に届かないように。#214）。
- **新しい接続の上限**: 1 周期の新しい接続が `agent.max_connections_per_cycle`（既定 1000）を超えると、確立済み・外向き・
  プロセスの分かる接続から先に送り、残りは捨てずに次の周期へ回します。超過はポートのスナップショットのラベル
  `connections_truncated` と検知 `sensor.connections_truncated`（中）で分かります（大量のダミー接続で C2 を隠す手口への対策）。
- **半開き接続（SYN_RECV）は件数サマリ**: 半開き接続は 1 件ずつのイベントにせず、周期ごと・ローカルポートごとに 1 件の
  `CONNECTION` イベント（`dataset: host.connections`、`network.state: SYN_RECV`）にまとめます。ラベルは新しく現れた件数
  `syn_recv_new`、そのポートの半開き全体 `syn_recv_total`、送信元の異なり数 `syn_recv_sources`、送信元の例 `syn_recv_sample`
  （多い順に最大 8 件）で、`connection_summary=syn_recv` が目印です。**`source` は空**です（半開き接続の送信元は詐称できるため、
  相関・提案の対象にしません）。SYN フラッドで上の上限を使い切ったり大量のイベントを送ったりしなくなりますが、フラッドの送信元を
  1 件ずつは記録しません（件数と例だけ）。ポートスキャン検知（`net.port_scan`）はサマリの「送信元の例」を 1 ポートへの接触として数えます。
  そのポートの同じ周期の半開き送信元が例より多いと、その中のスキャナーは数えられません。
  **既定動作の変更**: 以前は半開き接続も 1 件ずつの `CONNECTION` イベントでした。また、半開きで一度見えた接続が確立しても報告されない
  不具合も、半開きと確立済みを別々に追うことで直りました。
- **nginx のログ書式**: `log_format ... escape=json` を使ってください（`lab/nginx/tokiwa-json.conf`）。`escape=json` が無いと
  `"` が `\x22` と書かれて JSON として不正になります。エージェントは復号して取り込みますが、警告を出します。
- **ログの時刻**: オフセット付き（ISO 8601 の `+09:00` / `Z`、`$time_local` など）が確実です。オフセットの無い時刻（独自書式、
  Caddy の `wall` など）は `agent.log_timezone`（例 `Asia/Tokyo`・`+09:00`・`UTC`）で解釈します。未設定だと UTC とみなし、
  その件数を警告します（JST のログなら 9 時間ずれます）。不正な値は起動時にエラーになります。
- **読めなかった行**: JSON として読めない行・解釈できない時刻は数えられ、最初はすぐ、以後は最短 `agent.health_report_seconds`
  （既定 300 秒）ごとに警告ログと `agent.health` イベントを送ります。読めない行があると検知 `sensor.log_parse_failures` が出ます。
  `agent.health` は dataset を縛ったトークンでも受け付けられます。
- **起動時の未読量**: 再起動のたびに、ログソースごとに 1 件の `agent.health`（`health.type=startup`）が「前回の停止から読んでいない
  バイト数」（`health.unread_bytes`）を知らせます。停止中にログがローテーションされた・書き換えられた場合は、もう読めない
  バイト数の見積もり（`health.missed_bytes`。下限値で、保存した読み取り位置とファイルの大きさから出します。ローテーション後の
  ファイルが同じディレクトリに `access.log.1` のような名前で残っていれば見つけて報告しますが、エージェントはそれを読みません）を
  添え、1 バイト以上なら検知 `sensor.log_gap_at_start`（中）が出ます。見積もれないとき（古い形式の位置ファイル、ローテーション後の
  ファイルが無い）は `health.missed_known=false` で、警告ログだけです。初回起動で `log_start_at: end` のとき読み飛ばした既存の量は
  `health.skipped_bytes` です。
- **ハートビートと沈黙の検知**: 何も送るものが無いまま `agent.heartbeat_seconds`（既定 60 秒）経つと、エージェントは本文なしの `POST /api/v1/ingest/heartbeat` を送ります（ホストセンサーやログ統計が動いていれば、それが生存の印なので送りません）。サーバーは `ingest` / `gate` トークンの最終使用時刻を DB に持ち、`selfmon.silence_minutes`（既定 15 分）を超えて黙ったセンサーをアラート `system.sensor_silent`（送信元 IP なし）にします。トークンを複数のセンサーで共有すると区別できないので、センサーごとにトークンを分けてください。意図して止めたセンサーは `selfmon.silence_exclude` に入れるかトークンを失効させます。Gate はポリシー取得が生存の印で、途絶は従来どおり `sensor.gate_silent` が報告します（[デプロイ・運用ガイド](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md) §14）。
- **ログソースごとの統計と遅れ**: `agent.log_stats_seconds`（既定 60 秒）ごとに、ソースごとの行数・パーサー例外・読めなかった行・
  読み損ねたバイト数（累計）と遅れ（ファイルの大きさ − 読み取り位置）が `agent.health`（`health.type=stats`）で届きます。
  遅れが `agent.log_lag_alert_bytes`（既定 64 MiB）以上だと検知 `sensor.log_lag`（中）が出ます（大量のログで検知を遅らせる手口や、
  詰まったエージェントに気づけます）。読み残しがあるうちは間隔を待たずに続けて読みます（`agent.log_catchup_max_polls`、
  送信が詰まっている間は待ちます）。最新の統計はサーバーの `tokiwa.sensors.log_source_stats.latest_log_source_stats()` で読めます
  （センサーの状態 API からの公開は別途）。
- **ログの書き換え（copytruncate）**: 読み取り位置を超えて伸びた書き換えも、ファイル先頭 4 KiB のハッシュの変化で見つけて先頭から
  読み直します（以前は大きさが読み取り位置を下回ったときだけ）。ハッシュは再起動後の確認にも使います。
- **送信できないイベント**: サーバーが 429 / 503 に `Retry-After` を付ければ、その時間（`agent.retry_after_max_seconds` が上限）
  待って再送します。同じバッチが 5xx（502/503/504 を除く）で `agent.poison_after_failures` 周期続けて失敗すると、バッチを二分割して
  原因の 1 件を探します。他の部分が受け付けられ、その 1 件が単独でも再度 5xx になり、さらに確認の再送が成功したときだけ、その
  イベントを**破棄**します（サーバー停止・接続エラー・過負荷では破棄しません）。破棄は `agent.health`（`health.type=poison`、
  ID・種別・dataset・大きさのみ。中身は送りません）と検知 `sensor.agent_events_dropped`（中）で分かります。
- **Suricata のアラートの向き**: EVE のアラートの `src_ip` は一致したパケットの向きです。応答方向（`direction: to_client`、
  例: ATTACK_RESPONSE）のアラートでは、接続を始めた側を攻撃者（送信元）にします。ルールの `target` があればそれを優先し、
  ET の `metadata.attack_target` が `Client_Endpoint` なら入れ替えません。判断はラベル `suricata.direction` /
  `suricata.attribution` / `suricata.swapped` に、元の向きは `raw` に残ります。
- **IDS アラートの攻撃側・被攻撃側**: 検知 `net.ids_alert` のアラートは、エンティティ `attacker_ip`（攻撃側）と `victim_ip`
  （被攻撃側）を分けて持ちます（従来の `source_ip` / `dest_ip` / `dest_port` も残ります）。Suricata は上の向きの判定を使った結果です。
  Zeek の notice は `src` が攻撃側だと分かっているもの（`Scan::*`、`SSH::Password_Guessing`、`FTP::Bruteforcing`、
  `HTTP::SQL_Injection_Attacker`）にだけ付けます。`Software::`・`CaptureLoss::`・`SSL::Invalid_Server_Cert`・`Weird::`・
  未知の notice は、`src` が自組織のホストやクライアントのことがあるので **どちらも付けません**（`attacker_ip` が無い＝対処の対象が無い）。

## センサーの時計のずれ

サーバーは受信のたびに、センサー・データセットごとに「イベント時刻 − 受信時刻」を測り、直近 `detection.sensor_clock_window_seconds`（既定 600 秒）の
最大値をずれの推定値にします。`GET /api/v1/sensors/status`（ログイン必須。UI は後続）でセンサーごとの値・状態・いつから超えているか・
受信時に時刻を置き換えた件数を返します。

- **正の値**（進み）は、時計がその値**以上**進んでいる確実な下限です（時計のずれから配送の遅れを引いた値）。
  `detection.max_future_skew_seconds`（既定 120 秒）を超えた時刻は受信時刻に置き換えられ、タグ `clock_skew` が付きます。
- **負の値**（遅れ）は、時計が遅れているか、配送が遅れているかのどちらかで、サーバーからは区別できません（エージェント停止後の遅れの取り戻し、
  ログを先頭から読んだ場合、Zeek の `conn` / Suricata の `flow` のように接続の開始時刻が付く記録も同じに見えます）。窓内で最も新しいイベントの遅れを使うので、
  新しいイベントが 1 件届けばこの値は小さくなります。
- 推定値は**メモリ内の値で、ワーカーごと、再起動で空**です（`observing_since` 以降のみ）。`sensor_id` は、トークンを縛っていなければ送る側が決めるため、追跡する数には上限があります。
- データセットごとに追うので、設定を誤った 1 つのログ（例: オフセットの無い JST のログを UTC と読んでいる）が、ほかのデータセットで
  打ち消されずに見えます。ずれがちょうど整数時間のときは、時計の狂いより **タイムゾーン設定**（`agent.log_timezone`）を疑ってください。
- ずれが `max_future_skew_seconds` を `detection.sensor_clock_alert_after_seconds`（既定 300 秒）超え続けると、検知 `sensor.clock_skew` が
  出ます（進み = 中・確度 0.8、遅れ = 低・確度 0.3。`sensor_clock_alert_behind: false` で遅れ方向は止められます）。送信元 IP は付けないので、
  対処は提案されません。設定は[設定リファレンス](Configuration)の `detection` を参照してください。

## 取り込み API（直接送信・LLM アプリ連携）

独自のシステムからイベントを送るときは、取り込み API を直接呼びます。たとえば社内の LLM アプリで、
ユーザーのプロンプトを TOKIWA に送ってプロンプトインジェクションを監視できます。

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

- 認証ヘッダは `X-Tokiwa-Token: tkw_...` または `Authorization: Bearer tkw_...`。スコープ `ingest` が必要です。
- 1 リクエストあたり最大 **5,000 イベント**。`timestamp` を省略すると受信時刻になります。
- リクエストボディは既定で最大 32 MiB（`server.max_ingest_body_bytes`、超えると 413）。1 つの文字列フィールドが 65,536 文字を
  超えると先頭だけを残して切り詰め、イベントにタグ `truncated` とラベル `tokiwa.truncated`（`フィールド:元の長さ`）を付けます
  （拒否はしません。検知は切り詰め後の値で行われます）。
- `kind` には `http` / `port_snapshot` / `connection` / `ids_alert` / `dns` / `process` / `auth` / `deception` /
  `llm_app` / `custom` などがあります。スキーマの詳細は、サーバーの API ドキュメント（`http://<server>:8788/api/docs`）を参照してください（Docker イメージ（`TOKIWA_ENV=prod`）では既定で非公開。`TOKIWA_SERVER__EXPOSE_DOCS=true` で公開されます）。
- ⚠️ **取り込み API ではサーバー側のマスキングは行われません**（Gate と Agent は送信前にマスクします）。
  直接送る場合は、パスワードやトークンなどの秘密を含めないでください。なお、LLM に渡す直前には必ずマスクされます。

HTTP の JSON チャット（既定で `/api/chat`、`/v1/chat/completions`、`/chat` 宛て）は、Gate 経由であれば
自動的にプロンプトインジェクション検知の対象になります（`detection.llm_app_paths` で変更可）。
