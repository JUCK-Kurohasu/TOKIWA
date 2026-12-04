# TOKIWA Gate — リバースプロキシ・センサー / エンフォーサ

アクセスログでは見えない **リクエストボディ** まで含めて HTTP を捕捉し、サーバーの `GatePolicy` を即時適用する
別プロセス（`tokiwa gate run`）。実装: `backend/src/tokiwa/gate/`。

```
client ──▶ Gate (:8080) ──▶ upstream app
             │  POST /api/v1/ingest/events  (gate.http / gate.deception, X-Tokiwa-Token)
             │  GET  /api/v1/gate/policy    (policy_refresh_seconds ごと)
             ▼
        TOKIWA server
```

## 1. 起動

```bash
cd backend
uv run tokiwa token create gate-1 --scope ingest --scope gate   # 平文は一度だけ表示（既定は ingest のみ）
export TOKIWA_GATE__INGEST_TOKEN=tkw_...          # --token より安全（ps に出ない）。--token-file も可
uv run tokiwa gate run --upstream http://127.0.0.1:3000 --listen 0.0.0.0:8080 --server http://127.0.0.1:8788
```

設定の優先順位: CLI フラグ > `TOKIWA_GATE__*` / `tokiwa.yaml`（`GateSettings`）> 既定値。

| 設定 (`GateSettings`) | CLI | 既定 | 備考 |
|---|---|---|---|
| upstream | `--upstream` | http://127.0.0.1:3000 | パス接頭辞可（`http://app/base`） |
| listen_host / listen_port | `--listen host:port` | 0.0.0.0:8080 | `[::]:8080`, `:8080` 可 |
| server_url | `--server` | http://127.0.0.1:8788 | TOKIWA サーバー。`https://` なら下の TLS 設定が効く |
| server_ca_file | `--server-ca-file` | なし | サーバー証明書を発行した CA の PEM。**公開 CA の一覧の代わりに**これだけを信頼する（curl `--cacert` と同じ）。Gate は `trust_env=False` で `SSL_CERT_FILE` を読まないので、社内 CA・自己署名はここで指定する（監査 #139）。ファイルが無い・読めないと起動を拒否する（黙って公開 CA に戻らない） |
| verify_tls | `--verify-tls/--no-verify-tls` | true | サーバー証明書を検証する（`agent.verify_tls` と同名・同義）。false は誰でもサーバーになりすませるので検証用だけ。起動時に警告 |
| server_client_cert / server_client_key | `--server-client-cert` / `--server-client-key` | なし | サーバー（または前段のプロキシ）が相互 TLS を要求するときのクライアント証明書。鍵が同じ PEM にあれば `key` は省略可 |
| token_file | `--token-file` | なし | 変更（mtime/サイズ/inode）時と 401 受信時に読み直す。空・読めないときは直前のトークンを維持 |
| ingest_token | `--token-file` / env（`--token` は非推奨） | なし | scope `ingest` と `gate` が必要（`token create` の既定は `ingest` のみなので `--scope gate` を明示）。`--token` は引数が `ps`・`docker inspect` に見えるので起動時に警告する（監査 #143、docs/deploy.md §4） |
| allow_insecure_server | `--allow-insecure-server` | false | `server_url` が **非ループバックへの平文 `http://`**（または `https://` で `verify_tls=false`）のとき、Gate は起動時に警告する（API トークンが平文で流れ、経路上の誰でもサーバーになりすませる。サーバーが返すポリシーが保護対象サイトの応答を決める）。`TOKIWA_STRICT_CONFIG=1` なら起動拒否（`trusted_proxies` と同じ型）。docker 内部ネットワーク・VPN など経路が私的なら true にして警告・拒否を止める。ループバックは `localhost` / `*.localhost` / ループバック IP リテラルだけ（名前解決はしない。`http://tokiwa:8788` は非ループバック）。同梱の deploy / lab compose の Gate は明示的に true |
| policy_public_key / policy_public_key_file | `--policy-public-key` / `--policy-public-key-file` | なし | サーバーのポリシー署名鍵（公開鍵）のピン留め（§5「ポリシーの署名」）。値は `ed25519:<base64>`、複数ならカンマ / 空白区切り、ファイルは 1 行 1 鍵。**設定すると**署名のない・鍵が違う・改ざんされたポリシー（取得分も保存ファイルも）を拒否して最後の正しいポリシーを使い続ける。未設定は従来どおり無検証で受け入れ（health / stats は `unverified`、起動時に警告）。鍵が書式エラー・ファイルが無い / 空だと起動を拒否（誤記が黙って検証オフにならない） |
| sensor_id | `--sensor-id` | gate-1 | イベントの `sensor_id` |
| capture_body_bytes | `--capture-body-bytes` | 4096 | 0 で本文捕捉なし |
| batch_size / flush_interval_seconds | `--batch-size` / `--flush-interval` | 100 / 1.0 | |
| policy_refresh_seconds | `--policy-refresh` | 5.0 | ±10% ジッタ |
| trust_forwarded_for | `--trust-forwarded-for` | false | 信頼できる LB の背後でのみ |
| max_request_headers | — | 100 | ヘッダ行がこれを超える要求は上流へ転送せず **431**（`gate:too_many_headers`）。0 で無効。Apache の `LimitRequestFields` と同じ既定 |
| forward_client_headers | — | `[]` | 既定では除去する送信元 IP 系・ルーティング上書きヘッダ（§6）のうち、そのまま上流へ渡すもの。Gate の前段の信頼できるプロキシが付け、上流が読むものだけ（例: Cloudflare 配下で `["cf-connecting-ip"]`） |
| tarpit_max_concurrent | — | 256 | tarpit で同時に保持する要求の上限（全体）。超えた要求は **429**（`gate:tarpit_overflow`）。0 で無制限 |
| tarpit_max_per_client | — | 8 | 同じ送信元 IP から同時に保持する要求の上限。超えた要求は 429。0 で無制限 |

`GateSettings` に無い運用ノブ（`GateOptions`、CLI のみ）: `--upstream-timeout`（30s, 接続 5s）、
`--max-queue`（10000 件）、`--preserve-host/--rewrite-host`（既定は Caddy 同様にクライアントの Host を転送）、
`--access-log`、`--limit-concurrency`（uvicorn の同時接続・タスク上限。超えると 503。既定は無制限）。HTML 注入上限 2 MiB、デコイ時の本文読み取りタイムアウト 5s はコード定数。

ヘルスチェック: `GET /__tokiwa/health` → `{"status":"ok"}`。ループバック/プライベート IP からは
ポリシー版・シッパー統計・処理件数も返す（インターネットには内部情報を出さない）。プロキシもイベント化もしない。

**degraded（#190）**: サーバーがポリシーを確認しない状態（不達・応答の拒否）が `server_degraded_after_minutes`（既定 5 分、0 で無効）続くと、
ループバック/プライベート IP 向けの本文が `"status": "degraded"` と理由（`degraded`）になる。挿入 HTML・デコイの許可リストで一部を拒否している
ときも同様。**HTTP ステータスは 200 のまま**（Docker の HEALTHCHECK と compose スモークはステータスコードを見る。サーバーが止まっただけで
Gate を再起動させると悪化するため）。インターネットからは常に `{"status":"ok"}`（「サーバーから切り離せた」と攻撃者に教えない）。
サーバーが再び応答すると、60 秒以上続いた不達について「ポリシーなし / 保存ファイル / 最後に取得したポリシー」で動いた時間と原因を
`gate.health` イベント（`health.policy_event=outage`）で送る。

**ポリシー経路の報告（#139 (5)・#190）**: Gate は次を `gate.health` イベント（ラベル `health.policy_event`）で送り、サーバーの検知
`sensor.gate_policy_health` がアラートにする（送信元 IP なし＝対処提案に繋がらない。`gate` スコープの無いトークンから来た報告は無視）。
`rejected`（署名の検証に失敗、high）、`rollback`（`generated_at` が使用中より古い。署名が有効なまま古い応答を再送された場合やサーバーの時計の
巻き戻り、high）、`purge`（使用中の遮断 5 件以上のうち 9 割以上、またはデコイ全部が一度に消えた。サーバー側の一括取り消しでも起きる、medium）、
`content_rejected`（許可リストで一部を拒否、low）、`outage`（上記。ポリシーなしが 1 分以上なら medium、それ以外は low）。`rollback` と `purge` は
報告だけで、ポリシーはそのまま適用する（時計を直したサーバーで Gate が固まらないように）。同じ種類の報告は 10 分に 1 回まで。

## 2. リクエスト処理順

1. `/__tokiwa/health` → ヘルス
2. `blocked` に一致 → **403**（本文を読まずに即応答。タグ `gate:blocked`, label `gate.rule`）
3. `rate_limited` に一致 → トークンバケット（容量 N、N/60 個/秒で補充）。範囲のエントリ（`/24` など）は範囲全体で 1 つ、単一アドレスのエントリはクライアントごと（IPv6 は /64 ごと）。範囲内のアドレスを回しても予算は増えない（ADR-0008、監査 #142）。空なら **429** + `Retry-After`
4. WebSocket（`Upgrade: websocket` / websocket scope）→ **501**（v1 は非対応。ログ + `gate:websocket_unsupported`）
5. `tarpit` に一致 → `sleep(ms)`（上限 30 s）してから続行（`gate:tarpit`）。保持中の要求が `tarpit_max_concurrent`（全体）/
   `tarpit_max_per_client`（同じ IP）に達していれば待たせずに **429** + `Retry-After`（`gate:tarpit_overflow`）。待っている間に
   クライアントが切断したら、その時点でやめて上流へ転送しない（`gate:client_disconnect`, status 499。監査 #99: 以前は撃ちっ放しの
   要求でも 30 秒ずつ Gate の資源を保持し、攻撃者より防御側の負担になっていた）。切断の監視中に読んだ本文（64 KiB まで）は
   そのまま上流・捕捉に渡す
6. パスが `DecoyRoute` に一致 → デコイを返す（**アップストリームへは一切転送しない**）。HTTP イベント（`gate:decoy`）+
   `kind=deception` イベント（`dataset=gate.deception`, `deception.asset_id/asset_kind`）を送る。`X-Original-URL` / `X-Rewrite-URL` /
   `X-Override-URL` の値がデコイに一致する場合も同じ（`gate:route_override`。監査 #147: 上流がこのヘッダでルーティングする構成では
   要求行を `/static/app.js` にしたままデコイの実体に届いていた）
7. `deceive` に一致する IP → 全リクエストをデコイで応答。ルール不一致なら汎用 404 デコイ（`gate:decoy_generic`。
   DECEPTION イベントは出さない＝ノイズ回避）
8. ヘッダ行が `max_request_headers` を超える → **431**（イベントに残せるのは 64 名までなので、見えない分を上流へ渡さない）
9. それ以外 → アップストリームへストリーミング転送。`html_injection` があれば HTML 応答の `html_injection_positions` の位置（既定 `<body>` 直後と最後の `</body>` 直前。位置の無い古いポリシーは `</body>` 直前のみ。docs/deception.md §6）に挿入

ゲート生成の応答（403/429/デコイ）には直近のアップストリームの `Server` ヘッダを付け、デコイが浮かないようにする。
ゲート生成の応答には **すべて `Cache-Control: no-store`** を付ける（403/429/431/501 に加え、deceive の汎用 404・デコイ・上流障害の
502/504。監査 #148: CDN・共有キャッシュの背後で、deceive 中の 1 IP への 404 や一時的な 502 が他の利用者に配られ得た）。
デコイ自身が `Cache-Control` を持つ場合はそちらを使う。CDN 側で「404 も強制的にキャッシュする」設定（Edge TTL の上書き等）が
あると `no-store` が無視され得るので、Gate の前に CDN を置く場合は確認すること（TODO(verify): 製品ごとの既定）。
deceive の汎用 404 に付く `no-store` は、上流の本物の 404 と見比べると差になる（デコイを見破る手掛かりとしては小さい）。

## 3. 捕捉イベント（`gate.http`）

- `http.method/scheme/host/path/query/headers/header_order/user_agent/referrer/content_type`
- `headers` は最大 64 名（Web 検知器が見る上限と同じ）。**検知に使うヘッダは位置に関係なく必ず残す**（`gate.capture.PRIORITY_HEADERS`:
  UA・Referer・Host・Origin・Cookie・Content-*・Accept-*・`Sec-Fetch-*`・Client Hints・`X-Forwarded-*`・`Forwarded`・`X-Real-IP` 等の
  送信元 IP 系・`X-Original-URL` 等のルーティング上書き・Web 検知器が名前で見るヘッダ・デセプションのカナリアヘッダ）。残りの枠を
  到着順に使う（監査 #140: ダミーヘッダ 64 個を前に置くと UA 等が消えていた）。同名ヘッダは `, `（Cookie は `; `）で連結し、
  連結は 8192 文字で打ち切る。`header_order` は到着順で、同じ名前は 2 回まで
- `request_body`: 先頭 `capture_body_bytes` を UTF-8（置換）で。テキスト系 Content-Type のみ。不明・multipart は内容で判定、
  バイナリはサイズ（`request_body_size`）のみ。多バイト文字の途中で切れた末尾は捨てる
- `Content-Encoding: gzip` / `x-gzip` / `deflate`（zlib 形式・raw の両方、2 段まで、gzip の複数メンバーも）の要求ボディは、捕捉した
  先頭を **展開してから** `request_body` に入れる（監査 #141: Express の body-parser 等は展開して処理するのに、検知器は圧縮バイト列を
  見ていた）。展開後も `capture_body_bytes` で打ち切る（圧縮爆弾対策。展開するのは捕捉した先頭だけ）。`request_body_size` は
  転送路上の（圧縮された）サイズのまま。上流へは元の圧縮バイト列をそのまま送る
- `status / response_size / response_content_type / duration_ms`（tarpit 込みのクライアント体感）/ `http_version`
- `timestamp` = リクエスト到着時刻（AI リズム特徴量用）
- tags: `gate:blocked|rate_limited|tarpit|decoy|decoy_generic|deceive|html_injected|inject_skipped|upstream_error|client_disconnect|websocket_unsupported|body_timeout`、
  `gate:headers_truncated`（64 名を超えた・連結を打ち切った。label `gate.header_count`=受信したヘッダ行数, `gate.headers_dropped`, `gate.headers_clipped`）、
  `gate:duplicate_header`（Host・Content-Length・User-Agent・`Sec-Fetch-*` などリストでないヘッダが 2 回以上。label `gate.duplicate_headers`）、
  `gate:too_many_headers`（431）、
  `gate:req_encoded`（要求ボディを展開した。label `gate.request_encoding`, `gate.request_body_decoded_bytes`）、
  `gate:req_encoding_unknown`（br・zstd・3 段以上など展開できない符号化。本文は記録しない）、`gate:req_decode_failed`（gzip/deflate と
  宣言したが壊れている）、`gate:client_ip_header`（§6 で除去したヘッダがあった。label `gate.stripped_headers`）、
  `gate:route_override`（`X-Original-URL` 等があった）、`gate:path_anomaly`（§5。label `gate.path_anomaly`）、
  `gate:tarpit_overflow`（tarpit の枠が埋まっていて 429）
- labels: `gate.action`（proxy/blocked/rate_limited/decoy/deceive/upstream_error/websocket/too_many_headers/tarpit_overflow/client_disconnect）, `gate.rule`, `gate.policy`,
  `gate.tarpit_ms`, `gate.upstream_ms`, `gate.decoy_asset`, `gate.peer_ip`（XFF 採用時の実ピア）, `gate.error`

**送信前に `tokiwa.llm.redact`** を適用: ヘッダ（`sensitive_headers` は値を丸ごとマスク）、パス、クエリ、Referer、UA、本文。
本文だけは `max_field_chars` ではなく `capture_body_bytes` を上限にする。生の値はキューにも残らない（捕捉時点で redact）。

伏字・切り詰めの前に、変わった値だけを `tokiwa.payload_shapes` で分類し、表示されない攻撃の形の **種類だけ** をラベル `gate.hidden_signals`（タグ `gate:hidden_signals`）で送る（ADR-0007 C）。取り込み範囲（`capture_body_bytes`）より後ろの本文も流れる途中で最大 64 KiB まで分類する（`body_beyond`）。`secret_param`（`token=` 等の後ろの値）は、分類器が攻撃の形と判定した値だけ伏字にしない（ADR-0007 B。ヘッダ名で伏字にする Cookie 等は対象外）。

## 4. 送信（シッパー）と fail-open

- 401（失効・期限切れ・ローテーション後の旧トークン）は恒久エラーとして捨てない: トークンファイルを読み直し、変わっていれば
  その場で再送。変わっていなければイベントをキューに保持したままバックオフで再試行（キュー上限で古いものから捨てる）。
  無停止ローテーション: `tokiwa token rotate gate-1 --grace-hours 24` → 出力をトークンファイルへ書く → Gate が自動で切替。

- `submit()` は O(1) 同期。ネットワーク I/O はバックグラウンドタスク。応答送信後にイベントを作るのでレイテンシに乗らない。
- フルバッチ（`batch_size`）は即送信、端数は最長 `flush_interval_seconds` 待つ（小さな POST の乱発 = サーバー DB の
  トランザクション乱発を防ぐ）。
- キュー上限（既定 10000）を超えたら **古いものから捨て**、`dropped_overflow` に計上（1 回目と 1000 件ごとに WARN）。
- 一時障害（接続失敗・5xx・408・429）→ バッチをキュー先頭に戻し指数バックオフ（最大 30 s）。
  恒久エラー（401 以外の 4xx: スコープ不足 403・スキーマ不一致 422）→ バッチ破棄 + ERROR（`dropped_rejected`）。
- サーバー停止中もプロキシは止まらない。終了時は最大 5 s で残りを flush。

## 5. ポリシー

> **gate トークンの漏えい＝デセプション配置の漏えい。** `gate` スコープのトークンで `GET /api/v1/gate/policy` を読むと、
> 全デコイ経路（秘匿プレフィックス含む）・デコイ本文（ハニートークン値入り）・AI カナリアの注入文とカナリアヘッダ名・
> blocked/deceive/tarpit リストがそのまま得られる。攻撃者はデコイを一切踏まずに回避できるようになる。
> `gate` スコープは Gate 専用トークンにだけ付け（`tokiwa token create` の既定は `ingest` のみ）、トークンファイルは
> Gate ホストで権限 600 にする。漏えいが疑われたらトークンを失効し、`/deception` で資産のトークンをローテーションする。

- `version` が変わったときだけ差し替える（同じなら既存テーブル・レートリミッタ状態を維持）。差し替えは参照の一括置換。
- 取得したポリシーは `gate.policy_cache_file`（既定 `<server.data_dir>/gate-policy-<sensor_id>.json`、権限 600）に保存し、起動時に
  初回取得より先に読み込んで強制する（監査 #32。以前は初回取得前は何も強制せず、サーバー停止中の再起動で遮断が外れた）。期限の過ぎた
  エントリは外し、最後にサーバーが確認してから `gate.policy_cache_max_age_hours`（168）を超えた保存は使わない。保存も読み込みも
  できなければ従来どおり何も強制しない。取得失敗時は **最後のポリシーを維持**（fail-static）。
  ブロックはサーバー側で TTL 管理されるため、サーバーを DoS すれば解除される、という抜け道を作らない。
- ただし各エントリの期限（`GatePolicy.entry_expires_at`、監査 #64）は Gate 側でも守る: `受信時刻 + (expires_at - generated_at)`
  を単調時計で過ぎたエントリはその場で外す（Gate の壁時計のずれに依存しない）。期限のないエントリは従来どおり維持。
- IP/CIDR: プレフィックス長ごとのハッシュ表で最長一致（エントリ数に依存せず最大 33/129 回の dict 参照）。
  IPv4-mapped IPv6 は IPv4 に正規化。不正エントリはスキップして WARN。重複時は rate_limited=厳しい方、tarpit=長い方。
- デコイパス: 完全一致、または `*` 終端で接頭辞一致（最長一致）。照合前に `//` と `.`/`..` を正規化するので
  `/static/../.env` でも回避できない。`*` / `/*` のような全体デコイは拒否（サイト全体を乗っ取るため）。
  さらに照合キー（`gate.policy.match_key`）では、**どこかの上流が同じファイルとみなす変形** も同じデコイに当てる（監査 #54）:
  2 回目のパーセントデコード（`%252e`）、`\`（`%5c`）を `/` に、各セグメントの NUL・`;` 以降を除去（`/.env;x`、`/x/..;/.env`、
  `config.php%3b.css`）、ドットセグメント解決の後に末尾のドット・空白と NTFS の `::$DATA` を除去、**大文字小文字を区別しない**、
  末尾 `/` の有無を区別しない（`/admin/*` は `/admin` にも一致）。上流へ送る要求ターゲットは従来どおり生のまま。
  照合キーがルート（`/`）になる完全一致ルート（`/;x` など）も拒否する。`;`・NUL・`\`・二重エンコード・不正な UTF-8・末尾ドット・
  `::$` を含むパスはタグ `gate:path_anomaly`（label `gate.path_anomaly` に理由）。overlong UTF-8（`%c0%ae`）は `.` として扱わない
  （`invalid_utf8` の印だけ）。サーバー側の検証・保存（`normalize_path`、docs/deception.md）は大文字小文字を保つ。
- デコイヘッダ: hop-by-hop・Content-Length/Type/Encoding・Date・CR/LF を含むものは除外。

### 挿入 HTML・デコイの許可リスト（監査 #139）

`html_injection` は保護対象サイトの**全 HTML ページ**に挿入され、デコイ本文はサイト自身のオリジンで返る。ポリシーの出どころがどうであれ
（署名の検証に通った内容でも、サーバーのテンプレート設定でも）、Gate 自身が許可リスト（`gate/htmlcheck.py`）で検査し、外れるものは**返さない**。
検査は 1 つのポリシーを採用するとき 1 回だけ（リクエストごとではない）。ポリシーの残りはそのまま強制する。

- **方針は「パーサーの解釈違いに頼らない」**: ブラウザと Python の HTML パーサーは変な記法で解釈が割れる（`<scr<script>ipt>`、`<a/onclick=...>`、
  `--!>` で終わるコメント、引用符なしの属性）。そこで正規の狭い部分集合だけを字句解析し、**解釈できない `<` はエラー**にする。属性値は引用符つきのみで
  `<` `>` を含まず、空白は HTML の空白のみ（Unicode の空白は不可）。
- **挿入スニペット**（`snippet`）: タグは `div span p a br hr em strong b i u small code pre blockquote ul ol li section article aside nav header footer main h1-h6
  table系 dl dt dd`。属性は `hidden aria-hidden aria-label role style title lang dir` と `a` の `href rel tabindex` のみ（**`id` `name` `class` と `on*` は不可**。
  DOM clobbering を避ける）。`style` は `display:none`（`!important` 可）だけ。URL は **同一サイトのパス**（`/` 始まりで `//` `/\` でない・空白や制御文字なし、`#` も可）だけで、
  実体参照を展開した後に判定する（`javascript:` `data:` `java&#9;script:` を個別に見分けなくてよい）。コメントは `<` `>` `--` を含まず `[` `!` で始まらない。
  `script iframe form object embed svg math style link base meta textarea img` などは許可リストに無い。32 KiB まで。末尾の閉じ忘れ・対応しない閉じタグも拒否
  （`body_start` に挿入すると以降のページを隠してしまうため）。
- **デコイ**: `Content-Type` は `text/plain` `text/markdown` `text/csv` `text/yaml` `application/json` `application/yaml` `application/octet-stream` `application/sql`
  と、検査を通る `text/html`（`page`: 上のタグに `html head body title meta form label input button` と `class`、`meta` は `charset` か `name`+`content`
  で `http-equiv` は不可、`form action` は同一サイトのパス）。`svg` `xml` `xhtml` `javascript` `css` `wasm` などは出さない。ステータスは 200–599（3xx は同一サイトの
  `Location` つきのみ）。ヘッダは `Set-Cookie` `Refresh` `Link` `Content-Location` `Access-Control-*` `Clear-Site-Data` と外部向けの `Location` を除く（デコイ自体は返す）。
- **見え方**: ログ ERROR（「デコイとカナリアが黙って欠ける」旨）、`/__tokiwa/health` の `policy.content_rejected` / `content_rejections`（先頭 10 件の理由。例
  `html_injection:tag:script`、`decoy:/x.svg:content_type:image/svg+xml`）。拒否した `html_injection` は注入されず、拒否したデコイのパスは上流（本物のアプリ）が応答する。
- **サーバーの既定の出力は全部通る**ことをテストで保証している（既定のカナリア・全言語・全テンプレート・迷路・各種デコイ。`tests/gate/test_gate_htmlcheck_server_content.py`）。
  通らないとデセプションが黙って止まるため、**サーバーのテンプレートを変えたらこのテストを回す**。運用者が `content_template` に書いた HTML（`<style>` やスクリプトなど）は拒否されうる。
  調整するには許可リストの定数（`gate/htmlcheck.py` の `_TAGS` / `_GLOBAL_ATTRS` / `_TEXTUAL_TYPES`）を変える（設定項目は用意していない）。
- **やっていないこと**: Issue が挙げた「デコイは上流に既にあるパスを上書きしない」は未対応（Gate は上流のパスの一覧を持たず、ポリシー採用時に判定できない。
  デコイのパスはサーバー側で運用者が決める）。

### ポリシーの署名（監査 #139）

ポリシーは「保護対象サイトが何を返すか」（遮断・デコイページ・全ページに入る HTML）を決める。経路が信用できない構成（平文 `http://`、
TLS を中継するプロキシ、DNS の乗っ取り）で、ポリシー取得に答えられる者がサイトを書き換えられないよう、**内容**に署名する。

- サーバーは Ed25519 鍵（`<server.data_dir>/gate-policy-signing.key`、PKCS#8 PEM、権限 600、初回に `secret.key` と同じ方法で原子的に作成）で、
  **応答本文のバイト列そのもの**（先頭に固定の文脈 `tokiwa-gate-policy-v1\n` を付けたもの）に署名し、`X-Tokiwa-Policy-Signature`（base64）と
  `X-Tokiwa-Policy-Key-Id`（公開鍵の SHA-256 先頭 16 桁）で返す。本文はサーバーが 1 回だけ JSON にして送るので、再整形・正規化は関係ない。
- 鍵を作れない・読めない（読み取り専用の data_dir、壊れたファイル）ときも**ポリシー配信は止めない**: 署名なしで返してエラーを記録する。
  鍵をピン留めした Gate は署名なしを拒否するので、直るまで最後のポリシーを使い続ける。
- **公開鍵の取り出し**（管理者だけ）: サーバーのホスト / コンテナで `tokiwa gate policy-key`（`--json` も可。鍵が無ければ作る）、または
  `GET /api/v1/gate/policy-key`（admin ロール）。出力の `ed25519:...` を各 Gate の `TOKIWA_GATE__POLICY_PUBLIC_KEY`（または
  `--policy-public-key` / ファイル）に設定する。**鍵は信頼できる経路（サーバーのコンソール・構成管理）で渡すこと**。ポリシーと同じ信用できない経路で
  取った鍵では意味がない。`gate` スコープのトークンでは取れない（Gate ホストは公開鍵を知っていればよく、API は管理者用）。
- **ピン留めあり**: 署名なし・書式不正・鍵 ID が未知・署名不一致の応答は拒否し、**最後の正しいポリシーを維持**する（ログ ERROR、`/__tokiwa/health` の
  `policy.rejected` / `policy.last_rejection`・`policy.last_error`）。保存ファイル（`policy_cache_file`）も同じ検証をして、改ざんされたもの・
  署名のない旧形式（`policy_cache_file` を古い Gate が保存したもの）は使わない（その場合は最初の取得まで何も強制しない）。
- **ピン留めなし**（既定・後方互換）: これまでどおり受け入れるが、起動後の最初の取得で警告し、health / stats は `policy.policy_signature: "unverified"`
  （ピン留めあり・検証済みは `"verified"`、まだ無ければ `"none"`）。サーバーが署名していても、鍵が無ければ検証していないので `unverified`。
- **保存ファイルの形式**: 署名があるとき、保存ファイルは 1 つのエンベロープ JSON（`format`・`key_id`・`signature`・`policy_b64`＝本文のバイト列を
  base64）。1 ファイルを原子的に置換するので、署名だけ古いという状態が起きない。署名がなければ従来どおり本文そのまま。
- **304**: Gate は検証済みのポリシーを持っていて、直近 60 秒以内に完全な応答を検証したときだけ `If-None-Match` を付ける。304 は本文も署名も
  持たないので、直前に検証した署名をそのまま使い（「変わっていない」の確認）、60 秒ごとに完全な応答で検証し直す（304 を返し続ける中継による
  凍結を 60 秒に抑える）。要求していない 304、ポリシーを持たないときの 304 は失敗として扱う。
- **鍵のローテーション**: ピン留めは複数の鍵を受け付ける。先に新しい公開鍵を全 Gate に**追加**し（旧鍵も残す）、サーバーの
  `gate-policy-signing.key` を削除すると、次の取得から新しい鍵で署名する（再起動不要）。全 Gate が新鍵を持ったあとで旧鍵を外す。
  先にサーバー側を替えると、ピン留めした Gate は新しい公開鍵を渡すまでサーバーを拒否する（最後のポリシーで動き続ける）。
  **鍵ファイルを失った場合も同じ**なので、DB と一緒にバックアップする（docs/deploy.md §7）。
- **署名が保証しないこと**: ① 鮮度（古い応答を録っておいて再生しても、同じ内容なら署名は正しい。巻き戻し検知は別 — 下記）。② 署名したサーバー自身が
  侵害された場合。③ gate トークンの漏えい（§5 冒頭）。署名は「経路上・保存ファイル上の改ざん」への対策で、サーバー側の入力の検証ではない。

## 6. プロキシの挙動

- hop-by-hop ヘッダ（`Connection` に列挙されたものも）を双方向で除去。`Transfer-Encoding` 付きリクエストは
  `Content-Length` を落とす（スマグリング対策）。
- `X-Forwarded-For/Proto/Host`: `trust_forwarded_for=false` ならクライアント送信値を **破棄してゲートの観測値で置換**
  （ゲート経由で上流に IP を偽装させない）。`true` で、かつ接続元が `gate.trusted_proxies` に含まれるときだけ、既存チェーンに
  実ピアを追記し、送信元 IP はチェーンを右から読んで信頼プロキシを飛ばした最初の IP（監査 #22。左側はクライアントが自由に書ける。
  IP でない要素で読むのをやめる）。列挙外の接続元が送った X-Forwarded-* は `false` と同じく破棄し、タグ `gate:untrusted_forwarded_for`。
  `trusted_proxies` が空なら従来どおり全接続元を 1 段だけ信頼し、起動時に警告する。
- それ以外の送信元 IP・スキーム・ルーティングの申告（`Forwarded`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP`, `X-Client-IP`,
  `X-Cluster-Client-IP`, `Fastly-Client-IP`, `X-Originating-IP`, `Client-IP`, `X-Original-Forwarded-For`, `X-Forwarded-Port/Prefix/Server/Scheme/Ssl`,
  `Front-End-Https`, `X-Url-Scheme`, `X-Original-URL`, `X-Rewrite-URL`, `X-Override-URL`。`gate.proxy.STRIPPED_CLIENT_HEADERS`）は
  **除去** し（監査 #138/#147。以前は X-Forwarded-For/Proto/Host 以外は素通しで、上流が `X-Real-IP` や `Forwarded` を読む構成では
  クライアントが任意の IP・https を名乗れた）、Gate が `X-Real-IP: <送信元 IP>` と `Forwarded: for=<送信元 IP>;proto=...;host=...`（1 要素）を
  付ける。送信元 IP は Gate がイベントに記録するのと同じ値（上の X-Forwarded-For の規則で決めたもの）。`Forwarded` は
  X-Forwarded-For のチェーンから組み立てない（左側はクライアントが書けるので `1.2.3.4;proto=https` で引数を足せてしまう）。
  除去したヘッダ名はイベントに `gate:client_ip_header` + label `gate.stripped_headers` として残り、値自体も `http.headers` に残る。
  前段の信頼できるプロキシが付けたヘッダを上流が読む構成では `forward_client_headers` に列挙する（列挙したものは除去せず、
  `x-real-ip` / `forwarded` を列挙すると Gate は自分の値を付けない）。
- クライアントが送っていないヘッダを足さない（監査 #149）: httpx が既定で付ける `User-Agent: python-httpx/...`・`Accept`・
  `Accept-Encoding` を送信前に取り除く（UA なしのクライアントが上流のログ・WAF で Gate 自身に見えていた）。付けるのは
  Host・ボディのフレーミング・Connection と、上記の Gate 自身のヘッダだけ。
- リクエストターゲットは生のまま転送（httpcore `target` 拡張。httpx の `..` 正規化を避け nginx の `proxy_pass` URI なしと同等）。
  イベントの `path` もクライアントが実際に送った値。
- 本文はストリーミング転送しつつ先頭だけ捕捉。上流障害 **502**、タイムアウト **504**、応答途中の障害は接続中断。
- `Set-Cookie` 等の重複ヘッダを保持。uvicorn は `server_header/date_header/proxy_headers` 無効で起動（上流の値を転送）。
- 上流クライアントはクッキーを一切保存・送信しない（全訪問者で 1 つの httpx クライアントを共有するため。保存すると上流の
  `Set-Cookie` が Cookie を送らない別の訪問者の要求に付いてしまう）。

### HTML カナリア注入
対象: `text/html`、HEAD 以外、204/206/304 以外、宣言サイズ ≤ 2 MiB。gzip/deflate は解凍して注入し非圧縮で返す
（`Content-Encoding`/`ETag`/`Content-MD5`/`Digest` を削除、`Content-Length` 再計算）。br/zstd・多重エンコード・破損・
展開後 2 MiB 超（圧縮爆弾対策）・`</body>` 無し → 無加工で通す（`gate:inject_skipped`）。注入が有効な間は
`Accept-Encoding` を gzip/deflate/identity に絞り、br を使うクライアントでも注入できるようにする。
スニペットは文書の文字コードでエンコード（表せない文字は数値文字参照）: UTF-8 の BOM → `Content-Type` の charset →
先頭 1024 バイト内の `<meta charset>` / `<meta http-equiv="Content-Type" content="...; charset=...">` の順（監査 #146: ヘッダに charset が
無く `<meta charset=Shift_JIS>` だけのページに日本語の注記を UTF-8 で入れて文字化けしていた）。どれでも決まらない・未知の名前のときは
**ASCII だけ**（日本語はすべて `&#NNNN;`）で書く。どの ASCII 互換の文字コードでも同じに読めるが、`head` 位置の HTML コメント内の
文字参照はブラウザでは展開されない（生の HTML を読む AI には読める）。

## 7. 性能（ラボ, `backend/scripts/bench_gate.py`）

2026-10-22 のサンドボックス（4 vCPU）。負荷生成・上流・ゲートが同一マシンで CPU を取り合うので **下限値**。
小さな HTML（約 1 KB）、32 並列、ブロックリスト 2000 件。

| 条件 | req/s | p50 / p99 (ms) | イベント欠落 |
|---|---|---|---|
| 上流直結（ゲートなし） | 592 | 37 / 258 | — |
| ゲート経由 GET | 530–554 | 40 / 250–265 | 0（約 5000 件 / 50 バッチ） |
| ゲート経由 POST 2 KB + HTML 注入 | 435 | 57 / 267 | 0 |

目標（単一プロセス 300 RPS）は満たす。直結との差が小さいのは、負荷生成側（Python/httpx）も律速になっているため。

```bash
uv run python scripts/bench_gate.py [--duration 10 --concurrency 32 --inject --post-bytes 2048 --direct --gate-url URL]
```

## 8. 制約・既知の限界

- WebSocket・HTTP/2 上流・gRPC は v1 非対応（WebSocket は 501）。
- 単一プロセス（uvicorn workers=1）前提。レートリミット状態はプロセス内メモリ（LRU 10 万キー。溢れたキーは満タンから
  再開＝fail-open 側）。複数ワーカー/複数ゲートでは IP ごとの上限が台数倍になる。
- 捕捉は**リクエスト**本文のみ。応答本文は保存しない（サイズと型のみ）。
- 上流が **要求ボディを展開するか**（例: Express の body-parser、ASP.NET Core の RequestDecompression。対応する符号化は製品・版による。
  TODO(verify): 版ごとの br 対応）を
  確認すること。Gate は br・zstd を展開できない（`gate:req_encoding_unknown` だけ残る）ので、上流がそれらを展開する構成では
  圧縮ボディ内の攻撃は検知されない。
- 本文の redact は正規表現ベース。未知形式の秘密は残りうる。`capture_body_bytes=0` で本文捕捉を止められる。
- 多段構成（CDN → LB → Gate）は `trusted_proxies` に両段を列挙すれば扱える（監査 #22）。列挙しない段の出口 IP が送信元に見える。
- ヘッダを少しずつ送る slowloris は uvicorn（0.54 にヘッダ読み取りタイムアウトが無い）の段階で起き、Gate では防げない（監査 #39）。
  インターネットに直接出すなら前段に nginx / LB を置く。ボディの低速送信は 408、同一 IP の同時要求超過は 429 で切る。
- `max_requests_per_client`（64）は解決後の送信元 IP ごと。**LB / リバースプロキシの背後で `trust_forwarded_for` を有効にしていないと
  全利用者が LB の 1 アドレスに見え、サイト全体で同時 64 件までになる**。`trust_forwarded_for` + `trusted_proxies` を設定するか、0 で無効にする。
- `/__tokiwa/health` の詳細は RFC1918 等の「プライベート」判定（Python `ipaddress.is_private`）に依存。
  ドキュメント用アドレス帯（TEST-NET）もプライベート扱いになる。
- ポリシー取得 API（`GET /api/v1/gate/policy`）は respond モジュールの実装に依存。未実装の間は 404 → WARN を 1 回出し、
  ポリシー無しで動作する。
