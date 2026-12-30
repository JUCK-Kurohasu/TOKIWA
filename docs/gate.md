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
| policy_public_key / policy_public_key_file | `--policy-public-key` / `--policy-public-key-file` | なし | サーバーのポリシー署名鍵（公開鍵）のピン留め（§5「ポリシーの署名」）。値は `ed25519:<base64>`、複数ならカンマ / 空白区切り、ファイルは 1 行 1 鍵。`mldsa65:<64 桁の 16 進>`（ML-DSA-65 公開鍵の SHA-256）を足すと **Ed25519 と ML-DSA-65 の両方** の署名を要求する（§5「ハイブリッド署名」。`ed25519:` が無い `mldsa65:` だけの指定、ML-DSA が使えない環境は起動拒否）。**設定すると**署名のない・鍵が違う・改ざんされたポリシー（取得分も保存ファイルも）を拒否して最後の正しいポリシーを使い続ける。未設定は従来どおり無検証で受け入れ（health / stats は `unverified`、起動時に警告）。鍵が書式エラー・ファイルが無い / 空だと起動を拒否（誤記が黙って検証オフにならない） |
| sensor_id | `--sensor-id` | gate-1 | イベントの `sensor_id` |
| capture_body_bytes | `--capture-body-bytes` | 4096 | 本文の先頭の捕捉バイト数。0 で本文捕捉なし（末尾も捕捉しない） |
| capture_field_chars | env / YAML | 8192 | パス・クエリ・各ヘッダ値（UA・Referer・Host も）で、伏字のあとに残す先頭の文字数（#185）。`llm.redaction.max_field_chars`（2048、LLM プロンプトの大きさ）とは別 |
| capture_tail_chars | env / YAML | 4096 | 上の値と本文について、先頭に加えて残す末尾の文字数（本文はバイト）。0 で先頭だけ。既定の 8192 / 4096 はサーバーの検査範囲（`detection.web.max_inspect_chars` / `inspect_tail_chars`）に揃えてある。サーバーより小さくすると検知の範囲が Gate の側で狭まり、大きくしても保存が増えるだけで検査はされない |
| capture_omit_fields | env / YAML | `[]` | **値を保存しない項目の名前**（保護対象アプリの氏名・電話番号・住所の欄など。`["name", "tel", "address"]`）。フォーム・クエリのパラメータ、JSON のキー（その下も全部）、multipart のパートに効き、イベントには名前と値の形（長さの区分・文字種）だけが残る。攻撃の形をした値は残す。上流へ転送する要求は変えない。環境変数は `TOKIWA_GATE__CAPTURE_OMIT_FIELDS`（JSON リスト）。使えない名前は**起動拒否**。詳細と限界は §3「個人データの項目を保存しない」 |
| credential_ref_key / credential_ref_key_file | env / YAML | なし | 設定すると、要求の資格情報（セッション Cookie・`Authorization`・API キー）の**鍵付きの参照**をラベル `gate.credential_ref` に付ける。サーバーは同じアドレスの利用者を分けて判定できる（値は送らない）。16 バイト以上の 16 進で、`tokiwa gate derive-key` で**専用の鍵**を作る。同じサイトの前にある Gate すべてに同じ鍵を入れ、**サーバーには入れない**（`deception.gate_derive_key` と同じ値は拒否）。環境変数は `TOKIWA_GATE__CREDENTIAL_REF_KEY`、ファイルなら `TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE`。詳細と限界は §3「同じアドレスの利用者を資格情報で分ける」 |
| credential_ref_cookies | env / YAML | `[]` | 上で使うセッション Cookie の名前の追加（`["my_session"]`）。よくある名前は最初から入っている。応答のたびに値が変わる Cookie は書かない |
| batch_size / flush_interval_seconds | `--batch-size` / `--flush-interval` | 100 / 1.0 | |
| policy_refresh_seconds | `--policy-refresh` | 5.0 | ±10% ジッタ |
| trust_forwarded_for | `--trust-forwarded-for` | false | 信頼できる LB の背後でのみ |
| max_request_headers | — | 100 | ヘッダ行がこれを超える要求は上流へ転送せず **431**（`gate:too_many_headers`）。0 で無効。Apache の `LimitRequestFields` と同じ既定 |
| max_request_header_bytes | — | 65536（64 KiB） | ヘッダの合計（名前 + 値 + 1 行あたり 4 バイト。要求行は含まない）がこれを超える要求は上流へ転送せず **431**（`gate:headers_too_large`）。0 で無効。既定は 1 イベントに残せるヘッダの量と同じなので、転送した要求のヘッダが大きさのせいで省かれることはない。大きな Cookie を使うサイトで正規の要求が 431 になるなら上げる。AWS ALB の合計の上限も 64 KB。環境変数は `TOKIWA_GATE__MAX_REQUEST_HEADER_BYTES` |
| forward_client_headers | — | `[]` | 既定では除去する送信元 IP 系・ルーティング上書きヘッダ（§6）のうち、そのまま上流へ渡すもの。Gate の前段の信頼できるプロキシが付け、上流が読むものだけ（例: Cloudflare 配下で `["cf-connecting-ip"]`） |
| protected_paths | — | `[]` | 上流に**実在する**が配ってはいけないファイル（Webroot の本物の `/.env`・`/.git/` など）。完全一致のパス、または `*` で終わる接頭辞（`["/.env", "/.git/*"]`。書式はデコイのパスと同じ）。一致する要求と**その表記ゆれすべて**に Gate 自身が **404** を返し、上流へは転送しない（仮想パッチ。§2 の 7）。環境変数は `TOKIWA_GATE__PROTECTED_PATHS`（JSON リスト）。サーバーのポリシーとは**無関係**（Gate のローカル設定）なので、最初のポリシーを取る前も、サーバーに繋がらない間も効く。全体に一致してしまう項目（`/`・`/*`・`/;x` など、キーが `/` になるもの）は警告して無視し、`TOKIWA_STRICT_CONFIG=1` なら起動拒否。無視した項目は `/__tokiwa/health`（運用者向け）の `degraded` に `protected_paths_rejected` として出る |
| not_found_status | — | `404` | 守るパス（`protected_paths`）と deceive の汎用 404 に Gate が返すステータス。**200 または 400〜499** のみ（200 は「どのパスにも 200 でアプリの殻を返す」SPA 風の上流に合わせる用。3xx は出さない: 全ての探索に同じ `Location` を返すと、かえって目立つため）。範囲外は**起動拒否**。環境変数は `TOKIWA_GATE__NOT_FOUND_STATUS` |
| not_found_body_file | — | 未設定 | 上のときに返す本文のファイル（**64 KiB まで**。バイト列のまま返す。要求されたパスを埋め込むことはしない）。上流の 404 ページを保存して指す想定。**無い・ディレクトリ・空・大きすぎるときは起動拒否**（黙って内蔵ページに戻さない）。起動時に 1 回だけ読むので、変えたら再起動。環境変数は `TOKIWA_GATE__NOT_FOUND_BODY_FILE` |
| not_found_content_type | — | 未設定（`text/html; charset=utf-8`） | 上の `Content-Type`。CR / LF / NUL・Latin-1 外は起動拒否。環境変数は `TOKIWA_GATE__NOT_FOUND_CONTENT_TYPE` |
| not_found_headers | — | `{}` | 上に足すヘッダ（`{"X-Powered-By": "Express", "Server": "nginx"}`。環境変数は `TOKIWA_GATE__NOT_FOUND_HEADERS` に JSON）。名前は大文字小文字を区別しない。**起動拒否になるもの**: 値の CR / LF / NUL・Latin-1 外、名前がトークンでない・重複、`Set-Cookie`（全員に同じセッションを配ってしまう）、hop-by-hop（`Connection`・`Transfer-Encoding` など）、`Content-Length`・`Content-Type`（専用の設定がある）・`Content-Encoding`・`Date`（Gate が付ける）、`Cache-Control`・`CDN-Cache-Control`・`Surrogate-Control`（応答は常に `no-store` のまま。deceive の 404 は 1 人向けの応答で、共有キャッシュに載せてはいけない。#148）。32 件・値 4096 文字まで。`Server` を書くと、上流から覚えた値の代わりにそれを使う |
| cdn_no_store | — | false | Gate の前に CDN を置き、CDN の設定が `Cache-Control` を上書きする場合用。Gate 自身が `Cache-Control: no-store` を付ける応答に `CDN-Cache-Control: no-store` と `Surrogate-Control: no-store` も付ける（§2 の後の注意）。環境変数は `TOKIWA_GATE__CDN_NO_STORE` |
| tarpit_max_concurrent | — | 256 | tarpit で同時に保持する要求の上限（全体）。超えた要求は **429**（`gate:tarpit_overflow`）。0 で無制限 |
| tarpit_max_per_client | — | 8 | 同じ送信元 IP から同時に保持する要求の上限。超えた要求は 429。0 で無制限 |
| inflight_report_seconds | `--inflight-report-seconds` | 15 | 処理中のまま（tarpit で意図して止めた時間は除く）この秒数を超えた要求を、終了前に **1 回だけ** 「進行中」イベントとして送る（§3）。0 で無効 |
| inflight_report_max_per_minute | — | 30 | 「進行中」イベントの 1 分あたりの上限（超えた分は送らず `/__tokiwa/health` の `inflight.suppressed` に数える）。0 で上限なし |
| spool_max_mb | `--spool-max-mb` | 256 | 送信待ちのディスク退避（§4）の上限（MiB）。0 で退避しない（メモリのみ）。超えたら古い順に捨てて `gate.health` で報告 |
| spool_dir | `--spool-dir` | `<server.data_dir>/gate-spool-<sensor_id>` | 退避先。ディレクトリは 0700、ファイルは 0600。**平文**で保存する（置き場所・撤去は §4「ディスク退避の保存データの扱い」）。`deploy/compose.yaml` の Docker では `/data`（`gate-state` ボリューム）。確認・撤去は `tokiwa gate spool status` / `purge` |

`GateSettings` に無い運用ノブ（`GateOptions`、CLI のみ）: `--upstream-timeout`（30s, 接続 5s）、
`--max-queue`（メモリ上の送信待ちの上限。10000 件。その半分を超えるとディスクへ退避、超えたら捨てる。§4）、`--preserve-host/--rewrite-host`（既定は Caddy 同様にクライアントの Host を転送）、
`--access-log`、`--limit-concurrency`（uvicorn の同時接続・タスク上限。超えると 503。既定は無制限）。HTML 注入上限 2 MiB、デコイ時の本文読み取りタイムアウト 5s はコード定数。

ヘルスチェック: `GET /__tokiwa/health` → `{"status":"ok"}`。ループバック/プライベート IP からは
ポリシー版・シッパー統計・処理件数・**処理中の要求**（`inflight`: `count`=いま処理中の件数、`oldest_seconds`=最古の経過秒数（tarpit の
意図した待ちは除く）、`reported` / `suppressed`=「進行中」イベントを送った / 上限で送らなかった累計）、`credential_ref_key`（資格情報の参照に使う鍵の指紋 8 桁。未設定なら `null`。
同じサイトの前にある Gate で同じ値になっているかを見比べる）も返す（インターネットには内部情報を出さない）。
プロキシもイベント化もしない。

**degraded（#190）**: サーバーがポリシーを確認しない状態（不達・応答の拒否）が `server_degraded_after_minutes`（既定 2 分、0 で無効）続くと、
ループバック/プライベート IP 向けの本文が `"status": "degraded"` と理由（`degraded`）になる。挿入 HTML・デコイの許可リストで一部を拒否している
ときも同様。**HTTP ステータスは 200 のまま**（Docker の HEALTHCHECK と compose スモークはステータスコードを見る。サーバーが止まっただけで
Gate を再起動させると悪化するため）。インターネットからは常に `{"status":"ok"}`（「サーバーから切り離せた」と攻撃者に教えない）。
サーバーが再び応答すると、60 秒以上続いた不達について「ポリシーなし / 保存ファイル / 最後に取得したポリシー」で動いた時間と原因を
`gate.health` イベント（`health.policy_event=outage`）で送る。
既定の 2 分は、数十秒の途切れ（サーバーの再起動）では切り替わらず、以前の 5 分より早く気付ける値（ポリシーは 5 秒ごとに取得。不達の報告イベントの 60 秒しきい値 `OUTAGE_REPORT_MIN_SECONDS` はこの設定とは独立）。ロールバック・一括消失の検知は従来どおり「報告のみ」。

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
4. ヘッダ行が `max_request_headers` を超える、またはヘッダの合計が `max_request_header_bytes` を超える → **431**（イベントに残せる量には限りがあるので、
   見えない分を上流へ渡さない）。**パスで答えが変わる処理（守るパス・デコイ・deceive）より前に置く**ので、どのパスでも同じ答えになる。
   遮断とレート制限は相手だけで決まり、パスによらないので先でよい。引き換えに、大きすぎるヘッダでデコイを開いた要求は
   デコイのアラート（DECEPTION）にならず、431 の HTTP イベントと `web.header_anomaly`（medium）で残る。上限を超えた WebSocket の要求も 431
5. WebSocket（`Upgrade: websocket` / websocket scope）→ **501**（v1 は非対応。ログ + `gate:websocket_unsupported`）
6. `tarpit` に一致 → `sleep(ms)`（上限 30 s）してから続行（`gate:tarpit`）。保持中の要求が `tarpit_max_concurrent`（全体）/
   `tarpit_max_per_client`（同じ IP）に達していれば待たせずに **429** + `Retry-After`（`gate:tarpit_overflow`）。待っている間に
   クライアントが切断したら、その時点でやめて上流へ転送しない（`gate:client_disconnect`, status 499。監査 #99: 以前は撃ちっ放しの
   要求でも 30 秒ずつ Gate の資源を保持し、攻撃者より防御側の負担になっていた）。切断の監視中に読んだ本文（64 KiB まで）は
   そのまま上流・捕捉に渡す
7. パスが `gate.protected_paths` に一致 → **404**（全メソッド。アップストリームへは**一切転送しない**・要求ボディも渡さない。HTTP イベントは残る: status 404、タグ `gate:protected_path`、label `gate.action=protected_path` と `gate.protected_path`=一致した設定の項目）。**判定は遮断・レート制限・tarpit の後**（PR #243 レビューの判断 4B）: 遮断中の相手には他のパスと同じ **403**、レート制限の枠切れなら **429**（守るパスへの要求も枠を使う）、tarpit は同じだけ待たせてから 404。先に判定すると、遮断中の相手には守るパスだけ 404・他は 403 になり、守るファイルの一覧を外から数えられた（枠も使わず tarpit も効かない）。遮断・制限された要求はもともと上流へ渡らないので、配らないことは変わらない。判定はデコイ照合と**同じ正規化**（大文字小文字、`\` → `/`、`;` 以降、NTFS `::$DATA`、末尾の `.` / 空白、`%` の二重デコード、overlong UTF-8 `%c0%ae` / `%c0%af`）で、`X-Original-URL` 等の値が一致する場合も同じ。同じパスがデコイにも載っていれば**こちらが勝つ**（デコイは返さない。deceive 中の IP にも同じ 404）。応答は deceive の汎用 404 と同じ（`Server` ヘッダの模倣・`Cache-Control: no-store` 付き。内容は既定では内蔵の 404 ページで、`not_found_*` で運用者が決められる。下の「『見つからない』応答を運用者が決める」）
8. パスが `DecoyRoute` に一致 → デコイを返す（**アップストリームへは一切転送しない**）。HTTP イベント（`gate:decoy`）+
   `kind=deception` イベント（`dataset=gate.deception`, `deception.asset_id/asset_kind`）を送る。`X-Original-URL` / `X-Rewrite-URL` /
   `X-Override-URL` の値がデコイに一致する場合も同じ（`gate:route_override`。監査 #147: 上流がこのヘッダでルーティングする構成では
   要求行を `/static/app.js` にしたままデコイの実体に届いていた）。`challenge` を持つルート（発見型カナリアの値の行き先、ADR-0010 S3）は、
   指定のヘッダにその資産の値が入っているときだけ本文を返し、無ければ 401 の JSON を返す（`gate:decoy_challenge`。`WWW-Authenticate` は付けない）。
   Gate が応答ごとに作った値の行き先（`/api/internal/<値>*`、`canary_mint`）もここで答える。MAC が合わない値は上流へ渡す
9. `deceive` に一致する IP → 全リクエストをデコイで応答。ルール不一致なら汎用 404 デコイ（`gate:decoy_generic`。
   DECEPTION イベントは出さない＝ノイズ回避）
10. それ以外 → アップストリームへストリーミング転送。`html_injection` があれば HTML 応答の `html_injection_positions` の位置（既定 `<body>` 直後と最後の `</body>` 直前。位置の無い古いポリシーは `</body>` 直前のみ。docs/deception.md §6）に挿入。`canary_mint` があれば、入れる文面と値を応答ごとに選び直す（§6「HTML カナリア注入」）。パスが `html_injection_exclude_paths`（Gate の正規化後に接頭辞一致）に当たるときは**注入せず**、バッファもせずに流し、`Accept-Encoding` も絞らない（タグ `gate:inject_excluded`）

ゲート生成の応答（403/429/デコイ）には直近のアップストリームの `Server` ヘッダを付け、デコイが浮かないようにする。
ゲート生成の応答には **すべて `Cache-Control: no-store`** を付ける（403/429/431/501 に加え、deceive の汎用 404・デコイ・上流障害の
502/504。監査 #148: CDN・共有キャッシュの背後で、deceive 中の 1 IP への 404 や一時的な 502 が他の利用者に配られ得た）。
デコイ自身が `Cache-Control` を持つ場合はそちらを使う。CDN 側で「404 も強制的にキャッシュする」設定（Edge TTL の上書き等）が
あると `no-store` が無視され得るので、Gate の前に CDN を置く場合は確認すること（TODO(verify): 製品ごとの既定）。
`gate.cdn_no_store=true` なら、Gate が自分で `no-store` を付ける応答に `CDN-Cache-Control: no-store`（RFC 9213）と
`Surrogate-Control: no-store` も付ける（監査 #211。デコイ自身の `Cache-Control` があるときは付けない）。既定は false: CDN が無いと
そのまま利用者に届き、Gate の応答の目印になる（#246）。`Vary: *` は付けない（リバースプロキシが自分の応答に生成してよいかを
未確認のため。TODO(verify)）。どの CDN がどのヘッダに従い、利用者へ渡す前に外すかも未確認（TODO(verify)）。
deceive の汎用 404 に付く `no-store` は、上流の本物の 404 と見比べると差になる（デコイを見破る手掛かりとしては小さい）。

### 「見つからない」応答を運用者が決める（`not_found_*`、#246 の選択肢 C）

守るパス（§2 の 7）と deceive の汎用 404（`gate:decoy_generic`、§2 の 9）は、**同じ 1 つの応答**を返す。既定（4 つとも未設定）は従来どおり
内蔵の Apache 風 404 ページ。`not_found_status` / `not_found_body_file` / `not_found_content_type` / `not_found_headers` を設定すると、
運用者が上流自身の 404（または SPA の 200 フォールバック）を真似て与えられる。起動時に 1 回検証し、使えない値は**起動拒否**
（`ConfigError`。`policy_public_key_file` と同じ流儀で、名指しのファイルが無いのに内蔵ページへ黙って戻さない）。

- 実行時に上流へ問い合わせて真似る方式（Issue の A・B）は採らなかった: 本文へのパス反映（XSS）、要求ごとのトークン、`Set-Cookie` の再生、
  上流へ余計な要求が出る、といった実行時の危うさを避けるため。応答は固定・決定的で、要求の値は一切入らない。
- 付くもの: `Content-Type`・`Content-Length`・`Date`・`Cache-Control: no-store`（`cdn_no_store` なら CDN 向けも）・設定したヘッダ・
  上流から覚えた `Server`（設定のヘッダに `Server` があればそちら）。守るパスは今までどおり**上流へ渡さない**。
- 設定するのは Gate のローカル設定で、サーバーのポリシーには載らない（最初のポリシーの前も、サーバー停止中も効く）。
- `/__tokiwa/health`（運用者向け）に `not_found: "generic" | "configured"` が出る（本文・ファイル名・守るパスは出さない）。
- ステータスを 200 にすると、守るパスの `gate.http` イベントも status 200 になる。タグ `gate:protected_path` / `gate:decoy_generic` と
  label `gate.action` で Gate 自身の応答と分かる（「上流が配っている」確認 #226 はこれらのタグを除外している）。ただし status だけを見て
  「成功」とみなす検知（例: `ai_adaptive_mutation` の成功判定）には 200 が成功に見える。TODO(verify): 200 にした運用での検知への影響は未測定。
- **解決しないこと**: Gate は上流へ往復しないので、**応答時間の差は残る**（差の大きさは環境しだいで**未測定**）。ヘッダの順序・
  接続の挙動（Keep-Alive の扱いなど）・上流が要求ごとに変える値（CSRF トークン、リクエスト ID）も真似られない。

## 3. 捕捉イベント（`gate.http`）

- `http.method/scheme/host/path/query/headers/header_order/user_agent/referrer/content_type`
- `headers` は最大 64 名（Web 検知器が見る上限と同じ）。**検知に使うヘッダは位置に関係なく必ず残す**（`gate.capture.PRIORITY_HEADERS`:
  UA・Referer・Host・Origin・Cookie・`Authorization`・`X-Api-Key`・`X-Auth-Token`（値は伏字。`web.bola` が資格情報の有無を見る）・Content-*・Accept-*・`Sec-Fetch-*`・Client Hints・`X-Forwarded-*`・`Forwarded`・`X-Real-IP` 等の
  送信元 IP 系・`X-Original-URL` 等のルーティング上書き・Web 検知器が名前で見るヘッダ・デセプションのカナリアヘッダ）。残りの枠を
  到着順に使う（監査 #140: ダミーヘッダ 64 個を前に置くと UA 等が消えていた）。同名ヘッダは `, `（Cookie は `; `）で連結し、
  連結は 8192 文字で打ち切る。`header_order` は到着順で、同じ名前は 2 回まで
- `request_body`: 先頭 `capture_body_bytes` を UTF-8（置換）で。テキスト系 Content-Type のみ。不明・multipart は内容で判定、
  バイナリはサイズ（`request_body_size`）のみ。多バイト文字の途中で切れた末尾は捨てる。先頭 + 末尾（`capture_tail_chars`）に収まる
  本文は全体を残し、超えたら先頭と末尾を `...[truncated N bytes]...` でつなぐ（#185。圧縮された本文・バイナリは先頭だけ。
  末尾は先頭の切れ目から始まるので、最初の途切れたトークン（と、それが指す値）は捨ててから伏字にする。§3 の redact 参照）
- `Content-Encoding: gzip` / `x-gzip` / `deflate`（zlib 形式・raw の両方、2 段まで、gzip の複数メンバーも）の要求ボディは、捕捉した
  先頭を **展開してから** `request_body` に入れる（監査 #141: Express の body-parser 等は展開して処理するのに、検知器は圧縮バイト列を
  見ていた）。展開後も `capture_body_bytes` で打ち切る（圧縮爆弾対策。展開するのは捕捉した先頭だけ）。`request_body_size` は
  転送路上の（圧縮された）サイズのまま。上流へは元の圧縮バイト列をそのまま送る
- `status / response_size / response_content_type / duration_ms`（tarpit 込みのクライアント体感）/ `http_version`
- `timestamp` = リクエスト到着時刻（AI リズム特徴量用）
- **処理中イベント（#191）**: `gate.http` はレスポンスが完了してから作るので、完了しない要求（上流が詰まった・クライアントが接続を握り続ける）は
  終わるまで見えなかった。`inflight_report_seconds`（既定 15 秒）を超えた要求は、完了前に 1 件だけ `gate.health`（CUSTOM）イベントを送る:
  タグ `gate:health` + `gate:in_progress`（+ その時点の Gate のタグ）、label `health.inflight=1` / `health.inflight_age_seconds` /
  `health.inflight_count`（そのときの処理中件数）/ `gate.request_id`。`http` は通常のイベントと同じ伏字を通した値（status なし、`duration_ms`=ここまでの経過）。
  要求が終わったときの `gate.http` イベントにも同じ `gate.request_id` が付くので結び付けられる。**同じ要求は 1 回だけ**、全体は
  `inflight_report_max_per_minute`（既定 30）まで。`gate.health` を使うのは、dataset を縛ったトークンでも受け付けられ（`ingest.ALWAYS_ALLOWED_DATASETS`）、
  Web 検知器（HTTP イベントだけを見る）が同じ要求を二重に数えないため。tarpit で意図して止めている要求は対象外（止めた時間を引く）。
  要求ごとのコストは辞書への追加と削除だけで、監視は 1 秒ごと 1 つのタスク（古い順に走査し、しきい値未満の要求で止まる）。
- tags: `gate:blocked|rate_limited|tarpit|decoy|decoy_generic|deceive|html_injected|inject_skipped|upstream_error|client_disconnect|websocket_unsupported|body_timeout`、
  `gate:headers_truncated`（64 名を超えた・連結を打ち切った。label `gate.header_count`=受信したヘッダ行数, `gate.headers_dropped`, `gate.headers_clipped`）、
  `gate:duplicate_header`（Host・Content-Length・User-Agent・`Sec-Fetch-*` などリストでないヘッダが 2 回以上。label `gate.duplicate_headers`）、
  `gate:too_many_headers`（行数で 431）、`gate:headers_too_large`（合計の大きさで 431。label `gate.header_bytes` = 受け取った大きさ）、
  `gate:fields_omitted`（`gate.capture_omit_fields` の値を落とした。label `gate.omitted_fields` = 適用された設定上の名前。値は入らない）、
  `gate:truncated`（パス・クエリ・ヘッダ値・本文のどれかが先頭 + 末尾の窓を超えて間を省いた。label `gate.truncated` = `query:12345,header:x-note:99,body:5000` のように省いた文字数（本文はバイト数）。値の中にも `...[truncated N chars]...` が残る。#185）、
  `gate:req_encoded`（要求ボディを展開した。label `gate.request_encoding`, `gate.request_body_decoded_bytes`）、
  `gate:req_encoding_unknown`（br・zstd・3 段以上など展開できない符号化。本文は記録しない）、`gate:req_decode_failed`（gzip/deflate と
  宣言したが壊れている）、`gate:client_ip_header`（§6 で除去したヘッダがあった。label `gate.stripped_headers`）、
  `gate:decoy_challenge`（デコイがヘッダの値を求めて 401 を返した）、`gate:inject_excluded`（`html_injection_exclude_paths` に当たり、注入しなかった）、`gate:route_override`（`X-Original-URL` 等があった）、`gate:path_anomaly`（§5。label `gate.path_anomaly`）、
  `gate:tarpit_overflow`（tarpit の枠が埋まっていて 429）、
  `gate:protected_path`（`gate.protected_paths` に一致して Gate が 404 を返した。ラベルは下）
- labels: `gate.action`（proxy/blocked/rate_limited/decoy/deceive/protected_path/upstream_error/websocket/too_many_headers/headers_too_large/tarpit_overflow/client_disconnect）, `gate.rule`, `gate.protected_path`（一致した `gate.protected_paths` の項目）, `gate.policy`,
  `gate.tarpit_ms`, `gate.upstream_ms`, `gate.decoy_asset`, `gate.peer_ip`（XFF 採用時の実ピア）, `gate.error`,
  `gate.credential_ref`（資格情報の鍵付きの参照。`gate.credential_ref_key` を設定したときだけ。下の「同じアドレスの利用者を資格情報で分ける」）、
  `gate.canary_served`（この応答の HTML に入れたカナリア。`<資産 ID>:<枠>#<乱数部>` をカンマ区切り。応答ごとに変わる値を入れたときだけ。
  乱数部だけでは使える値にならない。1 イベントあたり約 75 バイト増える。docs/deception.md §4）

**送信前に `tokiwa.llm.redact`** を適用: ヘッダ（`sensitive_headers` は値を丸ごとマスク）、パス、クエリ、Referer、UA、本文。
切り詰めは `llm.redaction.max_field_chars`（LLM プロンプト用、2048）ではなく `capture_field_chars` / `capture_tail_chars` /
`capture_body_bytes` の窓で行う（#185。以前は 2048 で切っていたので、署名検知は 2048〜8192 文字目を見られなかった）。
**値全体を伏字にしてから** 先頭と末尾を残すので、秘密が切れ目で半分だけ残ることはない。本文の末尾は Gate が全体を持っていないため、
先頭の切れ目で始まる部分から最初の途切れたトークンを捨て（`password=`・`"password":"`・`password: `・`Bearer ` の鍵が切れた形も、
続く値ごと）、`BEGIN` 行が省いた部分にある秘密鍵は `END` 行まで伏字にしたうえで、先頭と同じ伏字をかける。残るリスク: 鍵のない裸の値
（カード番号など）が末尾の先頭ちょうどで切れると、最初のトークンの長さ以内の断片が残りうる（先頭の切れ目でも同じ）。
生の値はキューにも残らない（捕捉時点で redact）。

**符号化された値**（`llm.redaction.match_encoded`、既定 true）: 伏字は、受け取った文字列のままと、そのエスケープをほどいた文字列の両方に掛ける
（`tokiwa.llm.unescape`）。ほどくのは `%XX`・空白を表す `+`・JSON とログの `\` のエスケープ・全角文字で、重なっていれば 4 段まで。本文の末尾で捨てる
最初のトークンも、ほどいた文字列で決める。置き換えるのは元の文字列の該当部分だけなので、残りは受け取ったまま記録され、検知器は今までどおり自分で復号して
読む。ほどいて見つけた範囲のうち、攻撃の形に重なる部分は伏字にしない（ADR-0007）。false にすると、受け取った文字列のままだけで探す。
1 イベントを作る時間（p50、開発環境、false → true）: GET `/` 0.13 → 0.16 ms、ログインのフォーム 0.21 → 0.32 ms、4 KB の本文 0.25〜0.39 → 0.30〜0.74 ms。

**1 イベントに残すヘッダの量の上限**（`gate/capture.py` の定数）: ヘッダの値は 1 要求で合計 64 K 文字まで（`MAX_RECORDED_HEADER_CHARS`）。超えるときは
**長い値から順に、値ごと** `...[truncated N chars]` に置き換える。値を途中で切ることはしないので、切れ目をまたいだ秘密の一部が残ることはない。長い値から
外すので、検知に使う短いヘッダは残る。省いた値にも攻撃の形の分類は掛け、省いたことは `gate:truncated` と label `gate.truncated` に出る。ヘッダ名は 1,024 文字まで。
既定の `max_request_header_bytes` では、転送した要求がこの上限に掛かることはない（掛かるのは 431 や遮断で断った要求）。

**読み込み中の上限**（`gate/httpserver.py`）: `tokiwa gate run` は、上の 2 つの上限を超えたヘッダ行を溜めずに数えるだけにする（前段のプロキシが末尾に足す
ヘッダを読むため、最後の 16 行は残す）。ヘッダの終わりが来ないまま上限の 4 倍（最低 1 MiB）まで読んだら、そこで答えて接続を閉じる。送り続けている相手には
応答でなく切断だけが見えることがある。`max_request_header_bytes` を 0 にすると、大きさについての読み込み中の上限も外れる。

1 イベントの保存サイズ（実測: 長い値を持つ要求だけ増える。典型的な要求は同じ）: クエリ 20 KiB で 3.1 KB → 13.4 KB、
本文 100 KiB で 5.2 KB → 9.3 KB、UA 20 KiB + クエリ 20 KiB + 本文 100 KiB で 11.6 KB → 38.1 KB。1 つの値の上限は
約 12.3 KB（`capture_field_chars + capture_tail_chars`）で、ヘッダ 60 本が全部その上限なら 127 KB → 482 KB。
DB の増加量（#80）が気になるなら `capture_tail_chars` / `capture_field_chars` を下げる（下げた分だけ検知の範囲が狭まる）。

伏字の前に、ポリシーが配っているハニートークン・AI カナリアの値を生のヘッダ（全部）・クエリ・本文の先頭と末尾から探し（`tokiwa.gate.honeyscan`）、見つけたときだけ資産 ID・枠・位置（ヘッダ名 / クエリのパラメータ名 / 本文）をラベル `gate.honey_refs`（タグ `gate:honey_ref`）で送る。値は送らない（#29、ADR-0010 S2。docs/deception.md §3）。応答ごとに作ったカナリアは、
形（`dbg_` + 24 文字）で候補を拾い、MAC を確かめて見つける（1 リクエスト 64 件まで）。このときは末尾に `#<乱数部>` が付く。

伏字・切り詰めの前に、変わった値だけを `tokiwa.payload_shapes` で分類し、表示されない攻撃の形（JWT は **ヘッダ部だけ** を読んだ alg none / kid のパス・注入 / jku・x5u / 埋め込み jwk。#50 c）の **種類だけ** をラベル `gate.hidden_signals`（タグ `gate:hidden_signals`）で送る（ADR-0007 C）。隠れたヘッダの値を調べる量にも上限がある（長い値は先頭 64 K 文字と末尾 4 K 文字、1 要求の合計は約 1 MiB まで）。調べていない部分が残ったときは、タグ `gate:hidden_scan_limit` が付く（ラベルが無いことは「隠れた攻撃が無い」を意味しない）。取り込み範囲（`capture_body_bytes`）より後ろの本文も流れる途中で最大 64 KiB まで分類する（`body_beyond`）。`secret_param`（`token=` 等の後ろの値）は、分類器が攻撃の形と判定した値だけ伏字にしない（ADR-0007 B。ヘッダ名で伏字にする Cookie 等は対象外）。

### 個人データの項目を保存しない（`capture_omit_fields`、ADR-0011 S2、#156）

上の伏字が消せるのは、**形で分かる**秘密と個人情報（API キー・メール・電話番号など）だけ。氏名・住所・自由文のように決まった形のない
値は、平文で `events` に残る。どの項目が個人データかは保護対象アプリを知る運用者にしか分からないので、名前で指定してもらい、Gate が
送信前に値を落とす。

```bash
TOKIWA_GATE__CAPTURE_OMIT_FIELDS='["name", "tel", "address"]'
```

```text
name=山田太郎&tel=090-1234-5678&plan=basic
  → name=[REDACTED:field:le8:other]&tel=[REDACTED:field:le16:digit-symbol]&plan=basic
{"user": {"name": "Taro", "age": 41}, "address": {"city": "Tokyo", "zip": "100-0001"}}
  → {"user": {"name": "[REDACTED:field:le8:latin]", "age": 41}, "address": {"city": "[REDACTED:field:le8:latin]", "zip": "[REDACTED:field:le8:digit-symbol]"}}
```

- **印の読み方**: `[REDACTED:field:<長さの区分>:<文字種>]`。区分は `le8`・`le16`・`le32`・`le64`・`le128`・`le256`・`le1024`・`gt1024`、文字種は
  `digit`・`latin`・`other`（かな・漢字など）・`space`・`symbol`。長さを正確に書かないのは、`male` / `female` のように長さだけで値が分かる
  項目があるため。1 イベントで 65 個目からの値は `*` になる（`[1,1,1,…]` で印のほうが 14 倍に膨らみ、後ろの処理が重くなるのを防ぐ）。
- **名前の書き方**: アプリが使う名前の **1 部分** を書く。大文字小文字・`_`・`-`・全角は区別しない（`first_name` = `firstName` = `First-Name`）。
  `tel` は `user[tel]`・`user.tel`・`form1:tel`・JSON の `{"user":{"tel":…}}` に効き、`address` はその下（`address[city]` など）も全部落とす。
  ワイルドカードは無い。`user[tel]` や `na*` のように決して一致しない書き方は起動を拒否する（効いていないまま保存し続けないため）。
- **読む場所**: クエリ、フォーム、JSON（NDJSON・Socket.IO の `42[…]` も）、multipart（ファイル名は拡張子だけ残す）、Referer などヘッダ値の中の URL、
  マークアップの属性、値の中に詰めた文書（`data=%7B%22name%22…`、JSON の文字列の中の JSON。3 段まで。それより深い文書は丸ごと落とす）。
  `Content-Type` ではなく中身で判定する（JSON をフォームとして送るアプリが多い）。
- **攻撃の形をした値は残す**（ADR-0011 決定 2。ADR-0007 B と同じ例外）: 検知器はすべてサーバー側にあり、保存された値だけを見る。必ず空になる
  項目を作ると、そこが攻撃者の隠し場所になる。判定は `tokiwa.payload_shapes` で、検知器と同じだけ復号した値（多重の `%` 表記・`%c0%af`・`&#x3c;`・
  `\u003c`・全角・SQL コメント）に対して行う。JSON のキー（`$ne`・`__proto__`）と、アップロード検知が見るファイル名（`x.php` など）も残す。
- **プロンプトインジェクションは種類だけ**: チャット API の `message` は、個人データが入る項目であり、狙われる項目でもある。ただしパターンが普通の文
  （「New instructions: 6 時以降に電話してください」）にも当たるので、値は残さず `gate.hidden_signals` に `prompt_injection@body` と付ける。サーバーは
  `detection.llm_app_paths` のパスでだけ数え、`web.masked_payload`（medium、カテゴリ `prompt_injection`）にする。`llm_app.prompt_injection`
  （強いものは high）は出なくなる。調べるのは 1 イベントで 16,384 文字まで。

**何を失うか（測定）**: 評価用の CI データセット（9,190 イベント、シード 7）の値に当てて、全検知器を前後で比べた。

| 指定した項目 | 値を落としたイベント | アラートが出るイベント | 変わった検知 |
|---|---|---|---|
| なし（既定） | 0 | 5,156 | — |
| 個人項目 21 種（name・email・tel・address・message・comment など） | 383 | 5,156 | `llm_app.prompt_injection` の 38 件（と、それに重なる Sigma 4 ルール）が `web.masked_payload` に変わる。普通のチャット 32 件には何も付かない |
| すべての項目 | 3,336 | 5,155 | 同上と、`web.xss` が 1 件減る（`javscript:` という綴り間違い） |

評価データの攻撃は分類器を作るときに参考にした既知の形ばかりなので、実際の攻撃で残る割合はこれより低くなりうる。**分類器の知らない形の攻撃を
対象項目に入れられると、どの検知器にも見えない。** だから既定は空で、指定するのは本当に必要な項目だけにする（`q`・`id`・`url` のような汎用の
名前は指定しない）。本文の文章を見る Sigma ルールと、値の多様さを数える特徴量（`payload_uniqueness` など）も、対象項目の分だけ粗くなる。

**長い本文**: 本文は先頭と末尾だけを残すので、末尾は値の途中から始まることがある。Gate は間の捨てる部分も流しながら「末尾がどの項目の途中か」
だけを追う（中身は残さない）。分からなくなったら **末尾を残さない** 側に倒す: JSON が 256 KiB を超えた、UTF-16、エンコードせずにフォームへ貼った JSON
（`{"`）、4 KiB を超えるパートヘッダ。このときも攻撃の種類は `gate.hidden_signals`（`body_beyond`、先頭から 64 KiB まで）に残る。同じ考え方で、
1 つの値に 8,192 組を超えるパラメータがあれば、その後ろは丸ごと落とす。解析中に想定外の例外が起きたときは本文（またはその値）だけを落とし、イベントは送る。

**効かないもの**:

- パスの中の値（`/users/yamada`）、XML の要素の中身、CSV、GraphQL のクエリ文に直接書いた引数、名前が値になっている並び
  （`{"name":"tel","value":"090…"}`。`value` を指定すれば消える）、キーを引用符で囲まない JSON5。
- ヘッダの値そのもの。`llm.redaction.sensitive_headers` に足す。
- 他のセンサー（アクセスログ・Zeek・Suricata・Agent）と取り込み API のイベント、指定する前に保存したイベント（`tokiwa data purge` か保持期間で消す）。
- 属性の中の生の `&`（`name="Smith & Sons"`。整形式の XML なら `&amp;`）は、`&` の後ろが残る。文章の中の URL の対象パラメータは次の `&` まで落とす。
- フレームワークが名前に接頭辞を付けるとき（例: `1_name`。TODO(verify): どのフレームワークが付けるかは未確認）は、イベントに現れた名前をそのまま指定する。

### 同じアドレスの利用者を資格情報で分ける（`credential_ref_key`、ADR-0009 S3、#49・#192）

サーバーは「送信元アドレス + クライアントの指紋」を 1 つのセッションとして見る。同じ NAT の後ろで何人もが同じスクリプトを動かすと、全員が
1 つのセッションに混ざり、合わせた要求のリズムが LLM エージェントに似てしまう。人を見分ける手掛かりは各自が送る資格情報だが、Gate はその値を
伏字にする。そこで、値の代わりに **鍵付きの参照** を付けられるようにした。

```bash
tokiwa gate derive-key > gate_credential_ref_key     # この用途だけの鍵を 1 つ作り、同じサイトの前の全 Gate に渡す
TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE=/run/secrets/gate_credential_ref_key
```

```text
Cookie: PHPSESSID=…          → gate.credential_ref = cookie:<16 桁の 16 進>
Authorization: Bearer …      → gate.credential_ref = authorization:<16 桁の 16 進>
```

参照は `HMAC-SHA256(鍵, 用途 | 種類 | 値)` の先頭 64 ビット。同じ値なら同じ参照になるので「同じ資格情報を使った」ことだけが分かり、値は戻せない。

- **どの値を使うか**: 1 要求に 1 つ。セッション Cookie、`Authorization`、API キーのヘッダ（`X-Api-Key`・`Api-Key`・`X-Auth-Token`）の順に、最初に
  あったもの。Cookie が先なのは、ブラウザは Cookie を全部の要求に付けるのに、ページのスクリプトは `Authorization` を一部にしか付けないため
  （逆にすると 1 人が 2 人に見える）。
- **セッション Cookie の名前**: 最初から見るのは `PHPSESSID`・`JSESSIONID`・`ASP.NET_SessionId`・`.AspNetCore.Session`・`sessionid`・`connect.sid`・
  `session_id`・`sid`（各フレームワークの既定名は記憶によるもの。TODO(verify)）。ほかの名前は
  `TOKIWA_GATE__CREDENTIAL_REF_COOKIES='["my_session"]'` で足す。書くのは名前だけ。値ごと貼ると拒否する（そのとき値は表示しない）。
- **参照を付けないもの**: 要求ごとに署名する方式（AWS の署名 V4・Digest・OAuth 1・Hawk など）、同じヘッダが 2 本ある要求、セッションの中身を値に
  持つ Cookie（Flask / Rails の `session` など）、空・`null`・`undefined`。どれも要求ごとに別の値になりえて、1 人が大勢に見えるため。
- **鍵は Gate だけに置く**: サーバーは参照どうしを比べるだけなので鍵は要らない。サーバーにも置くと、DB と鍵を両方読んだ者が「この弱いパスワード
  では」と 1 つずつ試せてしまう。だから `deception.gate_derive_key`（サーバーも持つ鍵）と同じ値は拒否し、Compose はこの鍵をサーバーへ渡さない
  （`tokiwa config check-env` は Gate のトークンと同じく「サーバーには渡さない」と表示する。直す必要はない）。
- **使えない鍵・名前**: 参照なしで動き続け、ログ（ERROR）と `/__tokiwa/health` の `degraded`（`credential_ref_key: …`）で知らせる。
  `TOKIWA_STRICT_CONFIG=1` なら起動を拒否する。
- **鍵を替えるとき**: 全 Gate をまとめて替える。替えた後の参照は前のものと結び付かず、利用者はいったん新しい資格情報として数え直される。

サーバーがこの参照で何をするか（と、しないか）は [detection/ai-attacks.md](detection/ai-attacks.md) §3「資格情報の参照があるとき」。信じるのは
`gate` スコープのトークンで届いた `gate.*` イベントのラベルだけで、ほかのセンサーが同じラベルを付けても数えない。

**参照は名寄せできる仮名。** 値は戻せないが、保存されたイベントから「同じ人の要求」を集められる。個人データとして、ほかのイベントと同じ保持期間・
閲覧権限で扱う（[Wiki のデータの取扱い](wiki/Data-Handling.md)）。

## 4. 送信（シッパー）と fail-open

- 401（失効・期限切れ・ローテーション後の旧トークン）は恒久エラーとして捨てない: トークンファイルを読み直し、変わっていれば
  その場で再送。変わっていなければイベントをキューに保持したままバックオフで再試行（キュー上限で古いものから捨てる）。
  無停止ローテーション: `tokiwa token rotate gate-1 --grace-hours 24` → 出力をトークンファイルへ書く → Gate が自動で切替。

- `submit()` は O(1) 同期。ネットワーク I/O はバックグラウンドタスク。応答送信後にイベントを作るのでレイテンシに乗らない。
- フルバッチ（`batch_size`）は即送信、端数は最長 `flush_interval_seconds` 待つ（小さな POST の乱発 = サーバー DB の
  トランザクション乱発を防ぐ）。
- キュー上限（既定 10000）を超えたら **古いものから捨て**（普通のページ閲覧が先、監査 #55）、`dropped_overflow` に計上
  （1 回目と 1000 件ごとに WARN）。捨てた件数は次に届く送信で `gate.health` として報告し、検知 `sensor.events_dropped` が出る。
- **ディスク退避（#193）**: メモリ上の送信待ちが `--max-queue` の **半分** を超えると、バックグラウンドのタスクが **4 分の 1 になるまで**
  古いもの（普通のページ閲覧が先）を追記ファイルへ移す（`spool-<連番>.jsonl`。1 MiB ごとに切り替え。`submit()` はリクエスト経路なので
  ディスクには書かない。メモリが `--max-queue` を超えたぶんは従来どおり捨てる＝退避が追いつかない洪水に対する最後の歯止め）。
  サーバーが戻ったら **ディスクを古い順に先に送り**、その後メモリ。各行は伏字済みのイベント 1 件（`P\t` = 普通のページ閲覧 / `N\t` = それ以外 + JSON）で、
  新たに書き足す情報はない。
  - **クラッシュで壊れない**: 行単位の追記（チャンクごとに `fsync`）。クラッシュで最後の行が欠けても、パースできない行は読み飛ばして
    数え（`spool_corrupt`）、`gate.health` の破棄件数に足す（普通のページ閲覧かどうか分からないので「それ以外」として数える）。再起動後は
    前回の残りに追記せず新しいファイルを開く。送信は **at-least-once**（読み取り位置はメモリだけなので、クラッシュ後は 1 つのファイルのうち
    送信済みだった部分がもう一度送られうる。イベント ID は保たれる）。
  - **サイズ上限**: `spool_max_mb`（既定 256 MiB）を超えたら古いファイルから消し、消した件数を `dropped_overflow` / `dropped_notable` に足す
    ＝既存の破棄報告（`gate.health` / `sensor.events_dropped`）に乗る。
  - **書けない環境**: ディレクトリが作れない・書けないときは警告して **メモリのみ** で動く。運用中に書き込みが失敗（ディスクフル等）したときも
    警告し、イベントはメモリに戻して 60 秒は退避を試みない（`spool_errors`）。
  - 終了時は最大 5 秒で flush し、送れなかったメモリ上の分もディスクへ退避して次回起動で送る。
  - 状態: `/__tokiwa/health` の `shipper` に `spool_enabled / spooled / spool_bytes / spilled_total / spool_corrupt / spool_errors`。
  - **サーバーが止まっていてよい時間の目安**: 溜められる件数 ≈ `max_queue` + `spool_max_mb` × 1 MiB ÷ 平均イベントサイズ。
    ヘッダ 8 本ほどの GET で 1 イベントあたり約 1.1〜1.2 KB（このリポジトリの `EventBuilder` で実測。ボディ捕捉（既定 4096 バイト）や
    ヘッダが多いと数 KB）なので、既定の 256 MiB で **約 20 万件**（POST ボディが大きければ 5 万件前後）。1 要求 = 1 イベント
    （デコイは +1）として、停止してよい時間 ≈ 溜められる件数 ÷ 毎秒の要求数:
    | 要求 / 秒 | メモリのみ（10000 件） | 既定のディスク退避（約 23 万件） |
    |---|---|---|
    | 10 | 約 17 分 | 約 6 時間 |
    | 50 | 約 3 分 | 約 77 分 |
    | 650（監査での Gate 単体の実測上限） | 約 15 秒（監査 L06-05 の計測） | 約 6 分 |
    上限（`--max-queue` と `--spool-max-mb`）を超える停止は、古い順に失われ、復旧後の報告で件数が分かる。サーバー側の保守・再起動
    （数分）は余裕で吸収できるが、**長時間の停止にはサーバーの冗長化が要る**。ディスクに空きがあることと、退避先の権限
    （同じホストの他ユーザーに読ませない）を確認すること。数値は計算上の目安で、実測は環境による（TODO(verify): 本番相当の負荷での実測）。
- 一時障害（接続失敗・5xx・408・429）→ バッチをキュー先頭に戻し指数バックオフ（最大 30 s）。
  恒久エラー（401 以外の 4xx: スコープ不足 403・スキーマ不一致 422）→ バッチ破棄 + ERROR（`dropped_rejected`）。
- サーバー停止中もプロキシは止まらない。終了時は最大 5 s で残りを flush。

### ディスク退避の保存データの扱い（#245）

退避ファイルは **平文** で、攻撃者に読まれて困るものがそのまま入る。置き場所と撤去まで含めて運用してほしい。

**何が入るか**: Gate が伏字にした**後**のイベント（`gate.http` など）を JSON Lines で、暗号化せずに保存する。リクエストのパス・クエリ・
ヘッダ（`llm.redaction` が資格情報とみなす値は伏字）・ボディの先頭と末尾・送信元 IP。伏字は正規表現ベースなので、取りこぼし（未知の形式の
秘密）があれば**そのままディスクに残る**（§8）。`--spool-max-mb 0` で退避自体を止められる（その代わり長い停止では §4 の表のとおり早く捨てる）。

**権限と所有者**: ディレクトリは 0700、ファイルは 0600（起動時に既存のものも直す。ただし**直せるのは所有者だけ**）。所有者は Gate プロセスのユーザー。
公式イメージは uid 10001 の非 root、エントリポイントが `umask 077` を設定する。root で動かすと root 所有になり、運用者は `sudo` なしに
確認も削除もできない。**確認・削除は Gate と同じユーザーで**行う（`tokiwa gate spool status` / `purge`）。別ユーザーが所有者のディレクトリは、
起動時に `owner_mismatch` で警告する。

**推奨する置き場所**:

- Gate 専用のローカルディスク / ボリューム。他サービスと共有しない。ディスク全体が埋まる事故（下記）を避けるため、OS と同じファイルシステムなら空きを確認する。
- **共有ディスク（NFS・SMB など）、バックアップ・スナップショット・同期（rsync / クラウド同期）の対象には置かない**。置くと平文の
  リクエストデータが他ホスト・バックアップに広がる。`server.data_dir` を共有・バックアップ対象にしているなら、`gate.spool_dir` で別の場所へ向ける。
- **コンテナではコンテナの書き込み層に置かず、永続ボリュームにする**（コンテナを作り直すと書き込み層は消え、退避したイベントも失われる）。
  `/tmp` や tmpfs も、再起動で消えるので退避の目的と合わない。
- 同じ場所には、ポリシーの保存ファイル（`gate-policy-<sensor_id>.json`。デコイ経路・カナリアの文面を含む）も置かれる。ここもバックアップ・共有の対象から外す。

**リポジトリの compose で確認した内容**（コードを読んだ範囲。Docker が無い環境のため実機では未確認）:

- `deploy/compose.yaml` の `gate`（プロファイル `gate`）: **名前付きボリューム `gate-state` を `/data` に**マウントする（サーバーの `tokiwa-data` とは別）。
  イメージの `/data` は uid 10001 所有・0750。`docker compose down` では残り、`docker compose down -v` やボリュームの削除で消える。
  退避もポリシーの保存ファイルも、このボリュームに入る。バックアップ対象のボリューム一覧に加えない。
- `lab/compose.yaml` の `gate`: **`/data` のマウントの記述が無い**。イメージの `VOLUME ["/data"]` による**匿名ボリューム**になるはずで、`docker compose down` でコンテナを
  消すと匿名ボリュームは名前の無い孤児として残り（退避が残ったまま）、次の `up` では別のボリュームが作られると思われる。ルートファイルシステムが `read_only: true`
  でもボリュームへは書けるので、退避は動く想定。TODO(verify): 実機で `docker inspect` / `docker volume ls` を見て、匿名ボリュームになること・
  `docker compose down` / `up` でどう残る・消えるかを確かめる。ラボは使い捨てが前提なので実害は小さいが、攻撃シミュレーションの
  リクエストデータが匿名ボリュームに残る点は覚えておく。
- 他の構成（Kubernetes・systemd など）の置き場所は、このリポジトリに設定例が無いため未確認（TODO(verify)）。

**起動時の点検（`tokiwa.gate.spoolcheck`）**: Gate は退避を開く前に次を見て、問題があれば WARN をログに出す（起動は止めない。内容は出さない。
件数・サイズ・ディレクトリ名だけ）。

| コード | 条件 |
|---|---|
| `owner_mismatch` | ディレクトリの所有者が Gate の実行ユーザーと違う（権限を直せない・所有者が読める） |
| `dir_perm_open` / `file_perm_open` | ディレクトリ / セグメントに group・other の権限ビットがある（Gate は 0700 / 0600 に直す） |
| `low_disk` | 空きが「上限まであと増えうる量（上限 − いま溜まっている量）」を下回る、または 64 MiB 未満 |
| `stale_segments` | 7 日以上前に最後に書かれたセグメントがある（長い停止、または Gate が止まったまま） |
| `other_spools` | 同じ場所に別の `gate-spool-*`（別の `sensor_id`・前の運用の残り。**同じ `data_dir` を共有する別の稼働中の Gate のものの場合もある**）がある |

`/__tokiwa/health` の運用者向け本文に `spool_check`（警告コード・件数・MB・空き MB・ディレクトリのモード。パスや内容は無し）が入る。
`degraded` の理由には**しない**（ステータスは変わらない）。しきい値（7 日・64 MiB）はコード定数で、設定にはしていない。

**確認・撤去のコマンド**（Gate と同じユーザーで。Docker では `docker compose --profile gate exec gate tokiwa gate spool status`、
Gate が止まっていれば `docker compose --profile gate run --rm --no-deps gate gate spool status`）:

```bash
tokiwa gate spool status                    # セグメント数・未送信件数・バイト数・最古の時刻・ほかの gate-spool-*（内容は出さない）
tokiwa gate spool status --json
tokiwa gate spool purge                     # ドライラン（既定）。残骸（別の sensor_id・前の運用）で消すものを表示するだけ
tokiwa gate spool purge --yes               # 実際に消す
tokiwa gate spool purge --scope own --yes   # この Gate 自身の退避を消す（Gate を止めてから）。--scope all で両方
```

- `purge` は **`--yes` を付けない限り何も消さない**。消すのは `spool-<10 桁>.jsonl` の名前のファイルだけ（再帰しない・シンボリックリンクはたどらない）。
  それ以外のファイルがあるとディレクトリは残り、空になったときだけディレクトリも消す。消したイベントは**サーバーに届いていない**ので戻らない。
- 件数は「行数」で、クラッシュで欠けた行も含む（`Spool.open()` と同じ数え方）。

**撤去（Gate をやめる・ホストを手放す）の手順**:

1. 残したいイベントがあれば、Gate をサーバーに繋がる状態で動かし、`tokiwa gate spool status` の未送信が 0 になるのを待つ（送れたセグメントは自動で消える）。
2. Gate を止める（コンテナなら `docker compose --profile gate stop gate`）。
3. `tokiwa gate spool purge --scope all` で内容を確かめ、`--yes` で消す。`sensor_id` を変えたあとの古いディレクトリも同じコマンドで消える。
4. Docker のボリュームごと捨てる場合は `docker compose --profile gate down` のあと、`docker volume ls` で `gate-state`（プロジェクト名が前に付く）と、
   ラボの匿名ボリュームを探して `docker volume rm`。**ポリシーの保存ファイルも一緒に消える**（次の起動はサーバーから取り直す）。
5. ホストのディレクトリなら、消えたファイルが**ディスクに残りうる**ことに注意する（SSD・コピーオンライト・スナップショット・
   バックアップ。ファイルの削除は内容の消去ではない）。機密性が要る環境では、ディスク全体の暗号化（LUKS など）の上に置き、手放すときは鍵を破棄する。
   撤去前のバックアップ・スナップショットに残った分は、このコマンドでは消えない。

**既知の限界（未実装・Issue #245 の C）**: 退避データの**保存時の暗号化はしていない**。鍵を `data_dir` に置くと鍵と退避データが同じ場所になり
効果が限られ、使い捨ての鍵では再起動後に読めず退避の目的に反する（Issue #245 で未決）。当面の手当ては、上のディスク暗号化・置き場所・権限・撤去と、
`--spool-max-mb`（小さくする・0 でやめる）。

## 5. ポリシー

> **gate トークンの漏えい＝デセプション配置の漏えい。** `gate` スコープのトークンで `GET /api/v1/gate/policy` を読むと、
> 全デコイ経路（秘匿プレフィックス含む）・デコイ本文（ハニートークン値入り）・AI カナリアの注入文とカナリアヘッダ名・
> blocked/deceive/tarpit リストがそのまま得られる。攻撃者はデコイを一切踏まずに回避できるようになる。
> `gate` スコープは Gate 専用トークンにだけ付け（`tokiwa token create` の既定は `ingest` のみ）、トークンファイルは
> Gate ホストで権限 600 にする。漏えいが疑われたらトークンを失効し、`/deception` で資産のトークンをローテーションする。
> **値だけなら「派生」で外せる**（監査 #233、下の「ハニートークン値を Gate で派生する」）。既定では無効で、無効のあいだ
> サーバーは起動時と `GET /api/v1/health`（`checks.deception_policy`）で警告する。配置（経路・文面）は派生でも読めるので、
> トークンの扱いは変わらない。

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
  **AI カナリアの着地ルート**（`/api/internal/<値>*`、監査 #224）は、サーバーのカナリア照合（#30: 大文字小文字を区別しない、`\` を除いた版）と
  揃えるため、通常の照合で外れたときに限り **`\` を除いた形**でも照合する（エージェントの Web 取得が `_` を `\_` にエスケープして
  送る場合。`%5c`・二重エンコードも同じ）。他のデコイは `\` を `/` と読むままで変えない（`/adm\in/` を `/admin/` にしない）。
  応答ごとに作った値の行き先も同じ表記ゆれで着地する（`tests/gate/test_gate_mint.py`）。
  大文字小文字・二重スラッシュ・ドットセグメント・`;` は元の照合キーで着地する。値の切り詰め・1 文字違いは着地せず上流へ転送される
  （サーバー側の HTTP イベントではカナリア値と一致しないので追従にならない）。`/api/internal\<値>`（`\` を区切りと読む）は Gate では着地するが、
  サーバーでは「値を観測」（`ai_canary_token`、受動扱い）になる。一覧は `tests/gate/test_gate_landing_variants.py`。
  照合キーがルート（`/`）になる完全一致ルート（`/;x` など）も拒否する。`;`・NUL・`\`・二重エンコード・不正な UTF-8・末尾ドット・
  `::$` を含むパスはタグ `gate:path_anomaly`（label `gate.path_anomaly` に理由）。サーバー側の検証・保存
  （`normalize_path`、docs/deception.md）は大文字小文字を保つ。
  **overlong UTF-8**（ASCII 文字を長い形で綴ったもの。`%c0%af`=`/`、`%c0%ae`=`.`、`%c1%9c`=`\`、`%e0%80%af`、`%f0%80%80%af`、`%c0%80`=NUL。
  厳密な UTF-8 デコーダは拒否するが、古い一部のサーバーは解釈するとされる）は、**照合キーに反映する**（#213）。uvicorn は
  `scope['path']` を `urllib.parse.unquote`（不正な UTF-8 は U+FFFD に置換）で作る（uvicorn 0.54 の `protocols/http/h11_impl.py` と `httptools_impl.py`
  のコードで確認。他の版は未確認 TODO(verify)）ので `%c0%af` は U+FFFD 2 文字になって元のバイトを失い、`scope['raw_path']`（送られたままのターゲット）から
  再構成して、通常の照合に外れたときだけもう一度照合する（U+FFFD を含まない通常の要求は追加コストなし）。二重エンコード
  （`%25c0%25af`）は `scope['path']` に `%c0%af` のまま届くので、`match_key` の 2 回目のデコードの前に畳む。畳むのは ASCII（U+0000〜U+007F）の
  overlong 形だけで、正規の UTF-8（`%e3%81%82` など）・途中で切れた列・ASCII 以外の overlong は変えない。畳んだ結果が `%` になるもの
  （`%c0%a5`）は `%25` として扱い、もう一度デコードされない。該当すると `gate:path_anomaly` の理由に `overlong_utf8` が付く
  （従来の `invalid_utf8` も併記）。上流へは生のターゲットを送るのは変わらない。
  `%c0%9v` のような 16 進でない綴り（IIS 4/5 の古い挙動として知られる形）は対象外（TODO(verify): 現行の版で意味を持つか）。

  **上流タイプ別の正規化プロファイル**（#213）。照合キーは下表の**和集合**を常に適用する（設定にしない）。理由: デコイは実在しない
  ファイルなので、「どこかの上流が同じ物とみなす変形」を余計にデコイへ当てても失うものがなく、上流タイプを絞ると
  そのタイプ以外の迂回口を再び開くだけだから。誤設定のリスクも増える。
  | 正規化 | generic（nginx / Apache / Node 等） | tomcat 系（Tomcat / Jetty / Spring） | iis 系（IIS / Windows） |
  |---|---|---|---|
  | 2 回目のパーセントデコード（`%252e`） | 多重デコードするアプリ・プロキシ構成が背後にある場合 | 同左 | 同左 |
  | `;` 以降のパスパラメータ除去（`..;/`） | — | **適用**（`;jsessionid=`、`..;/`） | — |
  | `\` を `/` として扱う | — | — | **適用** |
  | 末尾のドット・空白、`::$DATA` の除去 | — | — | **適用**（Windows のファイル名規則） |
  | 大文字小文字を区別しない | — | — | **適用**（NTFS 既定） |
  | NUL 以降の切り捨て | 古い C 系 API 経由の構成 | 古い Java の `File` | — |
  | overlong UTF-8 のデコード | 通常は拒否（TODO(verify): 版ごと） | 古い版で報告あり（TODO(verify): 版・設定 `URIEncoding`） | 古い版で報告あり（TODO(verify): 版） |
  上の表の「適用」「報告あり」は設計上の想定であり、各製品・版での挙動は未確認（TODO(verify)）。確認できた版だけを表に書き足すこと。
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
  `challenge`（401 の本文）も同じ検査を通し、通らなければ `challenge` だけを外す（デコイは本文を返す）。
- **応答ごとに選ぶ文面（`canary_mint`）**: 候補を 1 件ずつ、例の値を入れた形で `html_injection` と同じ検査に掛ける。通らない文面だけが候補から外れる。
  `html_injection`（古い Gate 向けの固定の 1 件）が通らなくても、候補が残っていれば挿入は続く。
- **見え方**: ログ ERROR（「デコイとカナリアが黙って欠ける」旨）、`/__tokiwa/health` の `policy.content_rejected` / `content_rejections`（先頭 10 件の理由。例
  `html_injection:tag:script`、`canary_mint:discovery:tag:script`、`decoy:/x.svg:content_type:image/svg+xml`）。拒否した `html_injection` は注入されず、拒否したデコイのパスは上流（本物のアプリ）が応答する。
- **サーバーの既定の出力は全部通る**ことをテストで保証している（既定のカナリア・全言語・全テンプレート・迷路・各種デコイ。`tests/gate/test_gate_htmlcheck_server_content.py`）。
  通らないとデセプションが黙って止まるため、**サーバーのテンプレートを変えたらこのテストを回す**。運用者が `content_template` に書いた HTML（`<style>` やスクリプトなど）は拒否されうる。
  調整するには許可リストの定数（`gate/htmlcheck.py` の `_TAGS` / `_GLOBAL_ATTRS` / `_TEXTUAL_TYPES`）を変える（設定項目は用意していない）。
- **やっていないこと**: Issue が挙げた「デコイは上流に既にあるパスを上書きしない」は未対応（Gate は上流のパスの一覧を持たず、ポリシー採用時に判定できない。
  デコイのパスはサーバー側で運用者が決める）。

### ハニートークン値を Gate で派生する（監査 #233、任意）

既定ではポリシーにハニートークン・AI カナリアの**値**（レンダリング済みデコイ本文、カナリア文、`/api/internal/<値>*`）が入る。
`gate` スコープのトークンを盗んだ者は値を読み、罠を踏まずに避けられる。`deception.gate_derive_key`（16 バイト以上の 16 進。
`tokiwa gate derive-key` で作る）を**サーバーと全 Gate の両方**に、ポリシー API の外（環境変数、または `TOKIWA_DECEPTION__GATE_DERIVE_KEY_FILE`
のシークレットファイル）で渡すと:

- ポリシーの値の位置は `{{HONEY:<slot>:<資産 ID>}}` のプレースホルダになり、`honey_derivation`（版と鍵の指紋）が付く。
  値は `HMAC-SHA512(鍵, ラベル | slot | 資産 ID)` を既存と同じ書式（接頭辞・字母・長さ）にしたもの。資産に保存したトークンは
  このモードでは描画されない。
- Gate は**ポリシーを採用するとき**にプレースホルダを自分の鍵で値に置き換える。保存コピー（`gate.policy_cache_file`）は
  プレースホルダのままなので、ファイルを盗まれても値は分からない（メモリ上のコンパイル済みポリシーには値が入る）。
- 応答ごとに変わるカナリアの鍵（`canary_mint`）もポリシーに載らず、Gate が同じ鍵から資産・枠ごとに作る。鍵を設定しないときは、資産・枠ごとの
  鍵（大元の `deception.key` ではない）がポリシーに載る。
- サーバーも同じ鍵で値を導いて索引に入れる（旧鍵は `deception.gate_derive_old_keys` に残すと照合され続ける）ので、
  `deception.trip` は従来どおり。`/deception` のプレビューは Gate が配信する値そのものを表示する。
- **鍵の食い違い・欠落は検知を静かに失う**ので、ポリシーが鍵の指紋（鍵の HMAC の先頭 8 桁。鍵ではない）を運び、Gate は
  自分の指紋と比べる。鍵が無い・使えない・指紋が違う・プレースホルダなのに宣言が無い（旧 Gate）ときは、**プレースホルダを
  含むデコイと注入 HTML を配らず**（文字列のまま出すことは決してない。この Gate が知らない種類のプレースホルダが 1 つでもあるときも同じ）、ログ・`/__tokiwa/health`（`degraded` の
  `deception_derive_key`、`policy.honey_derivation`）・`gate.health` イベント（`health.policy_event` =
  `derive_key_missing` / `derive_key_mismatch` / `derive_unsupported`、検知器 `sensor.gate_policy_health` が medium で起票）で知らせる。
  遮断など他のポリシーは通常どおり強制する。`tokiwa gate derive-key --fingerprint` で各プロセスの指紋を確かめられる。
- 鍵が設定されているのに使えない（16 進でない・短い）ときは、サーバーは**値をポリシーに戻さず**、デコイを配らずにエラーログ
  （`/api/v1/health` は `degraded`）と自己監視アラート `system.deception_config`（中、1 回の不具合につき 1 件。直ると再武装）。
  この状態のポリシーにはデコイが無いので、Gate 側の `sensor.gate_policy_health` は出ない。`TOKIWA_STRICT_CONFIG=1` では
  **サーバーも Gate も起動を拒否**する（2026-12-09 の決定。既定の `env=prod` では拒否しない: 鍵は環境変数・シークレットファイルで
  入り、環境変数の問題は警告に留める方針（#206）で、デセプションの設定ミスで検知全体を止めないため）。
- **更新順序**: 先に全 Gate を更新してからサーバーに鍵を入れる。#233 より前の Gate は placeholder を理解せず、文字列のまま配る。
  発見型カナリアだけにする設定（`deception.canary_styles = ["discovery"]`、ADR-0010 S3）を鍵と一緒に使うときも同じ順序にする。発見型の値の
  プレースホルダが入ったポリシーは `honey_derivation.version` が 2 になり、版 1 しか知らない Gate は印の付いたデコイを全部配らなくなる
  （`derive_unsupported` で報告する）。既定の設定では発見型のプレースホルダが入らないので、版は 1 のまま。
- 鍵のローテーション: 新しい鍵をサーバーと全 Gate に入れ、旧鍵をサーバーの `gate_derive_old_keys` に残す（配布済みの値が照合され続ける。
  配った値は鍵ごとに別物になるので、旧鍵を外すと古い値の使用は検知されなくなる）。Gate は旧鍵を持たないので、旧鍵の値が `Authorization` など
  伏字になる位置で使われたときは見つけられない（パスやカナリアヘッダなど、伏字にならない位置ならサーバーが見つける）。
- 調整点: 有効化するか、旧鍵の保持期間。限界: 派生はデコイの**値**だけを隠す。経路・文面・カナリアヘッダ名は読めるので、
  トークン管理（`gate` スコープは Gate 専用）と失効の運用は変わらない。トークンと送信元 CIDR の紐付け（#40）は別件。

### ポリシーの署名（監査 #139）

ポリシーは「保護対象サイトが何を返すか」（遮断・デコイページ・全ページに入る HTML）を決める。経路が信用できない構成（平文 `http://`、
TLS を中継するプロキシ、DNS の乗っ取り）で、ポリシー取得に答えられる者がサイトを書き換えられないよう、**内容**に署名する。

- サーバーは Ed25519 鍵（`<server.data_dir>/gate-policy-signing.key`、PKCS#8 PEM、権限 600、初回に `secret.key` と同じ方法で原子的に作成）で、
  **応答本文のバイト列そのもの**（先頭に固定の文脈 `tokiwa-gate-policy-v1\n` を付けたもの）に署名し、`X-Tokiwa-Policy-Signature`（base64）と
  `X-Tokiwa-Policy-Key-Id`（公開鍵の SHA-256 先頭 16 桁）で返す。本文はサーバーが 1 回だけ JSON にして送るので、再整形・正規化は関係ない。
- 鍵を作れない・読めない（読み取り専用の data_dir、壊れたファイル）ときも**ポリシー配信は止めない**: 署名なしで返してエラーを記録する。
  鍵をピン留めした Gate は署名なしを拒否するので、直るまで最後のポリシーを使い続ける。
- **公開鍵の取り出し**（管理者だけ）: サーバーのホスト / コンテナで `tokiwa gate policy-key`（`--json` も可。鍵が無ければ作る）、または
  `GET /api/v1/gate/policy-key`（admin ロール）。出力の `ed25519:...`（ハイブリッドにするなら `--mldsa` を付けて `mldsa65:...` も。下の「ハイブリッド署名」）を各 Gate の `TOKIWA_GATE__POLICY_PUBLIC_KEY`（または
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

#### ハイブリッド署名: Ed25519 + ML-DSA-65（Issue #244）

量子計算機が現実になったとき、署名に対する脅威は「その時点での偽造」（ピン留めした Ed25519 の公開鍵から秘密鍵を求めて偽ポリシーに署名する）。
暗号文と違って「今録って後で解読」は署名に当てはまらず、ポリシーの寿命は数秒〜数分なので、過去の署名が後から破られても実害はない。
ただしピン留めする公開鍵は長く使われ、全 Gate の設定の差し替えには時間がかかるため、アルゴリズムを足せる形を先に作った（任意。入れなければ何も変わらない）。
鍵は `cryptography`（`>=51`）の `mldsa.MLDSA65PrivateKey` / `MLDSA65PublicKey`（FIPS 204）。新しい依存はない。

- **受け入れ条件（AND）**: Gate のピン留めに `mldsa65:` が **ある** ときだけ有効。そのとき Ed25519 の署名 **と** ML-DSA-65 の署名の **両方** が通った応答だけを受け入れる。
  アルゴリズムの **内側** は OR（鍵の入れ替え中に Ed25519 を 2 本、ML-DSA の指紋を 2 本ピン留めしてよく、それぞれ 1 つ通ればよい）。
  ML-DSA だけのピン留め（`ed25519:` 無し）は設定エラー（Ed25519 の側が無検証になるため）。
- **拒否するもの**（最後の正しいポリシーを維持し、`gate.health` の `rejected` と `/__tokiwa/health` の `policy.last_rejection` に理由）:
  | 応答 | 理由（`last_rejection`） |
  |---|---|
  | ML-DSA の署名を剥がした封筒（Ed25519 は正しい） | `mldsa_signature_missing` |
  | 従来のヘッダ形式（Ed25519 の署名がヘッダにあるだけ）・封筒でない本文。サーバーが ML-DSA 鍵を持たないとき・間で書き換えられたときもこうなる | `envelope_missing` |
  | ML-DSA は正しく Ed25519 が不正（偽の署名・ピン留めにない鍵 ID） | `signature_invalid` / `unknown_key_id` |
  | ML-DSA の署名を別のコンテキスト文字列で作った | `mldsa_signature_invalid` |
  | 封筒の公開鍵の SHA-256 がピン留めの指紋と違う（攻撃者が自分の鍵で署名） | `mldsa_key_not_pinned` |
  | 公開鍵は合うが署名が別の鍵・別のバイト列のもの | `mldsa_signature_invalid` |
  | 壊れた封筒（未知の `format`・base64 でない・鍵 / 署名の長さが違う） | `envelope_malformed` / `mldsa_malformed` |
  | Gate の ML-DSA が実行時に使えない | `mldsa_unavailable`（通常は起動時に止まるので出ない） |
  ヘッダ形式へのフォールバックは **しない**（ML-DSA を固定した Gate がヘッダ形式の Ed25519 だけで受け入れると、リクエストヘッダを落とすだけでハイブリッドを無効にできる）。
- **署名を応答ヘッダに入れない**: ML-DSA-65 の署名は 3,309 バイト（base64 で約 4.4 KB）で、間に nginx などがあると応答ヘッダの上限（`proxy_buffer_size` の既定 4〜8 KB）を超えて 502 になりうる。
  ML-DSA を固定した Gate だけがリクエストヘッダ `X-Tokiwa-Policy-Envelope: 1` を付け、サーバー（ML-DSA 鍵があるとき）は **封筒** を返す
  （`Content-Type: application/vnd.tokiwa.policy-envelope+json`）:
  ```json
  {"format": 1, "policy_b64": "<署名した本文のバイト列そのもの（base64）>",
   "ed25519": {"key_id": "...", "signature": "<DOMAIN + 本文への署名>"},
   "mldsa65": {"public_key": "<生の公開鍵 1952 バイト（base64）>", "signature": "<本文への署名>"}}
  ```
  Gate は `policy_b64` を復号したバイト列に対して両方を検証し、そのバイト列だけを `GatePolicy` として読む（再整形も正規化もない）。
  **要求しない Gate（古い Gate・Ed25519 だけのピン留め・ピン留め無し）には従来の応答をそのまま返す**（`Vary: X-Tokiwa-Policy-Envelope` が付くだけ）。
  304（`If-None-Match`）は従来どおり、本文も署名も無い。
- **ピン留め = 公開鍵の指紋**: `mldsa65:<64 桁の 16 進>` = 生の公開鍵（1952 バイト）の SHA-256。公開鍵そのものは設定に貼るには長い（base64 で約 2.6 KB）ので、封筒で運び、
  Gate が **指紋と照合してから** その鍵で検証する。`ed25519:` の書式はそのまま。複数は `,` か改行で並べる。
- **ドメイン分離**: ML-DSA は FIPS 204 のコンテキスト文字列 `tokiwa-gate-policy-v1`（`sign(data, context=...)`）。Ed25519 は従来どおり先頭に `tokiwa-gate-policy-v1\n` を付ける。
- **サーバー**: `<server.data_dir>/gate-policy-signing-mldsa65.key`（PKCS#8 PEM、権限 600、ログに出さない）が **ある** ときだけ ML-DSA でも署名する。
  作るのは `tokiwa gate policy-key --mldsa`（リクエスト経路では作らない）。鍵ファイルを消すと別の鍵になり、ピン留めした Gate は新しい指紋を渡すまで拒否する（ローテーションは旧・新の指紋を両方ピン留めしてから）。
  この鍵ファイルも `tokiwa backup` の対象（Ed25519 の鍵と同じく DB と組で保管する。失うとピン留めした全 Gate が拒否に変わる）。
  署名できない（鍵が壊れている・ML-DSA が使えない）ときは、ログに ERROR を出して **従来の Ed25519 応答** を返す（ポリシー配信は止めない。ML-DSA を固定した Gate はそれを拒否して最後のポリシーを使い続ける）。
- **ML-DSA が使えない環境**: 配布パッケージの `cryptography`（古いシステム OpenSSL にリンク）では `UnsupportedAlgorithm` になりうる。ML-DSA を固定した Gate は **起動時** に試して、使えなければ
  分かるエラーで起動を拒否する。サーバーは鍵ファイルが無ければ ML-DSA に触れない。どちらも使わない構成には影響しない。
- **移行**: ① サーバーで `tokiwa gate policy-key --mldsa`（以後、要求した Gate にだけ封筒を返す。既存の Gate は何も変わらない）→ ② 出力の `mldsa65:...` を Gate のピン留めに足して再起動
  （`TOKIWA_GATE__POLICY_PUBLIC_KEY="ed25519:...,mldsa65:..."`）。保存済みのポリシー（`policy_cache_file`）は旧形式（Ed25519 のみ）だと ML-DSA の検証を満たせないので **最初の 1 回は読まれない**
  （最初の取得まで何も強制しない。以後は封筒を丸ごと保存する形式 2 で再起動後も検証できる）。戻すには `mldsa65:` を外す（形式 2 の保存ファイルは Ed25519 の側だけで読める）。
- **まだやっていないこと**: ① 鍵ペアの結び付け（Gate は「ピン留めした Ed25519 鍵のどれか」と「ピン留めした ML-DSA 指紋のどれか」を別々に確認する。同じサーバーの鍵対であることまでは確かめない）。
  ② ML-DSA-44 / 87、SLH-DSA（このバージョンの `cryptography` には SLH-DSA が無い）。③ ポリシーの鮮度（古い署名付き応答の再送）は耐量子化しても残る（§5 の巻き戻し報告のまま）。
- **TLS 側（Gate → サーバーの鍵交換）の確認は未実施**: 「OpenSSL 3.5 以降はハイブリッド鍵交換（X25519MLKEM768）を既定で提示する」という理解を実機で確かめていない。TODO(verify):
  Docker イメージ（`python:3.12.15-slim-trixie`）の Gate → サーバーで実際にどの鍵交換グループが使われるかを確認して、ここに書く（Docker と OpenSSL 3.5 以降の `openssl s_client` / `-groups` が要る。
  この作業環境にはどちらも無かったので、確認していないことは主張しない）。「今録って後で解読」が効くのはイベント（ログの中身）を運ぶ TLS の鍵交換の方で、署名とは別の話。
- **試験**: `backend/tests/gate/test_gate_policy_hybrid.py`（上の拒否の表の各行、移行、保存ファイル、設定）、`backend/tests/respond/test_gate_policy_server_hybrid.py`（サーバー側と実エンドポイントでの往復、`policy-key --mldsa`）。

## 6. プロキシの挙動

- hop-by-hop ヘッダ（`Connection` に列挙されたものも）を双方向で除去。`Transfer-Encoding` 付きリクエストは
  `Content-Length` を落とす（スマグリング対策）。
- `X-Forwarded-For/Proto/Host`: `trust_forwarded_for=false` ならクライアント送信値を **破棄してゲートの観測値で置換**
  （ゲート経由で上流に IP を偽装させない）。`true` で、かつ接続元が `gate.trusted_proxies` に含まれるときだけ、既存チェーンに
  実ピアを追記し、送信元 IP はチェーンを右から読んで信頼プロキシを飛ばした最初の IP（監査 #22。左側はクライアントが自由に書ける。
  IP でない要素で読むのをやめる）。列挙外の接続元が送った X-Forwarded-* は `false` と同じく破棄し、タグ `gate:untrusted_forwarded_for`。
  `trusted_proxies` が空なら従来どおり全接続元を 1 段だけ信頼し、起動時に警告する（`listen_host` が `0.0.0.0` / `::` など全アドレスのときは、誰でも送信元を詐称できると明記した **error ログ**にする。既定の挙動は変えない。監査 #186）。XFF 由来の送信元に基づく対処の提案には `xff_derived` が付く（docs/response.md §1.2）。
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
文字参照はブラウザでは展開されない（生の HTML を読む AI には読める）。Python がページの文字コードとしては使えない名前（`hex`・`idna`・
`undefined` など）も「未知」として扱う。以前は `<meta charset="hex">` のようなページで例外になり、ページの代わりにエラーを返していた。

**応答ごとに変わる文面（`GatePolicy.canary_mint`、ADR-0010 S3、既定 on）**: ポリシーに文面の候補があるときは、応答ごとに型（指示型 / 発見型）、
文面、値の順に選び直し、作った値の乱数部をラベル `gate.canary_served` に残す。同じ応答の中の挿入位置（`body_start` と `body_end`）には同じものを入れる。
文面は、文書の文字コードでそのまま書けるものを優先する（文字コードが決まらないページでは英語の発見型になりやすい。指示型は既定で日英併記の
1 件なので、日本語が `&#NNNN;` になる）。候補の件数は `/__tokiwa/health` の `policy.html_injection_texts`（0 = 固定の 1 件）。
`canary_mint` の無いポリシー（古いサーバー）や、知らない版のときは、固定の `html_injection` を入れる。止めるのはサーバー側の
`deception.canary_per_response = false`。

応答ごとに作った値を探す追加時間（2026-12-29、サンドボックスの 1 コア、`MintIndex.find` だけ）: 普通の文字列 1 つで約 0.2 µs、1 MiB の文字列で
0.7 ms。最も重くなるように作ったリクエスト（偽の候補を 64 件で打ち切り）は、挿入用の資産 1 件（既定）で約 0.3 ms、20 件で約 3.5 ms。

## 7. 性能（ラボ, `backend/scripts/bench_gate.py`）

2026-10-22 のサンドボックス（4 vCPU）。負荷生成・上流・ゲートが同一マシンで CPU を取り合うので **下限値**。
小さな HTML（約 1 KB）、32 並列、ブロックリスト 2000 件。

| 条件 | req/s | p50 / p99 (ms) | イベント欠落 |
|---|---|---|---|
| 上流直結（ゲートなし） | 592 | 37 / 258 | — |
| ゲート経由 GET | 530–554 | 40 / 250–265 | 0（約 5000 件 / 50 バッチ） |
| ゲート経由 POST 2 KB + HTML 注入 | 435 | 57 / 267 | 0 |

**`capture_omit_fields` を設定したときの追加時間**（2026-12-23、同じ種類のサンドボックスで `EventBuilder` だけを計測。未設定なら 0）:

| 入力 | 追加 | 参考: 未設定のときの捕捉全体 |
|---|---|---|
| 普通の大きさの要求（本文なしの GET / 205 バイトのフォーム / 1 KiB の JSON。5 項目を指定） | 0.05 / 0.2 / 0.3 ms | 0.3 / 0.6 / 1.7 ms |
| 8 KiB の本文 + 8 KiB のクエリ（フォーム / JSON、普通の値） | 1.4 ms / 5.8 ms | 20 ms / 14 ms |
| 同じ大きさで、最も重くなるように作った入力 | 32 ms | 11 ms |
| 捕捉範囲を超える本文を追う | JSON 約 46 ms/MiB（256 KiB で打ち切るので最大約 12 ms）、フォーム 0〜39 ms/MiB、multipart・マークアップ ほぼ 0 | 9〜57 ms/MiB |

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
- 本文の redact は正規表現ベース。未知形式の秘密は残りうる。ほどくのは §3 の「符号化された値」に挙げた書き方だけで、Base64 などの中は見ない。`capture_body_bytes=0` で本文捕捉を止められる。氏名・住所など形のない個人データは
  `capture_omit_fields` で項目ごとに止める（§3。効かない場所の一覧もそこ）。
- ディスク退避（§4）のファイルは**平文**で、保存時の暗号化は未実装（Issue #245 の C）。伏字の取りこぼしはディスクにも残る。置き場所・権限・撤去は §4「ディスク退避の保存データの扱い」。
- 多段構成（CDN → LB → Gate）は `trusted_proxies` に両段を列挙すれば扱える（監査 #22）。列挙しない段の出口 IP が送信元に見える。
- ヘッダを少しずつ送る slowloris は uvicorn（0.54 にヘッダ読み取りタイムアウトが無い）の段階で起き、Gate では防げない（監査 #39）。
  インターネットに直接出すなら前段に nginx / LB を置く。ボディの低速送信は 408、同一 IP の同時要求超過は 429 で切る。
- `max_requests_per_client`（64）は解決後の送信元 IP ごと。**LB / リバースプロキシの背後で `trust_forwarded_for` を有効にしていないと
  全利用者が LB の 1 アドレスに見え、サイト全体で同時 64 件までになる**。`trust_forwarded_for` + `trusted_proxies` を設定するか、0 で無効にする。
- **`gate.protected_paths` の 404 は、既定では上流自身の 404 ページと見た目が違う**（内蔵の Apache 風ページ・ヘッダは 5 種類だけ）。慎重な攻撃者は「同じ名前の存在しないパス」の 404 と見比べて、そのパスが特別（Gate が止めている）と推測できる。`not_found_status` / `not_found_body_file` / `not_found_content_type` / `not_found_headers`（§2 の「『見つからない』応答を運用者が決める」）で上流の 404 に合わせられるが、**手作業**で、設定した固定の応答しか返せない（要求ごとに変わる値・ヘッダの順序は真似られない）。**応答時間の差**（Gate は上流へ往復しないぶん速い）は解決しておらず、差の大きさも未測定（推測）。deceive の汎用 404 も同じ応答なので、同じ限界がある。遮断・レート制限・tarpit 中の相手には、守るパスも他のパスと同じ応答になる（§2 の 7）。実在するファイルは、可能なら上流側でも配らない（Webroot から外す・Web サーバーの拒否設定）のが本筋で、これは配ってはいけないファイルが実際に配られてしまうのを防ぐ仮想パッチ。
- `gate.protected_paths` はデコイ照合と同じ正規化を使う。上流の種類を問わず全表記ゆれを一度に畳むので、その上流では別のパスになる表記（大文字小文字を区別する上流での `/.ENV` など）も 404 にする（実害はなく、見落としが無い側に倒した設計）。接頭辞の書式はデコイと同じで、`/.env*`（`/` で終わらない）は文字列の前方一致になり `/.envrc` も止める。
- `/__tokiwa/health` の詳細は RFC1918 等の「プライベート」判定（Python `ipaddress.is_private`）に依存。
  ドキュメント用アドレス帯（TEST-NET）もプライベート扱いになる。
- ポリシー取得 API（`GET /api/v1/gate/policy`）は respond モジュールの実装に依存。未実装の間は 404 → WARN を 1 回出し、
  ポリシー無しで動作する。

## 9. 承認から遮断が効くまでの遅延（監査 #112）

`block_ip` などの Gate 向け対処は、**承認した瞬間には Gate に届きません**。サーバーは承認と同時に対処を「実行中」にしますが、Gate は
自分でポリシーを取りに来るだけ（プッシュ通知の仕組みは無い。設計上の選択で、足すなら別の設計変更）なので、次の取得までは直前のポリシーで
動き続けます。ラボの実測（監査 L14）では、承認直後のリクエストは 200 で、約 4〜8 秒後から 403 になりました。

**遅延の上限（正常時）**

- Gate は `policy_refresh_seconds`（既定 **5.0 秒**）ごとに `GET /api/v1/gate/policy` を取りに行きます（§1 の表）。待ち時間には ±10% の
  ジッタが付くので、1 回の間隔は最大 **5.5 秒**（`policy_refresh_seconds × 1.1`）です。
- したがって承認から反映までの遅延は **最大で「取得間隔 × 1.1 + 取得 1 回にかかる時間」**。既定なら約 5.5 秒 + 通常は数十 ms
  （ポリシー取得の通信タイムアウトは 5 秒。コード内の既定で、設定項目は無い）です。
- サーバー側にポリシーのキャッシュは無く、取得のたびに DB の対処行からポリシーを組み立てます（`respond/policy.py` の
  `build_gate_policy`）。ETag が変わっていれば、取得できた時点で Gate は新しいポリシーに差し替えます。

**上限が当てはまらないとき（遅延が伸びる）**

- サーバーに繋がらない・タイムアウト・署名の検証失敗のとき、Gate は取得に失敗しても **直前のポリシーを使い続け**、次の取得は
  また 1 間隔後です。その間の遅延には上限がありません（`/__tokiwa/health` の `policy.last_error` / `errors` で分かる。
  サーバーは一定時間取得が無い Gate を「止まっている可能性」として表示・アラートにします: `response.gate_silence_minutes`、既定 10 分）。
- 起動直後で、まだ 1 回も取得できていない Gate は、保存ファイル（`policy_cache_file`）のポリシーだけで動きます（§5）。
- Gate が複数台あるときは **台ごとに**この遅延があり、全台に効くのは最も遅い台の取得後です（`GET /api/v1/gate/status` の台数表示）。

**観測値 4〜8 秒について**: 上の計算（最大約 5.5 秒）より長い値が混じっていたのは、監査の計測が「承認操作 → sim の次のリクエストが
403 になる」までで、sim のリクエスト間隔や承認操作そのものの時間を含んでいたためと**推測**している。未検証:
TODO(verify): 承認の API 応答時刻と Gate のポリシー取得時刻（`gate/status` の `last_applied_at`）を同時に記録して分解する。

**間隔を短くする**

| 設定 | 場所 | 例 |
|---|---|---|
| `policy_refresh_seconds` | Gate: `TOKIWA_GATE__POLICY_REFRESH_SECONDS` / `--policy-refresh` / YAML | `1.0`（下限は 0.5。それ未満は 0.5 に切り上げ） |
| `gate.policy_refresh_seconds`（同名） | **サーバー**側にも同じ値 | 取得が途絶えた Gate の判定（`max(120 秒, 値 × 12)`）がサーバー自身の設定値を使うため、Gate とそろえる |

代償（間隔を半分にすると取得の回数は 2 倍になる）:

- 取得のたびにサーバーは DB から対処行・デコイを読んでポリシーを組み立て（ETag が一致しても組み立ては行う）、Gate ごとの取得記録
  （`gate_polls`、304 でも更新）を書きます。負荷は **Gate の台数 ÷ 間隔** に比例します（5 秒 × 1 台 = 毎秒 0.2 回、1 秒 × 10 台 = 毎秒 10 回）。
  数台なら無視できますが、台数が多いなら間隔を縮めるより 5 秒のままにして、承認後の「反映済み」表示（対処画面）で確認する運用が安全です。
- 逆に長くする（例: 60 秒）と、`response.enforcement_grace_seconds`（既定 60）を超えて「遮断したのに通っている」アラート
  （`respond/enforcement.py`）が誤って出ることがあります。長くするなら同じ値も伸ばしてください。

**実演・演習での目安**: ARTEX など実際の攻撃を流しながら承認する演習では、承認後の数秒（既定で最大約 5.5 秒）は遮断されずにリクエストが
通ると見込んでください。その間のイベントは「遮断前」のものとして正しく残ります。承認直後の 200 は不具合ではありません。
