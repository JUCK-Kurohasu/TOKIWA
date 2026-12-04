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
| server_url | `--server` | http://127.0.0.1:8788 | |
| token_file | `--token-file` | なし | 変更（mtime/サイズ/inode）時と 401 受信時に読み直す。空・読めないときは直前のトークンを維持 |
| ingest_token | `--token-file` / env（`--token` は非推奨） | なし | scope `ingest` と `gate` が必要（`token create` の既定は `ingest` のみなので `--scope gate` を明示）。`--token` は引数が `ps`・`docker inspect` に見えるので起動時に警告する（監査 #143、docs/deploy.md §4） |
| sensor_id | `--sensor-id` | gate-1 | イベントの `sensor_id` |
| capture_body_bytes | `--capture-body-bytes` | 4096 | 0 で本文捕捉なし |
| batch_size / flush_interval_seconds | `--batch-size` / `--flush-interval` | 100 / 1.0 | |
| policy_refresh_seconds | `--policy-refresh` | 5.0 | ±10% ジッタ |
| trust_forwarded_for | `--trust-forwarded-for` | false | 信頼できる LB の背後でのみ |
| max_request_headers | — | 100 | ヘッダ行がこれを超える要求は上流へ転送せず **431**（`gate:too_many_headers`）。0 で無効。Apache の `LimitRequestFields` と同じ既定 |
| forward_client_headers | — | `[]` | 既定では除去する送信元 IP 系・ルーティング上書きヘッダ（§6）のうち、そのまま上流へ渡すもの。Gate の前段の信頼できるプロキシが付け、上流が読むものだけ（例: Cloudflare 配下で `["cf-connecting-ip"]`） |
| tarpit_max_concurrent | — | 256 | tarpit で同時に保持する要求の上限（全体）。超えた要求は **429**（`gate:tarpit_overflow`）。0 で無制限 |
| tarpit_max_per_client | — | 8 | 同じ送信元 IP から同時に保持する要求の上限。超えた要求は 429。0 で無制限 |
| inflight_report_seconds | `--inflight-report-seconds` | 15 | 処理中のまま（tarpit で意図して止めた時間は除く）この秒数を超えた要求を、終了前に **1 回だけ** 「進行中」イベントとして送る（§3）。0 で無効 |
| inflight_report_max_per_minute | — | 30 | 「進行中」イベントの 1 分あたりの上限（超えた分は送らず `/__tokiwa/health` の `inflight.suppressed` に数える）。0 で上限なし |
| spool_max_mb | `--spool-max-mb` | 256 | 送信待ちのディスク退避（§4）の上限（MiB）。0 で退避しない（メモリのみ）。超えたら古い順に捨てて `gate.health` で報告 |
| spool_dir | `--spool-dir` | `<server.data_dir>/gate-spool-<sensor_id>` | 退避先。ディレクトリは 0700、ファイルは 0600。Docker では `/data`（`gate-state` ボリューム） |

`GateSettings` に無い運用ノブ（`GateOptions`、CLI のみ）: `--upstream-timeout`（30s, 接続 5s）、
`--max-queue`（メモリ上の送信待ちの上限。10000 件。その半分を超えるとディスクへ退避、超えたら捨てる。§4）、`--preserve-host/--rewrite-host`（既定は Caddy 同様にクライアントの Host を転送）、
`--access-log`、`--limit-concurrency`（uvicorn の同時接続・タスク上限。超えると 503。既定は無制限）。HTML 注入上限 2 MiB、デコイ時の本文読み取りタイムアウト 5s はコード定数。

ヘルスチェック: `GET /__tokiwa/health` → `{"status":"ok"}`。ループバック/プライベート IP からは
ポリシー版・シッパー統計・処理件数・**処理中の要求**（`inflight`: `count`=いま処理中の件数、`oldest_seconds`=最古の経過秒数（tarpit の
意図した待ちは除く）、`reported` / `suppressed`=「進行中」イベントを送った / 上限で送らなかった累計）も返す（インターネットには内部情報を出さない）。
プロキシもイベント化もしない。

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
