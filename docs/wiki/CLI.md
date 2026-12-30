> 🌐 **日本語** · [English](CLI-en) · [中文](CLI-zh) · [Español](CLI-es)

# CLI リファレンス

すべての操作は `tokiwa` コマンドで行います。ソースから使う場合は `backend/` ディレクトリで `uv run tokiwa ...`、
Docker イメージでは `tokiwa ...`（またはコンテナの引数としてサブコマンド名）です。
各コマンドの最新のオプションは `--help` で確認できます。

| コマンド | 内容 |
|---|---|
| `tokiwa version` | バージョンの表示 |
| `tokiwa serve` | サーバー（API・UI・取り込み・バックグラウンドジョブ） |
| `tokiwa user` | ユーザー管理 |
| `tokiwa token` | センサー用 API トークン |
| `tokiwa gate` | リバースプロキシ型センサー |
| `tokiwa agent` | ホストセンサー・ログ転送 |
| `tokiwa intel` | 脆弱性フィード |
| `tokiwa sim` | ラボ用トラフィックシミュレータ |
| `tokiwa eval` | 評価ハーネス |
| `tokiwa data` | 特定の IP・セッションのデータの削除・書き出し |
| `tokiwa backup` | SQLite DB と鍵ファイルのバックアップ・検証・復元 |

> ⚠️ DB に直接アクセスするコマンド（`user`、`token`、`intel` など）は、サーバーと **同じ設定**（同じカレントディレクトリ、
> または同じ `TOKIWA_DATABASE__URL`）で実行してください。既定の DB パス `./data/tokiwa.db` は相対パスです。

## tokiwa serve

```bash
tokiwa serve [--host HOST] [--port 8788] [--reload] [--no-jobs]
```

| オプション | 説明 |
|---|---|
| `--host` / `--port` | 待ち受け（既定は設定値、ポート 8788） |
| `--reload` | コード変更で自動再起動（開発用） |
| `--no-jobs` | 定期ジョブ（インテル同期・期限切れ処理など）を起動しない |

API のドキュメントは `http://<server>:8788/api/docs`、ヘルスチェックは `/api/v1/health` です。
API ドキュメント（`/api/docs`・`/api/openapi.json`）は認証なしで公開されます。`TOKIWA_ENV=prod`（Docker イメージの既定）では
既定で無効、それ以外（`uv run tokiwa serve` の既定 `dev` など）では有効です。`server.expose_docs`（環境変数
`TOKIWA_SERVER__EXPOSE_DOCS`）に `true` / `false` を書くとそれが優先されます。ヘルスチェックは認証不要ですが、
バージョンはログイン済みのときだけ返します。

## tokiwa user create

```bash
tokiwa user create <username> [--role admin|analyst|viewer]
```

パスワードは対話的に（入力を隠して 2 回）尋ねられます。ロールの既定は `analyst` です。
既に同じ名前のユーザーがいる場合は、エラーメッセージを表示して終了します（終了コード 1）。作成は監査ログに `user.create`（操作者 `cli`）として残ります。
管理者が 1 人もいなくなったときの復旧にも使えます（`--role admin`）。

## tokiwa user reset-password

```bash
tokiwa user reset-password <username>
```

新しいパスワードを対話的に（入力を隠して 2 回）尋ね、設定します。そのユーザーの既存のログインはすべて無効になり、監査ログに `user.password_reset`（操作者 `cli`。パスワードは記録しません）が残ります。管理者のパスワードを忘れたときに使います。

## tokiwa token create

```bash
tokiwa token create <name> [--scope ingest] [--scope gate] [--sensor-id ID ...] [--dataset PATTERN ...] \
                    [--allowed-cidr CIDR ...] [--expires-in-days N]
```

既定のスコープは `ingest` **のみ**。Gate 用のトークンは `--scope ingest --scope gate` を明示します（`gate` スコープはデコイ経路・カナリア値・ブロックリストを含む Gate ポリシーを読めるため、Gate 以外に付けない）。トークン（`tkw_...`）は **一度だけ** 表示されます。
`--sensor-id` / `--dataset`（繰り返し可）はトークンをセンサー ID・dataset に縛ります（[センサーの接続](Sensors)）。
`--expires-in-days N` で有効期限を付けられます（既定は無期限）。期限切れのトークンは 401 になります。
`--allowed-cidr`（繰り返し可。`10.0.4.0/24`・`192.0.2.7` など）でトークンを使える接続元を縛ります。範囲外からの要求は 403 です。
接続元はサーバーから見た相手（リバースプロキシ配下ではプロキシ）で、`FORWARDED_ALLOW_IPS` でプロキシを信頼したときだけ
`X-Forwarded-For` のクライアントになります。

## tokiwa token list / revoke / rotate

```bash
tokiwa token list [--all]                                  # 一覧（秘密は表示しない。--all で失効済みも）
tokiwa token revoke <id|name>                              # 即時失効
tokiwa token rotate <id|name> [--grace-hours 24] [--expires-in-days N]   # 新トークンを発行（標準出力に一度だけ）
```

`list` には最後に使われた接続元（`LAST_IP`）と接続元の縛り（`SOURCES`、無ければ `any`）も出ます。
管理者ログインが無くても（パスワード紛失・インシデント対応中でも）サーバーのホストでトークンを止められます。
操作は監査ログに actor `cli` で記録されます。`rotate` は同じ名前・スコープ・縛りの新トークンを発行し、旧トークンを
`--grace-hours`（既定 24 時間、0 で即時失効）だけ有効のまま残します。Gate はトークンファイルの変更を自動で読み直すので、
新しいトークンをファイルに書けば再起動なしで切り替わります。名前が複数の有効なトークンに当たるときは id を指定します。

## tokiwa config show

```bash
tokiwa config show [--changed] [-s SECTION] [--db] [--json] [--check]
```

効いている設定を出所つきで表示します（秘密は `<set>`）。詳しくは [設定リファレンス](Configuration)。

```bash
tokiwa config check-env .env          # .env の綴り誤りと、Compose でサーバーに渡らない変数を報告（あれば終了コード 1）
tokiwa config server-env [--write]    # deploy/compose.yaml でサーバーに渡す変数の一覧（--write で compose を更新）
```

`deploy/compose.yaml` はサーバーに `.env` 全体を渡さず、サーバーが読む変数だけを渡します。一覧に無い名前はサーバーに届かず、
起動時の設定の警告にも出ないので、`.env` を変えたら `check-env` を実行してください（[インストール](Installation)）。

## tokiwa db status / upgrade

```bash
tokiwa db status [--json]      # DB のスキーマの版・未適用の移行（何も変更しない）
tokiwa db upgrade              # 未適用の移行を実行（先にバックアップ）
```

DB はスキーマの版を持ち、サーバーは古い版の DB では起動しません（バックアップを取ってから `db upgrade`）。版管理の導入前の DB は
起動時に自動で最新版まで上げます。新しい TOKIWA が上げた DB では常に起動しません（ダウングレードは非対応）。`status` の終了コードは
0（最新・空）/ 1（未適用・版管理前）/ 2（新しすぎる・欠落）。`tokiwa db revision -m "..."` は開発者向け（移行スクリプトの作成）。

## tokiwa backup create / verify / restore

`tokiwa backup create --out DIR [--keys-only]` は `DIR/tokiwa-backup-<UTC 時刻>/` に、SQLite の DB（オンラインバックアップ API。稼働中でも一貫。`-wal`/`-shm` なしの 1 ファイル）、`secret.key`、`deception.key`、あれば `gate-policy-signing.key`・`gate-policy-signing-mldsa65.key`（#244 のハイブリッド署名）・`llm.key`・`audit-subject.key`（#236。`tokiwa data purge|export` の監査ログ用ハッシュの鍵。初回の purge / export 後に存在）、`manifest.json`（作成時刻・バージョン・スキーマの版・ユーザー数・各ファイルの SHA-256）を作ります。作成後に `PRAGMA integrity_check` とユーザー数 > 0 を確認し、失敗したらバックアップを残しません。`tokiwa backup verify BACKUP_DIR` はマニフェストのハッシュ・`integrity_check`・ユーザー数を確かめるだけで何も変えません。`tokiwa backup restore BACKUP_DIR [--force] [--keys-only]` は検証してから戻します。

- **秘密が平文で入ります**（JWT 署名鍵・デセプションの鍵リング・Gate のポリシー署名鍵・パスワードと API トークンのハッシュを含む DB）。ファイル 600・ディレクトリ 700 で作り、CLI は中身を表示しませんが、TOKIWA は暗号化しません。ホストの外へ出す前に暗号化してください。マニフェストのハッシュは事故（途中で切れたコピーなど）の検出用で、改ざんの検出ではありません。
- 復元は **サーバーを止めてから**。復元先の DB にユーザーがいる、または `-shm`/`-wal` が隣にある（動いている・落ちた）ときは `--force` なしでは拒否（終了コード 2）。`--force` でも、置き換える前の DB・鍵は `*.before-restore-<時刻>` に残します。鍵ファイルは 600 に直します。復元した DB が古い版なら `tokiwa db status` / `db upgrade`。
- PostgreSQL 構成では DB を取らず、`--keys-only` を付けない限り `create` は拒否します（鍵だけのバックアップを完全なバックアップと取り違えないため）。DB は `pg_dump` / `pg_restore`（`docs/deploy.md` §7）。SQLite のバックアップを PostgreSQL 構成へ戻すことも拒否します（`--keys-only` で鍵だけ戻せます）。
- 終了コード: 0 成功 / 1 エラー（検証失敗など） / 2 拒否（`--force` が要る・PostgreSQL・サーバー稼働の疑い）。

## tokiwa data purge / export / audit-lookup

```bash
tokiwa data purge  [--ip IP | --cidr 203.0.113.0/24] [--session ID] [--before 2026-11-01] [--yes]   # 既定は件数だけ表示（dry run）
tokiwa data export [--ip IP | --cidr CIDR] [--session ID] [--before ...] [--out subject.jsonl]
tokiwa data audit-lookup --ip IP | --cidr CIDR | --session ID     # この対象を過去に purge / export したか
```

特定の送信元 IP（または `--cidr` のネットワーク）・アクターセッション・期間について、保存されたデータをまとめて削除・書き出しします（本人からの開示・削除の依頼、誤って取り込んだ顧客データの除去など）。条件は AND で組み合わせます（`--ip` と `--cidr` はどちらか一方）。対象（#236 で拡大）:

- `events`・`actor_sessions`・`deception_trips`: 行を削除。
- `alerts`: 行は残す（インシデントとの紐付けのため）。送信元 IP が対象なら `source_ip` を NULL に・`details` を消去。`entities` の該当エントリは削除、タイトル・説明・LLM の判定（triage）・タグの中の対象は `[purged]` に置換。
- `incidents`: `source_ips` の該当エントリを削除。タイトル・要約・LLM 分析・タグの中の対象を `[purged]` に置換（行は残す）。
- コパイロットの会話・メッセージ: 本文・ツール結果（`blocks`）・会話タイトルの中の対象を `[purged]` に置換。
- 閲覧ログ（`access_log`）: `filters`（絞り込みに入力された値）と `target` の中の対象を置換。閲覧者のクライアントアドレスは保存していない（記録するのは利用者名）ので、ほかに消すものはありません。
- `llm_calls`: プロンプト・応答の本文だけを消去（費用の記録は残す）。本文は `retention.llm_calls_body_days`（既定 7 日）で自動的にも消えます（#236 の「本文の短期保持」は実装済み）。

自由文の照合は IP を `ipaddress` で解析して比べます。IPv4 射影 IPv6・展開形の IPv6 は同じアドレスとして扱い、`10.0.0.1` は `10.0.0.10` に一致しません（`1.2.3.4:8080` のようなポート付きも拾います）。セッション ID は語単位の完全一致です。**見つからないもの**: 16 進・整数・8 進・URL エンコードなど別の表記の IP、IPv6 のゾーン ID（`fe80::1%eth0` の `%eth0` は残る）、base64 や圧縮データの中。`--before` だけの指定は探す対象が無いので、これらのテキスト系テーブルは変更しません（保持期間で消えます）。dry run はテーブルごと・フィールドごとの件数を表示して何も変えません。`export` は同じ行を列挙し（テキスト系は対象を含むフィールドだけ）、JSONL（1 行 1 レコード `{"table": ..., "row": {...}}`）で、`--out` のファイルは権限 600 です。

**監査ログに対象は平文で残しません**（#236）。`data.purge` / `data.export`（dry run を含む。actor `cli`）には、対象の種別と `HMAC-SHA256(鍵, "<種別>:<正規化した値>")` の先頭 32 桁（16 進）、件数だけを書きます。鍵はデータディレクトリの `audit-subject.key`（初回に 600 で自動作成。`secret.key` とは別なので JWT 鍵を替えても影響しません。`tokiwa backup` の対象です）。`tokiwa data audit-lookup` が同じ計算をして、該当する実行（日時・動作・件数）を表示します。CIDR は文字列そのもので計算するため、`--cidr` で行った実行は `--ip` では見つかりません。鍵を失う（バックアップから戻していない）と照合できなくなります。#236 以前に平文で書かれた項目は書き換えません（監査ログは改ざん検知のための記録）。古い項目は `retention.audit_days` で期限切れにしてください。`--out` のパスも記録しません。

**対象外**: 宛先（`dest_ip`）にだけ対象が出るイベントや他のイベント本文中の言及、`response_actions`（ブロック等の実施記録と承認者）、通知の送信待ち（`notify_outbox`）、監査ログ、バックアップ。表示時の IP 仮名化は未実装です（P10 のポリシー ADR で決めます）。

## tokiwa retention run / status / vacuum

保持期間による自動削除（[設定リファレンス](Configuration) の `retention.*`）の確認・手動実行用です。`tokiwa retention run --dry-run` は何件消えるかを表示するだけで何も変更しません（`--pressure` で容量逼迫時の短い保持での結果も確認できます）。`--dry-run` なしは起動後の待ち時間なしで今すぐ削除します（開いているインシデント・提案中や有効な対処・トリップの証拠・監査ログは削除しません。監査ログに actor `retention` で残ります）。`tokiwa retention status` は空き容量と最後の実行結果、`tokiwa retention vacuum --yes` は SQLite の領域を OS に返します（DB と同じ大きさの空きが必要で、実行中は書き込みをロックします。確認のみなら `--yes` なし）。定期ジョブの最初の削除はアップデート直後のために遅らせてあります。

## tokiwa gate policy-key

サーバーのポリシー署名の **公開鍵** を表示します（Gate にピン留めする値。サーバーのホスト / コンテナで実行。鍵がなければ作ります）。`--json` で JSON。

```bash
tokiwa gate policy-key [--json] [--mldsa]
```

`--mldsa` を付けると、ハイブリッド署名用の ML-DSA-65 鍵（`gate-policy-signing-mldsa65.key`、権限 600）も作り、`mldsa65:<指紋>` を表示します（付けない場合は、鍵があれば表示し、なければ作りません）。
Gate には `ed25519:<鍵>,mldsa65:<指紋>` の両方を固定します。ML-DSA が使えない環境ではエラー終了します（Ed25519 の鍵は先に表示されます）。ML-DSA 鍵も `tokiwa backup` の対象です。詳細は [センサー](Sensors)。

## tokiwa gate derive-key

`tokiwa gate derive-key` は `deception.gate_derive_key` 用の新しいランダム鍵（64 桁の 16 進）を表示します。`--fingerprint` を付けると、そのプロセスに設定済みの鍵の指紋（鍵の HMAC の先頭 8 桁。鍵そのものは出さない）を表示するので、サーバーと各 Gate で見比べられます（食い違うと Gate はデコイを配りません。[デセプション](Deception)）。

同じコマンドで `gate.credential_ref_key`（同じ IP の利用者を資格情報で分ける）の鍵も作れます。2 つの設定には **別々の鍵** を使い（同じ値は Gate が拒否します）、こちらは Gate だけに渡してください。`--fingerprint` が見るのは `deception.gate_derive_key` だけです。`gate.credential_ref_key` の指紋は、各 Gate の `/__tokiwa/health` に出ます。

## tokiwa gate spool status / purge

Gate のディスク退避（サーバーが止まっている間のイベントの置き場。**平文**で、伏字にした後のイベントが入る）の確認と撤去用です。Gate と同じユーザーで実行します
（Docker なら `docker compose --profile gate exec gate tokiwa gate spool status`）。

```bash
tokiwa gate spool status [--sensor-id ID] [--spool-dir DIR] [--json]
tokiwa gate spool purge  [--scope others|own|all] [--sensor-id ID] [--spool-dir DIR] [--yes]
```

- `status` は読み取り専用で、セグメント数・未送信の件数（行数）・バイト数・最古の時刻・権限・所有者・空き容量、同じ場所のほかの `gate-spool-*`（別の `sensor_id` や前の運用の残骸）を表示します。**イベントの内容は出しません**。
- `purge` は **`--yes` を付けるまで何も消さず**、消すものを表示するだけ（ドライラン）です。既定の `--scope others` は残骸だけ、`own` はこの Gate 自身の退避（Gate を止めてから）、`all` は両方。
  消すのは `spool-<10 桁>.jsonl` の名前のファイルだけで、ほかのファイルがあればディレクトリは残ります。消したイベントはサーバーに届いていないので戻りません。
- 置き場所・権限・撤去の手順は `docs/gate.md` §4（保存時の暗号化は未実装）。

## tokiwa gate run

```bash
tokiwa gate run --upstream http://127.0.0.1:3000 [--listen 0.0.0.0:8080] [--server http://127.0.0.1:8788] \
  [--token-file PATH] [--trust-forwarded-for] ...
```

| オプション | 既定 | 説明 |
|---|---|---|
| `--upstream` | 設定値 | 転送先の URL |
| `--listen` | `0.0.0.0:8080` | 待ち受け `host:port` |
| `--server` | 設定値 | TOKIWA サーバーの URL |
| `--token` / `--token-file` | — | API トークン（環境変数 `TOKIWA_GATE__INGEST_TOKEN` か、ファイルを推奨。ファイルは変更時と 401 受信時に読み直す） |
| `--sensor-id` | `gate-1` | イベントに記録するセンサー ID |
| `--capture-body-bytes` | 4096 | 捕捉するボディの先頭バイト数 |
| `--trust-forwarded-for` | off | `X-Forwarded-For` から送信元を決める（信頼できる LB の背後のみ。LB のアドレスは `gate.trusted_proxies` に列挙） |
| `--policy-refresh` | 5 | ポリシー取得間隔（秒） |
| `--batch-size` / `--flush-interval` | 100 / 1.0 | 送信のバッチ |
| `--upstream-timeout` | 30 | 上流の読み書きタイムアウト（秒） |
| `--max-queue` | 10000 | メモリ上の送信待ちの上限。半分を超えるとディスクへ退避し、上限を超えたら古いものから捨てる |
| `--spool-max-mb` / `--spool-dir` | 256 / `<data_dir>/gate-spool-<sensor-id>` | 送信待ちのディスク退避の上限（MiB。0 でメモリのみ）と置き場所 |
| `--inflight-report-seconds` | 15 | 応答が終わらない要求を、終わる前に 1 回だけ知らせるまでの秒数（0 で無効） |
| `--preserve-host` / `--rewrite-host` | preserve | Host ヘッダをそのまま送るか、上流のものに書き換えるか |
| `--access-log` | off | uvicorn のアクセスログ |
| `--log-level` | 設定値 | ログレベル |

## tokiwa agent

```bash
tokiwa agent run  [--server-url URL] [--nginx PATH ...] [--caddy PATH ...] [--suricata PATH ...] [--zeek-dir PATH ...]
tokiwa agent once [--print] [--max-events 1000] ...
```

| オプション | 説明 |
|---|---|
| `--server-url` | TOKIWA サーバーの URL |
| `--token` | API トークン（環境変数 `TOKIWA_AGENT__INGEST_TOKEN` を推奨） |
| `--sensor-id` | センサー ID（既定はホスト名） |
| `--interval` | ホストセンサーの間隔（秒） |
| `--host-sensor / --no-host-sensor` | 待ち受けポート・接続の収集 |
| `--connections / --no-connections` | 新しい TCP 接続の報告 |
| `--nginx` / `--caddy` / `--suricata` / `--zeek-dir` | 取り込むログ（複数指定可） |
| `--from-beginning / --from-end` | ログをどこから読むか（既定: 末尾） |
| `once --print` | 1 回だけ収集し、送信せずに JSON を表示（動作確認用） |

## tokiwa intel

```bash
tokiwa intel sync [-s kev] [-s nvd]   # 同期を 1 回実行（既定: 有効なソースすべて）
tokiwa intel status                   # ソースごとの同期状態
tokiwa intel show CVE-2021-44228 [--json]   # 統合済みの 1 件を表示（CVE / GHSA / JVNDB の ID）
```

## tokiwa sim

```bash
tokiwa sim profiles
tokiwa sim run      [--profile mixed] [--target http://localhost:8080] [--sessions N] [--seed 1] \
                    [--time-scale 1.0] [--spread 60] [--max-requests 2000] [--max-rps 50] \
                    [--spoof-xff] [--record FILE.jsonl] [--loop] [--i-own-this-target]
tokiwa sim generate --out FILE.jsonl [--profile mixed] [--sessions N] [--seed 1] [--start ISO8601] [--spread 1800] [--no-canary] \
                    [--benign-ratio 0.9] [--credential-refs]
tokiwa sim ingest   [--server http://localhost:8788] [--token-file PATH] [--profile mixed] [--batch-size 200]
```

| サブコマンド | 内容 |
|---|---|
| `profiles` | プロファイルの一覧 |
| `run` | ラボのターゲット（Gate）に実際にトラフィックを送る |
| `generate` | ネットワークを使わずにラベル付きデータセットを生成（同じ seed なら同一ファイル） |
| `ingest` | 合成イベントを取り込み API に直接送る（Gate 不要） |

`--profile` は `ai_agent`、`ai_agent,scanner`、`ai_agent=2,benign_browser=5`、`mixed`、`ci`（CI の評価用データセット。
AI のホールドアウト各 30 セッション）のように指定します。
`--time-scale` を 1 未満にすると速く終わりますが、リクエストのリズムが変わり、AI 判定の特徴量にも影響します。
`--benign-ratio r`（`generate`）は、攻撃セッションはそのまま、良性セッションを足して全体の割合を `r`（0〜1 の間）にします
（`0.99` で良性 99%。攻撃 10 セッションなら良性 990）。足した良性は `100.64.0.0/10` の別々のアドレスから来ます。
`--credential-refs`（`generate`）は、`gate.credential_ref_key` を設定した Gate と同じように、資格情報の参照のラベルを付けます。同じ `seed` で付けたものと付けないものを
再生すると、同じ IP の利用者を分ける効果を自分の環境で比べられます。

## tokiwa eval

```bash
tokiwa eval run --dataset FILE.jsonl [--llm mock|live] [--budget-usd N] [--out DIR] \
                [--compare PREV] [--fail-on-regression] [--allow-mismatch] [--speed 0] [--json]
tokiwa eval compare <current> <previous> [--fail-on-regression] [--allow-mismatch]
tokiwa eval import-artex <source> --out FILE.jsonl [--host HOST] [--session LABEL] [--source-ip IP] \
                         [--since T] [--until T] [--split-gap-minutes N]
tokiwa eval info FILE.jsonl
tokiwa eval sweep --param KNOB [--value V ...] | --all  [--set KNOB=V ...] [--sessions 30] [--seed 7] [--out DIR]
tokiwa eval check-tolerances RUN_DIR [--print-measured]
tokiwa eval multiseed [--profile ci] [--seeds 7,8,9|7-11] [--benign-ratio R] [--jobs N] [--out DIR]
tokiwa eval sweep-ratio [--ratio R ...] [--attack-mix name=count,...] [--seed 7] [--out DIR]
tokiwa eval ablate --dataset FILE.jsonl [--variant NAME ...] [--list] [--jobs N] [--out DIR]
```

| オプション | 説明 |
|---|---|
| `--llm` | `mock`（無料・オフライン、既定）または `live`（設定済みのプロバイダ。**費用が発生**） |
| `--budget-usd` | `--llm live` のときに **必須**。この実行の費用の上限 |
| `--max-sessions` | 再生するセッション数の上限（プロファイルで層別に間引く。0 = 無制限）。既定は mock で無制限、`--llm live` で 60 |
| `multiseed` | 同じミックスを複数 seed で回し、主要指標の平均 ± SD（標本 SD）・プールした x / n と 95% 区間を `seeds.md` に出す（シード数つき） |
| `sweep-ratio` | 攻撃セッションを固定して良性の割合を 0.5 / 0.9 / 0.95 … と増やし、適合率・再現率を出す（`ratio-sweep.md`） |
| `ablate` | UA・ヘッダ由来の特徴を 1 つずつ外して再生し、AI 判定への寄与を出す（`ablation.md`）。`--list` で変種の一覧 |
| `--out` | 出力先（既定 `eval/runs/<UTC 時刻>`） |
| `--compare` / `--fail-on-regression` | 前回との比較 / 悪化していたら終了コード 1。2 つの実行の条件（データセットの sha256・LLM プロバイダ・有効な検知器・読み込んだ Sigma ルール数・しきい値・バッチ設定）が違うときは「比較不能」として終了コード 3 |
| `--allow-mismatch` | 条件が違っても比較して悪化の判定を出す（差分は警告として表示） |
| `--speed` | 0 = 最速、1 = 実時間、10 = 10 倍速 |
| `--enable-detector` / `--disable-detector` | 検知器を強制的に有効 / 無効にする |
| `--keep-work` | 評価用の一時 DB を残す |
| `import-artex --since` / `--until` | ARTEX の記録をこの時間帯だけ取り込む（unix 秒または ISO 8601。オフセットなしは UTC） |
| `import-artex --split-gap-minutes` | ホストごとに、記録が N 分以上途切れたところで別セッション（別の送信元 IP）にする。既定は分割しない |
| `--drain-timeout` | 再生後に、残ったトリアージを待つ秒数（既定 mock 600 / live 900） |
| `sweep` | `ai_agent` の振る舞いを 1 つずつ変えて AI 判定の感度を測る（`parallelism`・`think_median`・`browser_ua`・`spec_rate`・`nl_rate`・`nl_vocab`・`canary_rate`・`mutate`・`discovery`・`idor`。`--set` で全点に固定の変更を足す）。[ラボと評価](Lab-and-Evaluation) |
| `check-tolerances` | CI の評価用データセット（`--profile ci`）の実行を、プロファイルごとの許容範囲とキャンペーン単位の medium 以上の検知率の下限と比べる（外れたら終了コード 1） |
