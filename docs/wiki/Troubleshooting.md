> 🌐 **日本語** · [English](Troubleshooting-en) · [中文](Troubleshooting-zh) · [Español](Troubleshooting-es)

# トラブルシューティング

## 起動・ログイン

**ブラウザで開くと 404 になる / API しか見えない**
UI がビルドされていないか、配信先が設定されていません。`cd frontend && npm run build` のあと、
`TOKIWA_SERVER__STATIC_DIR=../frontend/dist` を付けてサーバーを起動します。開発中は `make dev`（UI は :5173）でも構いません。
Docker イメージでは `TOKIWA_SERVER__STATIC_DIR` を上書きしていないか確認してください（既定 `/app/frontend/dist`）。

**初回なのに管理者登録画面ではなくログイン画面が出る**
初回の管理者登録画面（/setup）は、そのサーバーで一度もセットアップしていないときだけ表示されます（一度セットアップすると、ユーザーが全員いなくなっても再表示されません）。まず状態を確認します。

```bash
curl -s http://localhost:8788/api/v1/auth/status
```

- `{"setup_required":false,...}` → DB に既にユーザーがいます（以前セットアップしたデータが残っている）。
  そのアカウントでログインするか、下の「完全にリセットしたい」で消すか、上の手順で別の管理者を作ります。
- `{"setup_required":true,...}` → ブラウザで `http://localhost:8788/` を開き直してください。古いバージョンの UI は、
  `/login` を直接開くとセットアップが必要でもログイン画面のままでした（現在は /setup に転送されます）。
- 接続できない → サーバーが動いていません（`cd backend && uv run tokiwa serve`）。古いバージョンの UI は、
  API に繋がらないときもログイン画面を表示していました（現在は「サーバーに接続できません」と表示されます）。

**セットアップ画面で「missing or wrong setup code」になる**
最初の管理者を作るには、サーバーが起動時にログと `data/setup-code`（Docker では `/data/setup-code`）に出す 1 回限りのコードが必要です。
ログの `TOKIWA is not set up yet ...` の行にある URL を開くか、ファイルの内容を「セットアップコード」欄に入力します。ファイルが無い場合は、セットアップを試すと作り直されてログに出ます。
誰も他に接続できないホストでは `TOKIWA_AUTH__SETUP_CODE_REQUIRED=false` で無効にもできます（[設定リファレンス](Configuration)）。

**管理者が 1 人もいなくなった（起動ログに「no user has the admin role」）**
サーバーと同じ設定で `uv run tokiwa user create <名前> --role admin` を実行して管理者を作ります（Docker では `docker compose ... exec tokiwa tokiwa user create ...`）。

**ログインすると「too many failed attempts」（429）になる**
同じユーザー名と送信元 IP で 5 回（`auth.login_max_failures`）、または同じ送信元 IP から 30 回（`auth.login_max_failures_per_ip`）失敗すると、15 分（`auth.login_lockout_minutes`）の窓で古い失敗が外れるまで拒否されます。正しいパスワードでも拒否されます。
待つか、別の端末（送信元 IP）からログインしてください。失敗と成功は **設定 → システム** の監査ログに `auth.login.failure` / `auth.login.success`（送信元 IP 付き。パスワードは記録しません）として残ります。

**管理者のパスワードを忘れた**
サーバーと同じ設定で `uv run tokiwa user reset-password <ユーザー名>` を実行し、新しいパスワードを設定します（Docker では `docker compose ... exec tokiwa tokiwa user reset-password <ユーザー名>`）。
そのユーザーの既存のログインは無効になります。ログイン失敗で一時的に拒否（429）されている場合は、15 分ほどで解除されます。

**再起動したらログアウトされた**
署名鍵（`data/secret.key`）が失われた可能性があります。データディレクトリが永続化されているか確認してください。

**設定を変えたのに効かない（既定値のまま動いている）**
起動ログの `config:` で始まる WARNING を確認します（未知のキー・綴り誤りの環境変数・見つからない設定ファイルを名前で示します）。
`tokiwa config show --changed` で、効いている値と出所（環境変数 / 設定ファイル / 既定値）を確認できます（[設定リファレンス](Configuration)）。
Docker で `tokiwa.yaml` をマウントしているのに `config: ...: is a directory` と出る場合は、ホスト側のファイルのパスが誤っています。

## センサー・取り込み

**Gate を経由しているのにイベントが届かない**
1. Gate のログで、取り込みの 401 / 403 エラーが出ていないか確認します（トークンの誤り、スコープ不足、失効）。
   トークンにはスコープ `ingest` と `gate` の両方が必要です。
2. `--server` が TOKIWA サーバーに届く URL になっているか確認します。
3. Gate を動かしているホストから `curl http://127.0.0.1:8080/__tokiwa/health` を実行すると、送信の統計
   （送信済み・破棄など）が見られます。

**`tokiwa token create` で作ったトークンが「invalid token」になる**
コマンドとサーバーが別の DB を見ている可能性があります。既定の DB パス（`./data/tokiwa.db`）は相対パスなので、
サーバーと同じディレクトリ（`backend/`）・同じ環境変数で実行してください。Docker では
`docker compose ... exec tokiwa tokiwa token create ...` を使います。

**取り込みが 403「API token is not allowed from this address」になる**
トークンに接続元の制限（`--allowed-cidr`）があり、要求の接続元がその範囲外です。リバースプロキシの背後では、サーバーから見た接続元は
プロキシです。プロキシのアドレスを範囲に入れるか、`FORWARDED_ALLOW_IPS` でプロキシを信頼させて `X-Forwarded-For` のクライアントで
判定させます。最後に受け付けた接続元は `tokiwa token list` の `LAST_IP`（UI の **設定 → API トークン**）で確認できます。

**アラート「Ingest token '…' started sending …」（`sensor.token_anomaly`）が出た**
取り込みトークンが、いつもと違う量・初めての dataset・初めてのセンサー ID でイベントを送りました。盗まれたトークンは任意の送信元 IP の
イベントを書けるため（無実の IP の遮断につながる）、そのトークンを持つセンサーを確認し、心当たりが無ければ `tokiwa token rotate` で
入れ替えます。センサーの再起動直後に溜まった分を送っただけでも「量の急増」になります。`--sensor-id` / `--dataset` / `--allowed-cidr` で
トークンを縛ると、そもそも受け付けなくなります。

**アラート「… has not been heard from for N min」（`system.sensor_silent`）が出た**
`ingest` / `gate` トークンが、使われた実績があるのに `selfmon.silence_minutes`（既定 15 分）を超えて使われていません。そのトークンを持つ
エージェントや Gate が止まった、サーバーまでの経路が切れた、別のトークンに替えた、のどれかです。トークン名はアラートの本文、最後の接続元は
`details.last_used_ip`（と `tokiwa token list` の `LAST_IP`）にあります。意図して止めたセンサーならトークンを失効させるか `selfmon.silence_exclude` に
入れます。誤報の典型: サーバーを長く止めた直後（起動の 3 分後までは見ません）、トークンを複数のセンサーで共有している（1 台でも動いていれば
「生きている」ので逆に見逃す）、古いエージェントがハートビートを送れない（ハートビートに対応した版にアップグレードしていない。ログだけの静かなサイトだと黙って見える）。

**アラート「LLM budget at …」（`system.llm_budget`）・「Triage backlog …」（`system.triage_backlog`）が出た**
`llm.daily_budget_usd` に対する直近 24 時間の費用が 50 / 80 / 100 % を越えた（100 % では LLM の呼び出しが拒否され、トリアージはルールベースの判定に
なる。検知は止まらない）、または判定待ちのアラートが溜まっています。LLM 画面の費用・`triage.min_severity_for_llm`・アラートの急増を確認してください。
`system.llm_audit_gap` は呼び出しの監査行が DB に書けていない（予算の数字が実際より低い）ことを表すので、`/api/v1/health/ready` と DB の空きを見ます。
これらのアラートは通知チャネルの最小重大度に関係なく通知されます（`notify.system_alerts_ignore_min_severity`、既定 true）。しきい値などは `selfmon.*`（[設定リファレンス](Configuration)）。

**アラート「Deception is off: …」（`system.deception_config`）が出た**
サーバーの `deception.gate_derive_key`（または `deception.gate_derive_old_keys`）が設定されているのに使えません（16 進でない・16 バイト未満）。
そのあいだ Gate にはデコイも AI カナリアも配られません。`tokiwa gate derive-key` で作った鍵に直すか、設定を外してください（[デセプション](Deception)）。
直ると次の確認（60 秒ごと）で再武装します。`TOKIWA_STRICT_CONFIG=1` ではこの状態のサーバーは起動しません。

**Prometheus から `/api/v1/metrics` が 401 / 403 になる**
管理者が作った **`metrics` スコープのトークン**が必要です（`tokiwa token create prometheus --scope metrics`、または UI の **設定 → API トークン**）。
ログイン用の JWT・`ingest` / `read` スコープのトークンでは読めません（401 / 403）。`metrics_path` は `/api/v1/metrics`、トークンは `Authorization: Bearer` で渡します。

**すべてのアクセスが同じ IP（ロードバランサの IP）に見える**
Gate がロードバランサの背後にある場合は、`--trust-forwarded-for`（`TOKIWA_GATE__TRUST_FORWARDED_FOR=true`）を設定します。 前段の LB のアドレスを `gate.trusted_proxies`（`TOKIWA_GATE__TRUSTED_PROXIES='["10.0.0.0/8"]'`）に列挙してください。列挙しないと、Gate に直接届くクライアントも送信元 IP を名乗れます。
**信頼できるロードバランサの背後でだけ** 使ってください。そうでない環境では、送信元 IP を偽装されます。

**WebSocket が使えなくなった**
Gate v0.1 は WebSocket に対応していません（501 を返します）。WebSocket のパスは Gate を通さずにルーティングしてください。

**Sigma ルールのアラートが 1 件も出ない**
起動ログに `sigma rule dir ... not found` または `sigma: no valid rule file` の ERROR が無いか確認します。ログイン中の UI は 30 秒ごとに `/api/v1/health` を呼んでいるので、ブラウザの開発者ツール（ネットワーク）でその応答を見ます（curl なら `/api/v1/auth/login` で得た `access_token` を `Authorization: Bearer` に付けて呼びます）。`checks.sigma.status` が `degraded` になっていれば、ルールディレクトリが見つからないか、有効なルールが 1 件も読めていません（管理者には探したパスも表示されます）。`detection.sigma_rule_dirs`（`TOKIWA_DETECTION__SIGMA_RULE_DIRS`）を絶対パスで設定してください。ログインしていない `/health` は、監視や攻撃者に内部の状態を見せないよう、常に `{"status": "ok"}` を返します。

## 対処

**承認したのに遮断されない**
- Gate がポリシーを取りに行く間隔は既定で 5 秒です。少し待ってから確認します。
- 対処の状態が `failed` になっていないか確認します。保護対象（`response.protected_cidrs`）やサーバー自身の IP と
  重なる場合は、実行直前の再検証で失敗します。
- 遮断対象の IP が、Gate から見える送信元 IP と一致しているか確認します（ロードバランサ配下の場合は上の項目を参照）。

**検知されているのに対処の提案が出ない**
証拠のイベントがすべて低信頼（`ingest.trust=low`: Gate スコープの無いトークンから届いた `gate.*` / `deception.*`）のとき、ルール・LLM・
ポリシーによる提案は作りません（監査 #40。普通の取り込みトークンでも任意の送信元 IP を書けるため）。監査ログの
`response.propose_dropped_low_trust` に記録されます。Gate には `--scope ingest --scope gate` のトークンを使ってください。人が提案する
ことはできますが、自動承認はされません。

**承認依頼の通知が Slack などに届かない**
承認依頼は、チャネルが 429・タイムアウト・5xx を返しても、送信キューに残して再送します（最大 `notify.outbox_give_up_hours` = 24 時間）。
管理者は API `GET /api/v1/notify/outbox` で、再送中（`pending`）と諦めた（`failed`）通知を、チャネル・最後のエラーつきで確認できます。
`failed` の `last_error` が `HTTP 404` / `HTTP 401` ならチャネルの URL やトークンを直してください（再送しても直りません）。
`destination refused` は送信先の制限（`notify.allowed_hosts` / `notify.block_private_destinations`）に当たっています。承認待ちの提案は通知が
届かなくても画面の「対処」ページに出ています。同じキャンペーンの承認依頼は `notify.proposal_group_seconds` の間まとめて 1 通になります。

**承認待ちの対処が多すぎる**
同じ種類・同じ対象の提案は 1 つにまとめられますが、送信元ごとには作られます。LLM に回す最低重大度
（`triage.min_severity_for_llm`）を上げるか、明らかに不要な提案は却下してください。誤検知の多い検知器は
**検知ルール → 検知器** で無効にできます。

## LLM

**LLM が使われていない（モックの応答になる）**
**LLM → 設定** の「現在の状態」で、プロバイダと利用可否を確認します。`auto` のときは、Anthropic の API キーが無いと `mock` になります。
サーバーの起動前に `ANTHROPIC_API_KEY` を設定したか、UI でキーを入力したかを確認し、**接続テスト** を実行してください。
「現在の状態」に「mock で動作中」と出る、または接続テストの結果が `mock`・応答 0〜1 ms・費用 $0 のときは、プロバイダが `mock` に設定されています。`auto` か `Anthropic` に切り替えて保存してください。

**コパイロットが「400 … too many optional parameters」で失敗する**
Anthropic が strict ツール定義（オプション引数が 1 リクエストあたり 24 個まで）を拒否した場合のエラーです。現在のバージョンでは、超える場合は自動で strict なしで送信します（ツール入力はサーバー側でも検証されます）。古いバージョンでは更新してください。

**途中から LLM のトリアージが止まった**
日次予算（`llm.daily_budget_usd`、既定 $5）を使い切った可能性があります。その日はルールベースの判定に切り替わります。
**LLM → 使用量** で確認してください。

**LLM が応答を拒否した（refusal）**
モデルの安全機能による拒否は、正常な動作として扱われます。そのアラートはルールベースの判定にフォールバックします。
**LLM → 呼び出し履歴** で状態を確認できます。

## 脆弱性インテリジェンス

**同期が失敗する**
TOKIWA を動かしている環境から、各サービス（NVD・CISA・FIRST・OSV・JVN・GitHub など）への外向きの通信が必要です。
NVD は API キーがないと取得速度の制限が厳しく、GitHub もトークンがある方が安定します。
JVN は提供側の刷新により、取得できない可能性があります（未確認）。

## Docker

**`PermissionError: /data/...` や「/data is not writable」**
コンテナは uid 10001 で動きます。bind mount を使う場合は、ホスト側のディレクトリを
`sudo chown -R 10001:10001 <dir>` で変更してください（名前付きボリュームなら自動で正しくなります）。

**コンテナが `unhealthy` になる**
`docker inspect --format '{{json .State.Health}}' <container>` で原因を確認します。HTTP を持たないロール（agent / sim）では
`TOKIWA_HEALTHCHECK_URL=none`、Gate では `http://127.0.0.1:8080/__tokiwa/health` を設定します。

**リバースプロキシの背後でリアルタイム更新が止まる**
SSE（`/api/v1/stream`）のバッファリングを切り、読み取りタイムアウトを長くしてください（[インストールと運用](Installation) の nginx の例を参照）。

## データ

**完全にリセットしたい（最初からやり直す）**
⚠️ イベント・アラート・ユーザー・API トークン・署名鍵がすべて消えます。センサーにはトークンを作り直して設定し直す必要があります。

```bash
# ソースから動かしている場合: サーバーを止めてから
rm -rf backend/data            # TOKIWA_SERVER__DATA_DIR / TOKIWA_DATABASE__URL を変えている場合はその場所

# Docker Compose（deploy/compose.yaml）: -v でボリューム（tokiwa-data, postgres-data）も削除
docker compose -f deploy/compose.yaml down -v && make up

# ラボ（lab/compose.yaml）: ラボ用トークンも作り直される
docker compose -f lab/compose.yaml down -v && docker compose -f lab/compose.yaml up --build -d
```

外部の PostgreSQL を使っている場合は、データベースを削除して作り直します。再起動後に UI を開くとセットアップ画面になります。
ブラウザに残った古いログイン情報は、署名鍵が変わるので無効になります（気になる場合はサイトデータを削除）。

**古いデータが消えた / 消えそうで心配**
保持期間（`retention.*`）を過ぎたデータは既定で自動削除されます。起動後 60 分（`retention.initial_delay_minutes`）は削除せず、削除予定の件数を起動ログに WARNING で出します。事前確認は `tokiwa retention run --dry-run`、止めるなら `retention.enabled=false`、延ばすなら `retention.events_days` など（0 = 無期限）。開いているインシデントなどの証拠と監査ログは消えません。詳しくは [デプロイ・運用ガイド](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md) の「13. サイジングと保持」。

**ディスクが満杯に近い / DB が大きい**
`GET /api/v1/health/ready`（ログイン必須）と `tokiwa retention status` で空きを確認します。空きが 5% を下回ると新しいイベントは生ボディ・ヘッダなしで保存され（タグ `storage_degraded`）、10% を下回るとパージが短い保持に切り替わります。SQLite は削除してもファイルが縮まないので、止められるときに `tokiwa retention vacuum --yes`。PostgreSQL は `retention.max_db_mb` を設定し、`VACUUM FULL` / `pg_repack` で領域を返します。

**Gate / エージェントのログに HTTP 503 や 429（`Retry-After`）が出る**
503 は DB が書き込めない（ディスク満杯・ロック待ち・接続断）とき、429 は `server.ingest_events_per_second` / `ingest_bytes_per_second` を設定していて超えたときです。送信側はイベントを保持して `Retry-After` の時間（上限 300 秒）待ってから再送します。503 が続くときは上の「ディスクが満杯」を確認してください。

**アップグレード後にエラーが出る**
v0.1 にはスキーマの自動移行がありません。リリースノートや `HANDOFF.md` でスキーマの変更を確認し、
必要ならバックアップから戻してください。


## 起動時に「the database schema is at revision …」で止まる

DB のスキーマの版と TOKIWA が合っていません（監査 #162）。メッセージで分かれます:

- **`this TOKIWA needs …`**（DB が古い）: バックアップを取り、`tokiwa db upgrade` を実行してから起動します（Docker では
  `docker compose -f deploy/compose.yaml --env-file .env run --rm --no-deps tokiwa db upgrade`）。起動時に自動で移行させるなら
  `TOKIWA_DATABASE__AUTO_UPGRADE=true`。
- **`which this TOKIWA does not know`**（DB が新しい）: 新しい TOKIWA で移行した DB を古い TOKIWA で開いています。新しい版で動かすか、
  移行前のバックアップから戻します（ダウングレードは非対応）。
- **`missing parts of the schema`**: テーブル・列・索引が足りません。手で変更した DB か、移行の抜けたバグです。バックアップから戻し、
  Issue で知らせてください。

現在の版と未適用の移行は `tokiwa db status`（何も変更しない）で確認できます。

## 起動時に「database ... has no users」で止まる

インストール済み（`<data_dir>/installed` がある）なのに、DB が空のときは起動を拒否します（監査 #160）。`-wal` 抜きで復元した `tokiwa.db`、
`TOKIWA_DATABASE__URL` の綴り誤り、作業ディレクトリの違いによる相対パスのずれが典型です。起動ログの `data_dir=` と `database=` の解決後のパスを確認し、
正しい DB を指してください。意図して空から始める場合だけ `TOKIWA_ALLOW_EMPTY_DB=1` で起動します。

---

解決しない場合は、[Issue](https://github.com/JUCK-Kurohasu/TOKIWA/issues) で、実行したコマンド・ログ（**秘密情報は伏せて**）・環境を添えて知らせてください。
