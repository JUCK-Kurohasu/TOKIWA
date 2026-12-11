> 🌐 **日本語** · [English](Installation-en) · [中文](Installation-zh) · [Español](Installation-es)

# インストールと運用（Docker Compose）

常用・本番寄りの構成です。1 つの Docker イメージに、サーバー（API + Web UI + バックグラウンドジョブ）と
Gate・Agent・シミュレータの全ロールが入っています。手元で試すだけなら [クイックスタート](Quick-Start) の方が簡単です。

## 要件

- Docker Engine **25 以上**、Docker Compose **v2.24 以上**
- x86_64 または arm64（arm64 でのビルドは未検証）
- メモリ: ラボ規模で 512 MB 程度から

## インストール

```bash
git clone https://github.com/JUCK-Kurohasu/TOKIWA.git tokiwa && cd tokiwa
cp .env.example .env     # 必要な行だけコメントを外す
make up                  # = docker compose -f deploy/compose.yaml --env-file .env up -d --build --wait
```

1. <http://localhost:8788/setup> で最初の管理者を作成します。画面で求められる **セットアップコード** は、起動ログ（`docker compose -f deploy/compose.yaml logs tokiwa`。コード入りの URL が出ます）か
   `docker compose -f deploy/compose.yaml exec tokiwa cat /data/setup-code` で確認します（1 回限り。CLI の場合:
   `docker compose -f deploy/compose.yaml exec tokiwa tokiwa user create admin --role admin`。パスワードは対話入力）。
2. LLM を使う場合は `.env` に `ANTHROPIC_API_KEY=...` を書きます（未設定ならモック LLM で動作）。
3. 既定では `127.0.0.1:8788` にだけ公開されます。LAN に出す場合は `.env` の `TOKIWA_BIND=0.0.0.0` ですが、
   **TLS なしで公開せず**、後述のリバースプロキシを前に置いてください。

> ⚠️ **空の値で有効化しないでください**（空文字の意味は項目によって違います）。使わない項目はコメントアウトのままにします。
> 署名鍵 `TOKIWA_SERVER__SECRET_KEY` は未設定（または空）なら初回起動時に自動生成され、設定する場合は 32 文字以上が必要です。

`.env` を書いたら確認します（綴りの誤り・サーバーに渡らない変数を報告。問題が無ければ `ok`）:

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/.env:/tmp/.env:ro" tokiwa:local config check-env /tmp/.env   # make up の後（イメージがある）
```

### docker 単体で動かす

```bash
make docker              # docker build -f deploy/Dockerfile -t tokiwa:local .
docker run -d --name tokiwa --init -p 127.0.0.1:8788:8788 -v tokiwa-data:/data tokiwa:local
```

### 既定のハードニング（compose）

読み取り専用ルートファイルシステム（書き込みは `/data` と `/tmp` のみ）、全ケーパビリティの削除、
`no-new-privileges`、非 root ユーザー（uid/gid 10001）、ログローテーション（10 MB × 5）。
プロセス数の上限（`pids_limit: 512`）も付けています。PostgreSQL は起動処理に要る権限（CHOWN・DAC_OVERRIDE・FOWNER・SETUID・SETGID）だけを残し、
`no-new-privileges` を付けています。メモリ・CPU の上限は既定では付けていません（低すぎると攻撃を受けている最中に TOKIWA が落ちるため）。
付けるときは `.env` に `TOKIWA_MEM_LIMIT` / `TOKIWA_CPUS`（サーバー）、`TOKIWA_GATE_MEM_LIMIT` / `TOKIWA_GATE_CPUS`（Gate）をホストに合わせて設定します（例 `2g` / `2`）。
ラボ（`lab/compose.yaml`）の TOKIWA と victim にも同じハードニングを付けています。

### 秘密の渡し方

`.env` 全体はどのコンテナにも渡りません。tokiwa サーバーには **サーバーが読む変数**（`TOKIWA_*` の設定、`ANTHROPIC_API_KEY`、
`*_FILE`、プロキシの変数など）のうち `.env` で設定したものだけが渡ります。PostgreSQL の管理者パスワード・Gate のトークン・
Compose 自身の変数は渡りません。一覧に無い変数（独自名のメール用パスワードなど）はリポジトリ直下の `server.env` に書きます。
攻撃トラフィックを受ける Gate のコンテナには、Gate が使う `TOKIWA_GATE__*` などの変数だけが渡ります（JWT 署名鍵・LLM の
API キー・DB のパスワードは持たせません）。

環境変数は `docker inspect` で見えるため、API キーなどはファイルで渡すこともできます。`TOKIWA_<設定>_FILE=<パス>`
（例 `TOKIWA_LLM__ANTHROPIC_API_KEY_FILE`・`TOKIWA_DATABASE__URL_FILE`、`ANTHROPIC_API_KEY_FILE`）でファイルから読みます。
Compose の secrets を使う例が `deploy/compose.secrets.example.yaml` です。ファイルはコンテナのユーザー（uid 10001）が読めるようにし、
`.env` からは同じ値を消します（両方あると起動しません）。詳しくは `docs/deploy.md` §5。

```bash
cp deploy/compose.secrets.example.yaml deploy/compose.secrets.yaml
install -d -m 700 secrets && (umask 077 && "${EDITOR:-vi}" secrets/anthropic_api_key)
sudo chown 10001:10001 secrets/anthropic_api_key
docker compose -f deploy/compose.yaml -f deploy/compose.secrets.yaml --env-file .env up -d
```

## 同じイメージで他のロールを動かす

コンテナの第 1 引数が `serve gate agent sim eval intel user token version` のいずれかなら `tokiwa` コマンドとして実行されます。

```bash
# センサー用 API トークン（一度だけ表示）
docker compose -f deploy/compose.yaml exec tokiwa tokiwa token create gate-1 --scope ingest --scope gate

# Gate（compose の gate プロファイル。.env に TOKIWA_GATE__INGEST_TOKEN と TOKIWA_GATE__UPSTREAM を設定）
docker compose -f deploy/compose.yaml --env-file .env --profile gate up -d

# ホストセンサー（ホストのポート・プロセスを見るため host の PID / ネットワーク名前空間を使う）
# トークンは権限 600 の env ファイル /etc/tokiwa/agent.env（中身は TOKIWA_AGENT__INGEST_TOKEN=tkw_... の 1 行）で渡す
docker run -d --name tokiwa-agent --pid host --network host -e TOKIWA_HEALTHCHECK_URL=none \
  --env-file /etc/tokiwa/agent.env -v /var/log/nginx:/var/log/nginx:ro tokiwa:local agent run
```

- **API トークンを `--token tkw_...` のようにコマンドライン引数で渡さないでください。** 引数は同じホストのほかのユーザーにも `ps` で、
  Docker の管理者には `docker inspect` で見えます。Gate は `--token-file`（変更時に読み直します）、Agent は環境変数
  `TOKIWA_AGENT__INGEST_TOKEN`（`--env-file` や compose の `.env`）を使います。手順は `docs/deploy.md` §4 にあります。
- HTTP を持たないロール（agent / sim）は `TOKIWA_HEALTHCHECK_URL=none` を付けます。Gate のヘルスチェックは
  `http://127.0.0.1:8080/__tokiwa/health` です。
- Agent は他ユーザーのプロセス情報を読むのに root 相当の権限が要る場合があります（イメージは非 root）。
  ホスト監視が目的なら、ホストに直接インストールする方が素直です。詳しくは [センサーの接続](Sensors)。

## PostgreSQL に切り替える

**本番は PostgreSQL を推奨します**（同梱の compose の `postgres` プロファイル。何も設定しなければ SQLite です）。SQLite は書き込みが直列になるため、負荷の下で書き込みの競合（`database is locked`）が起き、**LLM の監査記録が欠けることがあります**（TOKIWA は失敗した分をメモリに溜めて再試行し、その費用を日次予算に含めますが、溜められるのは上限までで、プロセスが落ちると消えます。[LLM](LLM) の「監査記録の欠落と予算」）。SQLite はラボ〜小規模・単一プロセス向けです。`.env` に次を設定して `make up` します。

```bash
COMPOSE_PROFILES=postgres
POSTGRES_USER=tokiwa
POSTGRES_PASSWORD=<openssl rand -hex 24 の出力>
TOKIWA_DB_APP_PASSWORD=<もう一つ別の値>
TOKIWA_DATABASE__URL=postgresql+asyncpg://tokiwa_app:${TOKIWA_DB_APP_PASSWORD}@postgres:5432/tokiwa
```

- サーバーは専用のロール `tokiwa_app` で接続します。DB の所有者ですが superuser ではありません（新しいボリュームの初期化時に
  自動で作成。`POSTGRES_USER` は管理者用で、サーバーには渡りません）。初期化済みのボリュームでロールを作る手順は `docs/deploy.md` §8。
- テーブルは起動時に自動作成されます。PostgreSQL はホストに公開されません（compose ネットワーク内のみ）。
- SQLite から PostgreSQL への **データ移行ツールはまだありません**（新しい DB から始めます）。

## リバースプロキシの背後に置く

- **ドメイン（またはサブドメイン）のルートで公開** してください。`/tokiwa/` のようなサブパスでの配信は未対応です。
- `TOKIWA_SERVER__BASE_URL=https://tokiwa.example.internal` を設定します（通知のリンクなどに使われます）。
- リアルタイム更新（SSE: `/api/v1/stream`）は **バッファリングを切り、タイムアウトを長く** します。
  UI はログイン用のトークン（JWT）ではなく、60 秒・1 回限りの券（`?ticket=`）を URL に載せて接続します。念のため、このパスはプロキシのアクセスログに残さない設定にします（下の例の `access_log off;`）。
- プロキシが別ホスト／別コンテナなら `FORWARDED_ALLOW_IPS=<プロキシの IP/CIDR>` を設定します。

nginx の例:

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name tokiwa.example.internal;
    client_max_body_size 32m;                  # センサーからの取り込みバッチ用（server.max_ingest_body_bytes と揃える）

    location /api/v1/stream {
        access_log off;                        # URL に 1 回限りの券（?ticket=）が載るため
        proxy_pass http://127.0.0.1:8788;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 1h;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    location / {
        proxy_pass http://127.0.0.1:8788;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Caddy の例:

```caddyfile
tokiwa.example.internal {
    reverse_proxy 127.0.0.1:8788 {
        flush_interval -1
    }
}
```

プロキシで SSO などの認証を重ねる場合、センサーが使う `/api/v1/ingest/events` と `/api/v1/gate/policy` は
API トークンで認証されるので、これらのパスは除外するか、センサーを内部ネットワーク経由で直接 :8788 に向けてください。

## バックアップとリストア

SQLite 構成では `tokiwa backup create --out DIR` が、DB（オンラインバックアップ API による一貫したコピー）・`secret.key`・`deception.key`・（あれば）`gate-policy-signing.key`・`gate-policy-signing-mldsa65.key`・`llm.key`・`audit-subject.key`（データ削除の監査ハッシュの鍵、#236）・マニフェスト（版・SHA-256）を 1 コマンドで取り、`integrity_check` とユーザー数を確かめます。`tokiwa backup verify DIR` で検証、`tokiwa backup restore DIR` で復元します（**サーバーを止めてから**。ユーザーのいる DB は `--force` なしでは上書きせず、上書きする場合も元のファイルは `*.before-restore-*` に残します）。詳細は [CLI](CLI) の「tokiwa backup」と `docs/deploy.md` §7。**このバックアップには JWT 署名鍵・デセプションの鍵リング・パスワードとトークンのハッシュが平文で入っています。** ファイルは 600・ディレクトリは 700 で作りますが TOKIWA は暗号化しないので、ホストの外へ出す前に暗号化してください。PostgreSQL 構成では DB は取らず（`--keys-only` を付けない限り拒否）、`pg_dump` を使います。以下は同じことを手で行う手順です。

保存すべきものは **DB** と **署名鍵 `secret.key`** の 2 つです（どちらも `/data`）。`secret.key` を失うと
ログイン中のセッションが無効になります（API トークンは DB 内のハッシュなので影響しません）。
デセプションの鍵リング `deception.key`（同じく `/data`）も一緒に保存してください。失うとデコイ内の偽の認証情報・カナリアの値が変わり、既に攻撃者の手に渡った値が検知されなくなります（[デセプション](Deception)）。

Gate のポリシー署名鍵 `gate-policy-signing.key`（同じく `/data`。初回のポリシー配信で作られます）も保存してください。失うと、公開鍵をピン留めした Gate は新しい公開鍵を渡すまでサーバーを拒否します（[センサー](Sensors) の「ポリシーの署名」）。

SQLite は WAL モードなので、稼働中にファイルを直接コピーせず、オンラインバックアップ API を使います。

```bash
C="docker compose -f deploy/compose.yaml"
$C exec -T tokiwa python -c "import sqlite3; s=sqlite3.connect('/data/tokiwa.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d); d.close(); s.close()"
mkdir -p backups
$C cp tokiwa:/data/backup.db  "backups/tokiwa-$(date +%F).db"
$C cp tokiwa:/data/secret.key "backups/secret-$(date +%F).key"
$C cp tokiwa:/data/deception.key "backups/deception-$(date +%F).key"
$C cp tokiwa:/data/gate-policy-signing.key "backups/gate-policy-signing-$(date +%F).key"
$C exec -T tokiwa rm /data/backup.db
```

リストアは停止中に置き換えます。

```bash
$C stop tokiwa
$C cp backups/tokiwa-YYYY-MM-DD.db  tokiwa:/data/tokiwa.db
$C cp backups/secret-YYYY-MM-DD.key tokiwa:/data/secret.key
$C cp backups/deception-YYYY-MM-DD.key tokiwa:/data/deception.key
$C cp backups/gate-policy-signing-YYYY-MM-DD.key tokiwa:/data/gate-policy-signing.key
$C run --rm --entrypoint sh tokiwa -c 'rm -f /data/tokiwa.db-wal /data/tokiwa.db-shm'
$C start tokiwa
```

PostgreSQL の場合は `pg_dump -Fc` / `pg_restore` を使い、`secret.key`・`deception.key`・`gate-policy-signing.key` は別途保存します。

## アップグレード

```bash
git pull
make up                  # 再ビルドして入れ替え（/data ボリュームは保持）
```

DB はスキーマの版を持っています。新しい版のスキーマが必要なとき、サーバーは **起動せず** 次のように案内します:
`the database schema is at revision 0001, this TOKIWA needs 0002 ... run tokiwa db upgrade`。その場合:

```bash
# 先にバックアップ（上の「バックアップとリストア」）
docker compose -f deploy/compose.yaml --env-file .env stop tokiwa
docker compose -f deploy/compose.yaml --env-file .env run --rm --no-deps tokiwa db upgrade
make up
```

- 起動時に自動で移行したい場合は `.env` に `TOKIWA_DATABASE__AUTO_UPGRADE=true`。
- 版管理の導入前の DB（このリリースより前の TOKIWA）は、初回起動時に自動で最新版まで上がります（手作業は不要）。
- **ダウングレードはできません**。古い TOKIWA に戻すときは移行前のバックアップから戻します（新しい TOKIWA が上げた DB では、古い
  TOKIWA は起動しません）。

## 開発・運用の補助コマンド（make）

| コマンド | 内容 |
|---|---|
| `make dev` | API（:8788、自動リロード）と UI（:5173）を同時起動 |
| `make test` / `make lint` / `make build` | テスト / リント / UI ビルド |
| `make up` / `make down` / `make logs` | `deploy/compose.yaml` の起動・停止・ログ |
| `make lab` | ラボ（`lab/compose.yaml`）の起動 |
| `make seed` | ローカルのサーバーにデモ用の合成イベントを投入（送信先は localhost のみ） |
| `make docker` / `make docker-smoke` | イメージのビルド / スモークテスト |
