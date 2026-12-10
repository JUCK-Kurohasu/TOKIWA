# デプロイ・運用ガイド

> 対象: `deploy/Dockerfile`（オールインワンイメージ）と `deploy/compose.yaml`（本番寄りスタック）。
> ラボ（被監視アプリ + シミュレータ）は `lab/compose.yaml` / `lab/README.md` を参照。
> ⚠️ v0.1 は開発中。自分が管理する環境でのみ使うこと。

## 1. 構成

| 要素 | 内容 |
|---|---|
| イメージ | 1 つのイメージで全ロールを実行。既定は `tokiwa serve`（API + Web UI + バックグラウンドジョブ、:8788） |
| ビルド | ① node 22 で `frontend/dist` をビルド → ② python 3.12-slim + uv で `uv sync --frozen --no-dev --no-editable`（`postgres` extra = asyncpg 同梱）→ ③ ランタイムに venv と UI だけコピー |
| 実行ユーザー | uid/gid `10001`（`tokiwa`）。root では動かない |
| 状態 | すべて `/data`（ボリューム）: SQLite `tokiwa.db`（+ `-wal`/`-shm`）、JWT 署名鍵 `secret.key`、デセプションの鍵リング `deception.key`。エントリポイントが `umask 077` で動くので、作るファイルは所有者だけが読める（600。監査 #111。以前の版で作られた `*.db` / `-wal` / `-shm` も起動時に 600 に直す） |
| 設定 | 環境変数 `TOKIWA_*`（ネストは `__`、`backend/src/tokiwa/config.py`）。任意で `/etc/tokiwa/tokiwa.yaml` |
| ヘルスチェック | `GET /api/v1/health`（`tokiwa-healthcheck`、30 秒間隔・起動中は 2 秒間隔） |
| Sigma ルール | ビルド時に `rules/` があれば `/app/rules` にコピー（`TOKIWA_DETECTION__SIGMA_RULE_DIRS=["/app/rules/sigma"]`） |

イメージに焼き込まれている既定値:

```
TOKIWA_ENV=prod
TOKIWA_CONFIG=/etc/tokiwa/tokiwa.yaml          # イメージには中身が空（コメントのみ）のファイルを同梱。自分の YAML をマウントして置き換える
TOKIWA_SERVER__STATIC_DIR=/app/frontend/dist
TOKIWA_SERVER__DATA_DIR=/data
TOKIWA_DATABASE__URL=sqlite+aiosqlite:////data/tokiwa.db
TOKIWA_DETECTION__SIGMA_RULE_DIRS=["/app/rules/sigma"]
```

## 2. 要件

- Docker Engine **25 以上**（BuildKit、`HEALTHCHECK --start-interval`）、Docker Compose **v2.24 以上**
  （`env_file.required` / `depends_on.required`）。
- x86_64 / arm64（依存はすべて両アーキのホイールあり。arm64 ビルドは未検証）。
- メモリ目安: 512 MB〜（ラボ規模）。

## 3. インストール（Compose）

```bash
git clone <this repo> tokiwa && cd tokiwa
cp .env.example .env            # 必要な行だけコメントを外す（空値で有効化しないこと）
make up                         # = docker compose -f deploy/compose.yaml --env-file .env up -d --build --wait
```

1. `http://localhost:8788/setup` で最初の管理者を作成（または CLI:
   `docker compose -f deploy/compose.yaml exec tokiwa tokiwa user create admin --role admin`）。
2. LLM を使う場合は `.env` に `ANTHROPIC_API_KEY=...`（未設定なら mock で動作し、ルールベースにフォールバック）。
3. デモデータ（任意）: `make seed SEED_URL=http://127.0.0.1:8788`
   — `TOKIWA_INGEST_TOKEN` 未設定なら backend の CLI でトークンを作るので、コンテナに対しては
   先に `docker compose -f deploy/compose.yaml exec tokiwa tokiwa token create seed-demo --scope ingest`
   で作ったトークンを `TOKIWA_INGEST_TOKEN=tkw_... make seed` で渡す。送信先は localhost のみ許可。

既定でポートは `127.0.0.1:8788` にだけ公開される。LAN に直接出す場合は `TOKIWA_BIND=0.0.0.0`
（TLS なしで公開しないこと。§8 のリバースプロキシ推奨）。

`docker` 単体で動かす場合:

```bash
make docker                                   # docker build -f deploy/Dockerfile -t tokiwa:local .
docker run -d --name tokiwa --init -p 127.0.0.1:8788:8788 -v tokiwa-data:/data tokiwa:local
```

### コンテナのハードニング（compose 既定）

`read_only: true`（書き込みは `/data` と tmpfs `/tmp` のみ）、`cap_drop: [ALL]`、`no-new-privileges`、
`pids_limit: 512`（スレッドも数える。サーバー・Gate の通常の使用量より十分大きい）、`init: true`、ログローテーション（json-file 10 MB × 5）。

- postgres（監査 #109）: `read_only: true`（書き込みはデータボリュームと tmpfs の `/var/run/postgresql`・`/tmp` のみ）、
  `cap_drop: [ALL]` のうえで公式 entrypoint が root で行う処理に要るものだけ `cap_add`（CHOWN・DAC_OVERRIDE・
  FOWNER = データ / ソケットのディレクトリ作成・chmod・chown、SETUID・SETGID = gosu で postgres ユーザーへ切替）、
  `no-new-privileges`、`mem_limit`（`POSTGRES_MEM_LIMIT`、既定 1g）。一覧は `docker-entrypoint.sh`（docker-library/postgres の
  18/trixie）を読んで決め、この構成での起動・`tokiwa_app` での接続は CI の compose スモークテスト（postgres プロファイル、
  `scripts/compose-smoke.sh`）が毎回確認する（監査 #113）。イメージの版を上げて起動しなくなったら、entrypoint の差分を見て
  `cap_add` / tmpfs を足す。
- メモリ・CPU の上限は既定では付けていない: 低すぎると攻撃を受けている最中に SIEM 自身が OOM で落ち、検知が黙って止まる。
  ホストの規模に合わせて運用側で設定する（目安は §2 のメモリ）。`.env` の `TOKIWA_MEM_LIMIT` / `TOKIWA_CPUS`（サーバー）と
  `TOKIWA_GATE_MEM_LIMIT` / `TOKIWA_GATE_CPUS`（Gate）で付けられる（監査 #207。既定 0 = 上限なし。Gate はサイトの経路上に
  あるので、CPU の上限は正規のトラフィックも遅くする）。
- ラボ（`lab/compose.yaml`、監査 #105）も同じ: TOKIWA の各サービスと victim は `read_only`・tmpfs `/tmp`・`cap_drop: [ALL]`・
  `no-new-privileges`・`pids_limit`。nginx は `no-new-privileges` と `pids_limit` のみ（公式イメージの書き込み先・必要な権限を未確認）。

## 4. センサー・他ロールを同じイメージで動かす

エントリポイントは第 1 引数が tokiwa のサブコマンド（`serve gate agent sim eval intel user token version`）なら
`tokiwa` を前置する。`tokiwa ...` / `sh` / `python ...` はそのまま実行。

```bash
# API トークン（一度だけ表示される）。Gate 用は gate スコープを明示（既定は ingest のみ）
docker compose -f deploy/compose.yaml exec tokiwa tokiwa token create gate-1 --scope ingest --scope gate

# Gate（リバースプロキシ型センサー）: compose の gate プロファイル
#   .env に TOKIWA_GATE__INGEST_TOKEN / TOKIWA_GATE__UPSTREAM を設定して
docker compose -f deploy/compose.yaml --env-file .env --profile gate up -d

# 単体 docker run の例。トークンはファイルで渡す（`token create` の出力をエディタで貼り付け、コンテナの uid 10001 が読めるように）。
# ディレクトリごとマウントするのは、ローテーションでファイルを置き換えても Gate が新しいトークンを読めるようにするため
sudo install -d -m 700 /etc/tokiwa/gate && sudoedit /etc/tokiwa/gate/token
sudo chown 10001:10001 /etc/tokiwa/gate/token && sudo chmod 400 /etc/tokiwa/gate/token
docker run -d --name tokiwa-gate -p 8080:8080 \
  -e TOKIWA_HEALTHCHECK_URL=http://127.0.0.1:8080/__tokiwa/health \
  -v /etc/tokiwa/gate:/run/secrets/tokiwa-gate:ro \
  tokiwa:local gate run --upstream http://app:3000 --server http://tokiwa:8788 \
  --token-file /run/secrets/tokiwa-gate/token

# ホストセンサー（ホストのポート/プロセスを見るには host の PID/ネットワーク名前空間が必要）。
# agent に --token-file は無いので env ファイル（中身は TOKIWA_AGENT__INGEST_TOKEN=tkw_... の 1 行）で渡す。
# --env-file は docker コマンド側が読むので、docker を実行するユーザーだけが読める権限 600 にする
sudo install -m 600 -o "$USER" /dev/null /etc/tokiwa/agent.env && "${EDITOR:-vi}" /etc/tokiwa/agent.env
docker run -d --name tokiwa-agent --pid host --network host -e TOKIWA_HEALTHCHECK_URL=none \
  --env-file /etc/tokiwa/agent.env -v /var/log/nginx:/var/log/nginx:ro tokiwa:local agent run

# ラボ用シミュレータ（送信先はラボ内に制限される）
docker run --rm --network <lab-net> -e TOKIWA_HEALTHCHECK_URL=none tokiwa:local sim run --profile ai_agent --target http://gate:8080
```

- HEALTHCHECK は既定で `:8788/api/v1/health` を見る。HTTP を持たないロールは `TOKIWA_HEALTHCHECK_URL=none`、
  Gate は上記の URL に向ける（compose の gate プロファイルは設定済み）。
- **API トークンをコマンドライン引数（`--token tkw_...`）で渡さない**（監査 #143）。引数は同じホストの全ユーザーに `ps` /
  `/proc/<pid>/cmdline` で、Docker の管理者には `docker inspect`（`Args`）で見える。Gate と Agent は待ち受け・常駐プロセスなので、
  TOKIWA 自身のホストセンサーが待ち受けプロセスのコマンドラインを集めると、`ingest` + `gate` スコープのトークンがイベント・UI・
  コパイロット（LLM）に流れ得る。`--token-file`（Gate のみ。変更時に読み直す）か環境変数 `TOKIWA_GATE__INGEST_TOKEN` /
  `TOKIWA_AGENT__INGEST_TOKEN`（compose は `.env`、単体は `--env-file`）を使う。環境変数も `docker inspect` には見えるが、
  そこが見える人は Docker の管理者（実質 root）に限られる。`tokiwa gate run --token` は警告を出す。
  なお、ホストセンサーは TOKIWA 自身のプロセスの引数を送らず（サブコマンドだけ）、`redact_text` は `tkw_...` 形式の値を
  ログ行・イベント本文・LLM への入力で伏字にする（#214）。それでも `ps` には見えるので、引数で渡さないのが原則。
- `gate` / `agent` / `sim` サブコマンドは各モジュール（gate / sensors / lab-eval）が提供する。オプション名・
  Gate の `/__tokiwa/health` はタスク仕様に基づく記述。TODO(verify): 各モジュールのマージ後に実機確認。
- agent は他ユーザーのプロセス情報を読むのに root 相当の権限が要る場合がある（イメージは非 root）。
  本番ではホストに直接 `uv tool install` / venv で入れる方が素直。

## 5. 設定

優先順位: 環境変数 `TOKIWA_*` > `tokiwa.yaml`（`TOKIWA_CONFIG`）> 既定値。主な項目は `.env.example` を参照。

- **空文字で有効化しない**: `TOKIWA_SERVER__SECRET_KEY=`（空）は空文字の JWT 鍵として使われてしまう。
  未設定なら初回起動時に `/data/secret.key` が生成・永続化される。
- `tokiwa.yaml` を使う場合は compose の `volumes:` にある `tokiwa.yaml` のマウント（long syntax・`create_host_path: false`）の
  コメントを外す（`deploy/` からの相対パス）。short syntax（`./tokiwa.yaml:/etc/tokiwa/tokiwa.yaml:ro`）は、ホスト側のファイルが
  無いと Docker がディレクトリを作ってしまう。秘密は YAML ではなく環境変数で渡す方がよい。
- **設定ミスは警告される**（監査 #161）: YAML の未知のキー、設定項目に当たらない `TOKIWA_*` 環境変数（`TOKIWA_LLM__PROVIDR`、
  `TOKIWA_LLM_PROVIDER` のような `_` 1 つ）、`TOKIWA_CONFIG` のファイルが無い・ディレクトリ — を起動時に `config:` で始まる
  WARNING で出す（名前とパスのみ。値は出さない）。`TOKIWA_STRICT_CONFIG=1` で起動拒否にできる。`TOKIWA_ENV=prod`（イメージの既定）では設定ファイル自体の問題（YAML の未知キー・`TOKIWA_CONFIG` のファイルが無い・ディレクトリ）だけは既定で起動拒否（`TOKIWA_STRICT_CONFIG=0` で警告のみ。#206）。環境変数の問題は警告のまま（CI や Kubernetes の Service リンクが足す変数があるため）。
  `TOKIWA_CONFIG=`（空）は「YAML を読まない」の明示。起動ログには読み込んだ設定ファイル・`data_dir`・DB（パスワード伏字）・
  LLM プロバイダが INFO で 1 行出る。
- 効いている値と出所は `docker compose -f deploy/compose.yaml exec tokiwa tokiwa config show`（`--changed` で既定から変わった項目、
  `--db` で画面からの LLM 上書き、`--check` で問題があれば終了コード 1）。秘密は `<set>` と表示する。
- `.env` は compose の変数展開（`--env-file .env`）に使う。`.env` 内で `${TOKIWA_DB_APP_PASSWORD}` のような参照が使える。
  **どのコンテナにも `.env` 全体は渡さない**（監査 #71 / #110）。
  - **必ず `--env-file .env` を付ける**（`make up` は付ける）。値は Compose がこのファイルから読む。付けないと Compose は
    `deploy/.env` を探し、サーバーは `.env` の設定を何も受け取らずに起動する（以前は `env_file: ../.env` で付けなくても届いた）。
  - **tokiwa サーバー**: `deploy/compose.yaml` の `tokiwa.environment` に列挙した変数（サーバーが読む全設定 `TOKIWA_*` と
    秘密の `*_FILE`、`ANTHROPIC_API_KEY`、`FORWARDED_ALLOW_IPS`、`HTTPS_PROXY` / `NO_PROXY` / `SSL_CERT_FILE` など）のうち、
    `.env` で設定したものだけが渡る（値の無いキーは `.env` に無ければ渡らないので、イメージの既定値が残る）。PostgreSQL の
    管理者パスワード（`POSTGRES_PASSWORD`）・Gate のトークン・Compose 自身の変数はサーバーに渡らない（CI の
    `scripts/compose-smoke.sh` で確認）。一覧は設定から生成している（`tokiwa config server-env`、`--write` で compose を更新）。
  - 一覧に無い変数をサーバーに渡したいとき（`notify.smtp_password_envs` に足した独自名のメール用パスワードなど）は、リポジトリ
    直下の **`server.env`**（任意。無ければ読まない）に書く。
  - **`.env` の確認**: `tokiwa config check-env .env` が、綴りの誤り（`TOKIWA_LLM_PROVIDER` など）と、サーバーに渡らない変数を
    報告する（問題があれば終了コード 1）。サーバーに渡らない変数はサーバー自身の起動時の警告（#161）にも出ないので、
    `.env` を変えたら実行する。イメージがあれば `docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/.env:/tmp/.env:ro" tokiwa:local config check-env /tmp/.env`
    （`--user` は権限 600 の `.env` を読むため）。
  - **Gate** に渡るのは `gate.environment` に列挙した変数（`TOKIWA_GATE__*`、`TOKIWA_LLM__REDACTION__*`、
    `TOKIWA_DECEPTION__CANARY_HEADER`、`TOKIWA_DECEPTION__GATE_DERIVE_KEY(_FILE)`（#233、サーバーと同じ値を入れる）、`TOKIWA_ENV`、
    `TOKIWA_LOG_LEVEL`）のうち `.env` で設定したものだけ。

### 秘密をファイルで渡す（任意。監査 #108 / #110）

環境変数は `docker inspect`・`docker compose config`・`/proc/<pid>/environ` で見える。`TOKIWA_<設定>_FILE=<パス>` で
文字列の設定（API キー・トークン・DB URL など）をファイルから読める（例 `TOKIWA_LLM__ANTHROPIC_API_KEY_FILE`、
`TOKIWA_DATABASE__URL_FILE`、`TOKIWA_SERVER__SECRET_KEY_FILE`。`ANTHROPIC_API_KEY_FILE` も可）。同じ設定を環境変数と `_FILE` の
両方で指定すると起動を拒否する（環境変数が空なら `_FILE` が使われる）。末尾の改行は除く。数値・リストの設定は対象外（WARNING）。
`gate.token_file` のように名前が `_file` で終わる本来の設定はそのまま設定として扱う。

Compose secrets と組み合わせる例が `deploy/compose.secrets.example.yaml`（LLM キー・DB URL・postgres のパスワード・Gate のトークン）:

```bash
cp deploy/compose.secrets.example.yaml deploy/compose.secrets.yaml      # 使うブロックだけ残す
install -d -m 700 secrets && (umask 077 && "${EDITOR:-vi}" secrets/anthropic_api_key)
sudo chown 10001:10001 secrets/anthropic_api_key                         # コンテナの uid が読めるように
docker compose -f deploy/compose.yaml -f deploy/compose.secrets.yaml --env-file .env up -d
```

- Compose はファイルの secret を `/run/secrets/<名前>` に読み取り専用で bind mount し、所有者・モードを変えられない
  （Compose 仕様: file ソースでは `uid` / `gid` / `mode` は未実装）。ホスト側でコンテナのユーザーが読めるようにする
  （TOKIWA は uid 10001。postgres の公式イメージは root で起動して `POSTGRES_PASSWORD_FILE` を読み、`postgres`（uid 999）に切り替える）。
- `.env` から同じ値（`ANTHROPIC_API_KEY`・`TOKIWA_DATABASE__URL`・`POSTGRES_PASSWORD`・`TOKIWA_GATE__INGEST_TOKEN`）を消す。
  イメージ自体が `TOKIWA_DATABASE__URL`（SQLite）を設定しているので、`TOKIWA_DATABASE__URL_FILE` を使うときは例のとおり
  `TOKIWA_DATABASE__URL: ""` で空にする（空でないと「両方設定」で起動しない。`environment:` は `env_file` より優先される）。
  postgres サービスの `POSTGRES_PASSWORD` は空になり、公式イメージは空の変数を未設定とみなして `POSTGRES_PASSWORD_FILE` を使う。
- アプリ用の DB ロールは PostgreSQL の管理ユーザー（`POSTGRES_USER`）と分けてある（§8。`TOKIWA_DB_APP_PASSWORD_FILE` も使える）。

## 6. アップグレード

```bash
git pull
make up                    # 再ビルドして入れ替え（/data ボリュームは保持）
docker image prune -f      # 古いイメージの掃除（任意）
```

- **スキーマは版で管理している**（Alembic、監査 #162・ADR-0002）。DB は `alembic_version` に版を持ち、サーバーは起動前に確かめる:

  | DB の状態 | 起動時の動き |
  |---|---|
  | 空 | テーブルを作り、最新版を記録 |
  | 版管理の導入前（`alembic_version` が無い） | これまでどおり不足列・索引を足して最新版まで自動で上げる（手作業なし） |
  | 最新版 | そのまま起動 |
  | 古い版 | **起動しない**。バックアップを取ってから `tokiwa db upgrade` を実行する（下記） |
  | このバージョンが知らない版（新しい TOKIWA が上げた DB） | **常に起動しない**。新しい版で動かすかバックアップから戻す（ダウングレードは非対応） |

  その後、モデルにあるテーブル・列・索引が DB に無ければ一覧を出して起動しない（手で触った DB、移行漏れのバグ）。

  ```bash
  # 1. バックアップ（§7）  2. 旧サーバーを止める  3. 新しいイメージで移行  4. 起動
  docker compose -f deploy/compose.yaml --env-file .env stop tokiwa
  docker compose -f deploy/compose.yaml --env-file .env run --rm --no-deps tokiwa db status   # 現在の版・未適用（変更しない）
  docker compose -f deploy/compose.yaml --env-file .env run --rm --no-deps tokiwa db upgrade
  make up
  ```

  起動時に自動で移行したい場合は `TOKIWA_DATABASE__AUTO_UPGRADE=true`（既定 false: 移行の前にバックアップを取る機会を残す）。
  `tokiwa db status` は終了コード 0（最新・空）/ 1（未適用・版管理前）/ 2（新しすぎる・欠落）。サインイン中の `/api/v1/health` にも
  `schema.revision` / `schema.head` が出る。
- ロールバック: 移行の **ダウングレードはできない**。旧コミットでビルドし直し、移行前のバックアップから戻す。

## 7. バックアップとリストア

> **本番は PostgreSQL を推奨**（§8。同梱の compose に `postgres` プロファイルがある。既定のままでは SQLite）。SQLite は
> 書き込みが 1 つずつ直列になるため、負荷や同時書き込みの下で `database is locked` が起き、**LLM の監査記録（`llm_calls`）の書き込みが
> 失敗して欠けうる**（監査 #78 で再現）。TOKIWA は失敗した行をメモリに溜めて再試行し、その費用を日次予算に含める（下記）が、
> 溜められるのは上限までで、プロセスが落ちれば溜めた分は消える。SQLite はラボ〜小規模・単一プロセス向け。

`secret.key` を失うと発行済みのログインセッション（JWT）が無効になる（API トークンは DB 内のハッシュなので影響なし）。
`deception.key`（デセプションの鍵リング、監査 #68）を失うと、デコイ内の派生値（偽 AWS シークレット・DB パスワード・
デコイ内のカナリア値）が変わり、**既に攻撃者の手に渡った値が検知されなくなる**（警告は出ない）。どちらも DB と一緒に保存すること。
`gate-policy-signing.key`（Gate のポリシー署名鍵、監査 #139）を失うと、公開鍵をピン留めした Gate は新しい鍵を渡すまでサーバーを拒否する
（最後のポリシーで動き続けるが、新しい遮断が届かない）。これも一緒に保存すること。
バックアップの保存先でも、DB と鍵は所有者だけが読める権限（600）のままにする（DB にはアラート・ユーザー・トークンのハッシュが入っている）。

**鍵のローテーション**:
- `secret.key`（JWT）は単独で入れ替えてよい（全員ログアウトされる）。#68 以降、デセプションの派生値は `deception.key` に
  依存し、JWT 鍵には依存しない（初回起動時に、それまで JWT 鍵から導出していた鍵をそのまま `deception.key` に書き出すので、
  既存のデコイの値は変わらない）。**#68 より前の版で JWT 鍵を入れ替えると派生値が変わる** — 版を上げてから入れ替えること。
- `deception.key` は 1 行 1 鍵（16 進）で、**先頭が現用**（新しい値の描画に使う）、**全行が照合対象**。入れ替えるときは
  新しい鍵（`python -c "import secrets; print(secrets.token_hex(32))"`）を先頭に足し、古い行は残す。古い鍵をいつ消すか
  （配布済みの値をいつまで検知したいか）は運用判断。

### `tokiwa backup` / `tokiwa backup restore`（SQLite、監査 #204）

DB・鍵ファイル・マニフェストを 1 コマンドで取り、検証して戻せる（下の手動手順と同じ内容）。

```bash
# Docker（コンテナ内の /data/backups に作ってホストへ取り出す。tokiwa サービスは動いたままでよい）
C="docker compose -f deploy/compose.yaml"
$C exec tokiwa tokiwa backup create --out /data/backups
$C cp tokiwa:/data/backups ./backups-incoming          # 取り出したらコンテナ内の /data/backups は消す（下の注意）
$C exec tokiwa rm -rf /data/backups

# Docker を使わない構成（uv run）: サーバーと同じ設定・同じカレントディレクトリで実行する
cd backend
uv run tokiwa backup create --out ~/tokiwa-backups     # ~/tokiwa-backups/tokiwa-backup-<UTC 時刻>/ ができる
uv run tokiwa backup verify ~/tokiwa-backups/tokiwa-backup-20261207T010203Z
```

- 含まれるもの: `tokiwa.db`（SQLite のオンラインバックアップ API による一貫したコピー。稼働中でよい。`-wal`/`-shm` の無い 1 ファイル）、
  `secret.key`、`deception.key`、あれば `gate-policy-signing.key`・`gate-policy-signing-mldsa65.key`（#244）・`llm.key`・`audit-subject.key`、`manifest.json`（作成時刻・TOKIWA のバージョン・スキーマの版・
  ユーザー数・各ファイルの SHA-256 とサイズ）。作成後に `PRAGMA integrity_check` とユーザー数 > 0 を確認し、失敗したらバックアップを残さず
  終了コード 1 で終わる。
- **⚠ このバックアップには秘密が平文で入っている**: JWT 署名鍵・デセプションの鍵リング・Gate のポリシー署名鍵、およびパスワードと
  API トークンのハッシュを含む DB。読める人はログインを偽造でき、デコイを見分けられる。ファイルは 600・ディレクトリは 700 で作るが、
  **TOKIWA は暗号化しない**。持ち出す前に暗号化し（age・gpg・暗号化ボリュームなど）、管理者だけが読める場所に置くこと。
  同じボリューム（`/data`）に置いたままではボリュームごと失うと戻せないので、必ずホスト外へ移す。CLI は秘密の中身を表示・記録しない。
- マニフェストの SHA-256 は **事故（途中で切れたコピー・ビット化け）** の検出用で、改ざんの検出ではない（ディレクトリを書き換えられる人は
  マニフェストも書き換えられる）。改ざんが心配なら暗号化の際に署名もつける。
- **画面から入れた LLM の API キーは DB に暗号化されている（#228）ので、復号に必要な `llm.key`（2026-12-09 から。それ以前の値は `secret.key`）も
  上のバックアップに入る。** 戻すときは `tokiwa.db` と `llm.key` を **同じ組** で戻すこと。`llm.key` だけ違う（無い・再生成された）と保存済みの
  LLM キーを読めず、LLM 設定画面に「入れ直してください」と出る（mock には切り替わらない。キーを入れ直せば直る）。`llm.key` は JWT の署名鍵とは
  別なので、`secret.key` / `server.secret_key` をローテーションしても LLM キーの再入力は要らない（起動時に `enc:v2` へ書き直された後）。
  バックアップは暗号化されるのではなく、DB と `llm.key` が同じ場所にあるので、**この暗号化は DB だけが漏れた場合の備え**である
  （上の注意のとおりバックアップ自体を暗号化すること）。
- **`audit-subject.key`（#236）**: `tokiwa data purge|export` が監査ログに書く「対象（IP・セッション ID）の鍵付きハッシュ」の鍵。初回の purge / export で
  データディレクトリに 600 で作られ、`secret.key`（JWT 鍵）とは別なので JWT 鍵を替えても影響しない。これが無い（バックアップから戻していない・
  再生成された）と、`tokiwa data audit-lookup` は過去の削除・書き出しを照合できなくなる（監査ログの項目自体は残る）。無くても TOKIWA は動く。
- `tokiwa backup verify DIR` はマニフェストのハッシュ・`integrity_check`・ユーザー数を確かめるだけで何も変えない。
- **リストア（`tokiwa backup restore DIR`）は必ずサーバーを止めてから**。稼働中に戻すと DB が壊れる。

  ```bash
  $C stop tokiwa
  $C cp ./backups-incoming/tokiwa-backup-YYYYMMDDTHHMMSSZ tokiwa:/data/restore-src
  $C run --rm --user 0 --entrypoint chown tokiwa -R 10001:10001 /data/restore-src   # cp したファイルの所有者は root になる（下の注）
  $C run --rm --no-deps tokiwa backup restore /data/restore-src
  $C run --rm --no-deps tokiwa db status                 # 古いバックアップなら未適用の移行が出る → db upgrade（先にもう一度バックアップ）
  $C run --rm --entrypoint rm tokiwa -rf /data/restore-src   # 秘密を含むコピーを /data に残さない
  $C start tokiwa
  ```

  復元先の DB にユーザーがいる、または DB の隣に `-shm`/`-wal` がある（サーバーが動いている・落ちた）ときは **`--force` なしでは拒否**する
  （終了コード 2）。`--force` を付けても、置き換える前の DB と鍵は `*.before-restore-<時刻>` として残す（削除しない）。
  マニフェストと `integrity_check` が通らないバックアップは何も変えずに拒否する。鍵ファイルは 600 に直す。空の DB に戻す場合
  （`<data_dir>/installed` があるのに DB が空で起動できないとき、#160）は `--force` なしで戻せる。
  「空」の判定はユーザー数（ユーザーがいれば空でない）。ユーザーがいなくてアラートだけ入っている DB は「空」と判定されるが、
  置き換える前のファイルは `*.before-restore-*` に残る。
- **PostgreSQL 構成では DB をバックアップしない**: `tokiwa backup create` は `--keys-only` を付けない限り終了コード 2 で拒否する
  （鍵だけのバックアップを完全なバックアップと取り違えないため。マニフェストに `database.included: false` と書く）。
  DB は下の `pg_dump` を使い、鍵は `tokiwa backup create --out DIR --keys-only` で取る。SQLite のバックアップを PostgreSQL 構成へ戻そうとすると拒否する
  （`--keys-only` で鍵だけ戻せる）。
- バックアップに含まれない物: `installed` マーカー（DB にユーザーがいれば起動時に作り直される）、
  Gate・エージェントのスプール / 位置ファイル（センサー側の一時データ）、`.env`・`tokiwa.yaml`（設定。別に保管する）。

### SQLite（既定）

WAL モードなので稼働中にファイルを直接コピーしない。SQLite のオンラインバックアップ API を使う:

```bash
C="docker compose -f deploy/compose.yaml"
$C exec -T tokiwa python -c "import sqlite3; s=sqlite3.connect('/data/tokiwa.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d); d.close(); s.close()"
mkdir -p backups
$C cp tokiwa:/data/backup.db  "backups/tokiwa-$(date +%F).db"
$C cp tokiwa:/data/secret.key "backups/secret-$(date +%F).key"
$C cp tokiwa:/data/deception.key "backups/deception-$(date +%F).key"
$C cp tokiwa:/data/gate-policy-signing.key "backups/gate-policy-signing-$(date +%F).key"   # 初回起動・初回のポリシー配信の後に作られる
$C exec -T tokiwa rm /data/backup.db
```

リストア（停止中に置き換える）:

```bash
$C stop tokiwa
$C cp backups/tokiwa-YYYY-MM-DD.db  tokiwa:/data/tokiwa.db
$C cp backups/secret-YYYY-MM-DD.key tokiwa:/data/secret.key
$C cp backups/deception-YYYY-MM-DD.key tokiwa:/data/deception.key
$C cp backups/gate-policy-signing-YYYY-MM-DD.key tokiwa:/data/gate-policy-signing.key
$C run --rm --entrypoint sh tokiwa -c 'rm -f /data/tokiwa.db-wal /data/tokiwa.db-shm'
$C start tokiwa
```

（`docker compose cp` でコピーしたファイルの所有者が root になる場合は
`$C run --rm --user 0 --entrypoint chown tokiwa -R 10001:10001 /data`。）

### PostgreSQL

```bash
C="docker compose -f deploy/compose.yaml --env-file .env"
$C exec -T postgres pg_dump -U tokiwa -Fc tokiwa > "backups/tokiwa-$(date +%F).dump"
# リストア
$C stop tokiwa
$C exec -T postgres pg_restore -U tokiwa -d tokiwa --clean --if-exists < backups/tokiwa-YYYY-MM-DD.dump
$C start tokiwa
```

`secret.key` と `deception.key`（と `gate-policy-signing.key`）は PostgreSQL 構成でも `/data`（tokiwa-data ボリューム）にあるので別途保存する。
`tokiwa backup create --out DIR --keys-only` が鍵だけを同じ形式（権限 600・マニフェストつき）で取る。**`pg_dump` のダンプにも鍵のバックアップにも秘密が入る**ので、どちらも暗号化して保管する。
Docker を使わない構成の `pg_dump` / `pg_restore` は、接続先を `-h` / `-U` / `-d` で指定して同じ形式で実行する（パスワードは `PGPASSFILE`（権限 600）か `PGPASSWORD` で渡し、コマンドラインに書かない）。

## 8. PostgreSQL への切替

SQLite はラボ〜小規模向け。イベント量が多い・複数プロセスから書く場合は PostgreSQL を使う。
イメージには asyncpg（`postgres` extra）が入っている。

```bash
# .env
COMPOSE_PROFILES=postgres
POSTGRES_USER=tokiwa
POSTGRES_PASSWORD=<openssl rand -hex 24 の出力（URL に入るので記号なしが無難）>
TOKIWA_DB_APP_PASSWORD=<もう一つ別の値>
TOKIWA_DATABASE__URL=postgresql+asyncpg://tokiwa_app:${TOKIWA_DB_APP_PASSWORD}@postgres:5432/tokiwa
```

`make up` で postgres（18.x）が起動し、healthy になってから tokiwa が起動、テーブルは起動時に自動作成される。

- **サーバーは専用のロール `tokiwa_app` で接続する**（監査 #110）。新しいボリュームの初期化時に `deploy/postgres-init/` が作る:
  DB の所有者（テーブルの作成・移行ができる）だが superuser ではなく、ロールや DB は作れない。`POSTGRES_USER` は管理者
  （バックアップ・保守用）のまま、サーバーには渡らない。`TOKIWA_DB_APP_PASSWORD` が無ければ何もせず、従来どおり
  `POSTGRES_USER` で接続できる。
- **既存のボリューム**（初期化済み）には初期化スクリプトが走らない。手で作る（`tokiwa` は管理ユーザー、DB 名は既定の場合）:

  ```bash
  docker compose -f deploy/compose.yaml --env-file .env exec postgres psql -U tokiwa -d tokiwa -v pw="$TOKIWA_DB_APP_PASSWORD" \
    -c "CREATE ROLE tokiwa_app LOGIN PASSWORD :'pw' NOSUPERUSER NOCREATEDB NOCREATEROLE" \
    -c "ALTER DATABASE tokiwa OWNER TO tokiwa_app" \
    -c "REASSIGN OWNED BY tokiwa TO tokiwa_app"
  ```

  `REASSIGN OWNED` で既存のテーブルの所有者も移る（管理ユーザーが所有する他の DB のオブジェクトにも効くので、TOKIWA 専用の
  クラスタで実行する）。その後 `.env` の URL を `tokiwa_app` に変えて `make up`。
- postgres コンテナは読み取り専用ルート（`read_only`、ソケット用と `/tmp` は tmpfs）・`cap_drop: ALL` + 必要な 5 つ・
  `no-new-privileges`・`mem_limit`（`POSTGRES_MEM_LIMIT`、既定 1g）で動く（監査 #109。起動は CI の `scripts/compose-smoke.sh`
  で確認）。
PostgreSQL はホストに公開しない（compose ネットワーク内のみ）。外部の PostgreSQL を使う場合はプロファイルを有効にせず
`TOKIWA_DATABASE__URL` だけ設定する。

- SQLite → PostgreSQL の **データ移行ツールは無い**（新規 DB から開始）。スキーマの版管理（Alembic、§6）は DB 内の
  スキーマを上げるもので、別の DB へデータを移すものではない（移行手順は未整備）。
- 検証済み: PostgreSQL 18.6 で起動・テーブル作成・ingest（CI の compose スモークテストが毎回確認: `tokiwa_app` が全テーブルを所有）。
  DB を使うテスト群（API・Gate・respond・triage・notify・correlate・copilot・intel・deception・センサー・移行など）は CI の
  `backend (pytest on PostgreSQL)` ジョブが同じ版（18.6、同じ digest）で毎回流す（監査 #113・#189）。手元では
  `TOKIWA_TEST_DATABASE_URL=postgresql+asyncpg://<user>@<host>/<使い捨ての DB> uv run pytest tests/api ...`（テーブルを毎回消すので
  本番の DB を指さない）。

## 9. リバースプロキシ配下での運用

- TOKIWA は **ドメイン（またはサブドメイン）のルート**で公開する（UI が `/assets` と `/api` を絶対パスで参照するため、
  `/tokiwa/` のようなサブパス配信は未対応）。
- `TOKIWA_SERVER__BASE_URL=https://tokiwa.example.internal` を設定（通知リンク等）。UI と API が同一オリジンなら
  CORS 設定は不要。
- SSE（`/api/v1/stream`）はバッファリングを切り、タイムアウトを長くする。
- SSE の URL には 1 回限り・60 秒の券（`?ticket=`）が載る（監査 #100。以前は 12 時間有効な JWT が `?access_token=` で載り、
  プロキシのアクセスログに残った）。券は使用済みなら無価値だが、念のため stream の location はアクセスログを切る（下の nginx 例）か
  クエリを伏せる（下の Caddy 例の `format filter` + `request>uri query`。構文は Caddy 公式ドキュメントの `log` ディレクティブ）。旧形式 `?access_token=` を使うクライアントが残っていると、TOKIWA が WARNING を出す。
- プロキシが別ホスト/別コンテナの場合、uvicorn に `X-Forwarded-*` を信頼させる: `FORWARDED_ALLOW_IPS=<proxy の IP/CIDR>`。
- TOKIWA 自体は `127.0.0.1:8788`（compose 既定）に置き、TLS はプロキシで終端する。
- セキュリティヘッダ（CSP・`X-Frame-Options: DENY`・`X-Content-Type-Options: nosniff`・`Referrer-Policy: no-referrer`、
  index.html の `Cache-Control: no-store`）は **TOKIWA 自身が付ける**（`server.security_headers`、既定 true）。プロキシで
  CSP を重ねると両方が適用される（厳しい方が勝つ）ので、通常は足さない。HSTS は TLS を終端するプロキシで付ける。
- ボディ上限はアプリ側にもある（`server.max_body_bytes` 1 MiB / ingest は `server.max_ingest_body_bytes` 32 MiB、超過は 413）。
  プロキシの上限はこれ以上にする（小さいと ingest バッチがプロキシで 413 になり、センサーがそのバッチを破棄する）。
- `/api/docs`・`/api/openapi.json` は `TOKIWA_ENV=prod`（イメージの既定）では既定で無効（#232）。必要なら `TOKIWA_SERVER__EXPOSE_DOCS=true`。

nginx:

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name tokiwa.example.internal;
    # ssl_certificate / ssl_certificate_key ...
    client_max_body_size 32m;                 # ingest バッチ用（server.max_ingest_body_bytes と揃える）
    add_header Strict-Transport-Security "max-age=31536000" always;   # CSP 等は TOKIWA が付ける

    location /api/v1/stream {
        access_log off;                       # URL に単回使用の券（?ticket=）が載る。残すなら $uri だけの log_format に
        proxy_pass http://127.0.0.1:8788;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_cache off;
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

Caddy:

```caddyfile
tokiwa.example.internal {
    header Strict-Transport-Security "max-age=31536000"   # CSP 等は TOKIWA が付ける
    request_body {
        max_size 32MB            # server.max_ingest_body_bytes と揃える
    }
    reverse_proxy 127.0.0.1:8788 {
        flush_interval -1        # SSE をそのまま流す
    }
    # アクセスログ（log を書いたときだけ出る）を残すなら SSE の券をクエリから伏せる（監査 #100）
    log {
        format filter {
            request>uri query {
                replace ticket REDACTED
                replace access_token REDACTED
            }
        }
    }
}
```

認証の追加（SSO / mTLS / IP 制限）はプロキシ側で重ねてよい。センサー（Gate/Agent）からの
`/api/v1/ingest/events` と `/api/v1/gate/policy` は API トークン認証なので、プロキシで SSO を掛ける場合は
これらのパスを除外するか、センサーを内部ネットワーク経由で直接 :8788 に向ける。

## 10. ビルドのカスタマイズ

| build-arg | 既定 | 用途 |
|---|---|---|
| `NODE_IMAGE` | `node:22.23.4-trixie-slim@sha256:…` | フロントのビルド用 |
| `PYTHON_IMAGE` | `python:3.12.15-slim-trixie@sha256:…` | backend ビルド + ランタイム |
| `UV_IMAGE` | `ghcr.io/astral-sh/uv:0.11.32@sha256:…` | uv バイナリ |
| `TOKIWA_EXTRAS` | `postgres` | backend の optional extras（空にすると SQLite 専用、約 4 MB 小さい） |
| `TOKIWA_UID` / `TOKIWA_GID` | `10001` | 実行ユーザー |

- ベースイメージはタグと digest の両方で固定している（監査 #104。digest が優先されるので、同じタグが差し替えられても
  ビルド内容は変わらない）。digest はマルチアーキのインデックス（manifest list）のもの。postgres（`deploy/compose.yaml`）・
  ラボの nginx / victim・CI のツールイメージ（actionlint / hadolint / shellcheck）も同様。
- レジストリミラー: `--build-arg PYTHON_IMAGE=mirror.gcr.io/library/python:3.12.15-slim-trixie` など（digest を外すか、
  ミラーから取得して確かめた digest を付ける）。ラボ（`lab/compose.yaml`）は環境変数 `NODE_IMAGE` / `PYTHON_IMAGE` /
  `UV_IMAGE`（または `lab/.env`）を設定したときだけビルド引数として渡し、`PYTHON_IMAGE` は victim にも使う（監査 #82。
  未設定なら各 Dockerfile の固定値）。
- TLS インスペクションのあるプロキシ配下: 自社 CA を信頼させたベースイメージを用意し（`update-ca-certificates` +
  `UV_SYSTEM_CERTS=1`、node は `NODE_EXTRA_CA_CERTS`）、`NODE_IMAGE` / `PYTHON_IMAGE` で差し替える。
- ビルドコンテキストはリポジトリ直下。除外は `deploy/Dockerfile.dockerignore`（`.env`・`data/`・`node_modules`・`.venv` 等）。
- ベースイメージ・uv の更新: タグと digest を一緒に上げて `make docker docker-smoke`。digest は `docker pull <イメージ>:<タグ>`
  の出力の `Digest: sha256:…`（インデックスの digest）を使う。uv は `backend/uv.lock` を作った版と揃える
  （CI の `astral-sh/setup-uv` の `version` も同じ値に）。このリポジトリでは Dependabot を止めている（エラーになるため）ので、
  依存とイメージの更新は手動で行い、脆弱性は CI の `dependency-audit.yml`（pip-audit / npm audit）で検出する。
  有効にする場合の設定は `deploy/ci/dependabot.yml.disabled`（`.github/dependabot.yml` に置けば有効。docker / docker-compose /
  github-actions / uv / npm を週次・7 日の cooldown）。TODO(verify): Dockerfile の `ARG` 既定値にあるイメージを
  Dependabot が更新するか。

## 11. 開発補助・CI

| コマンド | 内容 |
|---|---|
| `make dev` / `scripts/dev.sh` | API（:8788, --reload）と UI（:5173）を同時起動。Ctrl-C で両方停止 |
| `make test` / `make lint` / `make build` | pytest + vitest / ruff + tsc + biome / UI ビルド |
| `make ci` | CI の backend・frontend ジョブ相当 + `seed_demo.py --validate` |
| `make docker` / `make docker-smoke` | イメージビルド / スモークテスト（`scripts/docker-smoke.sh`） |
| `make up` / `make down` / `make logs` | `deploy/compose.yaml` |
| `make seed` | デモイベント投入（`scripts/seed_demo.py`、localhost のみ） |
| `uvx pre-commit install` | ruff / ruff-format / biome（`frontend/node_modules` の biome）などのフック |

CI（`.github/workflows/ci.yml`）: すべてのブランチ push と PR で backend（uv sync --locked → ruff → pytest →
seed 検証、mypy は情報表示のみ）、frontend（npm ci → typecheck → lint → build → vitest）、docker（buildx + GHA
キャッシュでビルド → スモークテスト）、infra-lint（actionlint / hadolint / shellcheck）。LLM は mock 固定で秘密は不要。
Actions はコミット SHA で固定（更新時はタグと SHA を併記）。
依存の脆弱性（監査 #104）は `.github/workflows/dependency-audit.yml`: `backend/uv.lock` の実行時依存（全 extras）を
`pip-audit --strict`、`frontend/package-lock.json` の本番依存を `npm audit --omit=dev --audit-level=high` で検査し、既知の脆弱性が
あれば失敗する（開発・テスト専用の依存は警告の注釈だけ）。ロックファイルの変更時と毎週月曜に実行。手元では:
`cd backend && uv export --frozen --no-dev --all-extras --no-emit-project -o /tmp/req.txt && uvx pip-audit --strict --disable-pip --require-hashes -r /tmp/req.txt`、
`cd frontend && npm audit --omit=dev --audit-level=high`（どちらも PyPI / npm レジストリへの通信が要る）。

## 12. トラブルシューティング

| 症状 | 対処 |
|---|---|
| `PermissionError: /data/...` / 起動時に「/data is not writable」 | bind mount のホスト側ディレクトリを `sudo chown -R 10001:10001 <dir>`。名前付きボリュームなら自動で正しい所有者になる |
| UI が 404 / API だけ見える | `TOKIWA_SERVER__STATIC_DIR` を上書きしていないか確認（イメージ既定 `/app/frontend/dist`） |
| `unhealthy` | `docker inspect --format '{{json .State.Health}}' <container>`。gate/agent/sim では `TOKIWA_HEALTHCHECK_URL` を設定 |
| tokiwa が postgres を待ち続ける | `POSTGRES_PASSWORD` 未設定だと postgres が起動しない（`docker compose logs postgres`） |
| ログイン後すぐ 401 | `secret.key`/`TOKIWA_SERVER__SECRET_KEY` が変わった。バックアップから戻すか再ログイン |
| SSE が途切れる/遅れる | リバースプロキシのバッファリング・タイムアウト（§9） |
| 設定が効かない（既定値のまま） | 起動ログの `config:` WARNING と `tokiwa config show --changed`（§5） |

## 13. サイジングと保持（retention・容量・縮退）

TOKIWA は古いデータを**既定で自動的に削除**します（監査 #80）。ディスク満杯への備え（#171）とトークン単位のレート制限（#231）もここにまとめます。数値は監査での実測で、**環境によって変わります**（`TODO(verify)`: 既定の保持日数は最初の見積もりで、運用で調整する前提です）。

### 13.1 サイジングの目安（実測）

| 項目 | 目安 | 備考 |
|---|---|---|
| イベント 1 件（通常） | 約 2.6 KB | 10 万件で約 260 MB |
| イベント 1 件（IP ローテーション攻撃時） | 約 13 KB | 10 万件で約 1.3 GB。アラート・セッション・キャンペーン情報が増えるため |
| `llm_calls` 1 行 | 約 10 KB | `request_redacted` / `response_text` を各 10 万文字まで保存。DB サイズの最大要因 |
| 監査ログ 1 行 | 小さい | 既定では削除しない |

ディスク見積もりは「1 日のイベント数 × 保持日数 × 2.6〜13 KB」に `llm_calls`（1 日の呼び出し数 × 10 KB × 7 日 + 行は 90 日）を足し、WAL・インデックス分に 1.5 倍程度の余裕を見てください（推測。実運用の DB サイズで確認すること）。

### 13.2 保持期間（`retention.*`、`0` = 無期限）

| キー | 既定 | 内容 |
|---|---|---|
| `enabled` | `true` | パージ全体のスイッチ |
| `events_days` | 30 | イベント行。判定は `timestamp` **と** `ingested_at` の両方が古いこと（障害後にセンサーが再送した古いイベントを即削除しない） |
| `events_body_days` | 0（無効） | この日数より古いイベントの `raw` / リクエストボディ / ヘッダを空にする（行は残す） |
| `actor_sessions_days` | 30 | アクターセッション |
| `llm_calls_body_days` | 7 | `llm_calls` の本文（`request_redacted` / `response_text`）を空にする。コスト・トークン数の行は残る |
| `llm_calls_days` | 90 | `llm_calls` の行そのもの |
| `alerts_days` | 180 | アラート（最終検知から） |
| `incidents_days` | 180 | クローズ済みインシデント（最終更新から） |
| `audit_days` | 0 | **監査ログ。既定で消さない**。設定した場合だけ削除（容量逼迫時の短縮の対象には**ならない**） |
| `deception_trips_days` | 0 | デセプションのトリップ履歴 |
| `access_log_days` | 0 | 閲覧ログ（`access_log`。監査記録なので既定で消さない。保護対象の集合には依存せず、設定したときだけ古い行から削除） |
| `interval_minutes` | 60 | パージの実行間隔 |
| `initial_delay_minutes` | 60 | **プロセス起動後、最初のパージまでの待ち時間**（13.4） |
| `batch_size` / `pause_ms` / `max_run_seconds` | 1000 / 50 / 600 | 1 トランザクションの行数、バッチ間の待ち、1 回の実行の上限時間（超えた分は次回） |

環境変数は `TOKIWA_RETENTION__EVENTS_DAYS=14` の形式（設定ファイルでは `retention:` セクション）。

**絶対に消さないもの**（テストで固定。通常時も容量逼迫時も同じ）:

- 監査ログ（`audit_days` を明示した場合を除く）
- 開いているインシデント（`open` / `investigating` / `contained`）と、そのアラート・アラートの証拠イベント・セッション
- 提案中・承認済み・有効（`proposed` / `approved` / `active`）な対処と、それが指すインシデント・アラート（と、その証拠イベント）
- デセプションのトリップが参照するイベントと、それを証拠に持つ `deception.trip` アラート
- 上記に紐づく LLM 呼び出し（`related` の alert / incident / action）

保持期間を過ぎた**未確認の通常アラート**は、上のどれにも当たらなければ `alerts_days` で消えます（意図した仕様ですが、確認前に消えてほしくない場合は `alerts_days` を延ばしてください）。インシデントを消すと、残ったアラート・セッションの `incident_id` は外れます（対処履歴 `response_actions` の `incident_id` はそのまま残ります）。

### 13.3 容量（空きが減ったとき）

`retention.pressure_free_percent`（既定 10）を下回ると、パージは短い保持日数に切り替わり、**大きいものから**削ります（`pressure_llm_calls_body_days` 1、`pressure_events_body_days` 1、`pressure_events_days` 7、`pressure_actor_sessions_days` 7、`pressure_llm_calls_days` 30。通常より長くはならない）。守る集合は 13.2 と同じです。空きは 1 ポイントの余裕を持って復帰判定します。

| DB | 空きの測り方 | 注意 |
|---|---|---|
| SQLite | DB ファイルのあるボリュームの空き + SQLite 内部の空きページ | 削除してもファイルは縮まず、ボリュームの空きは増えません。内部の空きページは新しい行に再利用されるので「空き」に数えます。OS に返すには `tokiwa retention vacuum`（下記）。**新規に作った DB** は `auto_vacuum=INCREMENTAL` なので、パージ後に少しずつ OS へ返します |
| PostgreSQL | アプリからはサーバーのディスクが見えない | `retention.max_db_mb`（`pg_database_size` の上限）を設定するか、同じボリュームにマウントしたパスを `retention.disk_path` に指定。**削除しても `pg_database_size` は `VACUUM FULL` / `pg_repack` まで下がらない**（autovacuum は再利用可能にするだけ）ので、上限超過の判定はパージ後も続きます。設定しない場合、容量による切替・縮退は働かず、保持期間（13.2）だけが効きます |

`retention.max_db_mb` は SQLite でも使えます（DB ファイル + WAL のサイズで判定）。

SQLite の領域回収:

```bash
cd backend
uv run tokiwa retention vacuum          # 確認だけ（DB サイズと空き）
uv run tokiwa retention vacuum --yes    # VACUUM を実行（既存 DB を incremental auto_vacuum に変換）
```

`VACUUM` は DB と同じ大きさの空きが必要で、実行中は書き込みをロックします（ingest は 503 + `Retry-After` を返し、Gate / エージェントはイベントを保持して待ちます）。**ディスクが逼迫しているときには自動では実行しません**（必要な空きが無いため）。可能ならサーバーを止めてから実行してください。

### 13.4 アップデート直後の初回パージ（データが消えます）

保持機能が入るバージョンへ更新すると、**最初のパージで古いデータが大量に消えます**。そのため:

1. 起動後 `retention.initial_delay_minutes`（既定 60 分）はパージしません。この間に、削除予定の件数を WARNING でログに出します（`retention: the first purge will run in ... and would remove: events=..., ...`）。
2. 事前確認は CLI で: 

```bash
cd backend
uv run tokiwa retention run --dry-run     # 何件消えるか（変更なし。--pressure で容量逼迫時の保持も確認）
uv run tokiwa retention status            # 空き容量・最後の実行結果
```

3. 長く残したいテーブルは `retention.*_days` を延ばす（0 = 無期限）、全部止めるなら `retention.enabled=false`。
4. 古い分を取っておきたい場合はアップデート前にバックアップ（§7）。

`tokiwa retention run`（`--dry-run` なし）は待ち時間なしで今すぐ実行します。実行は監査ログに `retention.purge`（actor `retention`）として残ります。

### 13.4.1 特定の IP・セッションのデータの削除・書き出し（`tokiwa data`、#158 / #236）

保持期間とは別に、特定の送信元 IP（`--ip`）・ネットワーク（`--cidr`）・アクターセッション（`--session`）・日時より前（`--before`）のデータを、
サーバーのホストで CLI から削除・書き出せる（本人からの開示・削除の依頼、誤って取り込んだ顧客データの除去）。Docker では `$C exec tokiwa tokiwa data ...`。

```bash
cd backend
uv run tokiwa data purge  --ip 203.0.113.7                  # 既定は dry run: テーブル別・フィールド別の件数だけ表示（変更なし）
uv run tokiwa data purge  --cidr 203.0.113.0/24 --yes       # 実際に削除・置換（1 トランザクション）
uv run tokiwa data export --ip 203.0.113.7 --out subject.jsonl   # purge が変えるのと同じ行を JSONL（権限 600）で
uv run tokiwa data audit-lookup --ip 203.0.113.7            # この IP を過去に purge / export したか（日時・動作・件数）
```

- **対象**: `events`・`actor_sessions`・`deception_trips` は行を削除。`alerts`・`incidents` は行を残し、構造化フィールド（`source_ips`・`entities` の該当エントリ、
  アラートの `source_ip`・`details`）から対象を取り除き、タイトル・説明・要約・LLM の分析文（triage）・タグの中の対象は `[purged]` に置換する。
  コパイロットの会話・メッセージ（ツール結果の `blocks` を含む）と閲覧ログ（`access_log` の `filters`・`target`）も同様。`llm_calls` は本文だけを NULL にする
  （費用の記録は残す。本文は `retention.llm_calls_body_days`＝既定 7 日で自動的にも消える。#236 の「本文の短期保持」はこれで実装済み）。
  閲覧ログに閲覧者のクライアントアドレスの列は無い（記録するのは利用者名）ので、対象が入りうるのは `filters` と `target` だけ。
- **自由文の照合**: 形が IP の語を `ipaddress` で解析して比べる（IPv4 射影 IPv6・展開形 IPv6 は同じアドレス。`10.0.0.1` は `10.0.0.10` に一致しない。`1.2.3.4:8080` も拾う）。
  セッション ID は語単位の完全一致。1 フィールドが 200,000 文字を超えるときは区切って走査する（空白で切る。切れ目をまたぐ語は見落としうる）。
  **見つからないもの**: 16 進・整数・8 進・URL エンコードなど別表記、IPv6 のゾーン ID（`%eth0` は残る）、base64・圧縮データの中。
  `--before` だけの指定は探す対象が無いので、テキスト系（alerts・incidents・コパイロット・閲覧ログ）は変更しない。
- **対象外（意図的）**: 宛先（`dest_ip`）にだけ出るイベントや他のイベント本文中の言及、`response_actions`（ブロック等の実施記録・承認者。書き換えると統制の記録が偽になる）、
  `notify_outbox`（`notify.outbox_retention_days` で消える）、`audit_log`、`llm_calls.error`、バックアップ。**表示時の IP 仮名化は実装しない**（P10 のポリシー ADR で決める）。
- **監査ログ**: 実行は（dry run・export も）`data.purge` / `data.purge.dry_run` / `data.export` として actor `cli` で残るが、**対象は平文で書かない**。
  種別と `HMAC-SHA256(audit-subject.key, "<種別>:<正規化した値>")` の先頭 32 桁（128 bit）・件数・`out: file|stdout`（出力パスは対象名を含みうるので書かない）だけ。
  正規化: IP は `ipaddress` の圧縮形（IPv4 射影 IPv6 は IPv4 に）、CIDR は `network/prefix`（ホスト部は落とす）、セッション ID はそのまま。
  限界: `--cidr` の実行は文字列そのもので照合するので `--ip` では見つからない。鍵を読める人は「既知の IP の推測」を確認できる（ハッシュは監査ログを眺めた人への備えで、
  DB と鍵の両方を持つ攻撃者への備えではない）。**#236 以前に平文で書かれた項目は書き換えない**（監査ログは改ざん検知のための記録）。`audit-lookup` はそれも拾う（平文の項目と表示する）。
  古い項目は `retention.audit_days` で期限切れにできる（既定は 0 = 消さない）。
- 調整できる所: `retention.audit_days`（監査ログの保持）、`retention.llm_calls_body_days`（LLM 本文の自動削除）、`--before`（走査範囲の限定。llm_calls などは全件走査なので大きい DB では絞ると速い）。
  TODO(verify): 数百万行の DB での走査時間は未測定。

### 13.5 ディスク満杯への備え（#171）

- **縮退モード**（既定で有効）: 空きが `retention.degraded_free_percent`（既定 5）を下回ると、新しいイベントを**生ボディ・ヘッダなしで保存**します（`raw` / `http.request_body` / `http.headers` / `http.header_order` / `llm_app.prompt` を除く）。検知とアラートの保存は続き、検知は保存前の完全なイベントに対して動きます。保存されたイベントにはタグ `storage_degraded` とラベル `ingest.storage=degraded` が付きます。空きが +1 ポイント回復すると元に戻ります。`0` で無効。
- **ingest の失敗は 503**: DB が書き込めない（ディスク満杯・ロック待ちタイムアウト・接続断）とき、ingest は 500 ではなく **503 + `Retry-After`**（`server.ingest_retry_after_seconds`、既定 30 秒）を返します。Gate は 429 / 503 の `Retry-After`（上限 300 秒）を読んで待ち、無ければ従来の指数バックオフです。以前は一部の失敗が「0 件保存・200」になりえましたが、保存できなかったバッチは必ずエラーとして返ります。
- **readiness**: `GET /api/v1/health/ready`（ログイン必須）が DB への軽い書き込み・空き容量・直近 5 分の ingest 失敗率を見て `ok` / `degraded` を返します（`?strict=true` なら degraded で 503）。認証なしの `GET /api/v1/health` は**従来どおり常に `{"status":"ok"}`**（情報を漏らさない・再起動ループを避けるため。Docker の HEALTHCHECK にはこちらを使い続ける）。管理者は `GET /api/v1/retention/status[?plan=true]` で設定・容量・最後のパージ・削除予定を見られます。

### 13.6 トークン単位の ingest レート制限（#231、既定 OFF）

| キー | 既定 | 内容 |
|---|---|---|
| `server.ingest_events_per_second` | 0（無制限） | トークンごとの events/秒 |
| `server.ingest_bytes_per_second` | 0（無制限） | トークンごとの bytes/秒（リクエストボディ） |
| `server.ingest_burst_seconds` | 10 | バケットの大きさ（レート × 秒） |

超えると 429 + `Retry-After`。トークンバケットは「借り入れ式」で、バケットが赤字でなければバッチ全体を受け付けて赤字にし、返済までの時間を `Retry-After` で返します（1 バッチが最大 5,000 件 / 32 MB でバーストより大きくても、永久に拒否されないため）。**既定で OFF** なのは、障害から復帰したエージェント / Gate が溜めたバッファ（最大 5 万件）を一気に送るためで、低すぎる値は復旧を 429 の連続にします。カウンタはワーカープロセスごと（複数ワーカーでは上限が緩く効く）。リクエストの本文は先に読み込まれるので、拒否しても受信コストは掛かります。

## 14. 監視すべき指標と自己監視（#79）

TOKIWA 自身の不調（センサーが黙った・LLM の予算が尽きた・トリアージが詰まった）は、プロセスが生きている限り `/health` には出ません。次の 3 段で見ます。

| 入口 | 認証 | 用途 |
|---|---|---|
| `GET /api/v1/health` | なし | **liveness**。常に `{"status": "ok"}`（#93 / #177。Docker の HEALTHCHECK・LB 用。壊れた依存で再起動させない設計） |
| `GET /api/v1/health/ready` | ログイン（JWT） | **readiness**。`checks` の `database_write` / `storage` / `ingest` / `llm_budget` / `triage_backlog` / `sensors_silent`。`degraded` になるのは前 3 つと、日次予算を使い切った `llm_budget` だけ（**注意**: LB のヘルスチェックを `/health/ready?strict=true` に向けていると、LLM の予算が尽きた時点でそのインスタンスが外されます。LLM が止まっても ingest は動くので、LB には liveness の `/health` を使い、`strict=true` は監視ツール向けにしてください）。`triage_backlog` と `sensors_silent` は件数を載せるだけで `degraded` にしない（センサー 1 台の停止で `?strict=true` が 503 になって LB から外れることを避ける。通知は下のアラートが担う） |
| `GET /api/v1/metrics` | **`metrics` スコープの API トークン** | Prometheus 形式。下の指標一覧 |

### 14.1 自己監視アラート（`system.*`）

`selfmon.check`（60 秒ごと、起動の 3 分後から）が内部アラートを作ります。いずれも送信元 IP・証拠イベントを持たない（対処の提案は作られず、LLM にも送られず、ルールベースの判定だけが付く）通常のアラートなので、既存の通知チャネル・重複抑制・誤検知フィードバックがそのまま使えます。

| ルール | 条件 | 重大度 | 調整 |
|---|---|---|---|
| `system.sensor_silent` | 失効していない `ingest` / `gate` トークンで、一度でも使われ（`last_used`）、`selfmon.silence_minutes`（15 分）より長く使われていないもの。1 回の沈黙につき 1 件 | 中 | `selfmon.silence_minutes`（0 で無効）、`selfmon.silence_horizon_hours`（24。これより長く黙っているトークンは撤去済みセンサーとみなし、アップグレード直後に古いトークンが一斉にアラートにならないようにする）、`selfmon.silence_exclude`（トークン名の fnmatch か ID。意図して止めているセンサー） |
| `system.llm_budget` | 直近 24 時間の LLM 費用が `llm.daily_budget_usd` の **50 / 80 / 100 %**（`selfmon.budget_thresholds`）を上向きに越えた | 50 % info、80 % 中、100 % 高 | 履歴は移動合計なので比率が行き来する。**しきい値 − `selfmon.budget_rearm_margin`（0.05）を下回るまで再武装しない**（行き来しても連発しない）。一度に複数を越えたら最も高い 1 件。mock プロバイダ・予算 0（`enforced=false`）では何もしない |
| `system.llm_audit_gap` | LLM 呼び出しの監査行が書けない（DB 読み取り不可 / 諦めた行が増えた）。予算の計算元なので、予算の数字が実際より低い可能性がある | 中 | カウンタは**ワーカープロセスごと**（そのプロセスの台帳）なので、増えたときにそのプロセスが 1 件出す |
| `system.deception_config` | `deception.gate_derive_key`（または `gate_derive_old_keys`）が設定されているのに使えない（16 進でない・短い）。そのあいだ Gate ポリシーにはデコイも AI カナリアも入らない（docs/gate.md §5） | 中 | 1 回の不具合につき 1 件。鍵を直す・外すと再武装。`deception.enabled=false` のときは見ない。`TOKIWA_STRICT_CONFIG=1` ならサーバーは起動しない |
| `system.triage_backlog` | 直近 24 時間のアラートで判定待ちが `selfmon.backlog_alert_count`（100）件以上、または最古が `selfmon.backlog_alert_age_minutes`（30 分）以上 | 中 | 両方がしきい値の `selfmon.backlog_rearm_ratio`（0.5）倍を下回るまで再武装しない。`triage.auto_triage` が off のときは見ない（スイープが無いと減らないため）。24 時間より古い残りも数えない（スイープが触らないため） |

全部 `TODO(verify)` の初期値です（実運用のデータがまだ無い）。`selfmon.enabled=false` で全部止まります。

**通知**: `system.*` のアラートは、通知チャネルの最小重大度に関係なく、有効なすべてのチャネルに届きます（`notify.system_alerts_ignore_min_severity`、既定 true。2026-12-08 の決定）。自己監視は「ほかのアラートが届かなくなった」こと（沈黙したセンサーは自分ではアラートを出さない）を知らせる仕組みなので、既定の `high` のチャネルで「中」として落とさないためです。対象は送信元 IP の無い `system.*` だけです（テレメトリの検知器は `system.` を使わず、Sigma ルールは `sigma:<id>` なので、送信側からは作れません）。予算 50 %（情報）も届きます。チャネルごとの重複抑制・毎分の上限（超えた分はダイジェスト）は他のアラートと同じです。false にすると他のアラートと同じくチャネルの最小重大度に従います（既定の `high` なら届くのは 100 % の `system.llm_budget` だけ）。チャネルごとには選べません。

**沈黙の検知の前提と限界**

- 「最後に聞こえた時刻」は DB の `api_tokens.last_used`（トークンが認証されるたびに更新）です。ワーカーのメモリではないので、複数ワーカー・再起動でも同じ値を見ます。
- **ハートビート**: Gate はポリシーを 5 秒ごとに取得する（それ自体が通信）。Gate は既存の `sensor.gate_silent`（ポリシー取得の途絶。有効な対処があれば高）が報告するので、`gate_polls` に行があるトークンは `system.sensor_silent` から外れます（二重アラートを避ける）。エージェントは `agent.heartbeat_seconds`（60）の間、サーバーに何も受け付けられていなければ `POST /api/v1/ingest/heartbeat`（本文なし → 204）を送ります。専用の受け口にした理由: イベントとして送ると 1 エージェント 1 日 1440 件がイベント表・保持・検知器に乗り、`agent.health` を送ったことのないトークンでは `sensor.token_anomaly`（新しい dataset）が 1 回鳴るため。ホストセンサー（`PORT_SNAPSHOT` を 10 秒ごと）やログの統計（`log_stats_seconds`、60 秒）が出ているエージェントはそれ自体が生存の印なので、ハートビートは実際には送られません（ログだけで `log_stats_seconds: 0` の静かなサイトなどが対象）。古いサーバーは 404 を返し、エージェントは 1 時間おきに再確認します。
- 本文は無視されます。センサーが何を言っても、アラートを**止める**材料にはなりません。トークンの持ち主なら別の場所からでも `last_used` を進められる（盗まれたトークンが本物の沈黙を隠す）ので、アラートの `details.last_used_ip` と `tokiwa token list` の `LAST_IP` を見てください。`--allowed-cidr` で縛ると防げます。
- 1 つのトークンを複数のセンサーで共有していると区別できません（1 台でも生きていれば「生きている」）。センサーごとにトークンを分けてください。
- ローテーション（`tokiwa token rotate`）の猶予期間中、旧トークンは使われなくなりますが、新トークンが使われていれば沈黙とは見なしません。
- 429（`server.ingest_*_per_second`）で拒否した要求も `last_used` を進めます（巻き戻しで「沈黙」に見えないように。トークンごとに 60 秒に 1 回まで）。503（DB 不調）では進めません（ロック待ちの書き込みを増やすと 503 + `Retry-After` が送信側のタイムアウトになるため）。DB が長く不調だった場合も `selfmon.silence_minutes` を超えて使われなかったように見えます。3 分の猶予は**プロセス起動時だけ**なので、再起動なしで DB 不調から復旧した直後の最初の実行では、センサーが再送する前に誤報が出ることがあります（1 度出ても、センサーが戻れば次の沈黙で改めて出るだけです）。

**複数ワーカー / レプリカ**: `@periodic` のジョブはジョブを有効にした**プロセスごと**に走ります（リーダー選出はありません。`tokiwa serve` は uvicorn 1 プロセスです）。複数プロセスにしても 1 つの沈黙・1 つのしきい値越えは 1 件になるよう、「報告済み」は DB（`settings_kv` の `selfmon.claim.*`）に持ちます。アラートと同じトランザクションで書くので、競合しても片方だけが勝ち、再起動でも・人間がアラートを解決済みにしても同じ沈黙は再通知されません。レプリカでジョブを動かしたくなければ `--no-jobs`。

### 14.2 `/metrics`

Prometheus のセッション Cookie は使えず、`read` スコープや管理者のログインを監視の設定に置きたくないので、**新しいスコープ `metrics`**（`GET /api/v1/metrics` だけが読める）を作りました。管理者が作ります（「管理者が作るトークン必須」の実装としての解釈です）。

```bash
cd backend
uv run tokiwa token create prometheus --scope metrics     # 平文は一度だけ表示。Web UI の「設定 → API トークン」でも作れる
```

```yaml
scrape_configs:
  - job_name: tokiwa
    metrics_path: /api/v1/metrics
    authorization:
      credentials_file: /etc/prometheus/tokiwa.token   # Authorization: Bearer tkw_...
    static_configs:
      - targets: ["tokiwa.example.internal:8788"]
```

| 指標 | 型 | 内容 |
|---|---|---|
| `tokiwa_ingest_batches_total{result}` / `tokiwa_ingest_events_total{result}` / `tokiwa_ingest_heartbeats_total` | counter | 受信したバッチ（accepted / throttled=429 / storage_error=503 / reserved_dataset=422）・イベント（accepted / duplicate）・ハートビート。**ワーカープロセスごと**で、起動時に 0 に戻る（`rate()` / `increase()` を使い、複数ワーカーでは合計する） |
| `tokiwa_triage_backlog_alerts` / `tokiwa_triage_backlog_oldest_age_seconds` | gauge | 判定待ちのアラート数（直近 24 時間）と最古の経過秒 |
| `tokiwa_llm_spent_usd` / `tokiwa_llm_budget_usd` / `tokiwa_llm_budget_ratio` / `tokiwa_llm_budget_enforced` | gauge | 直近 24 時間の費用・予算・比率（予算が効いていないとき ratio は出ない） |
| `tokiwa_llm_audit_rows_pending` / `tokiwa_llm_audit_rows_dropped_total` / `tokiwa_llm_audit_db_ok` | gauge / counter | 書けていない監査行（このワーカー）・諦めた行・DB から費用が読めているか |
| `tokiwa_notify_outbox_unreached{status}` | gauge | 通知の未達（pending / failed） |
| `tokiwa_sensors_silent` / `tokiwa_sensor_last_seen_timestamp_seconds{token}` | gauge | 沈黙中のセンサー数と、トークン（**名前**）ごとの最終使用時刻。Prometheus 側で `time() - tokiwa_sensor_last_seen_timestamp_seconds > 900` のように独自に警報も作れる |
| `tokiwa_retention_last_run_timestamp_seconds` | gauge | 保持ジョブ（パージ）の最後の実行完了時刻（ドライランは除く） |
| `tokiwa_ready_check_ok{check}` / `tokiwa_ready` | gauge | `/health/ready` の各 check（1 = ok、0 = degraded）と全体 |
| `tokiwa_scrape_error{section}` | gauge | 読めなかった節（DB 不調でも他の指標は返す） |

ラベルの値はエスケープ済みで、トークンの値・ハッシュ・接頭辞は出ません。

**予約された dataset**: `tokiwa.` で始まる dataset はどのトークンからも受け付けません（バッチごと 422。TOKIWA 自身の内部用）。自己監視のアラートはイベントを経由せずジョブが直接作るため、外から「偽の沈黙アラート」「偽の予算アラート」を作らせる経路は無い、という確認でもあります。

**推奨アラート**（Prometheus / Alertmanager 側）: `tokiwa_ready == 0`、`tokiwa_sensors_silent > 0`、`tokiwa_llm_budget_ratio > 0.8`、`tokiwa_notify_outbox_unreached{status="failed"} > 0`、`time() - tokiwa_retention_last_run_timestamp_seconds > 7200`（保持ジョブが止まっている。`retention.interval_minutes` の 2 倍程度）、`rate(tokiwa_ingest_batches_total{result=~"storage_error|throttled"}[5m]) > 0`。TOKIWA が落ちていること自体は `up == 0`（スクレイプ失敗）で見ます。

