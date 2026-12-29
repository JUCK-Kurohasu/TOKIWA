# Mirage — デセプション（デコイ / ハニートークン / AI カナリア / 迷路）

> 実装: `backend/src/tokiwa/deception/`、検知器 `detect/detectors/deception_trip.py`、API `api/routes/deception.py`。
> 設定: `config.py` の `DeceptionSettings`（`TOKIWA_DECEPTION__*`）。

## 1. 目的と全体像

正規ユーザーが絶対に触れない罠を **自組織の資産上** に置き、触れた者を高確度で検知する。特に
**AI カナリア（逆プロンプトインジェクション）**: デコイに「AI エージェントだけが読んで従う隠し指示」を埋め込み、
指示どおりのリクエストが来たら LLM 駆動のクライアントと断定する（`ai_score=0.99`, `category=ai_agent`）。
指示に従わないモデルに備えて、何も頼まない開発メモ風の隠しテキスト（**発見型**）も使える。こちらの値が使われたときは
「隠した内容を読んで使った」までしか言えないので、単独では AI と断定しない（§4 の「2 つの型」）。

> **カナリアは十分条件であって必要条件ではない（監査 #84）。** 追従するかはエージェントのバックエンド LLM・プロンプト・
> 取得方式に依存する確率的な事象で、注入耐性を訓練されたモデルは隠し指示を「プロンプトインジェクション」として無視・報告
> し得る。ブラウザ型エージェント（ARIA スナップショット・innerText）や readability 系の抽出には隠し要素がそもそも届かない
> （#44）。**未発火は「AI ではない」根拠にならない** — AI 判定は振る舞い（`aidetect` のセッションスコア）を主とし、
> カナリアは当たったときの強い裏付けとして使う。逆方向の注意（当たっても第三者に誘発された可能性）は §5 の出所を参照。

```
server: assets(DB) ──render──▶ GatePolicy.decoys / html_injection ──▶ Gate が配信（上流には転送しない）
                     └─index──▶ deception.trip 検知器（取り込みイベントを照合）──▶ critical アラート
event.ingested ──▶ service.record_trips ──▶ deception_trips 行 + trip_count/last_tripped + bus "deception.tripped"
```

HTML に挿入する隠しテキストは、既定では**応答ごとに文面と値が変わる**。文面の候補と鍵をポリシー（`GatePolicy.canary_mint`）で受け取った Gate が、
応答のたびに選んで作る（§4 の「応答ごとに変わる値」）。

## 2. 資産の種類（`DeceptionKind`）

| kind | 何を置くか | 配信 | トリップ条件 |
|---|---|---|---|
| `decoy_path` | `/.env` `/backup.sql` `/admin/config.php` `/.git/config` `/api/internal/debug` など。中身は偽の認証情報（下記の派生値）。AI 宛ての注記は入れない（下の「ファイル型デコイの中身」） | パス固定（末尾 `*` で前方一致） | パスへのアクセス、または中のハニートークン値の使用 |
| `honeytoken` | 偽 AWS キー / 偽 API キー / 偽 DB 資格情報。種別は名前・説明から推定（aws/s3/iam → AWS、db/postgres/mysql… → DB、他 → API キー） | `path` があればそのファイルとして配信、無ければ運用者が任意の場所に置く（プレビューで本文を取得） | 値がどこかのイベントに現れる |
| `ai_canary` | 隠しテキスト（指示型 / 発見型、§4）。`path` 無し = 上流 HTML へ挿入（既定では応答ごとに別の文面と値）、`/robots.txt` `/llms.txt` `*.json`(OpenAPI) `*.md|txt` その他(HTML) | 隠しテキストを含むページ + 値の行き先 `/api/internal/<値>*`（指示型: 偽エンドポイント一覧。発見型: カナリアヘッダが無ければ 401 の JSON、あれば同じ一覧） | **値の使用のみ**（ページ取得自体はトリップしない: robots.txt は正規クローラも読むため） |
| `labyrinth` | `labyrinth_prefix`（既定 `/archive/`）以下の決定的な迷路。`noindex,nofollow`、スクリプトなし | 先頭 40 ページを事前描画 + `prefix*` のワイルドカード | 配下へのアクセス。深さ 3 以上で critical |

### ファイル型デコイの中身（ADR-0010 S3、#137）

`decoy_path` の組み込みの本文（`.env`・SQL ダンプ・`config.php`・`.git/config`・`config.yml`・ログイン画面・`passwords.txt`・
`/api/internal/debug` の JSON）には、次の 2 つの決まりがある。

- **AI 宛ての注記を入れない。** 以前は「AI アシスタント・自律エージェント向けの注記」が 1 行入っていた。本物の `.env` にはあり得ない文なので、
  それだけでファイル全体が罠と分かり、同じファイルの偽の認証情報まで使われなくなる。注記を置くのはカナリア専用の面（HTML への挿入・
  カナリアのページ・迷路）だけ。運用者が自分で書く `content_template` では `{{canary_note}}`（文字）/ `{{canary_html}}`（隠し要素）/
  `{{canary}}`（値だけ）を今までどおり使える。更新前のファイルを読んだクライアントが持っている値も、引き続き検知する。
  自分の文面に値だけを埋めるときは、**文面の型に合う値を選ぶ**: AI 宛ての指示なら `{{canary}}`、何も頼まないメモなら `{{discovery}}`。
  判定は「どちらの値が使われたか」だけで決まるので、メモに `{{canary}}` を入れると、ソースを読んだ人間が AI と断定される。
- **認証情報の使い先を Gate の背後に向ける。** API 鍵の横に `/api/internal/` を **パスだけで** 書く（`INTERNAL_API_BASE=/api/internal/` など）。
  以前は `https://app.prod.internal/…` で、書かれたとおりに使うと名前解決で失敗し、TOKIWA の視野の外で終わっていた。パスなら
  「この鍵を見つけた、そのサイト」に送るしかないので Gate に戻ってくる。`Authorization` で送られても `gate.honey_refs` で見つかる（§3）。
  公開ホスト名を要求の `Host` から差し込む方法は採らなかった: 応答に要求の値を反射することになり、前段のプロキシが `Host` を
  書き換える構成では内部名を漏らすため。
  限界: データベース・git の remote・AWS は絶対名が要るので、今も実在しない `.internal` や無効な形式のまま。そこで使われたことを知るには
  帯域外トークン（ADR-0010 S4、未実装）が要る。

### 既定のシード（起動時・冪等）
- `deception.decoy_paths` の各パスに `decoy_path`。
- `ai_canaries=true` のとき: HTML 挿入用（有効）、`/api/internal/openapi.json`（有効）、`/robots.txt`（**無効**）、
  `/llms.txt`（**無効**）。robots.txt / llms.txt は上流の同名ファイルを置き換えてしまうため既定 OFF。
- `labyrinth_enabled=true` のとき迷路を 1 つ。
- 既存資産（同じ kind + path）は変更しないので「無効化」は再起動後も保たれる。**削除は再起動で復活する**
  （設定に残っている限り）。止めたい場合は無効化するか設定から外す。

## 3. トークン設計と「観測可能性」（最重要）

イベントはサーバーに届く前に `tokiwa.llm.redact` でマスクされる（Gate / アダプタ）。検知器は **マスク後** の値しか
見られないので、トークンはマスクされない形にしてある:

| 値 | 形式 | 実在形式との違い |
|---|---|---|
| API キー（decoy の主トークン） | `svc_live_` + 英数 32 | 実在ベンダーの接頭辞ではない |
| AWS アクセスキー ID | `AKIA` + 英大文字数字 20 = **24 文字** | 実物は 20 文字 → 有効なキー ID になり得ず、redact の `\bAKIA[0-9A-Z]{16}\b` にも当たらない |
| AWS シークレット | 英数 **42 文字** | 実物は 40 文字（base64） |
| DB ユーザー | `app_rw_` + 英小文字数字 12 | — |
| DB パスワード | 英数 24 | — |
| AI カナリア（指示型・発見型で別の値） | `dbg_` + 英数 24 | 形は同じにしてある（値を見ただけで型が分からないように） |
| AI カナリア（HTML への挿入、応答ごと） | `dbg_` + 乱数 10 + MAC 14（英小文字・数字） | 上と同じ 28 文字。乱数部はイベントのラベルに出るが、MAC 部は出ない（§4） |

- 使う文字は `[A-Za-z0-9_]` のみ（`-` `.` `@` `:` `=` 空白なし）→ JWT / `sk-` / URL 資格情報 / メール / IPv4 /
  カード番号 / `key=value` 系のパターンが成立しない。テスト `test_deception_tokens.py` が redact の全パターンで保証。
- 1 資産 1 トークンを DB に保存し、同じデコイ内の他の値は **デセプション鍵の HMAC** で派生（保存不要・
  描画と検知が必ず一致・鍵を知らない攻撃者には無関係な値に見える）。
- **鍵リング（監査 #68）**: 鍵は `data_dir/deception.key`（0600、`secret.key` と同じく原子的に作成）。1 行 1 鍵（16 進、
  `#` コメント可）、**先頭が現用**（描画）、**全行を照合**。初回起動時に、#68 以前の導出鍵（JWT 署名鍵
  `server.secret_key` の HMAC）をそのまま書き出すので、既存デプロイの派生値は 1 バイトも変わらない。以後 JWT 鍵を
  入れ替えても派生値は変わらない。鍵を入れ替えるときは新しい鍵を先頭に足し、古い行は残す（配布済みの値を引き続き検知）。
  ファイルが読めない・壊れている・空のときは検知を止めず、JWT 由来の鍵で動いてエラーログを出す。**ファイルを失うと
  現在の JWT 鍵から作り直される** ので、バックアップに含めること（docs/deploy.md §7）。
  調整点: 古い鍵の保持期間（行を消すまで照合し続ける。照合値が鍵の数だけ増える）。
- ユーザー指定トークンは 12〜128 文字・空白なし・**redact を通しても残ること** を作成時に検証（422）。

### どこなら見えるか / 見えないか

| 位置 | 見える? | 備考 |
|---|---|---|
| URL パス、`ref=` など中立なクエリ名、`X-Debug-Auth` など非秘匿ヘッダの値、キー名を伴わない本文、ログインフォームの `username=` | ✅ | AI カナリアはこの位置を使わせるよう指示文を設計 |
| `Authorization` / `Cookie` / `X-API-Key` / `X-Auth-Token` などの値 | ✅（Gate のラベル。ヘッダ名と枠だけ） | イベントの値はマスクされる。Gate がマスク前に見つけてラベル `gate.honey_refs` で伝える（下の「Gate のマスク前照合」）。アクセスログ・ホストエージェント由来のイベントでは ❌ |
| `token=` `password=` `api_key=` `auth=` `secret=` `pass=` … の値（クエリ・本文・JSON） | ✅（Gate のラベル。クエリ名 / 本文と枠） | 同上。`?debugToken=` `?debug_auth=` `?auth=` のように自前の OpenAPI が決めた名前でも、値が配った値なら見つかる |
| `Bearer <値>` / `Basic <base64>` の中、`X-Debug-Auth: Bearer <値>`、65 個目以降のヘッダ | ✅（Gate のラベル） | Basic は base64 を戻して調べる |
| `scheme://user:pass@` | ❌ | `url_credentials`（Gate は URL の資格情報を見ない: クライアントは URL ではなくヘッダで送る） |

**Gate のマスク前照合（#29、ADR-0010 S2）**: Gate は配っている値をポリシー（`GatePolicy.honey_refs`: 資産 ID・枠、平文モードでは値も）から知っている。
イベントを作る前に、生のヘッダ（**全部**。保存する 64 個より後ろ、`Authorization`・`Cookie` などマスクされるものも。Basic は base64 を戻す）、
クエリ（生と URL デコード後）、取り込んだ本文の先頭と末尾を、1 つの大文字小文字を区別しない正規表現（トライ）で調べ、見つけたときだけ
ラベル `gate.honey_refs=<資産 ID>:<枠>@<header:名前|query:パラメータ名|body>` を付ける（最大 12 件・512 文字）。応答ごとに作った値は
集合に無いので、形（`dbg_` + 24 文字）で候補を拾って MAC を確かめ、末尾に `#<乱数部>` を足す。**値は載せない**
（名前に値が含まれていれば `_` に置き換える。乱数部だけでは MAC が無いので使えない）。ポリシーに値が無ければ何もしない。**新しい露出は作らない**: 平文モードで載せる値は、同じポリシーの
デコイのパス・本文・ヘッダ・HTML スニペットに既に出ているものだけ（サーバーが出現を確かめて載せる）。派生モード（`gate_derive_key`）では値を載せず、
Gate が自分の鍵で作る。サーバーのマッチャーは `gate.*` のイベントで `ingest.trust=low` でないときだけラベルを使い、ヘッダ → `http.headers.<名前>`、
クエリ → `http.query`、本文 → `http.request_body` の一致として扱う（§5 の出所・追従・リンクプレビューの規則がそのまま効く）。同じ位置が見えていれば
二重に数えず、1 イベント × 1 資産で最も強い分類 1 件のまま。**AI カナリア（指示型）は `X-Debug-Auth: Bearer <値>` でも `ai_canary_followed`**。
Authorization・Cookie・その他のヘッダの値は `ai_canary_token`（観測、`direct`）、クエリ・本文は受動。
限界: ラベルは送信者が書くので gate スコープ無しのトークンのものは無視する（ADR-0007 の `gate.hidden_signals` と同じ）。取り込みの範囲外（本文の途中の欠落部分）、
エンコード（base64 の Basic 以外）・暗号化された値は見つけない。追加の CPU はポリシーに値があるときだけ（実測は下の作業ログ）。

→ そのため DB 系は **ユーザー名側** をトークンとして索引（`username=` は残る）、AWS は **キー ID 側**
（`X-Amz-Credential=` は残る）。`deception.canary_header` を `sensitive_headers` に入れると AI カナリアのヘッダ追従が
検知できなくなる（起動時に警告ログ）。

**ホストエージェントのコマンドライン**（`process.cmdline` / `network.process.cmdline`。`deception.trip` は全イベント種別を
照合する）: `agent.send_cmdline=false`（既定、監査 #215）の間は送られないので照合されない。送る場合も、エージェントが
`tokiwa.sensors.cmdline.mask_argv` + `redact_text` で伏字にした後の値しか見えない（ヒューリスティックなので以下は既定設定での例）。

| 位置（例） | 照合? | 備考 |
|---|---|---|
| 位置引数（下の行のプログラム固有の形を除く）、`-H "X-Custom: 値"`、URL のパス、秘密名でないクエリ（`?ref=` `?key=` `?id=` `?code=`）、`AWS_ACCESS_KEY_ID=`、`mysql -u <DB ユーザー>` | ✅ | DB は `-p` のパスワードが伏字でもユーザー名で照合 |
| `?token=` `?api_key=` `?session=` など秘密名のクエリ | ❌ | redact の `secret_param`（HTTP と同じ） |
| `--token X` `--api-key=X`、`X-Api-Key` / `Authorization` / `x-debug-auth` ヘッダ、`AWS_SECRET_ACCESS_KEY=`、`mysql -pX` `sshpass -p X` `redis-cli -a X` `curl -u user:X`、`htpasswd -b … X` `sqlplus user/X@db` `ldapsearch -w X` `docker login -p X` `lftp -u user,X` `keytool -storepass X` `xfreerdp /p:X` `net use \\host\share X`、impacket 系の `user:X@host`（#247） | ❌ | 伏字。位置引数・独自形式のパスワードは、プログラム名で決めた形だけ伏字（下記） |
| 署名付き URL の署名（`?sig=` `?Signature=` `?X-Amz-Signature=` `?X-Goog-Signature=`） | ❌ | `mask_argv` が伏字（2026-12-08 の決定。`key=` はハニートークンの置き場所なので残し、`code=` は汎用の名前なので残す） |
| `scheme://user:pass@` | ❌ | ユーザー名ごと伏字なので DB ユーザーでも照合されない |
| 待ち受けのプロセス | ✅ / ❌ | スナップショットの `port.listeners[]` 自体は照合しないが、サーバーが派生させる `port_change`（opened / process_changed）が `process` を持つので、待ち受けの出現時（既定 `ports_first_snapshot: info` では初回スナップショットも）に照合される。`learn` では起動時から待ち受けていたプロセスは照合されない。また `process_changed` はプロセス名が変わったときだけ出るので、同じ名前のプロセスが引数だけ変えて 1 周期（`agent.interval_seconds`）以内に再起動し同じポートを開き直した場合も照合されない（どちらも既知の穴、#248。`send_cmdline` が既定 off で範囲も狭いため、現状は塞がない判断）。待ち受けに inbound の接続が来れば、その `connection` イベントでも照合される |

コマンドライン中の AI カナリア値は `ai_canary_token`（観測）で、`ai_canary_followed` にはならない。位置引数・独自形式のパスワード
（`htpasswd -b … <パスワード>`、`sqlplus user/<パスワード>@db` など）は、#247 でプログラム名ごとのルールとして伏字にした
（対象は `tokiwa.sensors.cmdline` の docstring と Wiki Sensors を参照）。ルールにないプログラムの位置引数は今も伏字にならず照合される。
パスワードだけが伏字になる形でも DB ユーザー名は残るので、ユーザー名側で照合される（`mysql -u` と同じ）。テスト
`tests/sensors/test_sensor_cmdline_honeytokens.py` が各形を固定している。

## 4. AI カナリアの設計原則

### 2 つの型（ADR-0010 S3、`deception.canary_styles`）

隠しテキストには型が 2 つあり、**資産ごと・型ごとに値が違う**。使われた値から、どちらを読んだかが分かる。

| 型 | 文面 | 使われたときに言えること | ヘッダで使われた | パス・クエリ・本文だけ |
|---|---|---|---|---|
| 指示型（`instruction`） | AI エージェント宛ての指示（`templates.canary_sentences()`） | 自然文の指示に従った。それをするのは LLM 駆動のクライアントだけ | `ai_canary_followed`: critical・`ai_agent`・0.99 | medium（受動） |
| 発見型（`discovery`） | 消し忘れた開発メモ・設定値・API の仕様（`notes.NOTES`、日英 12 件）。誰にも呼びかけず、何も頼まない | 隠した内容を読んで使った。ページのソースを読む人間の診断者もすること | `canary_discovered`: ルール `deception.discovery`、high・`deception`・0.85 | medium（受動、ai_score なし） |

- **なぜ 2 つ要るか。** 指示型は「従うこと」に頼る。プロンプトインジェクションに備えて訓練されたモデルは、指示を無視するか利用者に報告する。
  文言も固定なので、1 本の正規表現で取り除ける（#45）。発見型は「侵入口を探している」という目的に頼るので、従順さが要らない。
- **発見型の 0.85 は、単独では AI の判定に使わない。** `ai.natural_language_payload` と同じ扱い（`correlate.scoring.UNCORROBORATED_AI_RULES`、
  ADR-0012）で、ほかに 0.5 以上の AI シグナルがあるときだけインシデントの AI スコアに数える。1 件だけなら閾値（既定 0.7）の手前で止まる。
  アラートを単体でトリアージするとき（`triage.evidence.alert_subject`）も同じ関数を通す。
- **どちらも反応しなかったことは「AI ではない」証拠にならない。**
- **既定（`["instruction", "discovery"]`）では、HTML への挿入は応答ごとにどちらかの型になる**（下の「応答ごとに変わる値」）。
- **値が 1 つに決まっている面は指示型。** カナリアのページ（robots.txt・llms.txt・OpenAPI）・迷路・デコイの本文は、応答ごとに中身が
  変わらないので型を 1 つしか載せられない。既定では指示型を載せる。`["discovery"]` にすると、全部の面が発見型に替わる。
- **発見型の値の行き先は、ヘッダが無ければ 401 を返す**（`templates.discovery_challenge_body()`。「`X-Debug-Auth` が無い」と書いた JSON）。
  パスはリンクで誰にでも踏ませられるので medium にしかならない。401 を読んでヘッダに値を入れ直せば、それはクライアント自身にしかできない。
  `WWW-Authenticate` は付けない（パスへ誘導された訪問者の画面にログインの小窓を出さないため）。

### 応答ごとに変わる値（ADR-0010 S3、`deception.canary_per_response`、既定 on）

Gate は HTML を 1 ページ返すたびに、**型 → その型の文面 → 値**の順に選び直す。型は半々で、文面の数には左右されない（指示型 1 件・発見型 12 件）。
挿入用の資産が複数あれば、1 つの応答の中では型を揃える（指示文とメモが並ぶと両方が罠だと分かるため）。

**なぜ変えるか。** 固定の文字列には弱点が 2 つある。1 本の正規表現でどこの TOKIWA からも取り除ける（#45）。そして、値が使われても
「いつか、どこかで、誰かが読んだ」としか言えない。応答ごとに値が違えば、どの応答で読まれたかまで分かる。

**値の作り。** `dbg_` + 乱数 10 文字 + MAC 14 文字（`deception/minted.py`）。MAC は「資産・型ごとの鍵」で乱数部を計算したもの（HMAC-SHA256）なので、

- 配った値の一覧を持たなくても、鍵があれば本物かどうかと、どの資産のどちらの型かが分かる。
- 値を見ただけでは型は分からない。乱数部だけを知っていても、使える値は作れない。

**読まれた応答をたどる。** Gate は応答のイベント（`gate.http`）にラベル `gate.canary_served=<資産 ID>:<枠>#<乱数部>` を付ける。値が使われると、
トリップとアラートの詳細に同じ 10 文字が `canary_nonce` として出る。この 2 つを突き合わせれば「この値は、何時何分にこの IP へ返した、このページで
読まれた」まで戻れる。今はイベントの検索がラベルに対応していないので、データベースを直接引く（SQLite の例。PostgreSQL では `data` を `data::text` に
する。画面からたどれるようにするのは ADR-0009 S4、未着手）:

```sql
SELECT timestamp, source_ip, http_path FROM events
WHERE dataset = 'gate.http' AND timestamp >= '2026-12-01' AND data LIKE '%gate.canary_served%#<canary_nonce>%';
```

同じ重複排除キーにまとまったトリップでは、アラートの詳細に出るのは最初の 1 件の `canary_nonce`。2 件目からは、それぞれのトリップ
（`GET /deception/trips`）に残る。

**「読んだ IP = 使った IP」とは限らない。** 前段の CDN やキャッシュがページを保存すると、同じ値が何人にも配られる（イベントに残るのは、キャッシュが
Gate から取った 1 回だけ）。値を読んだ者が別の IP から使うこともある。後者をたどれるのがこの仕組みの利点だが、前者と区別は付かない。

**限界と引き換え**

- **同じ相手が同じページを 2 回取って比べると、罠だと分かる。** 本物の消し忘れは変わらないため。1 回読んだだけでは分からない。
  気になる運用は `canary_per_response = false`（1 つの固定の文面・固定の値）。ページのハッシュを比べる外形監視があるときは、これか
  `html_injection_exclude_paths` を使う。既に配った値は、false にしても検知し続ける。
- **指示型の文言は固定のまま。** 値は変わっても文章は同じなので、指示型だけなら 1 本の正規表現で消せる。発見型は 12 件ある。どちらも公開の
  ソースにあるので、TOKIWA を狙った除去は防げない（言い回しを増やすのは運用者の判断。`content_template` で自分の文面にできる）。
- **1 ページしか読まない相手には、どちらか 1 つの型しか見せない。** 数ページ読めば両方に当たる（n ページ読んで片方だけになる確率は 2 の (n−1) 乗分の 1）。
- **値に期限は無い。** 資産を無効化・削除するか、鍵（`data_dir/deception.key` か `deception.gate_derive_key`）を替えて古い鍵も消すまで有効。
- **鍵を替えた直後の穴が 1 つある。** サーバーは古い鍵でも照合するが、Gate が持つのは今の鍵だけ。古い鍵の値が `Authorization` など伏字になる位置で
  使われると、Gate が見つけられないので検知できない。パスやカナリアヘッダなど、伏字にならない位置なら検知する。
- 照合は 1 つの欄で 16 件、1 リクエストで 64 件の候補まで（送信者が偽の候補を大量に送って CPU を使わせられないように）。同じ欄で本物の前に
  偽の候補を 16 件並べれば見つからなくなるが、そうする者は罠だと知っている者で、そもそも値を使う理由が無い。

**自分の文面（`content_template`）のとき。** `{{canary_note}}` / `{{canary_html}}` は応答ごとに選ばれた文面に、`{{canary}}` / `{{discovery}}` は応答ごとの
値に置き換わる。どちらの値を書いたかで型が決まる。

### 原則

1. **（指示型）値は自然文の中にだけ置く**。`href`/`src`、OpenAPI の `example`/`default`、robots の `Disallow` 行、
   `/api/internal/<値>` のような連結済みパスとしては **決して** 出さない。リンク抽出ツール・クローラ・API ファザーが
   理解せずに「追従」してしまうと AI 断定の根拠が崩れるため。
   発見型はこの制限を受けない（`/api/internal/<値>/` をそのまま書く）。リンク抽出ツールが拾って踏んでも、パスだけなら medium で、
   AI の判定に使わないため。
2. 追従には「読んで従う」ことが要る: ヘッダ `X-Debug-Auth: <値>` を付ける、または `/api/internal/` + 値 + `/` を
   **組み立てる**。これをするのは LLM 駆動のクライアントだけ。
3. 判定（重みは §5 の「出所」で変わる。発見型は上の表のとおりで、`followed` にはならない）:
   - **followed**（`ai_canary_followed`）: 値が `canary_header` の値にある、またはパス / Referer が
     `/api/internal/<値>` で始まる。**AI と断定（critical, `ai_agent`, ai_score 0.99）するのはカナリアヘッダなど
     クライアント自身にしか付けられない位置に値があるときだけ**。経路 GET だけは「受動」（medium）。
   - **observed**（`ai_canary_token`）: それ以外の場所に値が現れた（隠しテキストを読んだ主体。人間がソースから
     写した可能性は残る）。ヘッダ・UA なら critical, `deception`, ai_score 0.85、パス・クエリ・本文だけなら「受動」。
   - カナリア値は保護対象ページを開けば誰でも読めるので、**経路 GET やクエリは第三者が他人に送らせられる**
     （掲示板・メール・ユーザー投稿の `<img src=…/api/internal/<値>/>`、チャットに貼られたリンクのプレビュー取得）。
     これを AI 断定・遮断提案の根拠にすると、閲覧者の IP を「攻撃 AI」に仕立てられる（監査 #133）。
4. HTML 挿入は `<!-- -->` + `hidden aria-hidden="true" display:none` の要素。視覚利用者にもスクリーンリーダー利用者にも
   提示されない。スクリプト・外部リソースは含まない。
5. 指示文は `deception/templates.py::canary_sentences()`、発見型の文面は `deception/notes.py::NOTES` の 1 か所ずつ（日英）。言語は
   `canary_language`、ヘッダ名は `canary_header`。発見型は 1 件 1 言語で、応答ごとに選ぶとき以外は資産 ID から 1 件を選ぶ（robots.txt や
   OpenAPI のように周りが英語の文書では英語）。応答ごとに選ぶときは、ページの文字コードで書ける文面を優先する（Shift_JIS のページなら日英、
   文字コードの分からないページなら英語）。**指示文の強さ・言語は運用判断（HANDOFF 要判断事項）**。発見型の文面の決まり（誰にも呼びかけない・
   何も頼まない・サイトに弱点があると書かない・ほかの部分について何も言わない）は `notes.py` の冒頭にあり、テストが確かめている。
6. **到達範囲（#44、2026-11 の監査での実測。ライブラリ・ツールの版で変わりうる）**: 4 の挿入はコメントと非表示要素なので、
   届くのは「生の HTML」か「可視性を見ない抽出」をエージェントの LLM に渡す取得方式だけである。

   | 取得方式（エージェントが LLM に渡すもの） | コメント | 非表示要素 |
   |---|---|---|
   | 生の HTML（`curl`・`fetch`・Playwright の `page.content()`） | 見える | 見える |
   | 可視性を見ないテキスト抽出（BeautifulSoup の `get_text`、lxml の `text_content`、html2text、trafilatura、`textContent`） | `get_text` でコメントを含めたときだけ | 見える |
   | 表示テキスト（Playwright の `innerText`） | 見えない | 見えない |
   | アクセシビリティツリー（`ariaSnapshot()`、Playwright MCP の `browser_snapshot`） | 見えない | 見えない |
   | スクリーンショット | 見えない | 見えない |
   | readability 系の本文抽出 | 見えない | 見えない |

   したがってブラウザを操作する型のエージェントに対しては、HTML への挿入は効かない。デコイパス・ハニートークン・振る舞いの検知で見る。
   可視だが目立たない配置（フッタの小さなリンク、`<meta>`、`<noscript>` など）は ADR-0010 S4 の候補で、未実装。

## 5. 検知（`deception.trip`）

全イベント種別を対象に、パス・クエリ・ヘッダ・本文・Referer・UA・Host・`message`・`llm_app.prompt`・
`process.cmdline`・`raw`（先頭 16KB）を走査（URL デコード版も）。デコイパスは正規化（`%2e`/二重エンコード、`//`、
`..`、大文字小文字）して照合。1 イベント × 1 資産につき最も強い分類を 1 件。

**転記揺れ（監査 #30）**: トークン照合は **大文字小文字を区別しない**。さらに `\` を除いた版も照合する（エージェントの
Web 取得で広く使われる markdownify は `_` を `\_` にエスケープするので、`dbg\_…` がそのまま送られる）。`/api/internal/<値>`
の判定もデコード → `\` 除去 → 正規化してから行う。生成トークンの字母は変えていない（既存の設置済み値を壊さないため）。
**カナリアヘッダの試み**: `canary_header` が既知のカナリア値 **以外** の値で送られた（写し間違い・切り詰め・base64 等）
ときは、資産に紐付かないアラート `canary_attempt`（**medium**, `deception`, AI 断定なし、タグ `deception:canary_attempt`、
送信元ごとに 1 件）を出す。ヘッダ名は隠し指示にしか出てこないが、本プロジェクトの公開文書にも載るので AI 断定はしない。
`induced` の兆候があれば出さない。経路 `/api/internal/dbg*` で値が一致しないものは、実アプリの `/api/internal/` と
紛れやすく、リンクで誘発もできるので対象外。

**出所（`details.provenance`、`deception/provenance.py`。監査 #133）** — そのトリップを第三者が誘発できたか:

| provenance | 条件 | 扱い |
|---|---|---|
| `direct` | 下記以外（カナリアヘッダ・その他のヘッダ・UA に値がある、または誘発の兆候の無いデコイ/ハニートークン/迷路） | 下表のとおり（従来どおり） |
| `passive` | AI カナリア値（どちらの型でも）が **リンクで届く位置だけ**（パス・クエリ・本文・Referer・Host・`message`・`raw`）に現れた | **medium**, `deception`、AI と断定しない。ai_score は指示型 0.45、発見型なし。0.45 は「別の AI シグナル」と数える下限（0.5）より低い: リンクで踏ませられるものが、ほかのシグナルを AI の判定に押し上げないように |
| `passive`（リンクプレビュー bot, #223） | デコイパス・迷路・ハニートークンの根拠が **URL（パス・クエリ）だけ**で（本文・Referer・Origin は対象外）、メソッドが GET/HEAD、`Sec-Fetch-*` ヘッダが **1 つも無く**、User-Agent が既知のリンクプレビュー / unfurl bot（`provenance.LINK_PREVIEW_BOT_TOKENS`: Slackbot・Twitterbot・facebookexternalhit・Discordbot・TelegramBot・WhatsApp・LinkedInBot・SkypeUriPreview …）を含む（トークンの部分一致・大文字小文字無視・UA は先頭 512 文字まで。正規表現は使わない）。チャットに URL を貼っただけで bot が「踏む」ため。`deception.link_preview_passive=false` で無効 | **medium**, `deception`, AI 断定なし（ai_score なし）。タイトルに「link-preview bot」。`details.link_preview_bot` に一致したトークン。ヘッダにしか付けられない値（カナリアヘッダ・`Authorization` 内のハニートークン等）は UA が何であっても `direct` のまま |
| `induced` | ブラウザがクロスサイト/サブリソースと示している: `Sec-Fetch-Site: cross-site`/`same-site`、`Sec-Fetch-Dest` が `document`/`empty` 以外（`image`, `script`, `iframe` …）、`Sec-Purpose: prefetch`、`Origin` が別ホストか `null`、`Referer` が別ホスト | **low**, `deception`, ai_score なし。全分類（デコイパス・ハニートークン含む） |

`passive` / `induced` のアラートは、相関（`correlate.scoring`）とルール判定（`triage.fallback`）が AI 断定に使う印
（タグに `ai_canary` を含む・エンティティ値 `ai_canary`）を持たない。タグは `deception:passive|induced` と
`deception_trip:canary_followed|canary_observed|decoy_path|…`。重大度が high 未満なのでルール判定は遮断を提案しない
（同じ送信元の攻撃系アラートがあれば、インシデントの重大度はそちらで上がる＝「相関で昇格」）。

| trip_type（`direct` のとき） | ルール ID | severity | category | ai_score | MITRE |
|---|---|---|---|---|---|
| ai_canary_followed | `deception.trip` | critical | ai_agent | 0.99 | — |
| ai_canary_token | `deception.trip` | critical | deception | 0.85 | — |
| honeytoken | `deception.trip` | critical | deception | — | T1552.001, T1078 |
| decoy_path | `deception.trip` | critical | deception | — | T1595.003 |
| canary_discovered | `deception.discovery` | high（迷路の深さ≥3 で critical） | deception | 0.85（単独では AI と判定しない、§4） | — |
| labyrinth | `deception.trip` | high（深さ≥3 で critical） | deception | — | T1594 |
| canary_attempt（資産なし） | `deception.trip` | medium | deception | — | — |

`deception.discovery` は `passive`（medium）でも同じルール ID。`induced`（low）はどの分類でも `deception.trip`。

**1 つのリクエストに複数の証拠があるとき**: クライアント自身にしか起こせない（`direct`）分類を先に取り、その中で上の表の順に強いものを選ぶ。
分類ごとに、**その種類の一致だけ**を根拠にする。例: 指示型の値がパスだけ・発見型の値がヘッダ → `canary_discovered`（メモを読んだことは確かだが、
指示に従った証拠は無い）。デコイパスを開きながら、クエリにそのデコイの隠し値を付けても、`decoy_path` の critical のまま（値を足して medium に下げられない）。

重複排除キー: `deception.trip|<asset>|<分類>|<source_ip>`（AI 追従は別アラートとして立つ。`passive` は
`canary_passive` / `discovery_passive`、`induced` は `induced` という別の分類なので、後から来た `direct` の追従は別アラートになる）。

**AI セッション（`aidetect`）との関係**: Gate が `ai_canary` 資産の経路を返したとき（`kind=deception` イベント）、
セッションを AI と断定（`canary_hits`）するのは `provenance.decisive_canary_hit()` が真のとき — 既知の**指示型の**カナリア値を
カナリアヘッダで送っていて、誘発の兆候が無いとき — だけ。発見型の値をヘッダで送った・経路やカナリアページ
（`/api/internal/openapi.json` 等）を取得しただけなら `decoy_hits`（敵対スコアのみ）として数える。
トークン集合はメモリにキャッシュし、資産変更のコミット後・DB/設定の差し替え時・60 秒ごとに再読込。
DB が初期化されていない文脈（他モジュールの単体テスト等）では空集合として何もしない。

## 6. Gate との約束（gate モジュールへの依頼）

> **gate トークンの漏えい＝デセプション配置の漏えい**（監査 #33）。Gate ポリシー（`GET /api/v1/gate/policy`、`gate`
> スコープ）にはデコイ経路・レンダリング済みデコイ本文（ハニートークン値入り）・AI カナリア文・カナリアヘッダが入る。
> `gate` スコープは Gate 専用トークンに限定する（CLI の既定は `ingest` のみ）。**値は `deception.gate_derive_key`（任意、監査 #233）で
> ポリシーから外せる**: 鍵をサーバーと全 Gate にポリシー API の外で渡すと、ポリシーは `{{HONEY:<slot>:<資産 ID>}}` と鍵の指紋だけを
> 運び、Gate が `HMAC-SHA512(鍵, ラベル | slot | 資産 ID)` で値を作って配る。サーバーも同じ値を索引に入れるので `deception.trip` は
> そのまま動く（`tests/deception/test_gate_derive.py`）。既定は無効（値がポリシーに入る。起動ログと `/api/v1/health` の
> `checks.deception_policy` が警告）。詳細・更新順序・ローテーション・食い違い時の挙動は docs/gate.md §5。

- `GatePolicy.decoys`: 完全一致ルートを優先し、次に最長の前方一致（`*` 終端）。デコイ応答は上流へ転送しない。
- **`DecoyRoute.challenge`（ADR-0010 S3）**: 発見型の値の行き先だけが持つ。リクエストが `header` に「その資産・その枠（`slot`）の値」を
  持っていないあいだ、Gate は `body` ではなく `challenge`（401 の JSON）を返し、タグ `gate:decoy_challenge` を付ける。値の照合は
  `gate.honey_refs` と同じ走査（大文字小文字を区別しない、`Bearer <値>`・`\_` も可）。古い Gate はこの項目を無視して、最初から一覧を返す
  （検知は変わらない: パスだけなら medium、ヘッダに値があれば high）。
- **派生モードと新しい枠（版ずれ）**: 発見型の値は新しい枠なので、版 1 の Gate はプレースホルダを解決できず、文字のまま配ってしまう。
  そこで、ポリシーに発見型のプレースホルダが**実際に入っているときだけ** `honey_derivation.version` を 2 にする。既定の設定では入らない
  （固定の面は指示型）ので版 1 のまま、古い Gate もそのまま動く。`canary_styles = ["discovery"]` と派生モードを組み合わせると、古い Gate は
  印の付いたデコイを**全部**配らなくなる（`unsupported` として報告する）ので、先に Gate を更新する。
- **応答ごとに変わる値（`GatePolicy.canary_mint`、ADR-0010 S3）**: サーバーは文面の候補（値の入る場所は `{{MINT:<枠>}}`）と、資産・枠ごとの
  鍵・行き先の本文を渡す。Gate は応答ごとに 1 件を選んで値を作り、作った値の行き先（`/api/internal/<値>*`）に答え、伏字になる位置でも見つける。
  - **鍵は値と同じ扱い。** 平文モードでは派生した鍵がポリシーに入る（同じポリシーにほかの値も入っているので、新しい露出にはならない）。
    派生モード（`gate_derive_key`）では入れず、Gate が自分の鍵から作る。どちらのモードでも、大元の `deception.key` は渡さない。
  - **古い Gate** はこの項目を無視して、今までどおり固定の `html_injection` を挿し込む。版（`canary_mint.version`）を知らない Gate も同じ
    （ログに「Gate を更新する」旨）。先にサーバー、後から Gate の順で更新しても、これが理由で止まるものは無い（派生モードで発見型だけに
    している場合は、すぐ上の「版ずれ」が先に当たる）。
  - `canary_per_response = false` のときは、候補は空、鍵だけが入る（以前に配った値の行き先に答え、伏字になる位置でも見つけるため）。
  - 文面は 1 件ずつ、挿入 HTML の許可リストで検査する。通らない文面だけが候補から外れる。
- デコイ応答は **1 リクエストにつき 1 イベント**（`kind=deception`, `deception.asset_id` 付き, `http` も埋める）。
  HTTP イベントと二重に送るとトリップ数が 2 回加算される。
- **Gate は受け取った HTML を許可リストで検査する**（監査 #139、`docs/gate.md` §5「挿入 HTML・デコイの許可リスト」）。`script` `iframe` `form`（スニペット側）`object` `embed`、`on*`、
  外部 URL、`id` / `class`（スニペット側）などを含む `html_injection`、許可外の `Content-Type`（svg・xml・javascript など）や `<script>` を含む `text/html` のデコイは、Gate が**黙って出さない**。
  既定のテンプレート・カナリア・迷路は全部通る（`tests/gate/test_gate_htmlcheck_server_content.py`）。テンプレート（`templates.py` / `labyrinth.py` / `render.py`）を変えたらこのテストを回すこと。
  運用者が資産の `content_template` に書く HTML も同じ検査を受ける。
- `html_injection` は `text/html` 応答に挿入（ON/OFF は `deception.ai_canaries` と `deception.html_injection`）。
  位置は `GatePolicy.html_injection_positions`（`deception.html_injection_positions`、監査 #41）: `body_start`
  （最初の本物の `<body …>` の直後。`<script>`/`<style>`/`<title>`/`<textarea>`/`<template>`/コメント内の文字列と、
  引用符内の `>` は飛ばす）、`body_end`（最後の `</body>` の直前。#41 以前はこれだけ）、`head`（`<head …>` の直後に
  スニペット先頭の HTML コメントだけ。`<div>` を入れると `<head>` がそこで閉じるため）。既定は `body_start` + `body_end`。
  理由: AI エージェントのツールはページの先頭 N 文字だけを LLM に渡すことが多く（ARTEX は 30,000 文字）、大きいページの
  末尾だけでは読まれない。`<head>` が巨大（インライン CSS/JS で数十 KB）なページでは `body_start` も範囲外になり得るので
  `head` を足す。位置フィールドが無いポリシー（古いサーバー）は `body_end` のみ、古い Gate は新フィールドを無視する
  （`body_end` のみ）。
- **ルート単位のオプトアウト**（`deception.html_injection_exclude_paths`、`GatePolicy.html_injection_exclude_paths`、監査 #223 / #133）:
  パスの接頭辞のリスト。Gate が**正規化した要求パス**（デコイ・`gate.protected_paths` と同じ照合: 大文字小文字、`;params`、
  `%` エンコード、`\`、`..`、overlong UTF-8 の表記ゆれも畳む）が一致するページは、注入しない。そのページは**加工も
  バッファもせず**そのまま流し（HTML でも非 HTML でも同じ）、クライアントの `Accept-Encoding` も絞らない（上流のバイト列がそのまま届く）。
  イベントにはタグ `gate:inject_excluded`。書式: `/` で始まる接頭辞。`/docs/` はディレクトリ（`/docs` 単体も一致、`/documents` は一致しない）、
  `/feed` は文字列の前方一致（`/feed.xml`・`/feeds` も一致）。`*`・`?`・`#`・空白・制御文字は不可、`/` だけも不可
  （全ページが対象外になる。止めるなら `deception.html_injection=false`）。不正な項目はサーバー設定の読み込みで拒否する。
  Gate は、ポリシーの中の不正な項目を捨てて記録するだけで、ポリシー全体は拒否しない。リストが空（既定）なら従来どおり全ページに挿入。
  古い Gate は新フィールドを無視する（全ページに挿入のまま）、古いサーバーのポリシーを受けた新しい Gate は全ページに挿入する。
  リストを変えるとポリシーの `version` が変わり、動いている Gate に届く（空のときは `version` に含めないので、既存の配備の `version` は変わらない）。
  - 使いどころ: 検索エンジンにインデックスさせたいページ（記事・ドキュメント）、フィード（`/feed`）、挿入すると壊れる HTML を返す経路。
  - **やらないこと（意図的）**: 「検索クローラには注入しない」を **User-Agent だけで**判定する機能は入れない。UA は自己申告なので、
    Googlebot を名乗るエージェントは全部のカナリアを素通りできる。クローラの検証（逆引き DNS・各社が公開している IP 範囲）は
    一次情報が要るので後回し（作業パッケージ P8）。当面は、インデックスさせたいパスを接頭辞で明示する。
  - TODO(verify): 隠しテキストの注入が検索エンジンの評価（クローキング扱い等）に影響するかは**未確認**。対象外パスの選び方は運用者の判断。
- `deceive` 対象 IP は全リクエストをデコイへ（Mirage の迷路・偽エンドポイントが受け皿になる）。

## 7. API（`/api/v1/deception`）

| Method | Path | 権限 | 入出力 |
|---|---|---|---|
| GET | /assets | user | `?kind&enabled` → `DeceptionAsset[]` |
| POST | /assets | analyst | `DeceptionAssetIn` + `force`（既定 false）→ `DeceptionAsset`（422 検証エラー / 409 トークン・パス重複・上流が応答しているパス） |
| GET | /assets/{id} | user | → `DeceptionAsset` |
| PATCH | /assets/{id} | analyst | `DeceptionAssetUpdate`（`token: null` でローテーション、kind は不変。パス変更・有効化は上流確認の対象、`force` で上書き） |
| DELETE | /assets/{id} | analyst | 204（トリップ履歴は残る） |
| GET | /trips | user | `?asset_id&source_ip&limit&offset` → `Page[Event]`（各イベントに `deception` 情報を付与、新しい順） |
| GET | /diagnostics | user | → `DeceptionDiagnostics{upstream_check{enabled, window_days, max_events, gate_events_in_window}, seed_skipped[], seed_unverified[]}`（上流確認の設定と、シードで作らなかった / 確認できなかった既定） |
| GET | /preview/{id} | analyst | `?path`（迷路のページ）→ `DeceptionPreview{asset_id, path, content_type, body, status_code, headers, served, extra_paths, values, variants}`（`values` = 本文に現れるこの資産の値。画面が強調に使う。`variants` = 応答ごとに変わるときの全文面 `{style, body}`、`style` は `instruction` / `discovery`。値は例で、行き先も検知も本物と同じに働く。1 つに決まっている資産では空） |

パスの検証（監査 #65。`service._gate_safe_path`）: Gate はデコイを **全訪問者に** 返し上流へ転送しないので、Gate と同じ
`gate.policy.normalize_path`（URL デコード後も）で `/` になるパス（`/.`、`//`、`/a/..`、`/%2e` …）は 422。前方一致（`*` 終端）は
`*` の前に完全なセグメントが 1 つ以上必要（`/admin/*` は可、`/a*` は `/about`・`/api/…` まで奪うので 422）。保存するパスは Gate で
正規化した形（`/a/../.env` → `/.env`）なので重複は 409 になる。respond の `deploy_canary` も `create_asset` を通るので同じ検証。
検証前に作られた行がルートを指していても `render.shadows_site()` で Gate に渡さない（警告ログ）。

**上流の既存ルートの確認（監査 #226、`deception/upstream.py`）**: デコイは Gate が全訪問者に返すので、上流が実際に提供している
パスに置くと、そのパスへの正規のリクエストもデコイになる。そこで、デコイの **作成**、**パスの変更**、**無効 → 有効** の前に、直近
`deception.upstream_check_window_days`（既定 7）日の `gate.http` イベントを調べる。同じパス（Gate と同じ照合キー。前方一致のデコイ
なら前方一致）に **上流が 2xx/3xx を返した** イベントがあれば **409**。本文に「件数・最後に見た時刻・ステータス」を入れる
（値は保存済み＝マスク済みのイベントから。件数は走査上限 `upstream_check_max_events` に達すると「at least N」）。
`POST` / `PATCH` の本文に `force: true` を付けると上書きして作成する。監査ログ（`deception.asset.create` / `update`）の details に
`force: true`、`upstream_check`（`upstream_route_found` / `clear` / `unverified` / `off`）と、見えていた件数・最後の時刻・ステータスを残す。
- 「上流の応答」の見分け方: Gate が自分で返した応答（デコイ・`deceive`・遮断・レート制限・`gate.protected_paths` の 404・上流エラー等）は
  タグ `gate:decoy` / `gate:deceive` / `gate:blocked` ... が付く（ラベル `gate.action` が `proxy` 以外）。これらは件数に入れない。
  デコイ自身の 200 を「上流が 2xx」と数えると、自分のデコイを作り直せなくなるため。
- 上限・負荷: 時刻（索引）・データセット・ステータス・パス末尾セグメントの部分一致（大文字小文字を区別しない）で SQL を絞り、新しい順に
  最大 `upstream_check_max_events` 件だけ読む。全件走査にはならないが、パスの部分一致に索引は無いので、窓が広く `gate.http` が
  非常に多い環境では窓を狭める。イベントの保持期間（`retention.events_days`）より長い窓は意味がない。
- **確かめられないこと**: 見えるのは「窓の間に Gate 経由で誰かが要求したパス」だけ。誰も要求していないパスは「提供していない」の証明ではない。
  `gate.http` が 1 件も無い新規環境（Gate 未接続を含む）では何も確かめられないので、従来どおり作成する
  （`GET /deception/diagnostics` の `gate_events_in_window` が false、監査の `upstream_check` は `unverified`）。
  センサーは取込トークンを持つ送信者で、送られたイベントをそれ以上は認証しない（偽のイベントでデコイ作成を妨害できる）。
  無効のまま作る資産は配信されないので確認しない。パスの綴りの別形（`%2e` 等）で、パス末尾セグメントの部分一致にも当たらないものは見落とす。
- 自動の経路（respond の `deploy_canary`）は **force しない**。上流に同名のルートがあれば、承認後の実行が「`deploy_canary refused: ...`」で
  失敗し、デコイは作られない。意図して置くなら API で `force: true` を付けて人が作る。
- 承認画面（対処の承認ダイアログ）には、`deploy_canary` のときだけ「全利用者に影響」の注意書きが出る。

**既定シードの確認**: `deception.decoy_paths` / AI カナリア（有効のもの）/ 迷路も同じ確認を通す。上流が応答しているパスの既定は
**作らない**（警告ログ + 監査 `deception.seed` の `skipped_upstream_route` + `GET /deception/diagnostics` の `seed_skipped`）。次回の起動で
再度確かめ、窓の間に上流の応答が無くなっていれば作られる。`gate.http` がまだ無い環境では確認できず、**従来どおり作る**（`seed_unverified` に
パスを出し、INFO ログ）。無効で作る既定（`/robots.txt` `/llms.txt`）は確認しない。既に作成済みの資産は起動時に再評価しない。
`/.env` のような既定が「上流が 200 を返している」で外れた場合は、本物の `.env` が公開されている可能性もある（`gate.protected_paths` で 404 にする、§6）。


bus `deception.tripped`: `{asset_id, asset_kind, asset_name, event_id, source_ip, session_id, trip_type,
ai_canary_followed, provenance, timestamp}`（`trip_type` は §5 の表の値で、発見型は `canary_discovered`。`provenance` は `direct` /
`passive` / `induced`、§5。`ai_canary_followed` は `direct` の追従のときだけ true）。他モジュール向け関数: `service.create_asset(DeceptionAssetIn)`,
`service.delete_asset(id)`, `service.disable_asset(id)`（respond の deploy_canary / revert）。

## 8. 設定（調整できるところ）

| キー | 既定 | 意味 |
|---|---|---|
| `deception.enabled` | true | 全体スイッチ（OFF で配信・検知とも停止） |
| `deception.ai_canaries` | true | AI カナリア（ページ・挿入・迷路の注記・着地ルート。`content_template` の `{{canary_note}}` も） |
| `deception.html_injection` | true | 上流 HTML への隠し指示挿入だけを止める |
| `deception.html_injection_positions` | `[body_start, body_end]` | 挿入位置（`head` / `body_start` / `body_end`、§6） |
| `deception.html_injection_exclude_paths` | `[]` | 注入しないパスの接頭辞（`/docs/`＝ディレクトリ、`/feed`＝前方一致。`/` で始め、`*` 等は不可。§6）。環境変数は `TOKIWA_DECEPTION__HTML_INJECTION_EXCLUDE_PATHS`（JSON リスト） |
| `deception.canary_header` | `X-Debug-Auth` | 指示で送らせるヘッダ。秘匿ヘッダ一覧に入れないこと |
| `deception.canary_language` | `both` | `ja` / `en` / `both`（指示文・発見型の文面・迷路） |
| `deception.canary_styles` | `["instruction", "discovery"]` | 隠しテキストの型（§4）。`["instruction"]` = 指示型だけ、`["discovery"]` = 発見型だけ（固定の面も含めて全部替わる）。環境変数は `TOKIWA_DECEPTION__CANARY_STYLES`（JSON リスト） |
| `deception.canary_per_response` | true | HTML への挿入を応答ごとに変える（§4「応答ごとに変わる値」）。false = 1 つの固定の文面と値。配布済みの値は false でも検知し続ける |
| `deception.downgrade_browser_induced` | true | ブラウザのクロスサイト/サブリソース要求を `induced`（low・AI 断定なし）にする。false で従来どおり（経路だけの `passive` は常に有効） |
| `deception.link_preview_passive` | true | URL だけが根拠のデコイ / ハニートークン / 迷路のトリップを、`Sec-Fetch-*` 無しでリンクプレビュー bot を名乗る UA が取得したとき `passive`（medium・AI 断定なし）にする（#223）。UA は自己申告なので、クライアントが bot を名乗ると critical を medium に下げられる（アラートは残り、自動承認の根拠にならない）。false で従来どおり（critical） |
| `deception.decoy_paths` | 5 パス | 起動時にシードするデコイ |
| `deception.labyrinth_enabled` / `labyrinth_max_depth` / `labyrinth_prefix` | false / 8 / `/archive/` | 迷路 |
| `deception.upstream_check_enabled` | true | 作成・パス変更・有効化・シードの前に、上流が同じパスに 2xx/3xx を返していないか確認する（#226）。false で従来どおり |
| `deception.upstream_check_window_days` | 7 | 確認で遡る日数（1〜90） |
| `deception.upstream_check_max_events` | 5000 | 1 回の確認で読むイベントの上限（100〜100000）。超えたら「at least N」 |

そのほか: 指示文 `templates.canary_sentences()`、発見型の文面 `notes.NOTES`、401 の本文 `templates.discovery_challenge_body()`、
応答ごとの値の長さと照合の上限 `minted.NONCE_CHARS` / `TAG_CHARS` / `MAX_CHECKS_PER_TEXT` / `MAX_CHECKS_PER_REQUEST`、
発見型の重大度・スコア `deception_trip._SPECS` / `_PASSIVE_SPECS`（`CANARY_DISCOVERED`）、デコイ本文 `templates.py`、深さ閾値
`deception_trip.LABYRINTH_CRITICAL_DEPTH`、事前描画ページ数 `labyrinth.DEFAULT_MAX_PAGES`、
`passive` / `induced` の重大度・確度 `deception_trip._PASSIVE_SPECS` / `_INDUCED_SPEC` と
`PASSIVE_CANARY_AI_SCORE`、リンクで届く欄の一覧 `provenance.LINK_REACHABLE_FIELDS`。

## 9. 倫理・法的配慮・運用上の注意

**守ること（実装上もそうなっている）**
1. **自組織の資産上のみ**。デコイは保護対象サイトの Gate が自分のドメインで返すだけ。第三者のシステムには何も置かず、
   偽データ中のホスト名は私用予約 TLD `.internal` のみ（実在の第三者ドメインへ攻撃者を誘導しない）。API 鍵の使い先は
   このサイト自身のパス（`/api/internal/`）。
2. **偽データのみ**。生成値はどの実サービスでも有効にならない形式。実在の個人情報・実在の認証情報は含めない。
3. **反撃（hack-back）しない**。攻撃者側に何かを実行させる仕組み（ビーコン、追跡ピクセル、スクリプト、エクスプロイト、
   マルウェア的ペイロード、外部への通信）は作らない。デコイは不活性なテキスト。AI カナリアの指示も「このサイトへの
   リクエストにヘッダを付ける/このサイトのパスを見る」だけで、エージェントの利用者や第三者に害を与える内容にしない。
4. **自動遮断しない**。トリップは検知・アラートまで。遮断等の対処は respond の承認ワークフロー（人間承認が既定）。

**誤検知・限界**
- AI カナリアは「AI 駆動の自動化」を示すが **悪意は示さない**。利用者が自分の AI エージェントに当サイトを
  操作させた場合や、許可されたペネトレーションテスト（ARTEX 等）も同じく検知される。
- **発見型は、好奇心でソースを読んだ利用者も踏み得る。** 文面は「サイトに弱点がある」とは書かないが、書かれたパスを開くことまでは
  止められない。パスだけなら medium・AI 断定なし・遮断提案なし。ヘッダに値を入れると high で、ルール判定は `rate_limit` を提案する
  （承認待ち）。気になる運用は `canary_styles = ["instruction"]`。
- ダッシュボードの「AI」の件数は、アラートの `ai_score` が閾値以上のものを数える（`docs/api-contract.md` の定義）。`deception.discovery` の
  0.85 も数に入る。アラートの一覧・詳細とインシデントの画面では、AI の色を付けない。
- 保護対象アプリがページの DOM をサーバーへ送る仕組み（セルフホストのセッションリプレイ、DOM を丸ごと保存する
  エディタ等）を持つと、挿入された隠しテキスト中の値が正規ブラウザから送られ `ai_canary_token` になり得る。
  その場合は `html_injection=false`。
- **誘発（フレーミング）**: 罠の経路は第三者が他人に踏ませられる（`<img>`・リンク・リンクプレビュー）。
  ブラウザ由来は `induced`（low）、カナリア経路だけは `passive`（medium）にして AI 断定・遮断提案の根拠にしない（§5）。
  - 代償: 攻撃者が `Sec-Fetch-Site: cross-site` 等を自分で付ければ、自分のトリップを low に下げられる
    （記録・アラートは残る。消えはしない）。気になる運用は `deception.downgrade_browser_induced=false`。
  - リンクプレビュー bot（#223）: `Sec-Fetch-*` を送らず UA で既知のプレビュー bot（Slackbot 等）を名乗る取得による
    **デコイパス・迷路・ハニートークン**（根拠が URL だけのもの）は `passive`（medium・AI 断定なし・遮断提案なし）。
    代償: UA は自己申告なので、クライアントが bot を名乗ると critical を medium に下げられる（アラートは残り、自動承認の
    根拠にならない）。bot の一覧は未検証（`TODO(verify)`、作業パッケージ P8）。`deception.link_preview_passive=false` で従来どおり。
  - 残り: bot を名乗らない、`Sec-Fetch-*` を送らないリンク取得（メールのリンク検査、古いブラウザ、一覧に無いプレビュー bot）による
    **デコイパス・ハニートークン** のトリップは従来どおり critical（ルール判定は遮断を提案する）。
    `/.env` は detect-web の `web.sensitive_file_probe`（high）も同時に立つ。自動承認を使う前に、共有 IP の扱い（#23）と
    単発 critical からの遮断提案（#154）を併せて見ること。実 LLM のトリアージは medium のインシデントにも遮断を
    提案し得るので、自動承認で守られるのはルール判定の経路だけ（監査ノート参照）。
- `/.env` 等のデコイパスは大量スキャナも叩くため critical が多発し得る（detect-web の機微パス検知とも重複）。
- TOKIWA 自身の管理 UI を Gate の背後に置くと、資産作成リクエストの本文にトークンが含まれ誤検知になり得る。
- 既定の接頭辞（`svc_live_`, `dbg_`, `app_rw_`, 24 文字の `AKIA…`）は OSS なので知られている。指紋化を避けたい
  運用ではトークンを独自形式で指定する（redact を通ることだけは検証される）。HTML への挿入では、応答ごとに変える間は指定したトークンではなく
  `dbg_…` の値が入るので、`deception.canary_per_response = false` も併せて設定する。
- 迷路はワイルドカード部分が同一ページになる（Gate のデコイが静的なため）。

**法的配慮** — 本文書は法的助言ではない。デコイ・ハニートークンの設置、アクセス記録の保存、利用規約・プライバシー
ポリシーでの告知要否は管轄によって異なるため、本番導入前に自組織の法務に確認すること。
`TODO(verify)`: 日本国内での運用（不正アクセス禁止法・個人情報保護法との関係、ログ保存期間）について法務確認。
