# Web 攻撃検知カタログ（detect-web / FR-05）

`backend/src/tokiwa/detect/detectors/web_*.py` の組み込み検知器 17 個。すべて `EventKind.HTTP` のみを対象とし、
`@register_detector` で自動登録される。共通処理は `backend/src/tokiwa/detect/web_common.py`。

AI エージェントも最終的にはこれらのペイロードを使うため、ここでのアラートは detect-ai（`ai.*`）の
アトリビューションの入力にもなる。AI らしさの判定（ai_score）はここでは行わない。

## 1. 共通の仕組み

### 1.1 正規化（イベントごとに 1 回、`ctx.scratch` にキャッシュ）

| ビュー | 内容 | 主な用途 |
|---|---|---|
| `raw` | 未デコード・小文字 | エンコードされた回避（`%2e%2e%2f`, `%c0%ae`）そのものの検出 |
| `decoded` | 多段デコード済み・大小文字保持 | 大小文字が意味を持つマーカー（`rO0AB`, `AAEAAAD/////`, PHP `O:8:"..."`） |
| `lower` | `decoded` + NFKC + 小文字、空白は保持 | 改行区切りが重要なコマンド注入、パス |
| `norm` | `lower` + SQL コメント除去 + 空白を 1 個に圧縮 | SQLi / XSS / SSTI |
| `value` | `name=value` の value 部分のみ（`lower` 相当） | SSRF / RFI（値が URL かどうか） |

デコードは最大 8 ラウンド（`detection.web.max_decode_rounds`。以前は 3 で、4 重 URL エンコードが素通りした #89）で安定するまで
繰り返す: `%XX`（多重エンコード、`%%32%65` のような入れ子）、`%uXXXX`、
overlong UTF-8（`%c0%ae` `%c0%af` `%c1%9c` `%e0%80%ae`）、`+`→空白（フォーム文脈の 1 ラウンド目のみ）、
HTML エンティティ、`\uXXXX` / `\xXX`。SQL の `/**/` は空白に、MySQL の `/*!50000 ... */` は中身を残す。全角文字は NFKC で ASCII に寄せる。
UTF-8 として不正な単独バイト（`%A0` 等）は U+FFFD ではなく Latin-1 の文字にする（`%A0` → U+00A0 → NFKC で空白。MySQL は 0xA0 を空白扱い）。

追加のターゲット（#89）:

- **base64**: `query` / `body` / `cookie` / `header_custom` の値が base64 / base64url（16 文字以上）で、デコード結果が UTF-8 かつ 95% 以上
  表示可能な文字なら、デコード結果も `param=<名前>(base64)` として検査する（1 要求 8 個まで）。トークン・ハッシュ・ID・バイナリは
  デコードするとテキストにならないので対象外。
- **パラメータ汚染（HPP）**: 同名パラメータが 2 回以上あれば、値を `,` で連結した `param=<名前>(joined)` も検査する（ASP.NET の挙動。
  他のフレームワークの先勝ち / 後勝ちは個別の値で検査済み。`TODO(verify)`）。1 location あたり 4 個まで。
- **UTF-16 のボディ**: センサーが UTF-8 として復号したため 1 文字おきに NUL が入ったボディ（multipart 以外）は、交互パターンを確かめてから
  NUL を除いて検査する（Jackson 等は UTF-16 の JSON を自動判定して受け付ける）。ゼロ埋めのバイナリは対象外。非 ASCII 文字はセンサー側で失われている。
- セミコロンなしの数値文字参照（`&#x3c`）は従来から展開している。監査の行列で取りこぼしに見えたのは、直後の文字が 16 進数字
  （`&#x3dalert` → U+03DA + `lert`）の場合で、HTML の仕様どおり貪欲に読むとブラウザでもペイロードが壊れる形だった（ブラウザでの確認は `TODO(verify)`）。

### 1.2 検査対象（location）

| location | 内容 |
|---|---|
| `path` | パス（クエリなし。`path` に `?` が含まれ `query` が空なら分割する） |
| `query` | クエリのパラメータごと（`name=value`、`param` に名前） |
| `body` | フォーム / JSON の文字列リーフ（`param` は `a.b[0]`）/ JSON のキー（全キーを 1 つにまとめた `param=(json keys)`）/ multipart パート。構造化できなければボディ全体 |
| `body_raw` | ボディ全体（構造化できた場合のみ追加。XXE・デシリアライズ・RSC 用） |
| `header` | 反射・記録されやすいヘッダ（User-Agent, Referer, Origin, X-Forwarded-For 系, Forwarded, X-Api-Version ...） |
| `header_custom` | アプリ固有のヘッダ（X-Tenant-Id, X-User-Id, X-Request-Id ... = `header` にも `header_other` にも当たらないもの）。SQLi / XSS / トラバーサル / コマンド注入 / LFI も検査する（#53。`detection.web.inspect_custom_headers=false` で従来どおり対象外） |
| `header_other` | フレーミング系のヘッダ（Accept*, Sec-Fetch-* / Sec-CH-*, If-*, Cache-Control, Content-Type, traceparent / tracestate / baggage, X-Requested-With ...。一覧は `web_common.FRAMING_HEADERS`、追加は `detection.web.extra_framing_headers`）。Log4Shell / OGNL / Shellshock / SSTI / デシリアライズ / クラウドメタデータだけが見る。Authorization 等は検査しない |
| `cookie` | Cookie のペアごと（名前も検査対象） |
| `filename` | multipart のファイル名 |

各フィールドは、先頭 `detection.web.max_inspect_chars`（既定 8192）文字 + 末尾 `inspect_tail_chars`（既定 4096）文字だけを
デコードして検査する（CPU/ReDoS ガード。#212。§1.2.3）。合計（既定 12288 文字）までのフィールドは全体を 1 つとして検査する。

#### 1.2.1 検査の上限と打ち切り（#51）

構造の上限（`detection.web.max_params` / `max_headers` / `max_json_leaves` / `max_json_depth` / `max_multipart_parts`）を
超えた分は **捨てずに** 1 つの「あふれ」ターゲット（`param=(overflow)`）にまとめて検査する。以前は JSON の 129 番目以降の
リーフ・17 段目以降・キー名・multipart の 33 番目以降のパート・65 個目以降の Cookie / ヘッダが黙って捨てられ、
ダミー要素を前に置くだけで全 `web.*` を回避できた。まとめるときの区切りは NUL（空白にもシェルの区切りにも
ならないので、隣り合う項目が 1 つの文として読まれない）。

- 上限に達したことは、その要求から出た `web.*` 署名アラートの `details.inspection_truncated`（理由の一覧）と
  タグ `inspection-truncated` に残る。理由: `json_leaves` / `json_depth` / `multipart_parts` / `params:<location>` /
  `cookies` / `headers`（あふれを検査済み）、`chars:<location>` / `body_chars`（`max_inspect_chars` 以降は**未検査**）、
  `sensor_body`（センサーがボディの先頭しか捕捉していない。`request_body_size` との比較による概算で、マスキングで多少ずれる）。
- 上限に達しただけでは別のアラートにしない（アップロードや一括 API は普通に上限を超える）。上限の手前が
  **詰め物** に見えるときだけ `web.inspection_evasion`（low）を出す: 上限で切られたフィールドの 90% 以上が同じ 1 文字
  （NUL と U+FFFD はバイナリの痕跡なので除く）、あふれた JSON リーフ・multipart パート・パラメータ・Cookie・ヘッダの
  9 割以上が空か同じ値（16 個以上のとき）。`details.indicators` に `padding:<場所>` が入る。
- 先頭 + 末尾の **間**（`max_inspect_chars + inspect_tail_chars` を超えたフィールドの中ほど）は検査しない（CPU の上限）。
  そこに置かれたペイロードは、手前か後ろが詰め物なら `web.inspection_evasion` だけが鳴る（§1.2.3）。

#### 1.2.3 先頭 + 末尾の検査（#212）

以前は 1 つの値の `max_inspect_chars`（8192 文字）より後ろを一切検査せず、**詰め物ではない普通の文章**を前置きして
ペイロードを押し出すと見えなかった（詰め物でないので `web.inspection_evasion` も鳴らない）。いまは長いフィールドの
先頭 `max_inspect_chars` と末尾 `inspect_tail_chars` を **別々のターゲット** として検査する（末尾の `param` は
`<名前>(tail)`、ボディ末尾は `(body tail)`。つなげると何かの署名が継ぎ目を読むので、つなげない）。
クエリ・ボディ（フォームは末尾もパラメータに分割）・ヘッダ・パス・各パラメータ値・各 JSON リーフ・Cookie が対象。

- **全体を検査しない理由（実測）**: 署名の走査は検査する文字数に比例する（全 web 検知器で約 1 ms / KiB）。1 イベントが
  運べる最大（フィールドあたり 65536 文字）を全部検査すると、65 KiB の普通の文章 1 フィールドで 8 KiB 打ち切りの
  7〜10 ms が 58〜83 ms（最悪の敵対的入力で ~106 ms）になる。先頭 8192 + 末尾 4096 なら 11〜14 ms（敵対的入力でも ~20 ms）。
  通常のリクエスト（fixture 平均 0.15 ms）は 12288 文字以内なのでまったく変わらない。
- 末尾 4096 文字にしたのは、8192 にすると最悪コストが先頭だけの約 2 倍（敵対的入力 26 ms）になるのに対し、
  攻撃者が「末尾にも詰め物を足す」のは同じ手間で防げず、自然な配置（ペイロードがフィールドの終わり近く）を拾えれば
  足りるため。変える場所は `detection.web.inspect_tail_chars`（0 = 先頭だけ。#212 より前の動作）。
- **残る回避**: 先頭から 8192 文字より後ろ **かつ** 末尾から 4096 文字より前（= 間）にペイロードを置く、
  「前後を挟む」形は検査されない。クエリとボディは分割前に全体で切るので、間に完全に収まる別のパラメータ
  （`a=<20KB>&q=<ペイロード>&z=<20KB>`）も同じ。間が詰め物（1 文字が 90% 以上）なら `web.inspection_evasion`（low）が鳴り、
  何かが鳴れば `details.inspection_truncated` に `chars:<場所>` / `body_chars` が残る。普通の文章で挟んだ場合は何も残らない
  （Gate なら `gate:hidden_signals` が、捕捉した先頭から 64 KiB まで、種類だけ残す。Sigma ルールは 1 フィールド 65536 文字まで
  全体を照合するので、Sigma で書けるものは別に見える）。`tests/detect/test_web_limits.py` が残る回避を固定している。
- 全体の上限: 1 フィールドの検査は `max_inspect_chars + inspect_tail_chars` 文字まで、構造の上限（§1.2.1）の数だけ
  足し合わせたものが 1 イベントの最悪値。Gate / イベントの上限（`EVENT_FIELD_MAX_CHARS` = 65536 文字 / フィールド）が
  それより小さければそちらが先に効く。

#### 1.2.2 multipart の boundary（#52）

Content-Type のパラメータを `;` 区切りの `name=value` として解析する（名前は完全一致・大小無視、値は大小保持、
引用符付きの値は `;` やバックスラッシュエスケープを含められる）。以前の前方一致の正規表現は `; xboundary=ZZ; boundary=BB` で
`ZZ` を採用して分割に失敗し、全パートが `web.*` から見えなかった。`boundary` が複数あって値が違う場合はサーバーによって
どちらが採用されるかが違う（`TODO(verify)`: フレームワークごとの先勝ち / 後勝ちは未確認）ので **すべての候補で分割して検査** し、
`web.inspection_evasion` に `multipart_boundary_ambiguous` を出す（正規のクライアントは 2 つの boundary を送らない）。
どの候補でもパートに分割できなければボディ全体を `body` として検査する。RFC 2231 の分割パラメータ（`boundary*0=`）は組み立てない。

### 1.3 アラート形式

- 1 イベント × 1 検知器につき最大 1 アラート。最も重大度の高いヒットがタイトル・重大度を決め、異なる署名が
  複数ヒットすると信頼度を +0.05 ずつ（上限 0.95）上げる。
- `entities`: `path`（デコード済み、≤200 文字）, `host`, `param`（判明時）。
- `details`: `matched`（マッチ断片 ≤200 文字・制御文字はエスケープ・JSON 安全）, `signature`, `signatures`,
  `location`, `param`, `matches`（最大 5 件）, `method`, `status`。
- `fingerprint`: 署名系は `rule_id|source_ip|path_key`。`path_key` はパス先頭 3 セグメントで、数値→`{n}`、
  ID/UUID→`{id}`、`..` や記号を含むセグメント→`{x}`（連続は 1 つに）。ペイロード変種が同じアラートに畳まれる。
  例外: `web.sensitive_file_probe` は `rule|ip|署名ID`、`web.scanner_ua` は `rule|ip|ツール名`、
  `web.rare_method` は `rule|ip|メソッド`、レート系は `rule|ip`（credential は `|path_key` 付き）。
- 重複排除の期間: 同じ `fingerprint` のヒットは、最後のヒットから `detection.dedup_window_seconds`（300 秒）以内なら同じアラートの
  `count` に足される（スライディング窓。重大度が上がったときは `alert.escalated` で再トリアージ、#74）。窓は延び続けるので、
  攻撃が続く限り 1 件のままになる。`detection.dedup_max_merge_seconds`（既定 86400 = 1 日。0 = 上限なし）により、**最初に見た時刻
  （`first_seen`）から** その秒数を超えたあとのヒットは新しいアラートになる（古いアラートの ID は新しい方の
  `details.continues_alert`）。新しいアラートは新規としてトリアージ（LLM 1 回）・通知される。上限を過ぎてからの重大度の上昇は
  `alert.escalated` ではなく新しいアラートの `alert.created` になる。キャンペーン単位の fingerprint でも同じ（#198）。
  **既定を 0 から 86400 にした影響**（PR #243 レビューの判断 7a）: 隙間が `dedup_window_seconds` 未満で攻撃が続く fingerprint でも、1 日たつと新しいアラートが立ち、
  再トリアージ（medium 以上は LLM 1 回）と再通知が起きる。続く攻撃の毎日の再通知を間引くのは通知側（notify）の仕事で、ここでは扱わない（既知の影響）。
  従来どおり無期限にまとめるなら `TOKIWA_DETECTION__DEDUP_MAX_MERGE_SECONDS=0`。
- `detection.web.fingerprint_split`（既定 `none`）: `severity` / `signature` にすると既定の fingerprint の末尾に、いちばん重いヒットの
  重大度 / 署名 ID が付く。偵察（probe）と攻撃（exploit）が別のアラートになる（それぞれ 1 回トリアージ・通知。`alert.escalated` は出ない）
  代わりに、1 攻撃者あたりのアラートが増える。署名に probe / exploit / exfil の分類はまだ無い（`TODO`: 分類を足すなら `Signature` に
  種別を持たせる）。明示的な `fingerprint` を渡す検知器（`web.sensitive_file_probe` など）には効かない。
- `tags`: `web`, ファミリー名, ヒットした署名 ID（例 `sqli.union_select`）。CVE 系は `cve-2021-44228` 等。

## 2. 署名検知器

| id | 意図 | MITRE | 既定重大度 | 主な署名 |
|---|---|---|---|---|
| `web.sqli` | SQL インジェクション | T1190 | high | `union_select`, `time_based`（SLEEP/BENCHMARK/pg_sleep/WAITFOR DELAY）, `tautology_quoted`（`' OR 1=1`）, `tautology_numeric`, `comment_terminated`（`admin'--`）, `stacked_query`, `catalog_probe`（information_schema 等）, `dangerous_function`（xp_cmdshell, LOAD_FILE, @@version, extractvalue）, `order_by_probe` |
| `web.xss` | XSS | T1190, T1059.007 | medium | `script_tag`(high), `event_handler_tag`(high), `handler_breakout`, `javascript_uri`, `dangerous_tag`（iframe/object/embed/base）, `js_sink`（alert(1), document.cookie）, `csti`（AngularJS `{{constructor.constructor(...)}}`）, `data_uri_html` |
| `web.path_traversal` | ディレクトリトラバーサル | T1190, T1083 | high | `dotdot_multi`（`../../`, `....//`）, `tomcat_semicolon`（`..;/`）, `encoded`（`%2e%2e%2f`, `%252e`, `%c0%ae`, `%u002e`）, `os_file`（/etc/passwd, win.ini, /proc/self/environ, web-inf/web.xml）, `null_byte_ext`, `null_byte`（ボディ以外）, `dotdot_single`(medium) |
| `web.lfi_rfi` | LFI / RFI | T1190, T1105 | high | `php_wrapper`（php://filter/input）, `other_wrapper`（expect/phar/zip/glob）, `file_scheme`, `data_wrapper`（data://, data:text/plain;base64）, `php_code`（`<?php`）, `rfi.terminated_url`（`http://x/shell.txt?`）, `rfi.script_url` / `rfi.include_param_url`（`page`,`file`,`template` 等 include 系パラメータのみ） |
| `web.cmd_injection` | OS コマンド注入 | T1190, T1059, T1059.004 | high | `reverse_shell`(critical: /dev/tcp, nc -e, bash -i), `shellshock`(critical, 全ヘッダ), `download_exec`（curl … \| sh）, `separator_command`（`;cat /etc/passwd`, `\|whoami`）, `separator_short`（`;id` 等。単独の `\|` は対象外）, `subshell`（`$(id)`, `${IFS}`）, `backtick`(medium), `shell_path`（/bin/sh, cmd /c, powershell -enc） |
| `web.ssrf` | SSRF | T1190（+T1552.005） | high | `cloud_metadata`（169.254.169.254 と 10/16/8 進表記、metadata.google.internal、Azure/Alibaba/OCI、パス・ヘッダでも検出）, `internal_url`（ループバック/RFC1918/リンクローカル/ULA/`*.internal` 等を指す URL）, `dangerous_scheme`（gopher/dict/ldap/tftp/jar/netdoc/rmi。`jndi:` 直後は除外）, `bare_internal_host`(medium) |
| `web.log4shell` | Log4Shell（CVE-2021-44228） | T1190 | critical | `jndi`, `jndi_obfuscated`（`${${lower:j}ndi:`, `${::-j}`, `${env:NaN:-j}`, `${date:'j'}` を有界ループで展開して判定）, `lookup_exfil`（`${env:AWS_SECRET...}`）, `lookup`(high)。全 location を検査 |
| `web.ssti` | SSTI / 式言語注入 | T1190, T1059 | high | `math_probe`（`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`）, `python_object_walk`（`__class__.__mro__`, `__subclasses__`）, `config_leak`（`{{config}}`）, `erb_jsp`, `java_el`（SpEL `T(java.lang.Runtime)`, FreeMarker Execute, Velocity）, `twig_smarty`, `ognl`(critical, Content-Type ヘッダも検査) |
| `web.xxe` | XXE / エンティティ展開 | T1190 | high | `external_entity`, `parameter_entity`, `external_dtd`（w3.org の XHTML DTD は除外）, `xinclude`, `internal_subset`(medium), `entity_expansion`（`<!ENTITY` が 5 個以上 = billion laughs） |
| `web.deserialization` | 安全でないデシリアライズ | T1190, T1059 | high | Java `rO0AB` / `aced0005` / 既知ガジェットクラス / fastjson `@type`、PHP `O:n:"Class":n:{`、.NET `AAEAAAD/////` / Json.NET `$type` ガジェット、Python pickle（base64 `gASV`/`gAJj` 等・テキスト `cposix\nsystem`・`__reduce__`）、YAML `!!python/object/apply:`、node-serialize `_$$ND_FUNC$$_` |
| `web.rsc_action_abuse` | RSC Flight 返信の悪用（CVE-2025-55182 "React2Shell"） | T1190, T1059.007 | critical | `proto_ref`（`"$1:__proto__:then"`, `"$1:constructor:constructor"`）, `fake_chunk`（`"status":"resolved_model"`）= 強い指標。`internal_fields`（`_response`/`_formData`/`_prefix`）, `then_ref`, `proto_key` は RSC 文脈（Next-Action / RSC ヘッダ, text/x-component）か強い指標と同時のときのみ。`action_id_probe`（16 進でない Next-Action, low）。RSC 文脈 + 強い指標 → critical |
| `web.sensitive_file_probe` | 機微ファイル探索 | T1595.003, T1083, T1552.001 | medium | `file.secrets`（.env, .aws/credentials, id_rsa, wp-config.php.bak, .htpasswd, .kube/config ...）, `file.vcs`（.git/config, .svn）, `file.debug_endpoint`(high: actuator/env, heapdump, phpunit eval-stdin, _ignition) , `file.webshell`(high), `file.backup`（backup.zip, *.sql, `~`）, `file.admin_console`, `file.info_disclosure`(low: server-status, phpinfo, .DS_Store) |
| `web.scanner_ua` | 攻撃ツール・スキャナ | T1595, T1595.002 | medium | UA: sqlmap/commix/havij/xsstrike/hydra(high), nikto, nuclei, ffuf, gobuster, dirbuster, dirsearch, feroxbuster, wfuzz, wpscan, masscan, zgrab, Nmap NSE, Acunetix, Netsparker, w3af, Nessus, OpenVAS, ZAP ...、CensysInspect(low)。UA の表は AI 判定と共通の `aidetect/ua_catalog.py`（ここで鳴るツールと AI 判定で `scanner` になるツールは同じ集合。#124） / マーカーヘッダ（Acunetix-Aspect, X-Scan-Memo 等）/ マーカーパス（Nmap の `/nice ports,/Trinity.txt.bak` 等）/ OAST ドメイン(high: Burp Collaborator, oastify, interactsh, dnslog.cn, ceye.io。全 location) |
| `web.rare_method` | 稀な HTTP メソッド | T1595 | low | TRACE/TRACK/DEBUG/CONNECT(medium), WebDAV 動詞(low), 非標準トークン(low), 不正なトークン(medium), `X-HTTP-Method-Override` 等での偽装 |
| `web.inspection_evasion` | 検査上限を盾にした回避（#51, #52） | T1190 | low | `padding:<場所>`（上限の手前の詰め物。§1.2.1）、`multipart_boundary_ambiguous`（§1.2.2）。fingerprint は `rule|ip|path_key` |

`sensitive_file_probe` は応答も見る: **2xx かつ非 HTML** なら露出の疑い（secrets/vcs/debug/webshell → critical,
backup/admin → high, info → medium, `exposure_suspected` タグ）。2xx で Content-Type 不明なら最大 high、
2xx で HTML なら SPA のフォールバックとみなし昇格しない（`details.exposure` に理由）。
`X-Original-URL` / `X-Rewrite-URL` / `X-Override-URL` の値のパスも同じ署名で検査する（#147。`location=header_custom`、
`param` にヘッダ名、タグ `route_override`）。応答は要求行のパスに対するものなので、ヘッダ由来のヒットでは 2xx による昇格をしない。

### 2.1 リクエスト形状の異常（`detect/detectors/web_anomaly.py`）

署名では見えない「検査から隠す・見た目を偽る」形のリクエスト。Gate が捕捉しきれなかったときに付けるタグ・ラベル
（`gate/capture.py`・`gate/app.py`）を入力に使うので、ヘッダ全体を見られない他のセンサー（アクセスログ等）では大半が鳴らない。
アラートの `details.signatures` に指標 ID が入るので、誤検知マーク（§5.1）は指標単位で効く。fingerprint は `rule|ip|最も重い指標`。
**どれも low / medium で、単独では送信元 IP の遮断提案の根拠にならない**（ルールベースのトリアージが対処を提案するのは high 以上。
medium は LLM トリアージ（`triage.min_severity_for_llm` 既定 medium）に乗り、low はインシデントの起点にはなりうる）。

| id | 意図 | MITRE | 重大度 | 指標（`details.signatures`） |
|---|---|---|---|---|
| `web.header_anomaly` | ヘッダ数の異常・非リストヘッダの重複（#140） | T1190 | low / medium | `header_anomaly.count`（ヘッダ行数が `header_count_low`（既定 40）超で low、`header_count_medium`（既定 64）超で medium）, `header_anomaly.capture_dropped`(medium: Gate が 64 名に収まらず記録しなかったヘッダがある = `gate.headers_dropped`), `header_anomaly.rejected`(medium: `gate.max_request_headers` 超で 431 = `gate:too_many_headers`), `header_anomaly.too_large`(medium: `gate.max_request_header_bytes` 超で 431 = `gate:headers_too_large`), `header_anomaly.duplicate_framing`(medium: Host / Content-Length / Transfer-Encoding の重複), `header_anomaly.duplicate`(low: User-Agent・Referer・X-Real-IP 等の重複 = `gate.duplicate_headers`)。ヘッダ数は Gate が捕捉を打ち切ったときの `gate.header_count`（実数）、それ以外は記録したヘッダ名の数（同名の繰り返しは畳まれるので過小になりうる）。Cookie の連結が 8192 文字を超えただけ（`gate.headers_clipped`）では鳴らない |
| `web.header_bloat` | ヘッダ名・値の異常な長さ（送信者がヘッダ名で証拠の枠を埋める手口。#58）。**観測モード固定（INFO のみ。`details.severity_if_enforced` = low）** | T1190 | info | `header_bloat.name`（名前が 64 文字超）, `header_bloat.names`（記録した名前の合計が 2048 文字超）, `header_bloat.value`（Cookie・Authorization・Referer 等を除くヘッダの値が 4096 文字超）。大きな Cookie・JWT・長い `Accept` では鳴らない。しきい値と観測モードは `detect/detectors/web_header_bloat.py` の定数（`OBSERVE_ONLY` `NAME_CHARS` `NAMES_TOTAL_CHARS` `VALUE_CHARS` `LONG_VALUE_HEADERS`）、止めるには `detection.disabled_detectors` に `web.header_bloat`。しきい値は実トラフィックで測っていない（`TODO(verify)`）。`detection.web` の設定項目化は実測後 |
| `web.uninspectable_body` | Gate が展開できない `Content-Encoding` の要求ボディ（#141） | T1190 | low / medium | `body.encoding_unknown`（br・zstd・compress・3 段以上 = `gate:req_encoding_unknown`。**本文はイベントに残らない**。上流が受け付けた（status 200〜399）なら medium、それ以外は low）, `body.decode_failed`(low: gzip / deflate と宣言して壊れている = `gate:req_decode_failed`。Gate は生の先頭をテキストとして記録するので、`Content-Encoding` を無視して生のまま読むアプリへの平文ペイロードは他の `web.*` が検査する)。gzip / deflate は Gate が展開して検査済み（`gate:req_encoded`）なので鳴らない |
| `web.route_override` | ルーティング上書きヘッダ `X-Original-URL` / `X-Rewrite-URL` / `X-Override-URL`（#147） | T1190 | medium | `route_override.different_path`(medium: 値のパス（絶対 URL はパス部分、クエリ・フラグメントは除く、デコード・小文字化・`path_clean` と同じ正規化）が要求行のパスと違う), `route_override.empty`(low: 値が空)。要求行と同じパス（`X-Forwarded-Prefix` を前に付けて同じ場合も）は鳴らない: 前段のプロキシ（IIS ARR、nginx の `proxy_set_header X-Original-URL $request_uri` 等）が受けた URL をそのまま付ける形のため。Gate はこれらを上流へ渡さず（値がデコイならデコイを返す）`gate:route_override` を付ける。Gate がそのヘッダを **渡した**（`gate:route_override` があり、`gate.action=proxy` で `gate.stripped_headers` に名前が無い = `gate.forward_client_headers` で運用者が許可）ときは鳴らない。タグが無い（古い Gate・他のセンサー）ときはクライアント由来として扱う。値のパスは `web.sensitive_file_probe` でも検査する（下記）。値への注入（SQLi・トラバーサル等）は `header_custom` として既存の検知器が検査する |
| `web.deceptive_unicode` | パス・User-Agent・ヘッダ値の双方向制御文字・ゼロ幅文字・タグ文字（#150、Trojan Source） | T1036.002 | low | `unicode.bidi_control`（U+202A〜U+202E・U+2066〜U+2069 は常に。LRM U+200E・RLM U+200F・ALM U+061C は ASCII の隣か値の端のときだけ）, `unicode.zero_width`（U+200B・U+2060・U+FEFF は常に。ZWNJ U+200C・ZWJ U+200D・U+180E・ハングルの埋め字は ASCII の隣か値の端のときだけ）, `unicode.tag_characters`（U+E0000〜U+E007F。U+1F3F4 に続く旗の絵文字は除く）, `unicode.excessive`（候補文字が 1 フィールド 512 / 1 イベント 2048 を超えた。検査コストの上限で、それ自体が異常）。パスはデコード後（アクセスログの `%E2%80%AE` と Gate のデコード済みパスで同じ判定）、ヘッダ値は受け取ったまま（Gate は latin-1 で記録するので UTF-8 として読み直す）。**クエリ・ボディは見ない**（右から左の文字列や絵文字の本文に普通に含まれる）。ペルシア語・インド系文字・絵文字の結合子（文字と文字の間の ZWNJ / ZWJ）は鳴らない。`details.code_points` に場所ごとの `U+XXXX 名前`、`details.excerpts` に該当箇所（`<U+202E>` 形式でエスケープ。普通の文字はそのまま）。タイトル・`matched` は ASCII のみ。UI 側の表示（`frontend/src/components/common/invisible.ts`）と並べ替え文字の集合を揃えてある |
| `web.masked_payload` | Gate がマスク・長さの上限・項目の指定（`gate.capture_omit_fields`）で隠した値に攻撃の形があった（ADR-0007 C、#20 #21 #31 #156） | T1190, T1027（`prompt_injection` は AML.T0051） | medium | Gate のラベル `gate.hidden_signals`（`<種類>@<場所>`。種類は `tokiwa.payload_shapes` の sqli / xss / cmdi / traversal / template / deserialization / ssrf と、JWT ヘッダの jwt_alg_none / jwt_kid_path / jwt_kid_injection / jwt_key_url / jwt_embedded_key（下の `web.jwt_header` と同じ分類。#50 c）、`prompt_injection`（保存しない指定の項目にあったもの。パターンが普通の文にも当たるので、値を残す理由にはせず、`detection.llm_app_paths` のパスでだけ数える。それだけのときのカテゴリは `prompt_injection`）、場所は path / query / body / body_beyond / header:<名前>）だけを見る。値そのものは届かない。`gate` スコープの無いトークンから来たイベント（`ingest.trust=low`）のラベルは無視（偽造で任意のアドレスに付けられるため）。medium に留め、ルールのトリアージが単独で対処を提案しないようにする。Gate は「マスク・切り詰めで変わった値」だけを分類し、表示される値に無い種類だけを報告するので、見える攻撃と二重には鳴らない |

### 2.2 API 型攻撃の検知器（#50、`detect/detectors/web_*.py`、補助は `detect/web_api_common.py`）

OWASP API Top 10 の上位（BOLA・プロパティ認可・認証）は、インジェクション署名に触れない「論理」の攻撃である。キー名・
ヘッダ名・件数のような**形**を見る。値を保存しない（フィールド名・演算子名・拡張子・件数だけを `details` に残す）。
キー名は `web_api_common.request_keys`（JSON のキーは全階層、クエリ / フォームの名前は `[` `]` `.` で分割。Gate の
捕捉で切れて JSON として読めなくなったボディは、キー形の文字列を有界の正規表現で拾う）から取る。

| id | 意図 | MITRE | 重大度 | 指標（`details.signatures`）と調整点 |
|---|---|---|---|---|
| `web.nosql_injection` | MongoDB 風の演算子注入（`{"password":{"$ne":null}}`、`pass[$regex]=.*`） | T1190, T1110 | high / medium / low | `nosql.code_operator`(high: `$where` `$function` `$accumulator`), `nosql.credential_operator`(high: 認証情報らしいフィールド（`nosql_credential_fields`）に演算子。JSON は親が分からないので「ボディに認証情報キーと演算子キーが両方ある」で判定), `nosql.login_operator`(medium: ログイン系パス（`login_path_regex`）の演算子), `nosql.operator`(`nosql_generic_severity`、既定 low)。演算子単体を low にしたのは、Strapi の `filters[x][$in]`・Feathers の `$or` のように REST の通常構文として使う API があるため。`nosql_operators` で認識する演算子を変えられる。値として渡された演算子（`pass=$ne`）や文字列中の dotted path は見ない。Sigma の `$where` ルール（`be88336f`、`web.sqli` に重複扱い）とは別に鳴る |
| `web.proto_pollution` | JavaScript のプロトタイプ汚染（`{"__proto__":{"isAdmin":true}}`、`?__proto__[x]=1`、`constructor[prototype]`） | T1190 | high / medium | `proto.dunder_proto`(high: `__proto__` が JSON キーまたはパラメータ名の一部), `proto.constructor_prototype`(high: パラメータ名で `constructor` の直後に `prototype`), `proto.constructor_prototype_keys`(medium: 1 つの JSON に `constructor` と `prototype` の両キー。キーは平らな一覧なので隣接は分からない)。値（lodash `set` に渡す `"__proto__.x"` 等）・URL パス・Cookie は見ない。RSC Flight 経由の `$1:__proto__:then` は `web.rsc_action_abuse` |
| `web.mass_assignment` | 書き込み要求の権限系フィールド（`{"role":"admin","isAdmin":true}` を PATCH。OWASP API3） | T1190, T1068 | **low**（既定）/ medium | `mass_assignment.privileged_field`(low), `mass_assignment.privileged_field_with_other_sign`(medium)。**フィールド名だけ**を見る（値は見ない・保存しない）ので、管理画面やサインアップの hidden `role` と区別できない。そのため既定は low で、(a) 同じ要求に NoSQL 演算子・`__proto__` がある、または (b) 同じ主体（キャンペーン→セッション→IP。`web_api_common.actor_key`）が `api_signal_window_seconds` 以内に別の API 攻撃（`web.nosql_injection` / `web.proto_pollution`）を出していたときだけ medium。(b) は「その検知より後の要求」からで、遡って上がらない。POST / PUT / PATCH のみ（GET の `?role=` は絞り込みとして対象外）。`mass_assignment_fields`（大小・`_` `-` 無視）で自分の API が使う名前を外す・足す、`mass_assignment_severity` を medium にして常時 medium にもできる |
| `web.graphql_abuse` | GraphQL の配列バッチ・エイリアス洪水（1 要求にログイン試行を詰めてレート制限・ロックアウトを回避） | T1110, T1499.003 | medium / high | `graphql.batch`（配列ボディの GraphQL 操作が `graphql_max_batch`（既定 20。Apollo のバッチは既定で最大 10）超）, `graphql.aliases`（1 操作内で**同じフィールド**へのエイリアスが `graphql_max_aliases`（既定 15）超。フィールドごとに数えるので、別々のフィールドに数個ずつ別名を付ける通常のページクエリは鳴らない。`(`・`{`・`@` が続くエイリアスだけ数える = スカラーのエイリアス洪水は見ない）。ログイン・認証・OTP・パスワードリセット・クーポン等の語（`details.authentication_operation`）が含まれると high。Gate の捕捉（既定約 4 KiB）で切れて JSON として読めないときは、残ったテキストの GraphQL 文書らしい `"query"` の数（下限。`details.body_truncated`）で数える。**既定のしきい値は実測ではない推定（`TODO(verify)`）**。GraphQL イントロスペクションは Sigma `ai_graphql_introspection` と `ai.semantic_recon` が扱う |
| `web.open_redirect` | リダイレクト先パラメータの外部 URL・フィルタ回避の書き方（`?next=//evil/`、`returnUrl=https://evil/`、`/\evil`） | T1190, T1566.002 | medium / low | `open_redirect.bypass_spelling`(medium: `//host` と、ブラウザが同じに解釈する `/\host` `\/host` `\\host` `/<TAB>/host` `https:///host`、`https://信頼ホスト@evil` のユーザー情報), `open_redirect.external_url`(low: Host と違う絶対 URL)。**名前がリダイレクトらしいパラメータだけ**（`redirect_params`。素の `url` / `link` は共有ダイアログ・リンクアウト・SSRF 系と区別できないので既定に入れない）。OAuth の `redirect_uri` は絶対 URL が仕様なので、普通の絶対 URL は無視（回避の書き方は medium）。許可するホストは要求の Host と `redirect_trusted_hosts`（親ドメイン一致）。リバースプロキシで Host が書き換わる構成では公開名を `redirect_trusted_hosts` に入れる。`https:evil` / `https:/evil`（基準 URL に依存。`TODO(verify)`）・パスに埋めた URL・DOM 型は見ない |
| `web.crlf_injection` | 応答ヘッダ注入・HTTP レスポンススプリッティング（`%0d%0aSet-Cookie:`） | T1190 | high / medium | 共通のデコード後（`%0d%0a`・`%0a`・`\r\n`・Unicode の代替文字 U+560A U+560D・U+2028/2029・NEL）に「改行 + ヘッダ名 + `:`」または「改行 + `HTTP/1.x 200`」。`crlf.strong_header`(high: Set-Cookie / Content-Type / Content-Length / Transfer-Encoding / CSP / ステータス行。パス・クエリ・Cookie・ヘッダ・ファイル名・フォーム/JSON の値), `crlf.header`(medium: Location / Refresh / Link / Access-Control-* / X-* 等。**ボディでは見ない**: メッセージ欄の「Location: Tokyo」は普通の文章)。改行だけ（`%0d%0a` 単独・ログ偽造）は見ない。multipart のパートと、パラメータに分解できない本文全体は見ない |
| `web.host_header_poisoning` | Host / X-Forwarded-Host 等の汚染（パスワードリセット汚染・キャッシュ汚染） | T1190, T1557 | medium | `host_header.malformed`(`Host` や上書きヘッダ（`X-Forwarded-Host` `X-Host` `X-Original-Host` `X-HTTP-Host-Override` `X-Forwarded-Server` `Forwarded: host=`）が `名前[:ポート]` でない: `@` `/` `\` `?` `#` 空白・引用符・`%`・スキーム・数字でないポート。Gate が `[REDACTED:email]` にした Host も `@` を含んでいたので含める), `host_header.forwarded_mismatch`(上書きヘッダの値が Host と違う。**クライアントが付けた**とみなせる Gate イベント（`gate.*` で `gate.peer_ip` ラベルが無い = 信頼プロキシ経由でない）、または `host_allowed` があって値がその外のとき。許可リストが無いアクセスログ系（前段のプロキシ自身が付ける）は鳴らさない), `host_header.unknown_host`(`host_allowed` があって Host がその外)。リセット・招待・登録系のパスなら `reset_path` タグと `details.reset_like_path`（重大度は medium のまま）。前段のプロキシを `gate.trusted_proxies` に入れていない構成では、そのプロキシ経由の全要求が mismatch になる: 信頼プロキシに設定するか `host_allowed` に自社のホスト名を入れる。HTTP/2 の `:authority` と Host の不一致はセンサーが記録しないので見えない（`TODO(verify)`）。Host の重複は `web.header_anomaly` |
| `web.dangerous_upload` | サーバーが実行しうるファイル名のアップロード（`shell.php`、`a.jpg.phtml`、`a.php.jpg`、`.htaccess`） | T1505.003, T1190 | high | multipart の各パートの `filename="..."`（ビュー既存の解析）に加え、ビューが読まない `filename*=UTF-8''...`（RFC 5987）と引用符なしも読む。`upload.script_extension`(0.75: 最後の拡張子が `upload_dangerous_extensions`（php 系・phtml・phar・jsp 系・asp/aspx/ashx/asmx/ascx/asa・cfm・shtml）), `upload.double_extension`(0.85: スクリプト拡張子が最後以外にある `a.php.jpg`), `upload.evasive_spelling`(0.85: NUL・末尾の `.` / 空白・`::$DATA`・`;`（IIS 6）を除くとスクリプト拡張子), `upload.server_config_file`(0.8: `.htaccess` `.user.ini` `.htpasswd` `web.config` `php.ini`), `upload.nul_byte`(0.8)。`.pl` `.py` `.cgi` `.cer` は正規のアップロードが多いので既定の一覧に入れない。開発者向けのファイル管理画面（`Default.aspx` を置く等）では正規でも鳴るので、一覧から外すか対象アプリで無効化する。内容（マジックバイト・Content-Type）は見ない（`<?php` は `web.lfi_rfi`、NUL を拡張子の前に置く形は `web.path_traversal` も別に鳴る）。JSON / クエリで渡すファイル名は見ない |
| `web.jwt_header` | 読める JWT のヘッダが偽造用の形（#50 c） | T1190, T1550.001 | high | `Authorization` / `Proxy-Authorization` と、全ての検査対象の値（クエリ・フォーム・JSON の値・Cookie・他のヘッダ）に含まれる JWT の **ヘッダ部だけ** を base64url + JSON として読む（`tokiwa.payload_shapes.jwt_classes`。ペイロード・署名は読まない・返さない・保存しない）。`jwt_alg_none`(high 0.8: `alg` が none、大文字小文字無視), `jwt_kid_path`(high 0.8: `kid` がパス: `../`・先頭 `/`・`/dev/null`・`/etc/`・`/proc/`、2 回までのパーセントデコード後), `jwt_kid_injection`(high 0.75: `kid` に引用符・`;`・`|`・`$(`・`union select`・`sleep(` 等), `jwt_key_url`(medium 0.5: `jku` / `x5u` が URL。署名済みの正規トークンが持つ IdP もあるので単独では medium。TODO(verify): どの IdP が出すか), `jwt_embedded_key`(medium 0.5: `jwk` を持つ。`typ` が `dpop+jwt`（DPoP 証明）は除く)。アラートには種類だけを入れる（トークンの文字列は入れない）。Gate が `Authorization` を伏字にする経路では、同じ分類を Gate がマスク前に行い `gate.hidden_signals`（例 `jwt_alg_none@header:authorization`）で届く（上の `web.masked_payload`、medium、`gate` スコープの無いトークンのラベルは無視）ので、この検知器は **伏字にならなかった** 経路（Gate 以外のセンサー、`?x=<署名の空の alg none トークン>` のように伏字パターンに合わない場所）を受け持つ。ヘッダの検査は先頭の 4 トークン・各ヘッダ 2048 文字（base64url）まで |

## 3. レート / 振る舞い検知器（`ctx.window`, 送信元 IP ごと, イベント時刻基準）

| id | 意図 | MITRE | 既定重大度 | 条件（既定値） |
|---|---|---|---|---|
| `web.error_burst` | ディレクトリ総当たり・ワードリストスキャン | T1595.003, T1083 | medium | 60 秒窓で 4xx ≥ 30 件、4xx 比率 ≥ 0.6、異なるパス ≥ 15 |
| `web.credential_stuffing` | ログイン総当たり / クレデンシャルスタッフィング / スプレー | T1110（+.001/.003/.004） | high/medium | ログイン系パス（正規表現）で 401/403 が 300 秒窓に ≥ 10 件。異なるユーザー名 ≥ 4 なら stuffing(high)、それ未満は password guessing(medium)。ユーザー名はハッシュのみ保持 |
| `web.request_flood` | アプリ層 DoS・過剰クローラ | T1499.002 | medium（5 倍超で high） | 10 秒窓で 20 rps × 10 秒 = 200 件以上 |
| `web.bola` | オブジェクト ID の連番列挙（OWASP API1 BOLA / IDOR。`/api/orders/1000..1059`、403 と 200 の混在）（#50） | T1190, T1087 | info〜high（資格情報なしは `bola_unauthenticated_severity`、既定 low） | 同じ**主体**が同じ**ルート**で `bola_window_seconds`（300 秒、イベント時刻）内に見た異なる ID の数。`bola.enumeration_mixed`(medium 0.65: ID ≥ 12 で `bola_denied_statuses`（403・404）が ≥ 3 かつ 2xx が ≥ 2), `bola.enumeration_sequential`(medium 0.55: 数値 ID ≥ `bola_min_ids`（30）で 7 割以上が直前の ID から 5 以内 = カウンタを歩いている。UUID 等は 2 倍の 60), **high 0.8**: 連番で ID ≥ 30 かつ 403/404 が ≥ 5 で、資格情報ヘッダ付き。**上限は資格情報で決まる**（`details.credentials`。良性コーパス L16 でクローラが high・インシデント・rate_limit 提案になったため）: `present` = 窓内のどれかのリクエストで `Authorization` / `Proxy-Authorization` / `Cookie` / `X-Api-Key` / `X-Auth-Token` のどれかに値がある（センサーは値を伏せて名前を残すので判定できる。閾値を越える 1 件だけ Cookie を外しても下がらない）→ 上の水準どおり。`absent` = Gate のイベント（`gate.*`。Gate はこの 5 つを位置に関係なく記録する = `PRIORITY_HEADERS`。前にダミーヘッダを並べても消えない）でどれも無い → **`web.bola_unauthenticated_severity`（`info` / `low` / `medium`、既定 `low`）の重大度・確信度 0.4（medium は 0.55）・`bola.unauthenticated`、high にはならない**（BOLA は認可の欠陥で、ログインしていない相手には越えられる権限が無い。匿名の ID 巡回はクローラ・スクレイパが大半。ただし URL だけで他人のデータに届く場合——連番の請求書 URL、ログイン無しで答える `/users/1234/export` など、認証なしの IDOR——もあり、そういう API では匿名の巡回こそ攻撃。**検知器からはルートがログインを要するかどうか見えない**（`TODO(verify)`）ので、公開カタログが中心の組織は `info`（インシデントを作らず、アラートは残る）、個人情報を返す API がログイン無しで開いている組織は `medium` を選ぶ。1 つの公開ルートだけなら `bola_exclude_path_regex`）。`unknown` = リクエストヘッダを記録しないソース（nginx / Zeek のアクセスログ）→ 最大 medium。解析用 Cookie だけでも資格情報とみなす（値が伏字なので区別できない）。同じ（主体, ルート）は水準が上がるか 1 窓たつまで再発報しない。ルート = 数値・UUID・16 進 16 文字以上のセグメントを `{n}` / `{id}` にしたパス（`path_key` は 3 セグメントで切れて ID を失うので別に作る。最大 10 セグメント）+ メソッド + ID らしいクエリ（`?id=` `?order_id=`）。**主体 = キャンペーン（ADR-0008 C）→ セッション → 送信元 IP**（`web_api_common.actor_key`）。**ADR-0008 / アクター単位の方針（P7）の限界をそのまま受ける**: 同じ NAT・同じクライアント指紋は 1 主体になり（正規利用者が各自の注文を開くだけでも ID が並ぶ。連番条件としきい値がそれを抑える）、アドレスと指紋を毎回変える相手は束ねられない。アプリ側の利用者は見えない（Authorization・Cookie は伏字）。状態はメモリ上で、`bola_max_tracked`（4096 組、古い順に捨てる LRU）× 1 組 256 ID が上限、再起動で消える。誤検知: 公開カタログ・アーカイブのクロール（`/product/1..500`）・`/page/1..40` のページ送りは連番列挙と区別できない（Cookie なしなら `bola_unauthenticated_severity`（既定 low）、ログイン後の画面なら medium。`bola_exclude_path_regex` で除く）。窓より遅い列挙・順序がバラバラの列挙は見ない。**しきい値は実測ではない推定（`TODO(verify)`。評価データに BOLA の場面がまだ無い）** |

発報後は送信元ごとに 1 窓分沈黙し（クールダウン）、継続中の攻撃はエンジンの fingerprint 重複排除で 1 アラートの
`count` 増加として表れる。

### 3.1 接頭辞内のアドレス回転（`detect/detectors/net_prefix_rotation.py`、#201）

| id | 意図 | MITRE | 既定重大度 | 条件（既定値） |
|---|---|---|---|---|
| `net.prefix_rotation` | /64 を持つ IPv6 の主体が要求ごとにアドレスを替えて、アドレス単位の制限・遮断をすり抜ける（自動化ツールの兆候） | なし（TODO(verify): 対応する技術の選定） | **観察モード（既定）: info**。`prefix_rotation_observe_only=false` で low（しきい値の 4 倍に達すると同じアラートが medium に上がる） | 同じ IPv6 /64 の **異なるアドレス** が 600 秒窓に ≥ 16 個 |

- 接頭辞はサーバー側の enricher（`tokiwa.enrich.ip_prefix`）が付ける `source.ip_prefix`（検知器自身は保存された値を読まず、`source.ip` から同じ関数で計算する）（IPv4 は /24、IPv6 は /64。長さは
  `detection.campaign_prefix_v4/v6`）。**Gate や送信側が付けた値は破棄**する（ingest だけのトークンでも偽造できるため。#40 と同じ系統）。
  検知器は IPv6 だけを見る（IPv4 の /24 に多数のアドレスがあるのは NAT・共有レンジで普通）。
- 1 つの端末は普通 1 個から数個のアドレス（固定 + 一時アドレス）しか使わない。それが 10 分に 16 個以上というのは、アドレスを
  回すソフトウェアである可能性が高い、というだけで、攻撃だと断定するものではない。**数値は出発点であって実測ではない**
  （TODO(verify): 実トラフィックで調整）。
- **観察モード**（`detection.prefix_rotation_observe_only`、既定 `true`。PR #243 レビューの判断 3B）: 数値を実測していないので、既定では**すべてのアラートが info**。info はインシデントを作らず、トリアージも提案を出さず、LLM トリアージも走らないが、アラートは保存され一覧に出る。`details.severity_if_enforced`（しきい値で `low`、4 倍で `medium`）に「有効にしていたらこの重大度だった」を、`details.distinct_addresses` に観測したアドレス数を残し、タグ `observe_only` が付く。4 倍に達したときの 2 件目は、info 同士の統合では最初の行の `details` が残るため、観察モードでは fingerprint の末尾に `|4x` を付けた別の行になる（両方の水準がデータに残る）。しばらく観察し、共有 /64 が出るなら `prefix_rotation_min_addresses` を上げるか許可リストに入れ、数値が合ったら `TOKIWA_DETECTION__PREFIX_ROTATION_OBSERVE_ONLY=false` で有効にする（low / medium）。
- 誤検知: 多数のホストを収容する /64（NAT の無い社内・キャンパス LAN、/64 を共有するホスティング、モバイル網のゲートウェイ）。
  `detection.prefix_rotation_min_addresses` を上げるか、その範囲を許可リスト（`POST /alert-suppressions` の `source_cidr`。
  アラートの `source_ip` は最後に見たアドレス）に入れる。調整: `prefix_rotation_enabled` / `prefix_rotation_window_seconds` /
  `prefix_rotation_min_addresses` / `prefix_rotation_observe_only`。
- 対処: 検知器自身は何も提案しない。トリアージが遮断等を勧めた場合、証拠に同じキャンペーンのアドレスが `triage.campaign_min_ips` 以上あれば
  **/64 で 1 件**の提案にまとまり、範囲の提案は **自動承認されない**（ADR-0008 C、`response.auto_approve_enabled` を有効にしても人が決める）。
  ルール判定のトリアージは high 以上でしか提案しない（この検知器は medium まで）。
- 状態はプロセス内メモリ（再起動で消える。そのあと 1 窓ぶん気付くのが遅れる）。追跡する /64 は最大 20,000、1 つの /64 あたり最大 2,048 アドレス
  （超えたら最近見ていない順に捨てる＝単一アドレスの /64 を大量に送られてもメモリは増えないが、捨てられた /64 の数え直しが起きる）。

### 3.2 ASN の表示（`enrich/asn.py`、#250。検知ではなくエンリッチ）

- 運用者が置いた IP→ASN の CSV を `detection.asn_csv_files` に列挙すると、サーバー側の enricher（`tokiwa.enrich.asn`、順序 56）が
  `source.asn` / `source.asn_org` を埋める。**TOKIWA は ASN データを同梱せず、ダウンロードもしない**。データのライセンスの遵守は運用者の責任で、
  `detection.asn_attribution` に書いたクレジット行は UI がデータの横に表示する。**Gate や送信側が付けた `asn` / `asn_org`
  は両側とも破棄**する（`ip_prefix` / `campaign_id` と同じ原則。ファイル未設定でも破棄する）。
- 対応形式は IP2Location LITE ASN の CSV（IPv4 / IPv6。ヘッダ無し、引用符付きの 5 列
  `"開始(整数)","終了(整数)","CIDR","ASN","AS 名"`。割り当ての無い範囲は ASN 列が `-` で、読み飛ばす）。アドレスの種類は行ごとに CIDR 列の
  `:` の有無で決めるので、IPv4 と IPv6 のファイルを並べて指定できる。
  - Issue #250 のコメント（IP2Location の社員、開示あり）によれば、ライセンスは CC BY-SA 4.0（同梱・表示には ip2location.com への
    クレジットが必要）、更新は毎月 1 日と 15 日、入手は無料登録後（TODO(verify): 一次情報で未確認。ライセンス・形式・更新頻度は配布元で確認すること）。
- 読み込み: 起動時に 1 回、スレッドで解析（イベントループを止めない）。ソート済みの `array` 列 + `bisect`（IPv4 4 バイト列、IPv6 は 64 ビット 2 本ずつ、
  AS 名は共有）で、数十万行でも行ごとのオブジェクトを作らない。ファイルの更新時刻・サイズが変わると再読み込み（約 60 秒ごとに確認）。不正な行
  （列数・整数・範囲・ASN の範囲）と、先に載った範囲と重なる行は**読み飛ばして件数だけ**ログに出す（行の中身は出さない）。置き換えは
  原子的に（別の場所に書いて `mv`）。
- ファイルが無い・読めない場合は **起動を止めず**（表示専用の機能で監視を止めるほうが害が大きいため）、ERROR を起動時と変更のたびに 1 回ログに出し、
  ASN は空のまま、`asn-groups` は `available=false, reason=load_failed` を返す。再読み込みに失敗しても、直前に読めたテーブルは残す。
  `tokiwa.enrich.asn.status()` が件数と状態を返し、ログイン済みの `/health` の `checks.asn` に出る（設定したファイルが読めないと `degraded`。未設定・読み込み中は degraded にしない。パスや行の中身は出さない）。
- **表示専用（2026-12-10 の判断）**: ASN は相関キー（`correlate`）にならず、インシデントを統合せず、対処提案（`ActionType` の対象）にも使わない。
  1 つの ASN には無関係な利用者が数百万いる。`GET /api/v1/incidents/{id}/asn-groups` と、インシデント詳細の「ASN ごとの送信元」カードが
  同じ ASN のアドレスを並べるだけ（/24 をまたぐ回転を目で追えるようにする）。注意: `triage.evidence` はすでに `asn_org` を
  （信頼しないデータの封筒の中で）LLM に見せる。AS 名は AS の登録者が決める自由文なので、そのまま信用しないこと。
- Sigma のフィールド別名 `source.as.number` / `source.as.organization.name` は `source.asn` / `source.asn_org` に対応している（enricher の後に評価）。

## 4. 設定（`detection.web`、env 例 `TOKIWA_DETECTION__WEB__FLOOD_MAX_RPS=50`）

| キー | 既定 | 説明 |
|---|---|---|
| `max_inspect_chars` | 8192 | フィールドごとに検査する先頭の文字数（§1.2.3） |
| `inspect_tail_chars` | 4096 | フィールドごとに検査する末尾の文字数。`max_inspect_chars` + これまでのフィールドは全体を検査し、超えたら先頭と末尾だけ（間は未検査）。0 = 先頭だけ。Gate の `capture_field_chars` / `capture_tail_chars` はこれ以上にしておく（#185） |
| `max_params` / `max_headers` | 64 / 64 | パラメータ・Cookie / ヘッダを個別に検査する数。超えた分はまとめて検査（§1.2.1） |
| `max_json_leaves` / `max_json_depth` | 128 / 16 | JSON の文字列リーフを個別に検査する数 / 深さ。超えた分はまとめて検査 |
| `max_multipart_parts` | 32 | multipart のパートを個別に検査する数。超えた分はまとめて検査 |
| `max_decode_rounds` | 8 | 1 つの値に対する URL / HTML / JS のデコードの最大ラウンド数（安定したら早く止まる。#89 で 3 → 8） |
| `inspect_custom_headers` | true | アプリ固有ヘッダ（`header_custom`）を注入系の検知器でも検査する（#53）。false で従来の挙動（既知の反射ヘッダだけ） |
| `extra_framing_headers` | `[]` | 注入系の検知器で検査しないヘッダ名の追加（小文字。末尾 `*` で前方一致、例 `x-internal-*`）。値が不透明・自動生成のヘッダで誤検知するときに使う。Log4Shell 等は引き続き検査する |
| `header_count_low` / `header_count_medium` | 40 / 64 | `web.header_anomaly` のヘッダ行数のしきい値（超えたら low / medium。0 でその段を無効）。ブラウザは 10〜25 行程度（Client Hints を全部要求すると増える）、CDN・ロードバランサが 1 段ごとに数行足す |
| `error_burst_window_seconds` / `_min_errors` / `_min_ratio` / `_min_unique_paths` | 60 / 30 / 0.6 / 15 | error_burst |
| `login_path_regex` | login, signin, auth, session, token, wp-login.php, xmlrpc.php, j_security_check ... | ログイン系パス（大小無視）。不正/2000 文字超の正規表現は既定値にフォールバック |
| `credential_window_seconds` / `_fail_statuses` / `_min_failures` / `_min_unique_users` | 300 / [401, 403] / 10 / 4 | credential_stuffing |
| `flood_window_seconds` / `flood_max_rps` | 10 / 20 | request_flood |
| `allowed_methods` | GET HEAD POST PUT DELETE PATCH OPTIONS | rare_method の許可リスト（WebDAV 環境では PROPFIND 等を追加） |
| `api_signal_window_seconds` | 600 | 弱い API 検知（`web.mass_assignment`）が「同じ主体が直前に別の API 攻撃の形を出した」と数える時間（イベント時刻） |
| `nosql_operators` / `nosql_credential_fields` / `nosql_generic_severity` | 演算子 25 種 / パスワード・トークン系 18 種 / low | `web.nosql_injection` の認識する演算子、認証情報とみなすフィールド名（`_` `-` と大小は無視）、演算子単体の重大度（low または medium） |
| `mass_assignment_fields` / `mass_assignment_severity` | role, roles, isAdmin, admin, isSuperuser ... 15 種 / low | `web.mass_assignment` が見るフィールド名（大小・`_` `-` 無視）と、単独のときの重大度（low または medium） |
| `graphql_max_batch` / `graphql_max_aliases` | 20 / 15 | `web.graphql_abuse`: 配列 1 要求の操作数 / 1 操作内で同じフィールドへのエイリアス数。超えたら発報 |
| `redirect_params` / `redirect_trusted_hosts` | next, redirect_to, returnUrl, continue, goto ... 24 種 / `[]` | `web.open_redirect` が見るパラメータ名（大小・`_` `-` 無視）と、リダイレクト先として許すホスト（要求の Host のほか。親ドメインで一致） |
| `host_allowed` | `[]` | `web.host_header_poisoning`: このアプリが受けるホスト名（完全一致または親ドメイン。ポートは無視）。空 = 許可リストなし（Gate がクライアント由来と判断した `X-Forwarded-Host` の食い違いだけ検知） |
| `bola_window_seconds` / `bola_min_ids` / `bola_min_ids_mixed` / `bola_denied_statuses` | 300 / 30 / 12 / [403, 404] | `web.bola`: 窓（秒）/ 連番列挙とみなす異なる ID の数 / 403・404 と 2xx が混ざるときの数 / 「拒否」とみなすステータス |
| `bola_unauthenticated_severity` | `low` | `web.bola`: 資格情報ヘッダが 1 つも無い呼び出し元（Gate のイベントのみ）の列挙の重大度。`info` = 公開カタログ向け（インシデントなし）、`low` = 既定、`medium` = ログイン無しで個人情報を返す API がある組織向け（確信度 0.55）。high にはならない |
| `bola_exclude_path_regex` / `bola_max_tracked` | `""` / 4096 | `web.bola`: 数えないルート（大小無視。公開カタログのクロール等。不正な正規表現は無視）/ メモリに持つ（主体, ルート）の上限（LRU） |
| `upload_dangerous_extensions` | php 系・phtml・phar・jsp 系・asp/aspx 系・cfm・shtml など 27 種 | `web.dangerous_upload` がサーバー側スクリプトとみなす拡張子（ドットなし・小文字） |

個別の検知器の有効/無効は `detection.disabled_detectors` または detectors API（sigma タスク）で切り替える。

## 5. 誤検知抑制と性能

- 同梱 Sigma の web ルール（`rules/sigma/web`）は同じイベントで同じ種類の `web.*` が発報したらそちらに合流し、`web.*` が
  有効なのに沈黙したときは low に下がる（重複発報とネイティブの抑制のすり抜けを防ぐ。#76、docs/detection/sigma.md §5.1）。

### 5.1 誤検知のフィードバックと許可リスト（#166 / #173）

全検知器のアラートに効く（`web.*` に限らない）。テーブル `alert_suppressions`、ロジックは `detect/suppress.py`、適用は
`DetectionEngine.persist`（重複排除の前）。

- **誤検知（false_positive）**: アラートを `false_positive` にすると（`PATCH /alerts/{id}`）、そのアラートの指紋で
  `detection.fp_suppress_hours`（既定 168 時間。0 = 自動では作らない）抑制する。指紋 = ルール ID + 正規化した一致内容
  （`web.*`: 一致した署名 ID の集合・location・パラメータ名、Sigma: 真になった selection の集合）+ パスの route key（`path_key`）
  + 送信元 IP（/32・/128）。後続の draft がこれと同じルール・route・送信元で、署名 / selection が **部分集合** かつ重大度が元のアラート
  以下なら、新しいアラートを作らず元のアラートの `count`・`last_seen`・証拠に加算する（bus に流さないのでトリアージ・通知・
  インシデント再紐付けは起きない）。新しい署名・別パラメータ・重大度の上昇は新しい証拠として通常どおり発報する。
  `suppress: false` で作らない、`suppress_hours` / `suppress_permanent` で期間、`suppress_any_source: true` で送信元を問わない
  （広げると同じ route・パラメータへの攻撃も抑えるので注意）。状態を `false_positive` 以外に戻すと抑制は解除される。
- **許可リスト（allowlist）**: 許可済みの脆弱性診断・負荷試験のために、送信元 CIDR（必須。IPv4 は /8、IPv6 は /32 より狭いこと）と
  期間（必須。`detection.allowlist_max_hours` 既定 720 時間まで）を宣言する（`POST /alert-suppressions`、admin のみ）。任意でルール ID・
  パスを絞れる。`downgrade`（既定）はアラートを info・状態 acknowledged・タグ `allowlisted` で記録し bus に流さない（トリアージ・
  通知・インシデント・対処提案に乗らない）。`suppress` は記録せず件数だけ数える。ルールを絞らない許可リストはデセプションや
  AI 判定のアラートも静かにする（期間付きで、一覧・解除は API / 監査ログで追える）。
- **経路例外（送信元を問わない許可リスト。ADR-0012 S3）**: `source_cidr` を省き、**`rule_id` と `path` の両方**を指定すると、
  どの送信元にも効く「この経路のこのルールは出さない」例外になる（CMS・コード共有の 1 機能の誤検知を、検知器をサイト全体で
  止めずに抑える。`web_xss.py` の docstring が案内する仕組み）。任意で `location`（`query` / `body` / `header` / `path` / `cookie` …
  検知器が `details.location` に記録する値）と `param`（パラメータ名・ヘッダ名。大文字・小文字を区別）で絞れる（`match` に保存）。
  縛り: admin のみ・監査ログ・**`hours` 必須**（上限は `detection.allowlist_max_hours`）・**`rule_id` 必須**（全ルールの例外は作れない）・
  **`deception.*` と `ai_canary` を含むルール ID は 422 で拒否し、照合時にもデセプション / カナリアのアラートには効かない**（罠の値は
  良性の利用者が持たないので、ここを静かにすると攻撃者が罠を無効にする経路になる）。`location` / `param` を指定した例外は、アラートの
  最上位の一致と `details.matches`（最大 5 件）の**すべて**が範囲内のときだけ効く（同じ要求の別のパラメータにも payload があれば
  アラートになる。6 件目以降の一致は記録されないため見えない: `TODO(verify)`）。ヒットは従来どおり件数に数える。route key は
  `path_key`（数字・ID は `{n}` / `{id}` にまとまり、最大 3 セグメント）なので、指定したパスより広い範囲に効くことがある。
  送信元 CIDR つきの許可リスト（診断・負荷試験）は従来どおりで、デセプションにも効く（運用者が宣言した診断元だけ）。

- 正常トラフィック fixture（`backend/tests/detect/fixtures/web_benign.json`: "select" を含む検索、アポストロフィ、
  `fields=name|id`、リッチテキスト JSON、JSON-LD の `@type`、XHTML DOCTYPE、正規の Next.js Server Action、
  開発者ブラウザの `Referer: http://localhost:3000/` 等）で web.* が 1 件も発火しないことをテストしている。
- すべての正規表現は `web_common.rx()` 経由で登録され、`test_web_perf.py` が 4 KiB の敵対的入力で全件を実行する
  （1 パターンの最悪 ~10 ms / 予算 250 ms）。署名作者向けルールは `web_common.py` の docstring 参照。
- 性能: fixture 混在で全 web 検知器合計 ~0.2 ms/イベント（開発コンテナ実測。テストの予算は 5 ms）。
  検知器ごとにビュー単位の結合プリフィルタ正規表現を 1 回だけ当て、ヒット時のみ個別署名を評価する。

## 6. 既知の限界

- **ボディが見えないログ**（nginx/caddy アクセスログ）では body 由来の検知（JSON/フォーム内の SQLi、XXE、
  デシリアライズ、RSC）は不可能。Gate（全 HTTP 捕捉）が前提。Gate は既定でボディの先頭 4 KiB + 末尾 4 KiB、パス・クエリ・ヘッダ値の先頭 8192 + 末尾 4096 文字を捕捉する（#185。`gate.capture_*`。サーバーの検査範囲と同じ値）。それより間にあるものは、Gate が種類だけラベル（`gate:hidden_signals`）にする。
- センサーが**正規化済みパス**（nginx `$uri`）を記録すると、パス中のトラバーサルやエンコード回避は見えない。
- Gate のマスキングで Cookie / Authorization / `password=` 等の値は `[REDACTED:...]` になる。Cookie 内の
  シリアライズオブジェクトや password 欄の SQLi は検知できないことがある。メールアドレスのマスクにより
  credential_stuffing のユーザー名多様性は過小評価されうる（`details.username_unknown` に件数）。
- 字句的な検知である: DNS 名が内部アドレスに解決される SSRF（rebinding, nip.io 等）、未知のエンコード、
  意味的に等価な書き換えは見逃しうる。逆に、セキュリティ解説記事の投稿や CMS のリッチ HTML（iframe,
  `javascript:void(0)`）、SQLi について質問するチャット本文は誤検知しうる（medium 以下が中心）。
- レート系はプロセス内メモリで、再起動で 1 窓分失われる。NAT/プロキシ配下の共有 IP は閾値に達しやすい
  （Gate で X-Forwarded-For を信頼する設定にするか閾値を上げる）。ログイン失敗を 200 で返すアプリは検知不可。
- JWT（#50 c）はヘッダ部だけを見る。署名・ペイロードは読まないので、署名検証をすり抜ける **形** の検知であり、トークンが有効かどうかは分からない。
  Gate が取り込み範囲より後ろの本文に流れる途中で行う分類（`body_beyond`）は JWT を扱わない（従来の分類のみ）。ヘッダの JSON が 4 KiB を超える・先頭が `ey` / `ew` でない（空白始まり等）トークンは見逃す。
- `web.rsc_action_abuse` の内部フィールド名・Action ID 形式は公開 PoC 由来（`TODO(verify)`、§7）。
- ユーザー設定の `login_path_regex` は ReDoS 検証の対象外（パス長 2048 で切って照合）。

## 7. TODO(verify)

- CVE-2025-55182: `resolved_model` / `_response` / `_formData` / `_prefix` / `_chunks` 等のフィールド名は、
  2025-12 に公開された PoC の形に基づく。修正版 react-server-dom-webpack のソースと照合すること。
  Next.js の Action ID 形式（40 文字以上の 16 進）もバージョン差を確認すること。
- スキャナのマーカーヘッダ（Acunetix-Aspect*, X-WIPP, X-Scan-Memo, X-RequestManager-Memo, X-Request-Memo）と
  Nessus のマーカー文字列 `nessus_is_probing_you` は一次資料で未確認。
- MITRE の付与（例: rare_method → T1595）は暫定。ATT&CK の最新版と照合すること。
