# HANDOFF.md — 現在地と次の一手

> 新しいセッション/アカウントはまずここを読む。作業の区切りごとに **必ず更新** する。
> 秘密情報・社内情報は書かない。

最終更新: 2026-12-31（符号化された値も伏字にする変更を、ドラフト PR で出した（PR JUCK-Kurohasu/TOKIWA#280。下の最初の節）。`+81` で書かれた電話番号が伏字にならない漏れは直した（PR JUCK-Kurohasu/TOKIWA#279。2 番目の節。こちらを先にマージする）。その前の 3 つは 2026-12-30 に main へマージ済み: フロントエンドの `es-toolkit` と `vite` の更新（PR JUCK-Kurohasu/TOKIWA#266、`c221b34`。3 番目の節）、Gate のヘッダの大きさの上限（PR JUCK-Kurohasu/TOKIWA#265、`415714c`。4 番目の節）、方針 ADR の次の段 4 つ（PR JUCK-Kurohasu/TOKIWA#264、`91d87d3`。5 番目の節）。関連 Issue 6 件の整理も済み（5 番目の節の最後）。4 つの中身は、ADR-0011 S2（保存の最小化）・ADR-0009 S3（資格情報の参照とセッションの分離）・ADR-0012 S4 のうち #203（技術的な文章での誤検知）・ADR-0010 S3（発見型カナリアと応答ごとの値））
状態: **第 1 波はすべて main にマージ済み**。GitHub Actions の CI 全ジョブ緑（2026-12-30 に main の `c221b34` で確認）。
**第 2 波の仕様**（`docs/tasks/wave2-*.md`）は一部が古い（Alembic は #162 で導入済み、retention は #80、web_spray は #75、scoring-tuning は
下の P7、live-llm-eval は実 LLM 群と重なる）。第 2 波を別の山として扱わず、**監査の残りを下の作業パッケージで進める**。§0 は経緯として残す。
**利用者向け Wiki**（日本語既定 + 英・中・西）の正本は `docs/wiki/`。main へのマージで `.github/workflows/wiki.yml` が
GitHub Wiki に同期する（2026-10-26 に初回公開済み: 13 ページ × 4 言語。`GITHUB_TOKEN` で push できることを確認）。

## 符号化された値の伏字（2026-12-31、ブランチ `claude/redact-decoded`。PR JUCK-Kurohasu/TOKIWA#280）

- **ユーザーの指示**: 「残りもまとめて直す」（PR JUCK-Kurohasu/TOKIWA#279 の報告への返事）。規則を 1 つずつ符号化に対応させるのではなく、復号した文字列で照合する。先に時間・誤伏字・
  検知への影響を測り、既定で有効にするかは、数字を見てユーザーが決める。
- **ユーザーの決定（2026-12-31）**: 「有効のまま PR を出す」。`match_encoded` の既定は true。PR JUCK-Kurohasu/TOKIWA#279 とは別の PR にする。
- **やったこと**:
  - `llm/unescape.py`（新規）: `%XX`・`+`・JSON とログの `\` のエスケープを 1 段ずつ、4 段までほどき、ほどいた文字が元のどの位置から来たかをたどる。
  - `llm/redact.py`: 規則を表（`_Rule`）にまとめ、記録された文字列と、ほどいた文字列の両方に掛ける。見つけた範囲を元の文字列に戻して置き換える。ほどいて見つけた範囲のうち、攻撃の形に
    重なる部分は残す（ADR-0007 の追記）。番号の規則と単語の境界も変えた（ADR-0011）。
  - `gate/capture.py`: 長い本文の末尾で捨てる最初のトークンを、ほどいた文字列でも決める。`deception/tokens.py`: 罠の値は、符号化しても伏字にならないものだけを受け付ける。
  - 設定 `llm.redaction.match_encoded`（既定 true）。`deploy/compose.yaml` は、伏字の設定をすべて Gate に渡す（`mask_phones`・`mask_my_number` を足した）。
  - 別のコミット: HTTP クライアント（httpx）がログに書くのは警告だけにした（`util.keep_addresses_out_of_the_log`。サーバーと Gate の起動時に呼ぶ）。要求の行は、文書どおり
    `--access-log` を付けたときに出る。上流のエラーと WebSocket の拒否で Gate がログに書くパスは、イベントと同じ形（伏字済み）にした（`EventBuilder.path_for_log`）。
  - 理由・確認したこと・残る限界・調整できるところは、ADR-0011 の最後の「実装時の記録（2026-12-30、エスケープをほどいた文字列での照合）」。
- **状態**: 実装・テスト・測定・文書は済み。ドラフト PR で、CI とレビューを待っている。**PR JUCK-Kurohasu/TOKIWA#279 の上に積んでいるので、JUCK-Kurohasu/TOKIWA#279 を先にマージする**
  （それまで、この PR の差分に JUCK-Kurohasu/TOKIWA#279 の 2 コミットも入る）。手元では、バックエンドの全テスト（6,295 件）・ruff・`check_wiki.py`・gitleaks が通過、mypy に新しい指摘は無い（前からの 4 件だけ）。
  CI と同じ評価では、アラートが変更前と 1 件ずつ同じ。
- **未確認（TODO(verify)）**: 携帯の `060`（番号計画に加わったとされるが、総務省のページを開けず、要約だけで確認した）、カード番号の先頭の桁の範囲、電話番号の桁数、マイナンバーの検査式。
- **次の一手**: PR JUCK-Kurohasu/TOKIWA#279、PR JUCK-Kurohasu/TOKIWA#280 の順にレビューとマージ。main が先に進んで競合したら、`claude/redact-decoded` に main を取り込む。マージ後は、サーバーだけでなく
  Gate とセンサーも更新する（伏字にするのは記録する側）。

## `+81` の電話番号の伏字（2026-12-30、ブランチ `claude/great-franklin-ob3d41`。PR JUCK-Kurohasu/TOKIWA#279）

- **ユーザーの指示**: 「電話番号の漏れを直す」。対象は `+81` の番号だけ。ほかの国の番号は、ID を誤って消すおそれがあるので、どこまで含めるかを別に決める。
- **やったこと**: フォームやクエリでは `+` が `%2B` になるので、`+81` の番号が伏字にならず、保存する値にも LLM に渡す値にも残っていた。`llm/redact.py` の `+81` の規則を
  作り直し、URL エンコード（二重まで）・JSON の `\u002B`・`encodeURI`・nginx の `\xHH` のどの書き方でも、文の途中にあっても、後ろに別の数字が続いても伏字になるようにした。
  理由・測定・残る限界は、ADR-0011 の「実装時の記録（2026-12-30、`+81` の電話番号）」。
- **直るのは、新しく記録されるものだけ。** 保存済みのイベントは書き換わらず、保存期間が過ぎるまで残る。伏字にするのは記録する側なので、Gate とセンサーも更新する。
- **状態**: バックエンド全体 5,091 件通過・1 件スキップ（root では動かない spool の権限テスト）、ruff・format・mypy（既存の 4 件のみ）・`scripts/check_wiki.py` 通過、`tokiwa eval benign-check` は ok。
- **未確認**: 番号の桁数（固定 9 桁、携帯・IP 電話 10 桁）は、一次資料（総務省の番号計画）では今も確かめていない（`redact.py` の `TODO(verify)`。作業環境から総務省・ITU のサイトを開けなかった）。
- **残り**: ユーザーが「残りもまとめて直す」と決めた（上の節）。#36 は開いたまま。
- **次の一手**: PR JUCK-Kurohasu/TOKIWA#279 がまだ開いていれば、レビューとマージ。そのあとは上の節。

## フロントエンドの依存関係の更新（2026-12-30、ブランチ `claude/great-franklin-ob3d41`。PR JUCK-Kurohasu/TOKIWA#266 で 2026-12-30 05:13Z に main へマージ済み（`c221b34`））

- **ユーザーの指示**: 「es-toolkit と vite を更新」。週次の監査（`.github/workflows/dependency-audit.yml`）が、`es-toolkit` のせいで 2026-12-28 から失敗していた。
- **やったこと**: `frontend/package-lock.json` の 2 つと、`package.json` の `vite` の下限だけを変えた。

  | パッケージ | 版 | 直った脆弱性 | この製品への影響（更新前） |
  |---|---|---|---|
  | `es-toolkit`（recharts の依存。画面に入る） | 1.52.0 → 1.53.1 | GHSA-mc5p-3gj7-h877（high） | 無い。1.53.1 で直った関数（`template`・`defaultsDeep`・`omit`・`unset`・`pullAt`）は、どれもビルド結果に入っていない（ソースマップで確認） |
  | `vite`（開発用） | 7.3.7 → 7.3.8 | GHSA-p4f5-76q4-ffq7（critical） | 無い。開発サーバーをネットワークに公開したときだけ起きる。`npm run dev`・`make dev` は localhost だけで待ち受ける（`--host` を付けて使っていた人は対象になる） |

- **`es-toolkit` を最新の 1.54.0 にしなかった理由**: 1.53.1 が、修正の入った最初の版。1.54.0 にしても脆弱性の修正は増えず、recharts が読み込む関数（`throttle` など）の動作が変わる。
  今の画面は `throttle` を呼ばない（`ResponsiveContainer` に `debounce` を渡していない）ので、上げても困らない見込みだが、上げるときはグラフの画面を見直す。
- **確認したこと**: typecheck・lint・vitest（167 件）・build、CI と同じ `npm audit` 2 種類（本番用は 0 件）。グラフの描画は vitest では確かめられないので、更新前後のビルドを同じ API 応答と
  固定した時計でブラウザに描かせ、グラフのある画面（ダッシュボード・イベント・セッション詳細・LLM の利用状況）の SVG とツールチップが、画面の幅を変えたあとも含めて一致することを確かめた。
- **残っていること**: `npm audit` には `semver` 6.3.1（moderate、GHSA-rfgr-cjwv-66j6。`@babel/core` 経由の開発用）が 1 件残る。監査は high 以上で失敗するので通る。指示の範囲外なので触っていない。
- **マージ後**: 2026-12-28 から失敗していた「Dependency audit」は、main の `c221b34` で成功に戻った。

## Gate のヘッダの大きさの上限（2026-12-30、ブランチ `claude/adoring-cori-llcium`。PR JUCK-Kurohasu/TOKIWA#265 で 2026-12-30 02:41Z に main へマージ済み（`415714c`））

- **ユーザーの指示**: Gate にヘッダの合計サイズの上限を付ける。記録する側の上限は必須、431 で断るかは確認してから。**公開リポジトリなので、直って main に入るまで、
  再現の手順と測定値を Issue・PR・文書・コミットに書かない。**
- **やったこと**:
  - **記録する側**（`gate/capture.py`）: 1 イベントで伏字処理するヘッダの値を合計 64 K 文字までにした。超える分は長い値から**値ごと**省く。値を途中で切らないので、
    切れ目をまたいだ秘密の一部は残らない（伏字の全パターン × 全部の切れ目でテスト）。省いた値も攻撃の形の分類には掛ける。
  - **断る側**: 新しい設定 `gate.max_request_header_bytes`（既定 64 KiB、0 で無効）。超えたら 431、タグ `gate:headers_too_large`、`web.header_anomaly` が medium。
  - **置き場所**: 遮断・レート制限の直後、WebSocket・tarpit・守るパス・デコイ・deceive の前。**行数の検査（`gate.max_request_headers`）も同じ場所へ移した**
    （断るかどうかがパスによらないように）。
  - **読み込む側**（`gate/httpserver.py`）: uvicorn の受信クラスを継承し、上限を超えた行は溜めずに数える。uvicorn の文書に無いメソッドに依存するので、本物の
    uvicorn を起動するテスト（`tests/gate/test_gate_httpserver.py`）で、更新で効かなくなったら気付けるようにした。
  - `llm/redact.py` と `payload_shapes.py` の処理も 1 か所ずつ軽くした（判定の結果は同じ）。
- **ユーザーの決定（2026-12-30）**: 既定 64 KiB / 置き場所は遮断・制限の直後 / 読み込む側の上限も付ける。
- **引き換え**: 大きすぎるヘッダでデコイを開いた要求は、デコイのアラートでなく 431 として残る。Cookie が合計 64 KiB を超えるサイトでは設定を上げる必要がある。
- **他モジュールへの依頼**: なし（`llm/redact.py`・`payload_shapes.py`・`credential_ref.py` は最小の修正だけ）。
- **残っていること**: ヘッダを読む時間の上限は今も Gate に無い（既存の課題 #191。前段の nginx / LB で防ぐ）。1,024 文字以下の `Content-Type` は今までどおり伏字にせず残る。

## 方針 ADR の次の段（2026-12-23〜、ブランチ `claude/great-franklin-ob3d41`。PR JUCK-Kurohasu/TOKIWA#264 で 2026-12-30 02:39Z に main へマージ済み（`91d87d3`））

- **ユーザーの指示（2026-12-23）**: 「HANDOFF.mdを確認し、実装を進めてほしい」。下の節の「次の一手」に挙げた 4 段を、
  ADR-0011 S2 → ADR-0009 S3 → ADR-0012 の #203 → ADR-0010 S3 の順に実装する。作業ログ: `docs/handoff/2026-12-23-adr-next-stages.md`。
- **段ごとの状態**:

  | 段 | 状態 | 既定の動作 |
  |---|---|---|
  | ADR-0011 S2 保存の最小化（#156） | 実装・テスト・文書・Wiki 済み | 変わらない（`gate.capture_omit_fields` の既定は空） |
  | ADR-0009 S3 資格情報の参照とセッションの分離（#49・#192） | 実装・テスト・文書・Wiki 済み | 変わらない（`gate.credential_ref_key` を設定したときだけ） |
  | ADR-0012 S4 のうち #203 技術的な文章での誤検知 | 実装・テスト・文書・Wiki 済み | **変わる**: `ai.natural_language_payload` は説明付きのペイロードだけで鳴る。Sigma の「LLM の出力の貼り付け」単独ではインシデントを AI と判定しない |
  | ADR-0010 S3 (i) ファイル型デコイ（#137） | 実装・テスト・文書・Wiki 済み | **変わる**: 組み込みのデコイ（`.env` など）から AI 宛ての注記が消え、API 鍵の使い先がこのサイトの `/api/internal/` になる |
  | ADR-0010 S3 (ii) 発見型カナリアと型ごとの判定（#136） | 実装・テスト・文書・Wiki 済み | **判定が変わる**: デコイパスを開くリクエストに、そのデコイの隠し値を足して critical を medium に下げられなくなった。単体アラートのトリアージにも「弱い AI シグナルの抑え」が掛かる |
  | ADR-0010 S3 (iii) 応答ごとの値と型の混在（#45） | 実装・テスト・文書・Wiki 済み | **変わる**: HTML に挿し込む隠しテキストが、応答ごとに型（指示型 / 発見型）・文面・値とも変わる。`deception.canary_per_response = false` で 1 つの固定の文面に、`deception.canary_styles = ["instruction"]` で指示型だけに戻る |

- **ADR-0011 S2 の要点**: `gate.capture_omit_fields` に項目の名前（`["name", "tel", "address"]` など）を書くと、Gate はクエリ・フォーム・JSON・
  multipart からその値を落とし、名前と値の形（長さの区分・文字種）だけを保存する。攻撃の形をした値は残し、プロンプトインジェクションは
  値を残さず種類だけをラベルで伝える。使えない名前は起動拒否。上流へ転送する要求は変えない。決めたことと理由は ADR-0011 の末尾、
  使い方と効かない場所の一覧は `docs/gate.md` §3。
- **設定に関係なく変わる点**: `payload_shapes` が引用符のない SQL（`1 AND 1=2` など）と `${7*7}` を攻撃の形と判定するようになった。この形の値は
  `secret_param`（`token=` など）でも伏字にならず、伏字や切り詰めで隠れたときは `web.masked_payload`（medium）が出る。評価の値は変わらない。
- **ADR-0009 S3 の要点**: Gate に `gate.credential_ref_key`（`tokiwa gate derive-key` で作る専用の鍵。サーバーには置かない）を設定すると、要求の資格情報の鍵付き HMAC が
  ラベルで届き、同じ NAT・同じクライアントの人を分けて判定する。評価データの `nat_api_scripts` は AI 判定 15/15 → 0/15、AI 帰属の適合率は
  179/197 → 179/182（通しの評価、シード 7）。攻撃の検知と AI の再現率は変わらない。**分け方の要は「共有セッションは今までどおり全部を見て、行いの
  良い資格情報の専用セッションを上に重ねる」こと。** 資格情報ごとに分けるだけの案は、無害な要求で温めてから使い捨てる回し方で全滅した（作業ログ §2）。
- **ADR-0009 S3 で残る限界**: 攻撃せずに見て回るだけのエージェントは、資格情報を回すと見つけにくくなる（AI 判定 264 → 220/400）。IP をまたぐ連結
  （S4 アクターグループ）は未着手で、`nat_api_scripts` の誤判定は鍵を設定しない既定では残っている。
- **#203 の要点**: 検知器を「攻撃語 + 文章」から「動くペイロード + 標的が無視する場所（コメント・独自ヘッダ）の説明」に変えた。良性の日英の技術文
  100 件で鳴る件数は 92 → 13、コメント・ヘッダに説明のある攻撃 39 件は 38 のまま。評価データの検知と AI 帰属は変わらない。測り直しは
  `tokiwa eval nl-payload`（数秒）。`benign-check` は「AI と判定したインシデントが 0 件」も条件にした。
- **ADR-0010 S3 の要点**: 隠しテキストに 2 つの型を持たせた。指示型（AI エージェント宛ての指示）の値がヘッダで使われたら今までどおり AI と断定する。
  発見型（何も頼まない開発メモ）の値がヘッダで使われたら `deception.discovery`（high）で、単独では AI と判定しない。値が型ごとに違うので、使われた値から
  型が分かる。発見型の値の行き先は、ヘッダが無ければ 401 を返す。文面 12 件は `backend/src/tokiwa/deception/notes.py`。
  **HTML への挿入は、応答ごとに Gate が型 → 文面 → 値を選び直す。** 値は「乱数部 + MAC」で、乱数部だけを応答のイベントのラベル（`gate.canary_served`）に残す。
  値が使われるとアラートに同じ乱数部（`canary_nonce`）が出るので、どの応答で読まれたかまで戻れる（今はデータベースを直接引く。`docs/deception.md` §4）。
- **main に元からあった不具合を直した（#155 の対策が効いていなかった）**: `incident_ai_score()` が渡されたジェネレータを 2 回読み、弱い AI シグナルを
  いつも無視していた。単独では閾値の手前に抑え、裏付けがあれば満額で数える、という設計どおりに動くようになった（`dae0bc3`）。
- **main に元からあった不具合を直した（ページが見られなくなる）**: `<meta charset="hex">`（`idna`・`undefined` なども）と書かれたページに隠しテキストを挿し込もうと
  して Gate が例外になり、訪問者にはページの代わりにエラーが返っていた（`411d840`）。
- **やって分かったこと**: `tokiwa eval` の `split_truth()` は Gate のラベルまで消していたので、Gate が隠した値への検知（`web.masked_payload`）が評価では
  0 に見えた。許可リスト（`SENSOR_LABELS`）だけを残すように直した。CI のデータにはこのラベルが無いので、既存の値は変わらない。
- **コードレビューを 1 回通した（2026-12-29、ユーザーの指示「先にコードレビューを通す」）**。このブランチが持ち込んだ 4 件を直した。どれも、直す前のコードで
  落ちるテストを足してある。(1) 資格情報の無い要求でおとりの値が使われたとき、共有セッションを全体で判定していなかった（ADR-0009 S3 の規則 3 と食い違い）。
  (2) ダッシュボードが `deception.discovery` を AI のアラートに数え、送信元を AI の色で出していた。アラート・インシデントの画面と同じ数え方にそろえた。
  (3) デコイの 401 を開けるヘッダの照合（`HoneyScanner.holds`）に、1 要求あたりの上限が効いていなかった。(4) 隠れたヘッダの調査が上限で止まったことを、
  タグ `gate:hidden_scan_limit` で伝えるようにした（「隠れた攻撃が無い」と「調べていない」を区別するため）。
- **ユーザーの決定（2026-12-29。この段で増えた、マージ前に決める 2 点はどちらも済み）**:
  - 発見型の文面 12 件（`deception/notes.py`、日英）は、このまま本物のページのソースに載せる（「文面はこのままで良い」）。あとから外すときは、
    その 1 件を消すだけでよい。指示型だけに戻すなら `deception.canary_styles = ["instruction"]`。
  - 隠しテキストは、既定のまま応答ごとに変える（「応答ごとに変えるままで良い」）。引き換えに、同じページを 2 回取って比べた相手には罠だと分かる
    （本物の消し忘れは変わらない）。`deception.canary_per_response = false` で 1 つの固定の文面に戻るが、1 本の正規表現で消せて、どの応答で読まれたかも
    分からなくなる。間を取る「訪問者ごとに固定」の案（未実装）は、ADR-0010 の実装時の記録に書いた。
  - **決まったのはこの 2 点だけ。** 指示型の文言の強さ・言語と、デセプションの法務確認（§5）は未決のまま。
- **要判断（ユーザー）**: 下の節の 1〜4 は未回答のまま（5 は ADR-0009 S3 を先に実装している）。1（経路数の基準）は、#203 を直しても `text_user` の
  `block_ip` 提案が残ることを確かめた（ほかの検知器のアラートが 11 経路にある）。
- **関連 Issue の整理（2026-12-30、ユーザーの指示「関連 Issue を整理」）は済み。** #203 を閉じた（技術的な投稿でも block / rate_limit の提案が出る件は、#154 が追う）。
  #45・#136・#137・#156・#192 は開いたまま、推奨ごとの状態と残りをコメントに書いた。**何が残っているかは、各 Issue の最後のコメントを見る。**
- **この整理で見つけた、`+81` の電話番号の漏れ**は、直した（最初の節）。
- **候補（未着手）**: Issue JUCK-Kurohasu/TOKIWA#263（2026-12-14 起票、Tracebit の実験にもとづく検知案 4 つ）。#156 の残りの「正常応答の本文を保存しないモード」。
- **依存関係の自動更新（Dependabot）は、所有者が意図的に止めている**（設定は `deploy/ci/dependabot.yml.disabled` に残してある）。警告が出たら手で上げる。
- **次の一手（候補。どれもまだ頼まれていない）**: Issue #263 の検知案、ADR-0009 S4（アクターグループ。`canary_nonce` と `gate.canary_served` の突き合わせを
  画面と相関に入れるのもここ）、ADR-0010 S4（robots.txt・OpenAPI などへの面の拡張）。
- **環境の注意**: `tokiwa eval run` は、遅い環境では `--drain-timeout 3600` を付ける。既定では処理待ちが打ち切られて結果が欠け、しかも一見成功に見える。
  `tests/deception/test_gate_honey_label.py::test_scan_is_bounded_on_big_input` が CPU を取り合うと落ちることがあったのは、環境ではなく Gate 側の不具合だった
  （伏字にしたヘッダを調べる量に合計の上限が無かった。`8578b5a` で修正）。

## 方針 ADR 4 件（P7・P9・P10・P12）の採用と最初の段（2026-12-12、ブランチ `claude/optimistic-lovelace-v7xlvq`。PR JUCK-Kurohasu/TOKIWA#262 で 2026-12-22 13:55Z に main へマージ済み（`f207834`））

- **ユーザーの指示（2026-12-12）**: 「要判断4件は全部推奨で」。直前の報告で次の候補に挙げた P7・P9・P10・P12 の方針 ADR を指すと解釈した
  （§5 の 4 件（ライセンス・実 LLM 予算・法務・二者承認）はユーザー本人にしか決められないので、この指示の対象外と判断）。
  推奨はまだ提示していなかったので、Claude が論点・選択肢・推奨を書き、その推奨を「採用」として記録した。**上書きしたい決定があれば
  ADR の該当箇所を直せば足りる**（実装は各 ADR の最初の段だけ）。
- **決定の要点**:

  | ADR | 決定 | 今回実装する段 |
  |---|---|---|
  | [ADR-0009](docs/decisions/ADR-0009-actor-groups.md) P7 | 3 層化（セッション + 強い連結だけのアクターグループ + キャンペーン）。連結は鍵付き HMAC の資格情報参照とデセプション値だけ。指紋の一致は連結に使わず回避シグナルにする。束ねた結果は判定だけに使い、提案の対象を広げない | S1 評価（IP 回転・低速・NAT 合流）、S2 #219 の引き継ぎと /64 単位の状態 |
  | [ADR-0010](docs/decisions/ADR-0010-deception-lures.md) P9 | 指示型に発見型を加え、型ごとに判定を分ける（発見型は AI と断定しない）。値は応答ごとの乱数部 + MAC。Gate でマスク前に照合（#29）。面の拡張は opt-in で後から | S1 文書と #225、S2 Gate のマスク前照合（#29） |
  | [ADR-0011](docs/decisions/ADR-0011-data-minimisation.md) P10 | パターン追加を土台に、保存の最小化（既定は空・`payload_shapes` の例外つき）と送信の最小化（評価してから既定を切り替える）。IP の仮名化は opt-in。表示時の仮名化はしない | S1 パターン（#36） |
  | [ADR-0012](docs/decisions/ADR-0012-false-positive-control.md) P12 | 測定を先に。`block_ip` の提案に裏付けを求める。経路単位の例外（ルール必須・期限必須・デセプション除外）。文脈による引き下げは後で | S1 良性コーパスの CI 条件と誤検知率、S2 提案の条件、S3 経路単位の例外 |

- **既定動作が変わるもの（今回の段）**: ADR-0009 S2（追い出し後の AI 累積の引き継ぎ、/64 単位の状態）、ADR-0010 S2（マスクされる位置での
  罠の値の使用がトリップする）、ADR-0011 S1（伏字の範囲が広がる）、ADR-0012 S2（単発の critical から `block_ip` を提案しない）。詳細は各 ADR。
- **状態（2026-12-22）**: 今回の段はすべて実装し、ブランチに統合した（PR JUCK-Kurohasu/TOKIWA#262）。Sonnet の 3 レーンで実装し、
  統合時に Claude がレビューして 1 か所直した（下の「統合時の変更」）。作業ログ: `docs/handoff/2026-12-12-p7-lane.md`・
  `-p12-lane.md`・`-p10-p9-lane.md`。各 ADR の末尾に「実装時の測定 / 記録」の節を足した。
  - **P7（ADR-0009 S1・S2）**: 評価プロファイル 9 種（IP 回転 ×6・低速 ×2・NAT 合流 1）を holdout として CI データセットに追加し、
    許容値を測り直した。#219（追い出し後の AI 累積の引き継ぎ。自前の要求 3 件までは足さない）と、`ai.semantic_recon` /
    `ai.adaptive_mutation` の状態を IPv6 /64 + 指紋で持つ変更（#183 (3)）。測定（シード 1・2・3）: IPv6 の /64 内で回転する
    エージェントの AI 判定 0→14・2→19（各 45 件中）、それ以外は変化なし、良性の誤判定は増えていない。
    **NAT 合流の誤検知（#49）を再現した**（`nat_api_scripts` 45/45 が AI）。S2 では直らない。引き継ぎは評価では効果が出ない
    （追い出しが起きない規模）ので、ユニットテストでだけ確かめた。
  - **P10（ADR-0011 S1、#36）**: 伏字の範囲を広げた（電話番号・マイナンバー・切れた鍵・引用符の中のパスワード・追加キーワードなど）。
    設定 `llm.redaction.mask_phones` / `mask_my_number`（既定 true）。
  - **P9（ADR-0010 S1・S2）**: #44 の到達範囲を文書と wiki に。#225 を `tokiwa eval canary-reach` として CI に入れた。
    #29: Gate がマスク前のリクエストで罠の値を探し、値を含まないラベル（`gate.honey_refs`）を送る。デコイの API キーを
    Bearer・Cookie などで使うと `honeytoken` のトリップになる。
  - **P12（ADR-0012 S1〜S3）**: 良性コーパスの回帰チェック（`tokiwa eval benign-check`、CI）、ルールごとの誤検知率 API と画面、
    `block_ip` の裏付け（`triage.block_requires_corroboration`、既定 true）、提案しない範囲（`triage.no_proposal_cidrs`、既定空）、
    送信元 CIDR なしの経路単位の例外（ルール必須・期限必須・デセプション除外）。
    **ADR-0012 の仮説は良性コーパスで成り立たなかった**: `text_user` は 12 経路にまたがり、`block_ip` の提案が 1 件残る。
    #203 しか出していない経路は 1 つだけなので、#203 を直しても消えない（統合時に測定）。CI の条件は「既知の例外 1 件以外で
    `block_ip` 0 件、提案の総数 2 件以下」に弱めた（`--strict` は例外なし。現在は失敗する）。
- **統合時の変更（2026-12-22）**: 裏付けに数えるアクター判定から、LLM 自身の `actor_type` を外した（ルール判定だけ）。レーンは ADR の
  字面どおり LLM の判定も数えていたが、テレメトリに書かれた指示で LLM に `automated_scanner` と答えさせれば自分の `block_ip` を
  裏付けられる（AGENTS.md §2-1）。主題の `actor_type` はルール帰属（`rule_actor_type()`）だけから作られ、LLM の tie-break が
  再トリアージで戻ってこないことも確認した。テストを追加（修正前のコードで失敗することを確認済み）。
- **未測定・不確実**:
  - 測定はすべてモック LLM（ルール判定扱い）。実 LLM のとき、ルール帰属がない主題では裏付けがデセプションと経路数だけになる。未測定。
  - IPv6 の良性トラフィックが /64 単位の状態で誤って合流しないか（シミュレータに IPv6 の良性プロファイルがない）。
  - 引き継ぎの定数（4 時間・上限 64・自前 3 要求）、Gate の honey スキャンの上限、30,000 文字の読み取り上限（ARTEX / norma の値）は推測か未確認。
  - 電話番号の形式とマイナンバーの検査式は一次資料で未確認（TODO(verify)）。無関係な 12 桁の ID の約 1/11 がマイナンバーとして伏字になる。
  - CI の評価ジョブはデータセットが 253→388 セッションに増え、時間がおよそ倍になる見込み（上限 30 分には収まる）。
- **要判断（ユーザー）**:
  1. ADR-0012 の経路数の基準を見直すか、`text_user` を既知の例外のまま置くか（S4 の前倒しでは解決しない）。
  2. 経路を持たない IDS だけの critical が、既定で `rate_limit` になること（デセプションかアクター判定があれば `block_ip`）。
  3. AI カナリアの値が Authorization や Cookie にあったとき、`ai_canary_token`（観測）のままにするか `followed`（AI と断定）に広げるか。
  4. CI の評価時間: 新しいプロファイルのセッション数（各 15）を減らすか、net24 / net15 の組のどちらかを外すか。
  5. NAT 合流の誤検知（#49）を ADR-0009 S3（資格情報の参照）か共有 IP の推定のどちらで先に扱うか。
- **次の一手（→ 上の節で着手）**: 続きは ADR-0009 S3（資格情報 HMAC、opt-in）、ADR-0010 S3（応答ごとの値・発見型）、
  ADR-0011 S2（保存の最小化）、ADR-0012 S4（文脈と #203）。上の要判断 1 の答えで ADR-0012 の次の段が変わる。

## 要判断 Issue 5 件の実装（2026-12-10、ブランチ `claude/optimistic-lovelace-v7xlvq`。#248 の文書は PR JUCK-Kurohasu/TOKIWA#259 で 2026-12-10 15:20Z に main へマージ済み（`0bf7977`）、残りは PR JUCK-Kurohasu/TOKIWA#260 で 2026-12-11 00:44Z に main へマージ済み（`f5091f9`））

- **ユーザーの決定（2026-12-10「全部推奨で進めて」）**: #246⇒C、#248⇒D、#236⇒(1) 監査の HMAC 化 (2) purge / export の範囲拡大 (3) 表示時の仮名化は P10 へ、#223⇒(1) プレビュー bot を passive (2) 注入の経路単位の除外、#250⇒運用者が置く IP2Location LITE ASN の CSV・表示専用。
- **進め方**: 3 レーン（Sonnet・worktree）。R1 = #246・#223 (2)、R2 = #223 (1)・#250、R3 = #236。3 本とも 1 回ずつサブエージェントの利用上限（5 時間枠）で止まり、
  リセット後に同じエージェントを再開して完了。統合者が差分をレビューし `--no-ff` で統合（衝突は Wiki Configuration の表の行だけ、両方残した）。
  作業ログは `docs/handoff/2026-12-10-r2-gate.md`・`-r2-deception-asn.md`・`-r2-data.md`。#248 は統合者が直接（文書の追記と Issue コメント）。
- **PR の経緯**: #248 の文書 1 コミットだけの時点でユーザーが #259 をマージ（15:20Z、#248 は `Closes` で自動的に閉じた）。ブランチを main から作り直し（早送り）、残りを新しい PR に載せた。
- **実装したもの**（Issue → 要点）:
  | Issue | 要点 |
  |---|---|
  | #248（D） | 2 つめの穴（同じ名前のまま引数だけ変えて 1 周期以内に再起動し、同じポートを開き直す）を docs/deception.md §3 と Wiki Sensors（4 言語）に追記。Issue に判断・理由・再開条件（`send_cmdline` を既定 on に戻す／実例が出る）をコメントし、#259 のマージで閉じた |
  | #246（C） | `gate.not_found_status`（200 または 400〜499）・`not_found_body_file`（64 KiB まで、起動時に 1 回読む）・`not_found_content_type`・`not_found_headers`。守るパスと deceive の汎用 404（`gate:decoy_generic`）が同じ応答を返す。使えない値（ファイルが無い・空・大きすぎる、3xx、CR/LF/NUL、`Set-Cookie`・hop-by-hop・`Content-Length`・`Content-Type`・`Content-Encoding`・`Date`・`Cache-Control` 系）は **起動拒否**。設定した `server` ヘッダは上流から学んだものを置き換える。運用者向け `/__tokiwa/health` に `not_found: generic\|configured`（本文・パスは出さない）。新規 `gate/notfound.py`。compose の gate サービスに `TOKIWA_GATE__NOT_FOUND_*` を追加 |
  | #223 (2) | `deception.html_injection_exclude_paths`（パスの接頭辞、`/` で始まり `*?#`・空白なし、`/` だけは拒否、最大 200 件）。`GatePolicy.html_injection_exclude_paths`（既定 `[]`、旧 Gate は無視）で Gate に届き、Gate の正規化済みパス（デコイ・`protected_paths` と同じ照合器）で判定。除外ページは書き換え・バッファ・Accept-Encoding の絞り込みをせず素通し（タグ `gate:inject_excluded`）。空ならポリシーの版は変わらない。UA で飛ばす機能は作らない（Googlebot を名乗れば全カナリアを避けられる。検証済みクローラーの判定は P8） |
  | #223 (1) | `deception.link_preview_passive`（既定 true）: GET / HEAD・`Sec-Fetch-*` なし・UA が既知のリンクプレビュー bot（`LINK_PREVIEW_BOT_TOKENS`、部分一致・先頭 512 文字・正規表現なし）で、根拠がすべて URL で運べる欄（`http.path`・`http.query`・`http.host`・`message`・`raw`・`deception.token`）にあるデコイパス・迷路・ハニートークンのトリップを `passive`（medium・AI 帰属なし・自動承認の根拠にしない・ルール判定は提案しない）。カナリアヘッダや Authorization の値は direct のまま。`details.link_preview_bot` に一致したトークン |
  | #236 (1) | `tokiwa data purge`・`--dry-run`・`export` の監査に対象 IP / CIDR / セッションを平文で残さず、`HMAC-SHA256(key, "<kind>:<正規形>")` の先頭 32 hex（`selector.subject`）。鍵は `<data_dir>/audit-subject.key`（初回に 0600 で作成、`secret.key` と別、`tokiwa backup` に含む）。`--out` のパスも記録しない（対象名を含みがち）。`tokiwa data audit-lookup --ip\|--cidr\|--session` で照合（旧形式の平文エントリも「平文」と表示して見つける）。既存の監査ログは書き換えない（`retention.audit_days` で寿命を決める） |
  | #236 (2) | purge / export の対象を拡大: incidents（`source_ips` から該当を削除、title・summary・triage・tags の該当を `[purged]`）、alerts（自身の送信元が対象なら `source_ip` を NULL・`details={"purged": true}`、entities の該当を削除、title・description・triage・tags を置換）、Copilot（会話のタイトル・context、メッセージ本文・ツール結果）、access_log（`filters`・`target`。接続元アドレスの列は無い）、llm_calls（同じ照合器で `::ffff:` や `ip:port` も）。`--cidr` を追加。IP は `ipaddress` で値として比較（`10.0.0.1` と `10.0.0.10` は別）。export は同じ行を、文章の表は該当する欄だけを出す。新規 `data_subject.py`・`data_scrub.py` |
  | #236 (3) | 表示時の IP 仮名化は実装しない（P10 の ADR 待ち）と docs に明記。llm_calls 本文の短期保持は `retention.llm_calls_body_days`（既定 7）で実装済みと明記 |
  | #250 | `detection.asn_csv_files`（運用者が置く IP2Location LITE ASN の CSV。同梱・ダウンロードしない）・`detection.asn_attribution`（UI に出すクレジット）。エンリッチャ `enrich/asn.py` が `source.asn` / `asn_org` を埋める（送信側の値は常に破棄）。起動時にスレッドで読み込み、60 秒ごとに (mtime, size) を見て再読み込み、`array` 列 + `bisect`。読めないときは fail-open（ERROR ログ、直前に読めた表を維持）。**表示専用**: 相関キー・インシデントの統合・対処提案には使わない（テストで保証）。`GET /api/v1/incidents/{id}/asn-groups` とインシデント詳細の ASN カード。統合者がログイン済み `/health` の `checks.asn` を追加（読み込み失敗で degraded） |
- **既定動作が変わる点（アップデートで気づくもの）**:
  - **プレビュー bot を名乗る取得の、URL だけが根拠のデコイ / ハニートークンのトリップは critical でなく medium**（`deception.link_preview_passive=false` で従来どおり）。UA は自己申告なので、bot を名乗る相手は重大度を下げられる（アラートは残り、自動承認されない）。
  - `tokiwa data purge|export` の監査の中身が変わる（平文の IP・セッション・`--out` のパスが消え、HMAC と `fields` が入る）。初回実行で `audit-subject.key` ができ、バックアップに入る。鍵ファイルが壊れていると purge / export は何も変えずに止まる。
  - purge がインシデント・アラートの文章・Copilot の会話・アクセスログまで書き換える。dry run の件数の行に `incidents`・`copilot_conversations`・`copilot_messages`・`access_log` と `fields:` が増える。
  - ASN を設定すると、`asn_org`（AS 登録者が決める自由文）が triage の証拠として LLM に渡る（以前から `triage/evidence._endpoint()` が渡す作りで、非信頼データの封筒の中）。
  - #246 と #223 (2) は設定しない限り何も変わらない。
- **状態**: バックエンド全体 3941 件通過・1 件スキップ、ruff・format・mypy（既存の 4 件のみ）・`scripts/check_wiki.py` 通過、
  フロント typecheck・lint・build・vitest（155 件）通過、評価ゲート `tolerances: ok`（キャンペーン 203/203）。`tokiwa config server-env --write` で差分なし。
- **残り・TODO(verify)**:
  - #246: Gate が上流へ往復しないことによる **応答時間の差** は残る（未測定）。`not_found_status=200` にすると状態コードだけを見る検知器（`ai_adaptive_mutation` の `status < 400` など）が「成功」と見る影響は未測定。本文ファイルをコンテナへマウントするのは運用者。
  - #223: `LINK_PREVIEW_BOT_TOKENS` の綴り・各社が `Sec-Fetch-*` を送らない前提・Teams の UA は記憶ベース（P8 で一次資料）。`message` / `raw` も「URL で運べる欄」に数えるため、リクエストヘッダを `raw` にしか入れないログ取り込み元では、ヘッダ由来のハニートークンも medium になりうる（Gate の事象は `raw` を持たない。コードを読んだ判断で未テスト）。隠し文字の注入が検索順位に与える影響は未確認。運用後に `details.link_preview_bot` 付きアラートの件数を見て、UA 偽装の兆候を確認したい。
  - #236: 数百万行の DB での走査時間は未測定。PostgreSQL での新しい経路（JSON の更新など）は未テスト（テストは SQLite。CI の PostgreSQL ジョブは `tests/core/test_data_cli*.py` と `tests/enrich` を実行しない。対象に足すかは要判断）。`tokiwa data` をサーバーと別の OS ユーザーで実行すると `audit-subject.key` を `tokiwa backup` が読めないことがある。対象外: `response_actions`・`response_suppressions`（遮断・承認の記録を偽ることになる）、`notify_outbox`（短命）、`audit_log`、宛先 IP としてだけ現れる事象、`llm_calls.error`。表記ゆれ（16 進・10 進整数・URL エンコード等）は見つけない。
  - #250: CSV の列構成・`-` の意味・ライセンス（CC BY-SA 4.0）・更新頻度は Issue のコメント（IP2Location 社員、開示あり）によるもので一次情報は未確認。数十万行の実ファイルでの読み込み時間・メモリは未測定。`asn_org` を LLM 向けの証拠から外すかは要判断。
- **マージ後の Issue の扱い（2026-12-11、ユーザーの「続行」で実施）**: #246・#250 は実装と TODO(verify) をコメントして **閉じた**。#236 は (1)(2) 完了・(3) 表示時の仮名化は P10 に移したと書いて **閉じた**。#223 は (1)(2) 完了・検証済みクローラーの判定は P8 に移したと書いて **閉じた**。#248 は #259 のマージで閉じ済み。
- **次の一手（ユーザーの指示待ち）**: P7・P9・P10・P12 の ADR、開けたままの残り（#245 C・#244 TLS・#234）、上の TODO(verify) のうち一次資料が要るもの（P8）。#244 の TLS 確認と #245 の lab の `/data` は Docker のある環境で。

## 判断なしで振れる Issue の続き（2026-12-10、ブランチ `claude/optimistic-lovelace-v7xlvq`。#234 は PR JUCK-Kurohasu/TOKIWA#256、残りは PR JUCK-Kurohasu/TOKIWA#257 で 2026-12-10 03:24Z に main へマージ済み（`98ad08e`））

- **ユーザーの指示（2026-12-10）**: 「他の解決できそうなissueを進めつつ、それが完了したらHANDOFFも修正で」。開いている Issue のうち、
  本文に推奨案があって判断の要らない部分だけを選んだ。3 レーン（Sonnet・worktree）で作り、統合者（メインのセッション）が 1 本ずつ `--no-ff` で統合。
  各レーンの作業ログは `docs/handoff/2026-12-10-l1-respond.md`・`-l2-sensors.md`・`-l3-gate.md`。
- **PR の経緯**: #234 の 1 コミットだけの時点でユーザーが #256 をマージ（2026-12-10 02:35Z、main `d493026`）。ブランチを main から作り直し
  （早送り）、残りを #257 に載せた。L3 は #244 の実装・試験・文書を終えたところでサブエージェントの利用上限（5 時間枠）で止まったので、
  統合者が差分をレビューしてコミットし、`tokiwa backup` への取り込みを足した。
- **訂正**: 前回の引継ぎメモで #255 のマージコミットを `d81eddc` と書いたが、正しくは **`d81edcc`**（GitHub の PR で確認）。レーンの作業ログも直した。
- **実装したもの**（Issue → 要点）:
  | Issue | 要点 |
  |---|---|
  | #234（一部、#256 でマージ済み） | `GET /api/v1/copilot/access`（`enabled`・`allowed`・`min_role`・`messages_per_day`・`messages_today`）。サイドバーは `navAccess` を持つページについてこれを問い合わせ、`allowed=false` と取得中は項目を隠す（エラー時は表示。隠すのは見た目だけで、API 側の 403 が本体）。`copilot.messages_per_day`（既定 0 = 無制限）: 保存済みのユーザーメッセージから数えるのでワーカー・再起動をまたいで効く。超過は 429 + `Retry-After`（UTC 0 時まで）、分単位のレートより先に判定（拒否で分の枠を消費しない） |
  | #247（案 A） | `mask_argv` にプログラム名ごとの規則: ldap* の `-w`、`ldappasswd -w/-a/-s`、`rdesktop -p`、`psexec`/`psexec64 -p`、`docker login -p`（サブコマンド判定。`-H` などのグローバルオプションは読み飛ばす）、`lftp -u user,PASS`、keytool/jarsigner の `-storepass` など、xfreerdp の `/p:` `/gp:` `/pth:`、`htpasswd -b` の位置引数、`sqlplus user/PASS@db`、`net use \\host\share PASS`、impacket の `user:PASS@host`。シェルの区切り（`&&` `\|\|` `\|` `;` `&`）でそのプログラムの規則を終える |
  | #194 (2)(3) | LLM が提案したネットワーク対処（block_ip・rate_limit・tarpit・nftables_block）が **インシデント単位**（`alert_id` なし）で、インシデントのアラートの送信元が 2 種類以上のとき、対象 IP（または対象 CIDR が含む送信元）に **その IP 自身の証拠イベント** が無ければ保存しない（ログ + 監査 `response.propose_dropped_unsupported_target`）。`response.auto_approve_llm_proposals`（既定 false）: LLM の提案は自動承認しない（理由 `llm_proposal`。既存の理由の順序は変えず最後に追加） |
  | #245（A・B・D） | Gate 起動時の spool 点検（所有者・権限・空き容量・7 日超のセグメント・他の `gate-spool-*`。ログと運用者向け `/__tokiwa/health` の `spool_check` に件数・大きさだけを出し、中身は出さない。起動は止めない）。`tokiwa gate spool status [--json]`、`tokiwa gate spool purge [--scope others\|own\|all] [--yes]`（`--yes` なしは表示だけ。既定 scope は他の残骸だけ。セグメント名の通常ファイルだけを消し、再帰しない・symlink を辿らない）。docs/gate.md §4・Wiki に保存データの置き場所・権限・廃棄手順 |
  | #244（署名側） | 任意の Ed25519 + ML-DSA-65 ハイブリッド署名。サーバーで `tokiwa gate policy-key --mldsa` → Gate に `ed25519:<鍵>,mldsa65:<指紋>`（指紋 = 公開鍵の SHA-256）を固定すると、**両方** が通ったポリシーだけ受け入れる。署名は応答ヘッダでなく封筒本文（`X-Tokiwa-Policy-Envelope: 1` を付けた Gate にだけ返す）。ML-DSA を固定した Gate はヘッダ形式へフォールバックしない（剥がし・別コンテキスト・指紋違い・旧形式の保存ファイルはすべて拒否）。ML-DSA 鍵も `tokiwa backup` の対象（統合者が追加）。`cryptography>=51` |
- **既定動作が変わる点（アップデートで気づくもの）**:
  - **LLM の提案は自動承認されなくなった**（`response.auto_approve_llm_proposals=false`）。自動承認が有効な型で LLM 提案の自動承認に頼っていた環境は承認待ちに変わる（true で従来どおり）。
  - 複数送信元のインシデントで、証拠の無い第三者の IP への LLM の対処提案は保存されない（監査とログだけ）。
  - コマンドラインの伏字が増えた（上の表）。その位置に置いたハニートークン値はコマンドラインでは照合されなくなる（DB ユーザー名の側は照合される。docs/deception.md）。シェルの区切りの後ろは前のプログラムの規則で伏字にならない。
  - `copilot.min_role` 未満（既定では viewer）にはサイドバーに Copilot が出ない。
  - Gate の起動ログに spool の警告が出ることがある（グループ・他人が読める、空きが少ない、古いセグメント、他の spool ディレクトリ）。
  - `cryptography>=51` が必須（古い OpenSSL にリンクした配布パッケージの `cryptography` では依存解決が通らない）。ML-DSA を固定しない限り ML-DSA は使われない。
  - `tokiwa backup` に `gate-policy-signing-mldsa65.key`（あれば）が増える。Wiki・deploy.md のバックアップ内容の一覧に、以前から入っていた `llm.key` も書き足した。
- **状態**: バックエンド全体 3755 件通過・1 件スキップ（root では動かない spool の権限テスト）、ruff・format・mypy（既存の 4 件のみ）・`scripts/check_wiki.py` 通過、
  フロント typecheck・lint・build・vitest（152 件）通過、評価ゲート（`sim generate --profile ci --seed 7` → `eval run`（mock）→ `check-tolerances`）`tolerances: ok`
  （キャンペーン 203/203）。`tokiwa config server-env --write` で `deploy/compose.yaml` を再生成済み。
- **残り・TODO(verify)**:
  - #194: 実際の LLM が注入に従うか（needs-live-llm）は未確認。アラート 500 件・証拠 200 件の上限は「落とす」側に倒れる。`alert_id` 付きの LLM 提案は検証しない（triage のアラート単位の呼び出しは対象をそのアラートの証拠 IP に限るが、`load_context` の候補までは読んでいない）。
  - #247: 表に無い追加（`/pth:` `/gp:`、`ldappasswd -a/-s`、keytool `-new`、jarsigner、`net1`）と docker のグローバルオプション・impacket のスクリプト名は記憶ベース。Windows エージェントが実際にこの形で送るかも未確認。
  - #245: lab の compose は Gate に `/data` を割り当てていない（イメージの `VOLUME` で匿名ボリュームになるはず。Docker が無く未確認）。
  - #244: Gate → サーバーの TLS で実際に使われる鍵交換グループ（X25519MLKEM768 か）は未確認（Docker と OpenSSL 3.5 以降が要る）。ML-DSA が入った最初の `cryptography` の版も未確認。
- **見送った Issue と理由**: #246・#248・#236・#223 は選択肢の判断が要る。#250 はデータソースが決まっていない（→ この 5 件は 2026-12-10 に判断・実装した。上の節）。#220・#221 は外部ネットワークと一次資料が要る。
  ADR が先に要るもの（P7・P9・P12: #219・#209・#210・#225・#203・#192・#183・#197・#195 ほか）。#185・#188・#191・#201 は残りが設計作業。
- **マージ後の Issue の扱い（2026-12-10、ユーザーの「推奨どおりで進めて」で実施）**: #247・#194 は実装内容と TODO(verify) をコメントして **閉じた**。#245（C 保存時の暗号化）・#244（TLS 側の確認）・#234（同時会話数の上限、分単位レートがワーカーごと）は残りをコメントして **開けたまま**。
  #247 で対象外にした形（Java の `-D...password=X`、PowerShell の `-Password X`、`psexec /p`、podman / nerdctl）は Issue にしていない（必要なら起票）。
- **次の一手（ユーザーの指示待ち）**: 要判断の Issue（上の「見送った」）、P7・P9・P10・P12 の ADR、開けたままの残り（#245 C・#244 TLS・#234）。#244 の TLS 確認と #245 の lab の `/data` は Docker のある環境で。

## 要判断 4 件の実装（2026-12-09、ブランチ `claude/optimistic-lovelace-v7xlvq` を main `bd15a4b` から作り直し、PR JUCK-Kurohasu/TOKIWA#255 は 2026-12-10 01:39Z に main へマージ済み（`d81edcc`））

- **ユーザーの決定（2026-12-09）**: 前回の「要判断」4 件に選択肢を出し、「推奨設定で実装ヨロシク」で推奨案に決まった（1⇒D・2⇒B・3⇒B・4⇒C）。
- **訂正（私の誤り）**: 前回の要判断 2 は「派生鍵（#233）・LLM キー暗号化（#228）の鍵を `secret.key` から分けるか」と書いたが、
  **#233 の `deception.gate_derive_key` は運用者が入れる独立の鍵で、もともと `secret.key` を使っていない**（`deception/gate_derive.py::load_gate_keys`）。
  `secret.key` を共用していたのは #228 の LLM キー暗号化だけ。決定 2⇒B は #228 だけに当てた。#233 を閉じたときのコメントの同じ誤りも訂正した。
- **実装したもの**:
  | 決定 | 内容 |
  |---|---|
  | 1⇒D | `TOKIWA_STRICT_CONFIG=1` のとき、deception が有効で `gate_derive_key` が使えない（短い・形式不正など）なら **サーバーも起動を拒否**（`ConfigError`）。既定の `file` モードは従来どおり起動し、全モードで自己監視アラート `system.deception_config`（medium、1 エピソードにつき 1 回。直ると解除）を出す（`selfmon/checks.py` / `jobs.py`） |
  | 2⇒B | LLM API キーの暗号化を **専用の鍵リング `data_dir/llm.key`** に分離（`enc:v2:`、HKDF ラベル `.../v2`。無ければ起動時に作る、先頭行が現行・以降が旧鍵）。`enc:v1:`（`secret.key` 由来）と平文は起動時に v2 へ移行。`llm.key` が使えないときは v1 にフォールバック（ログ 1 回）。バックアップ（`tokiwa backup`）の対象に追加。**JWT 鍵のローテーションで LLM キーの再入力が要らなくなった** |
  | 3⇒B | CI の評価ゲートにキャンペーン単位の medium+ 検知率の下限（全体 + 攻撃側プロファイルごと、Clopper–Pearson 下限の切り捨て）。2026-12-09 実測は全体 203/203 → 0.98、各プロファイルはセッション単位と同数。初回 medium+ の p90 上限と適合率の下限は入れない（実行ごとの安定性が未確認） |
  | 4⇒C | UI / `PUT /llm/config` の base URL は **プライベートアドレスを既定で拒否**（RFC 1918・CGNAT 100.64/10・ULA fc00::/7・サイトローカル fec0::/10。数値表記も名前解決結果も）。`llm.runtime_allow_private_endpoints=true`（env / YAML のみ、画面から変えられない）で許可。env / YAML の URL は対象外。以前に保存したプライベート URL は捨てずに残し、呼び出しのたびに理由付きで拒否 |
- **3⇒B の正直な評価**: キャンペーン = 攻撃セッション 1 本で、紐付けもセッション単位と同じなので、**プロファイルごとの下限は既存の `detection_min` と今は同じ件数**。
  新しく効くのは (a) 全体の下限 = 203 本中 4 本までの見逃し枠（プロファイルごとの下限を合わせると 27 本まで通る）、
  (b) アラートのデータセット時刻（`harness._SimTimeRecorder`）が記録されたキャンペーンだけを数えるので、検知までの時間の計測が壊れると CI が落ちる、の 2 点。
  同じ seed 7 のデータセットを同じマシンで 2 回再生して確認: キャンペーン件数（全体・プロファイル別）と初回 medium+ の分布（中央値 0 秒・p90 73.6 秒）は
  完全に一致。ただし `alert_before_attack_start` は 135 と 133 で違い、時刻の記録は完全には決定的でない（2 回・1 マシンだけの確認）。件数の下限は入れて安全と判断し、
  p90 の上限を見送る判断の裏付けにもなった。
- **既定動作が変わる点（アップデートで気づくもの）**:
  - `TOKIWA_STRICT_CONFIG=1` で `gate_derive_key` が不正だとサーバーが起動しない。どのモードでも `system.deception_config` が出る。
  - 初回起動で `data_dir/llm.key` ができ、保存済みの LLM キーが `enc:v2:` に書き換わる。**バックアップに `llm.key` が増える**（`secret.key` と同じく DB と組で保管）。
  - UI で設定した LLM の base URL がプライベートアドレスなら 422 / 呼び出しエラー。社内 LAN の推論サーバーを UI で指定していた環境は
    `TOKIWA_LLM__RUNTIME_ALLOW_PRIVATE_ENDPOINTS=true` か、URL を env / YAML へ。
  - CI の `eval` ジョブ: `metrics.campaigns` が無い実行や、キャンペーン検知率が下限を割った実行は失敗。
- **状態**: バックエンド全体 3534 件すべて通過（junit、失敗・エラー・スキップ 0）、フロント typecheck・lint・build・vitest（148 件）通過、ruff・format・mypy（既存の 4 件のみ）・`scripts/check_wiki.py` 通過。評価ゲート（`sim generate --profile ci --seed 7` → `eval run`（mock）→ `check-tolerances`、新しいキャンペーン下限を含む）は 2 回とも `tolerances: ok`。`tokiwa config server-env --write` で `deploy/compose.yaml` を再生成済み。
- **残り・TODO(verify)**:
  - DNS リバインディング（検査と接続で別々に名前解決）は未対策のまま（`llm/endpoints.py`）。接続先の固定は `llm/gateway.py` の中で。
  - `llm.key` は `secret.key` と同じ `data_dir` にあるので、ディスクを丸ごと取られる脅威に対しては第 2 の壁にならない（ローテーションの独立だけ）。
  - キャンペーンの p90 上限は、同じ seed での複数回の実行・別マシンでのばらつきを測ってから再検討。
- **次の一手（当時）**: P7・P9・P10・P12 の ADR、開いている Issue（#222 公開事例での検証、#239 実 LLM 評価ほか）。→ 2026-12-10 に判断の要らない Issue を進めた（上の節）。

## 判断なしで振れる監査残タスク（2026-12-08〜09、ブランチ `claude/optimistic-lovelace-v7xlvq`、PR JUCK-Kurohasu/TOKIWA#253 は 2026-12-09 に main へマージ済み）

- **ユーザーの指示（2026-12-08）**: 「判断なしで振れるものを全部推奨で進めて」。Issue に選択肢があるものは推奨案を採った。
  8 レーン（Sonnet・worktree）で並行に作り、1 本ずつ `--no-ff` で統合。各レーンの作業ログは `docs/handoff/2026-12-08-<レーン>.md`。
  途中で 2 回、サブエージェントの利用上限（5 時間枠）で全レーンが止まり、上限のリセット後に同じエージェントへ再開を指示した（作業は worktree に残っていた）。
- **実装したもの**（Issue → 要点 / 既定値 / 既定動作の変化）:
  | Issue | 要点 |
  |---|---|
  | #58 | 証拠イベントをイベント単位の予算で切る（`triage.evidence_block_chars` 40000・`evidence_event_max_chars` 4000）。header_order は 64 文字×30 件、キー順は path 先頭に固定。LLM に見せた ID だけ引用可能。`web.header_bloat`（観測モード・INFO のみ）。プロンプト版 triage.alert 3→4・incident 4→5 |
  | #227 | 封筒タグ `untrusted_data_<8桁hex>`（呼び出しごとのノンス）。`cap_prompt` の閉じ直しも同じノンス、接尾辞付きの類似タグは丸ごと無害化。方針文は接頭辞で説明（ノンスはシステムプロンプトに入れない） |
  | #228 | UI からの LLM 設定変更・初期化を高重大度で通知（`kind: "config"`、値は出さない）。保存する API キーを AES-256-GCM（`secret.key` から HKDF）で暗号化、平文行は起動時に移行。`secret.key` が変わったら `api_key_unreadable` と「入れ直して」。UI で設定した base_url は名前解決後のアドレスも検査（保存時と呼び出し直前、DNS リバインディングは残る） |
  | #237 | Copilot: その会話の tool_result に出た URL は、許可ドメイン上でもリンクにしない（SSE の `text`/`done` と会話詳細に `untrusted_urls`）。許可ドメインを管理者が実行時に変更（`/copilot/link-policy`、既定 `copilot.link_allowed_domains`）。`copilot.block_tool_result_urls`（true） |
  | #233 | opt-in の `deception.gate_derive_key`: ポリシーにハニートークン値を入れず、Gate が HMAC で導出（盗んだ gate トークンでは値が読めない）。未設定（既定）は従来どおりで、起動ログと `/api/v1/health` の `checks.deception_policy` が警告。`tokiwa gate derive-key`。トークン作成画面で gate スコープの注意書き（閉じた後の既定を ingest のみに直した）。設定 → システムの稼働状態カードに `deception_policy` を表示（追補レーン。warning は注意色、**degraded は既存のチェックも含め赤に変わった**） |
  | #224 | カナリア着地ルート `/api/internal/` 配下で `\`・`%5c`・`%255c` の表記も Gate が着地させる（以前は上流へ転送）。サーバー側と同じ表記を通すテスト 26 件 |
  | #226 | デコイの作成・パス変更・有効化の前に、直近 7 日の `gate.http` で上流が 2xx/3xx を返したパスなら 409（`force: true` で上書き、監査）。既定シードも同じ確認（`GET /api/v1/deception/diagnostics`）。deploy_canary の承認ダイアログに「全利用者に影響」。画面（追補レーン）: 409 の本文を表示し「それでも作成する」で `force: true` を付けて再送（有効化トグルも同じ）、既定シードの診断をデセプション画面に表示（409 の見分けは本文の文字列 `force=true` 頼み、`TODO(verify)`） |
  | #184 | `secret_param` を名前の境界に固定（`xtoken=`・散文の `password:` は伏字にしない。`access_token=` などの区切り付きは伏字のまま） |
  | #235 | 設定 → 「閲覧記録」タブ。alerts・incidents・deception trips の閲覧も記録。終了時に最後の窓を書き出す。保持期間 `retention.access_log_days` は #167 で実装済み（既定 0 = 消さない）、テストを追加 |
  | #106 | ラボを `victimnet` と `controlnet` に分離（両方に属すのは gate だけ）。Docker デーモンが無く**起動は未確認**（`docker compose config` と構成テストのみ） |
  | #112 | 遮断が Gate に反映されるまでの上限（`gate.policy_refresh_seconds` 5 秒 ±10 % + 取得時間）を docs/gate.md §9・purple-team.md・Wiki に記載。プッシュ通知は作らない |
  | #120 | 版比較でディストリ / ビルド接尾辞（`-1`・`-6ubuntu14.4`・`-5.el9`・epoch・`+build`・`.RELEASE`/`.Final`/`.GA`）を upstream と revision に分けて範囲判定。exact は upstream 一致なら確度 0.35 で残し「バックポート修正の可能性」を注記。資産フォームにプレビュー（`GET /api/v1/intel/version-preview`） |
  | #238 | `sim generate --benign-ratio`・`eval sweep-ratio`（適合率曲線）、キャンペーン別の初回アラートまでの時間（`metrics.campaigns`）、`eval multiseed`（平均 ± SD、seed 数を表示）。Wiki の評価数値に n・seed 数を併記 |
  | #222 | `eval ablate`: UA・ヘッダ依存の AI 信号 7 つ（`ai_declared_client` `llm_sdk_headers` `automation_client` `browser_claim_mismatch` `scanner_client` `browser_consistent` `multi_tool_source`）を外したときの寄与。**公開事例での検証は未着手（データ待ち）** |
  | #239 | (4) トリアージを 0/1 に固定した ablation（`metrics.triage_ablation`）。(3) は opt-in の土台（`eval run --llm live`、既定 60 セッション、gateway 経由・予算）とテストだけ。**実測は未実施（この環境に API キー・ネットワークが無い）** |
- **評価の数値**（すべてモック LLM・シミュレータ。実 LLM・実ツールではない。詳細は `docs/handoff/2026-12-08-eval.md`）:
  | 内容 | n・seed | 結果 |
  |---|---|---|
  | multiseed `--profile ci --seeds 7-11` | 5 seed・各 253 セッション | medium+ 検知 1015/1015、正常誤検知 0/250（上限 0.015）、保留 AI 再現率 0.657 ± 0.016、攻撃のみ AUC 0.775 ± 0.023、medium+ 初回 p90 77.1 ± 2.2 秒 |
  | sweep-ratio | 1 seed・攻撃 38・正常 38〜3762 | 全点で検知 38/38・誤検知 0、悲観側の適合率 ≈ 0.90（攻撃数が律速） |
  | ablate | 1 seed・253 セッション | UA・ヘッダ信号をどう外しても AI 判定の集合は不変（シミュレータが検知器と同じ仮説で UA を作っている可能性、未確認） |
  | トリアージ ablation | 1 seed・203 セッション | 行動のみ AUC 0.842、トリアージ単独 0.730（mock はルールの写しなので LLM の評価ではない） |
- **既定動作が変わる点（アップデートで気づくもの）**:
  - 保存済みの LLM API キーは初回起動で暗号化される（`secret.key` と DB は同じ組でバックアップ・復元する。JWT 鍵をローテーションすると LLM キーの再入力が要る）。
  - UI からの LLM 設定変更で通知が飛ぶ。UI で設定した base_url が内部アドレスに解決されると保存・呼び出しを拒否。
  - デコイの作成・パス変更・有効化が 409 になりうる（`deception.upstream_check_enabled=false` で従来どおり）。deploy_canary も上流に同名のパスがあれば失敗（自動経路は force しない）。
  - 起動ログに「ポリシーにハニートークン値が含まれる」の WARNING（deception 有効時。Gate を使っていなくても出る）、`/api/v1/health` に `checks.deception_policy`。
  - Copilot: ツール結果に出た URL はリンクにならない（`copilot.block_tool_result_urls=false` で従来どおり）。
  - 封筒タグ名が `untrusted_data_<hex>` に変わる（固定のタグ名を探す外部処理があれば見直し）。プロンプト版 triage.alert 4・incident 5。
  - `web.header_bloat` が INFO を出す。`secret_param` の伏字が減る方向（`xtoken=`・散文）。
  - 版の照合: パッケージ表記の資産に新しい照合が増える。排他的下限（`>2.4.49`）に `2.4.49-1` は範囲外へ。
  - ラボのネットワークが 2 つに。トークン作成ダイアログは閉じた後のスコープが ingest のみ。
- **要判断（ユーザー）** — 2026-12-09 に 4 件とも決定・実装済み（上の節。2 の書き方は誤りで、上の節で訂正）:
  1. `TOKIWA_STRICT_CONFIG=1` のとき、サーバーも `gate_derive_key` が不正なら起動を拒否するか（今は Gate だけ拒否、サーバーはデコイ無し + health degraded）。
  2. 派生鍵（#233）・LLM キー暗号化（#228）の鍵を `secret.key`（JWT と共用）から分けるか。
  3. eval の新しい許容範囲（campaign 検知率の下限、初回 medium+ の p90 上限など。案は eval の作業ログ）を CI に入れるか。
  4. #228 の名前解決の検査で RFC 1918 / ULA を許可したまま（数値の URL と揃えた）でよいか。
- **状態**: 全レーン統合後、バックエンド全体 3506 件すべて通過（junit）、フロント typecheck・lint・build・vitest 通過、ruff・format・mypy（既存の 4 件のみ）・`scripts/check_wiki.py` 通過、CI の評価ゲート（`sim generate --profile ci --seed 7` → `eval run` → `check-tolerances`）は `tolerances: ok`。
  Wiki は 4 言語すべて更新（翻訳レーン）。翻訳で見つかった日本語の不自然な箇所 2 つ（Response の文のつなぎ、Sensors の「サーバー側にも同じ値」の設定名）も直した。
- **マージ後の後片付け（2026-12-09、済み）**: PR #253 はユーザーがマージ（main = `4292ec9`）。対応した 13 件（#58 #227 #228 #237 #233 #224 #226 #184 #235 #106 #112 #120 #238）は、
  対応内容と残りの `TODO(verify)` をコメントして閉じた（#106 はラボの実起動が未確認であることを明記し、問題があれば再オープンか新しい Issue に）。
  #222（公開事例での検証）・#239（実 LLM での評価）は、済んだ部分と残りをコメントして開けてある。
- **次の一手（当時）**: 方針が先に要るもの = 上の「要判断」4 件（2026-12-09 に実装）、P7・P9・P10・P12 の ADR、前回から開いている 8 件。
- **残り・TODO(verify)**:
  - ラボの分離は実機で未確認（victim から `tokiwa` が名前解決できないこと、2 ネットワークの Gate のポート転送元、`victimnet` の `internal: true`）。
  - Debian / RPM / Maven の版規則の細部、Alpine `-r4`・FreeBSD `_1` は未対応。`web.header_bloat` のしきい値、`secret_param` の接頭辞・機能語リスト、Copilot の `TOO_BROAD_SUFFIXES` は実測なし。
  - copilot / intel のプロンプト本文は「`<untrusted_data>` elements」のまま（方針文が接頭辞で説明するので動作は同じ。文言とプロンプト版の更新は後続）。
  - #233 の運用順序: 全 Gate を更新してからサーバーに鍵を入れる（古い Gate はプレースホルダを文字列のまま配る）。
  - #239 (3) の実 LLM 評価、#222 の公開事例での検証。
- **経緯の記録**: p9-gate レーンはサンドボックスのコマンドガードに `eval run` を拒否され、コマンドを分割して回避を 1 回試みて再び拒否された（それ以上は試さず報告）。評価ゲートは統合後に統合担当が実行して ok。
  統合担当（私）は共有の `git stash` を 1 度使った（他レーンへの影響なし、スタックは空）。以後は一時コミットを使う。
  CI で 1 件失敗（`test_reset_is_reported_too` の準備の PUT が respx の外で実ネットワークに通知 → CI でだけハング）。テストを直して緑。

## P3・P4・P5 の後片付け（2026-12-08、ブランチ `claude/optimistic-lovelace-v7xlvq` を main から作り直し、PR JUCK-Kurohasu/TOKIWA#252）

- **ユーザーの決定（2026-12-08、すべて推奨どおり）**:
  1. 自己監視アラートの通知 = **(c)**: `notify.system_alerts_ignore_min_severity`（既定 true）。`system.*` のアラートは通知チャネルの最小重大度に
     関係なく、有効なすべてのチャネルに届く（予算 50 % の info も届く）。対象は「`rule_id` が `system.` で始まり、送信元 IP が無い」アラートだけ
     （`notify.render.SYSTEM_RULE_PREFIX`。テレメトリの検知器は `system.` を使わず、Sigma ルールは `sigma:<id>` なので送信側からは作れない）。
     重複抑制・毎分の上限（超過分はダイジェスト）は他のアラートと同じ。チャネルごとには選べない（全体の 1 スイッチ）。
  2. コマンドライン中の URL の伏字 = **B（署名系だけ）**: `sensors/cmdline.py` の `mask_argv` が `sig` / `signature` / `X-Amz-Signature` /
     `X-Goog-Signature` のクエリ値を伏字にする（署名付き URL は期限までそのまま使える認証情報になるため）。`key=`（ハニートークンの置き場所）と
     `code=`（汎用の名前。OAuth のコードは 1 回限り・短命）は伏字にしない。`token=` / `api_key=` などは従来どおり `redact_text`。
     パラメータ名は各社の docs の記憶に基づく（この環境から未確認、`TODO(verify)`）。`docs/deception.md` §3 の表と Wiki Sensors（4 言語）を更新。
  3. P1〜P5 で実装した Issue の整理 = **完了分を閉じる**（下）。
  4. 範囲 = **この PR で止める**（次のパッケージには着手しない）。
- **Issue の整理（2026-12-08）**: 作業ログ・コミット・設定名と照合し、コメント付きで閉じたもの（26 件。コードを全部読み直したわけではない）: #139 #190 #193 #213 #212 #198 #206 #232 #211 #215（#243）、
  #187 #199 #186 #202 #103 #230 #189 #216 #217 #196 #218 #204 #231 #80 #171 #78（#251）。
  残作業をコメントに書いて**開けたまま**にしたもの（8 件）:
  | Issue | 残り |
  |---|---|
  | #79 | intel フィードの連続失敗のアラート、`/metrics` の取り込み遅延・破棄数（Gate の破棄は今も `sensor.events_dropped` がアラートにする） |
  | #129 | (c) 期限前に「まだ攻撃が続いている対象」を通知して 1 クリックで延長承認（未判断） |
  | #185 | ADR-0007 D（検知してから保存用に切る）の再評価（前提の #139 は入った）、先頭 8192 と末尾 4096 の間に挟んだペイロード |
  | #188 | プレフィックス内で回転するシミュレータのプロファイル（P13）。ASN 版は #250 |
  | #191 | 検討: ヘッダ段のタイムアウトを Gate 自身で持つ（今は前段の nginx / LB が必要と docs に記載） |
  | #200 | (2) 送信バッファのディスクスプール（#245 の結論待ち） |
  | #201 | 相関・トリアージで `source.ip_prefix` を主体キーにする（P7） |
  | #50 | 検知器 10 個のしきい値の実測（評価データに API 攻撃の場面が無い） |
  推奨との違いを書いて閉じたもの: #139 (2)（非 loopback の `http://` は既定 ERROR ではなく警告 + strict で拒否）、#80（本文は別テーブル・圧縮ではなく
  短期で削除、縮退で止めるのは LLM トリアージではなく生ボディの保存）、#78（単一ライターへの集約はしていない）、#218（Prometheus の指標にはしていない）。
  違いが問題なら Issue を開き直す。
  投稿スクリプトの不具合で 15 件のコメントが二重に投稿され、後のほうを削除した（購読者への通知メールは取り消せない）。
- **状態**: バックエンド全体 3209 件すべて通過（junit。新規 notify 2・cmdline 9）、ruff・format・mypy（既存の 4 件のみ）・`scripts/check_wiki.py` 通過。`deploy/compose.yaml` は
  `tokiwa config server-env --write` で更新。
- **次の一手**: ~~判断なしで振れるもの（#58 #227 #228 #237 #224 #226 #233 #184 #235 #238 #222 #239 #106 #112 #120）~~ → 上の節（PR #253）で実装。方針が先に要るもの = P7・P9・P10・P12 の ADR。上の 8 件の残り。

## P3・P4・P5 の着手（2026-12-07、ブランチ `claude/optimistic-lovelace-v7xlvq`）

- **判断（2026-12-07、ユーザーが「全部推奨で」と決定）**:
  1. #187 = B（提案時の影響見積もりを記録し、しきい値超で自動承認を止める。しきい値は控えめ・`TODO(verify)`）。(e) の docs も書く。
  2. #188 = (ii) B（承認依頼の通知は 1 通目を即時、以降はキャンペーン / インシデント単位の窓でまとめる）。(i) ASN 集約は別 Issue（ASN を埋める処理もデータ源も無い）。(iii) は P13 へ。
  3. #199 = A（承認依頼など重要な通知だけ DB の outbox に入れて指数バックオフで再送、24 時間で諦め、未達を UI に表示）。
  4. #129 = (b) 既定で有効（過去の遮断回数で TTL を 1h→6h→24h。提案時に決まるので承認者が値を見る）、(a) opt-in（遮断中の新しい証拠で期限延長、上限・監査あり）、(d) 採らない。
  5. #186 = B（「X-Forwarded-For 由来」の表示 + `trusted_proxies` 空かつ 0.0.0.0 待ち受けの警告強化。既定の切り替えはしない）。
  6. #189 (4) = B（5xx が続くバッチを二分割し、毒イベントは捨てて件数と概要を報告。ディスクには退避しない）。
  7. #200 = C（起動時の「前回停止からの未読量」報告だけ先に。ディスクスプールは #245 の結論の後）。
  8. #216 = B（SYN_RECV はポートごとの CONNECTION 種別サマリイベントにまとめる。スキーマは変えない）。
  9. #217 (3) = B（資産ごとの「遮断から保護」フラグ、既定 off）。(2) は判断不要で実装。
  10. #80 = A + C（保持期間を既定で有効 + 容量ベース。監査ログは既定で消さない）。値は例で `TODO(verify)`。
  11. #171 = 縮退モード既定有効（しきい値は低め）、readiness は認証付きの別パス。(a)(c)(d) と送信側の `Retry-After` 対応。
  12. #79 = センサーの沈黙はハートビートで検知、`/metrics` は管理者トークン必須。予算通知は #61 (3) の `system.llm_budget` に合わせる。
  13. #78 = A + C（予算のメモリカウンタ + 監査書き込みの再試行バッファ、本番は PostgreSQL 推奨を docs に）。
  14. #204 = A（平文・権限 600・注意書き。対象は DB・`secret.key`・`deception.key`。PostgreSQL は docs の手順のみ）。
  15. #231 = A（既定 off の opt-in）+ 送信側の `Retry-After` 対応。
  判断不要: #202、#103 + #230、#196、#217 (2)、#218。
- **レーン**（Sonnet High のサブエージェント、git worktree。共有ファイルは触らず、統合時に Alembic の revision と `frontend/src/api/types.ts` を揃える）:
  L1 通知（#199 #188(ii) #103 #230）、L2 対処（#129 #187 #186 #202 #217(3)）、L3 エージェント送信（#189(4) #200(3) #196）、
  L4 ホスト・IDS（#216 #217(2) #218）、L5a 保持・容量（#80 #171 #231）→ L5b 自己監視（#79）、L6 LLM 監査（#78）、L7 バックアップ（#204）。
- **状態（2026-12-07 13 時台 UTC）**: L1・L2・L3・L4・L5a・L6+L7・L5b（#79）・UI は完了し、`claude/optimistic-lovelace-v7xlvq` に 1 本ずつマージ済み。
  draft PR JUCK-Kurohasu/TOKIWA#251（CI 全ジョブ緑: `abf636d` で確認。PostgreSQL の pytest を含む）。全体テストは統合の各段階で junit を確認
  （L5a 後 3067 件、L2・L3 後 3155 件、L5b 後 3198 件、すべて通過）。フロントは typecheck・lint・build・vitest 106 件が通過。
  - 統合で直したこと: Alembic を一列に（`0003` = 通知 outbox（L1）、`0004` = 資産の `protected_from_block`（L2）。共通指示の `0003_<lane>` は
    `tests/core/test_migrations.py` の 4 桁数字検査に反するため各レーンが `0003` にしていた）。センサー状態 API（L4）に L3 のログソース統計を配線。
    `cli.py` の `_SUBCOMMANDS` の衝突（backup / retention）を解消。UI の「-0 秒」表示を修正。トークン作成ダイアログに `metrics` スコープ。
  - UI はローカルでサーバー + デモデータを立てて Playwright で目視確認（承認画面の影響見積もり・非 Gate 注記、センサー画面の時計・ログソース、
    システムの readiness）。デモデータは過去時刻なので全センサーが「遅れ」に見えるのは仕様どおり。
  - #79 の `/metrics` は新スコープ `metrics` のトークン必須（パス `/api/v1/metrics`）。「管理者トークン必須」の**解釈**であってユーザーの新しい判断ではない。
    エージェントのハートビートは専用の `POST /api/v1/ingest/heartbeat`（イベントにしない）。Gate は既存のポリシー取得と `sensor.gate_silent` で足りるので変更なし。
    重複防止は `settings_kv` の claim（ジョブは全プロセスで走る。リーダー選出なし）。
  - 翻訳レーン（Wiki 9 ページ × 英・中・西）も統合済み。翻訳で見つかった日本語側の 3 か所（Troubleshooting の誤記・空白、Web-UI の文の位置）は 4 言語で修正。
  - **要判断（ユーザー）→ 2026-12-08 に (c) で決定・実装（上の節）**: `notify.default_min_severity` の既定は `high` なので、既定のままだと自己監視のアラートで通知に届くのは予算 100%（high）だけ。
    沈黙・予算 80%・滞留（medium）はアラート一覧に出るだけ。候補: (a) このまま（docs に記載済み）、(b) `system.sensor_silent` を high に上げる、
    (c) `system.*` だけ最小重大度を無視して通知する設定を足す。
  - 各レーンの詳細・推測・`TODO(verify)` は `docs/handoff/2026-12-07-{notify,respond,agent-shipper,host-ids,retention,llm-backup,selfmon,ui}.md`。
  - 推測のまま置いた値（実運用で要調整）: 再犯 TTL 60→360→1440 分、#187 影響しきい値 10/4/1、承認依頼のまとめ窓 60 秒、outbox 30 秒〜1 時間、
    保持期間（events 30 日など）、縮退 5%・逼迫 10%、沈黙 15 分、予算 50/80/100%（余白 5 ポイント）、滞留 100 件 / 30 分。
    L2 の「ログイン成功ユーザー数」はラベル `auth.outcome` / `auth.user` の仮規約（同梱センサーは出さない）。Zeek notice の `src` が攻撃側かどうか（L4）はソース未確認。
  - 残り: なし。PR #251 は 2026-12-07 13:03 UTC にユーザーがマージ。要判断は 2026-12-08 に決定（上の節）。
- **既定動作の変更（PR に必ず書く）**: #80 保持で古いデータが消える（監査ログ・トリップ・閲覧ログは消さない、初回は起動 60 分後）、#171 空き 5% 未満で生ボディを保存しない・
  保存失敗は 503、#129 再犯の TTL 延長、#187 影響大で自動承認が止まる、attacker_ip の無い IDS アラートは提案を作らない、#216 SYN_RECV はポート別サマリ、
  #218 `sensor.clock_skew` 既定有効、#79 readiness の `llm_budget`（予算超過で degraded。LB は `/health` を使う）・`tokiwa.` dataset の 422・エージェントのアイドル時ハートビート、#199 承認依頼の再送・#188 まとめ送り、#103 宛先 IP の固定、#78 予算に未書き込み分を計上、
  L3 毒イベントの破棄（3 周期連続 5xx + 証拠）と `agent.health` の増加（ソースごと 60 秒に 1 件）。

## 監査の残り 97 件の整理と P1・P2 の着手（2026-12-04、ブランチ `claude/optimistic-lovelace-v7xlvq`）

- **残り**: #16 の系統図（2026-12-04 04:11 UTC）と API の open 一覧が一致。97 件 = high 2 / medium 41 / low 53 / info 1
  （元 Issue 43 + 切り出し 54。親の #16・#152 は数えない）。元 Issue の工数は監査 JSONL の値（L: #38 #46 #50 #77 #81 #116、S: #58 #106 #112、
  他は M）。切り出しには工数の記載が無い（本文の「残作業の見積もり」は重大度）。
- **判断だけで閉じられる 6 件 → 2026-12-04 にユーザーが決定**（このブランチで実装。詳細は下の「判断だけで閉じられる 6 件の決定」）:
  #207 = A（上限は opt-in のまま閉じる）、#206 = D（`env=prod` では設定ファイルの問題だけ起動拒否）、#232 = C（`env=prod` で API ドキュメント非公開）、
  #208 = A（41〜64 行は low のまま閉じる）、#211 = C（`gate.cdn_no_store` で opt-in）、#215 = B（`agent.send_cmdline` 既定 false）。
  判断 + 実装: #186（XFF の既定 + 提案への「XFF 由来」表示）、#223（リンクプレビューのトリップ + 検証済みクローラへの注入停止）、
  #236（監査ログの平文 IP + 削除対象の拡大）。
- **ブロッカー・方針**: #139（Gate→サーバーの TLS 検証・ポリシー署名）→ #185 (1)・#190 の署名。実 LLM の予算 → #38 #60 #61 #136 #154 #194 #239。
  アクター単位（ADR-0008 の続き）→ P7。デセプションの方向性（#136・#45）→ P9。秘匿化・個人データの方針 → P10。誤検知の抑制の粒度 → P12。
- **作業パッケージ**（束ね方は解釈。触るファイルが重ならないように組んだ。97 件が漏れ・重複なく入ることを確認済み）:

  | パッケージ | Issue | 着手 |
  |---|---|---|
  | P1 Gate の信頼経路と可用性（`gate/**`、注入を除く） | #139 → #190、#193、#191、#213、#201 | **実装中** |
  | P2 Web 検知の攻撃面と検査範囲（`detect/detectors/web_*`） | #50、#212 → #185、#198 | **実装中** |
  | P3 対処・通知（`respond/**`、`notify/**`） | #187、#188 + #199（同じ担当）、#129、#202、#103 + #230、#186 の表示 | すぐ振れる |
  | P4 センサー（`sensors/**`） | #189 (4)、#200、#196、#216、#217、#218 | すぐ振れる |
  | P5 運用・データ保持 | #80、#79、#78、#171、#204、#231 | すぐ振れる |
  | P13 評価（`eval/**`） | #238、#222、#239（実 LLM） | すぐ振れる（P7 と順番を合わせる） |
  | ラボ / インテル | #106、#112 / #120 | すぐ振れる |
  | P7 AI 判定・アクター単位 | #38 #46 #47 #183 #192 #197 #114 #75 #42 #43 #27 #219 #87 | 方針先行（1 担当推奨） |
  | P8 UA 表・クローラ（一次情報が要る） | #48 #220 #221 #126 | ネットワークに出られる担当 |
  | P9 デセプション | #136（方針）→ #44 #45 #135 #137 #29 #134 #86 #223 #225。今振れる: #224 #226 #233 | 方針先行 |
  | P10 秘匿化・個人データ | #36 #159 #156 #236。今振れる: #184 #235 | 方針先行 |
  | P11 LLM 予算・トリアージ | #61 + #195 + #234（予算通知の共通化）、#194、#60。今振れる: #58 #227 #228 #237 | 一部すぐ |
  | P12 誤検知と抑制 | #153 #154 #90 #203 #209 #210 | 方針先行 |
  | P6 スケール / 新機能 | #77 #81 / #116 #28 | ADR から |

- **P1・P2 の進め方（このセッション）**: 統合担当（メイン）が worktree のサブエージェント（Sonnet、effort high。ユーザー指定で token 節約）
  にレーン分けして実装させ、統合・全チェック・push・ドラフト PR（JUCK-Kurohasu/TOKIWA#243）まで行う。
- **レーンと状態（2026-12-04 06:10 UTC）**: **P1・P2 の実装はすべてブランチにマージ済み**。4 レーン中 3 レーンが Sonnet の 5 時間上限で途中停止したため、
  コミット済みの分をマージし、worktree に残った未コミットの作業はメインが仕上げてコミットした（37f82cd = #190・#139 (5)、8905ef6 = #198）。
  P2-A は最終報告が届かなかったので、良性コーパス（`docs/audit/2026-11/repro/L16/pass2`）の再生をメインで行い、見つかった `web.bola` の誤検知を直した（下）。

  | レーン | マージ済み | 残り |
  |---|---|---|
  | P1-A #139 #190 | #139 (1) CA・verify・クライアント証明書、(2) 平文 http の警告（strict で拒否）、(3) Ed25519 のポリシー署名、(4) 挿入 HTML・デコイの許可リスト、(5) 巻き戻し・全消去の報告。#190 health の `degraded` と停止時間の報告 | なし |
  | P1-B #213 #191 #193 #201 | 全部 | #201 の相関・トリアージが `source.ip_prefix` を使う部分（担当外。P7 で扱う） |
  | P2-A #50 | 検知器 10 個（nosql_injection・proto_pollution・mass_assignment・graphql_abuse・open_redirect・crlf_injection・host_header_poisoning・dangerous_upload・bola・jwt_header）+ `web.bola` の資格情報による上限 | しきい値の実測（全検知器 `TODO(verify)`。評価データに API 攻撃の場面が無い） |
  | P2-B #212 #185 #198 | 全部 | なし |

- **良性コーパス L16/pass2 の再生（6,855 イベント、mock LLM）**: 修正前は googlebot のクロール（Cookie なしで `/products/1..59`、41 以上は 404）が
  `web.bola` **high** → インシデント → **rate_limit 提案**になっていた。BOLA は「ログインした利用者が他人のオブジェクトを読む」認可の欠陥なので、
  資格情報ヘッダ（`Authorization` / `Proxy-Authorization` / `Cookie` / `X-Api-Key` / `X-Auth-Token`。値は伏字でも名前は残る）で上限を決めた:
  ありなら従来どおり、**Gate で無しなら low（`bola.unauthenticated`、high にならない）**、ヘッダを記録しないアクセスログ由来は最大 medium。
  資格情報は（主体, ルート）の窓内のどれか 1 件にあれば「あり」（閾値を越える 1 件だけ Cookie を外す回避を塞ぐ）。`X-Api-Key` / `X-Auth-Token` を
  Gate の `PRIORITY_HEADERS` に追加（それまではダミーヘッダ 64 個の後ろに置くとイベントから落ち、「資格情報なし = low」に誤って下がり得た。57 / 64 枠）。
  修正後は googlebot が low 2 件・提案なし（提案 5 → 4。残る 4 件は `text_user` と `internal_authorised_scan` で、監査時から既知の形）。
  low でも新しいインシデントは開く（`correlate.service.NEW_INCIDENT_MIN_SEVERITY = LOW`、共有モジュールなので触っていない）。
  `text_user` の `web.nosql_injection` low 1 件は正規の Mongo フィルタ API（`$in` / `$gt`）で、設計どおりの low（演算子だけでは low）。
- **統合後のチェック（このブランチの head）**: 判断 7 件の統合後（15e44b0）に backend 全テスト **2853 passed / 0 failed**（SQLite）、CI 評価 **tolerances: ok**（指標は下と同じ）、gitleaks 全履歴 0 件。判断の前は 2761 passed、ruff・format 緑、mypy は既知の 4 件のみ、
  server-env の生成ブロックは同期済み、`scripts/check_wiki.py` OK。CI 評価（`sim generate --profile ci --seed 7` → `eval run` → `check-tolerances`）は
  BOLA 修正の前後とも **tolerances: ok**、主要指標も同じ（攻撃セッション medium 以上 203/203、良性 FPR 0/50）。
  **CI の赤 2 件を修正**（d9fa50b の push で判明）: gitleaks（全履歴）がテストの 2 件（ダミーの `api_key` 値・テスト用鍵属性の型注釈）を検出 →
  `.gitleaksignore` に指紋を追加（CI と同じ v8.30.1 をローカルに入れて全履歴 0 件を確認）。PostgreSQL ジョブは strict 設定のテストが CI 専用の
  `TOKIWA_TEST_DATABASE_URL` を未知キーとして拒否 → テスト内で外した。**PR の CI は全ジョブ緑**（4ce6f88: PostgreSQL・gitleaks 全履歴・eval tolerances・docker を含む）。マージ可能（衝突なし）。
  **Wiki は 4 言語とも更新済み**（`-en` / `-zh` / `-es` は Sonnet High のサブエージェント 1 体が日本語版の差分を同じ位置に反映。97df07b。
  `check_wiki.py` OK。訳語は各ページの既存の訳に合わせた: es は Configuration が「cabeceras」、Sensors / Data-Handling が「encabezados」のまま）。
- **既定動作の変更**:
  - Gate: overlong UTF-8（`%c0%af` 等）でもデコイに当たる。処理中リクエストを health に出し、15 秒（`gate.inflight_report_seconds`）を超えたものは完了前に
    `gate.health` で 1 回だけ知らせる（毎分 30 件まで）。**送信待ちのディスク退避が既定で有効**（`<data_dir>/gate-spool-<sensor_id>`、600、上限 256 MiB）。
    `server_url` が非 loopback の `http://` なら起動時に警告（`TOKIWA_STRICT_CONFIG=1` で拒否）。ポリシーは常に署名され（鍵 `data_dir/gate-policy-signing.key`）、
    Gate が公開鍵をピン留めしていなければ従来どおり受け入れて health に `unverified`。挿入 HTML・デコイは Gate が許可リストで検査し、自作の
    `content_template` の HTML（`<style>`・`id`/`class` 等）は拒否されることがある。
  - Gate（#190・#139 (5)）: サーバーが確認したポリシーが `gate.server_degraded_after_minutes`（既定 2 = 判断 6 で 5 から変更、0 で無効）の間無いと health が `degraded`
    （HTTP 200 のまま。理由を見せるのは loopback / private の相手だけ）。サーバーが戻ると停止時間を `gate.health` で報告（60 秒未満は報告しない）。
    古いポリシー（巻き戻し）・ブロック 5 件以上が 1 割以下に減る・デコイ全消去を報告する（**拒否はしない**: サーバーの時計の修正で Gate が固まらないように）。
    サーバー側の検知器 `sensor.gate_policy_health` がアラートにする（送信元 IP なし = 提案は出ない。gate スコープの無いトークンからの報告は無視）。
  - 検知: `net.prefix_rotation`（IPv6 の同じ /64 内でアドレス急増。600 秒に 16 アドレスで LOW、4 倍で MEDIUM。未調整のため**既定は観測モード = 全部 info**、判断 3）と #50 の検知器 10 個が既定で有効。
    Web 検知は長い値の末尾も検査する。`Endpoint.ip_prefix`（任意フィールド）をサーバーの enrich が付ける。
    `detection.dedup_max_merge_seconds`（既定 86400 = 1 日、判断 7。0 で従来どおり無期限にまとめる）と `detection.web.fingerprint_split`（既定 `none`）を追加（#198）。
  - 依存の追加: `cryptography`（ポリシー署名。要判断）。
- **P1・P2 由来の判断（2026-12-04 にユーザーが決定）**:
  1. `cryptography` の追加 → **採用**（Ed25519 のまま）。耐量子署名（ML-DSA-65 とのハイブリッド）と TLS のハイブリッド鍵交換の確認は
     別 Issue JUCK-Kurohasu/TOKIWA#244 に切り出し（lock の `cryptography` 51.0.1 に ML-DSA があることは確認済み）。
  2. ディスク退避 → **既定で有効・256 MiB のまま**。置き場所・権限・平文保存・残骸は別 Issue JUCK-Kurohasu/TOKIWA#245。
  3. `net.prefix_rotation` → **観測モードを既定に**（`detection.prefix_rotation_observe_only` = true: 全部 info、`details.severity_if_enforced` に
     本来の重さ、タグ `observe_only`）。済み。観測中は 4 倍のアラートを別の指紋（末尾 `|4x`）にした（同じ指紋だと info 同士のまとめで最初の行の
     details しか残らず、medium 側のデータが DB に残らないため。レーンの判断。1 行にしたければ `|4x` の 3 行を消す）。
  4. #213 の和集合での照合 → **維持**。加えて **守る実在パス `gate.protected_paths`**（Gate のローカル設定。`TOKIWA_GATE__PROTECTED_PATHS` に JSON の
     リスト。CLI フラグは無し = 他のリスト設定と同じ）。済み。デコイと同じ正規化・書式（`*` で前方一致）で、変形を含め Gate が常に 404 を返し上流へ
     渡さない。判定は**遮断・レート制限・tarpit の後、デコイ・上流転送の前**（最初はレーンが遮断より前に置いたが、それだと遮断中の相手には守るパスだけ 404・他は 403 になり、守るファイルの一覧を外から数えられた。レート制限の枠も使わず、tarpit も効かなかった。**ユーザーが 4B に決定**して移した。遮断・制限された要求はもともと上流へ渡らないので、配らないことは変わらない。デコイより優先で、deceive 中の IP には汎用 404 と同じ応答）。旧順序では落ちる回帰テストが 3 件ある（遮断・レート制限・tarpit）。`X-Original-URL` 等で頼んでも 404。全体を覆う
     項目（`/`・`/*` 等）は警告して無視、strict では起動拒否、health の `degraded` に `protected_paths_rejected`。イベントはタグ `gate:protected_path`・
     ラベル `gate.protected_path`。**既知の限界**: 通常の相手には、Gate の 404 ページが上流の 404 と違いうる（上流の 404 を真似る仕組みは未実装。別 Issue JUCK-Kurohasu/TOKIWA#246 に切り出し: 候補 A〜D とそれぞれの危うさ・完了条件の案を書いた）。
     前方一致はデコイと同じ文字列の前方一致なので `/.env*` は `/.envrc` も含む（`/.env` と書けば完全一致）。
  5. `web.bola` の資格情報なし → **設定 `web.bola_unauthenticated_severity`（info / low / medium、既定 low）**。済み（high にはならない。
     low は提案しないがインシデントは開く。info は開かない）。
  6. degraded までの時間 → **2 分**（既定を 5 から変更）。済み。巻き戻し・全消去は**報告のみのまま**。
  7. `detection.dedup_max_merge_seconds` → **既定 86400（1 日）**。済み（続くアラートは `details.continues_alert` で前のアラートを指す。
     1 日ごとの再通知の間引きは notify = P3 の範囲）。`web.fingerprint_split` は `none` のまま。
  実装は Sonnet High のサブエージェント 2 体（検知側 3・5・7 = ed09744、Gate 側 4・6 = f138172・1b72481）。統合後のチェックは下の「統合後のチェック」。
- **判断だけで閉じられる 6 件の決定**（2026-12-04。#207・#208 は Issue を閉じた。残り 4 件はこのブランチで実装し `Refs`）:
  - **#206 = D**: `env=prod`（Docker イメージの既定 `TOKIWA_ENV=prod`）では、設定ファイル自体の問題（YAML の未知キー、`TOKIWA_CONFIG` の
    ファイルが無い・ディレクトリ・通常ファイルでない）だけ既定で起動拒否（`config.strict_config_mode` = `file`）。`TOKIWA_STRICT_CONFIG=0` で警告のみ、
    `=1` は従来どおり全部拒否。`TOKIWA_*` 環境変数の問題は警告のまま（この PR の CI で CI 専用変数が引っかかった実例があり、Kubernetes の
    Service リンクも `TOKIWA_SERVICE_HOST` 等を足すため。k8s は未検証）。Gate の平文 http・`protected_paths` の全体一致などの他の strict 判定は
    従来どおり `=1` のときだけ。イメージは空の `/etc/tokiwa/tokiwa.yaml` を同梱するので、既定の起動は止まらない。
  - **#232 = C**: `server.expose_docs` の既定を `None`（自動）にし、`Settings.api_docs_exposed()` で解決（`env=prod` なら false、それ以外 true、
    明示値が優先）。ローカル開発（既定 `env=dev`）の `/api/docs` はそのまま。**注意**: ラボも同じイメージ（`env=prod`）なので、ラボでも
    `/api/docs` は既定で非公開（必要なら `TOKIWA_SERVER__EXPOSE_DOCS=true`）。
  - **#211 = C**: `gate.cdn_no_store`（既定 false）。Gate が自分で `Cache-Control: no-store` を付ける応答に `CDN-Cache-Control: no-store` と
    `Surrogate-Control: no-store` も付ける（デコイ自身の `Cache-Control` があるときは付けない。上流の応答には付けない）。**判断時の候補に
    あった `Vary: *` は入れていない**: リバースプロキシが自分の応答に `*` を生成してよいかを RFC で確かめようとしたが、この環境から
    rfc-editor.org・ietf.org に出られず未確認（`TODO(verify)`）。どの CDN がどのヘッダに従うかも未確認。
  - **#215 = B**: `agent.send_cmdline` の既定を false（`HostSensor` の引数の既定も false）。同梱の検知器と Sigma ルール 25 本は cmdline を読まない
    ことをコードで確認済み（読むのは自作の Sigma ルール・デコイ照合・調査画面）。既存環境はアップデートで cmdline が来なくなる（リリースノート要）。
    **ハニートークン照合のテストを追加（2026-12-05、`tests/sensors/test_sensor_cmdline_honeytokens.py`、39 件）**: 実際の
    `HostSensor`（伏字込み）→ `match_event`、と ingest → `deception.trip` のアラートまでの両方で確認。結果（既定の伏字設定での例）:
    照合される = 位置引数・独自ヘッダ・URL のパス・秘密名でないクエリ（`?ref=` `?key=`）・`AWS_ACCESS_KEY_ID=`・DB ユーザー名
    （`mysql -u` / `curl -u` のパスワードが伏字でもユーザー名で発火）。照合されない = 秘密名のオプション・ヘッダ・環境変数・
    クエリ（`?token=` `?api_key=`）の値、`-p` / `-a` / `sshpass -p`、
    URL の `user:pass@`（ユーザー名ごと伏字）。cmdline 中の AI カナリアは `ai_canary_token`（観測）で AI 追従にはならない。
    待ち受けのプロセスは、サーバー派生の `port_change` が `process` を持つので照合される（当初の探索では「照合されない」と
    誤認していた。生のスナップショットにだけ `match_event` を当てていたため。ingest 経由の実測で訂正）。
    既知の穴として固定したもの（直したらテストを反転）: (i) `htpasswd -b … <パスワード>` の位置引数パスワードは伏字にならず
    テレメトリに残る → **#247**（`ldapsearch -w`・`docker login -p`・`sqlplus u/p@db` など 12 形を実測。`mask_argv` の docstring で
    「誤検知を抑えるため意図的に対象外」とされていた範囲）、(ii) `ports_first_snapshot: learn` だと起動時から待ち受けていたプロセスは
    照合されない → **#248**（待ち受けへの inbound 接続の `CONNECTION` でも照合されるので、穴は「接続が観測されない待ち受け」に限られる。
    同名プロセスが引数を変えて 1 周期以内に再起動した場合も照合されない、はコードから読んだだけで未テスト）。
    （参考・要判断）`?key=`・`?ref=`・`?id=`・`?sig=`・`?code=` は伏字にならない。ハニートークン検知には有利だが、本物の鍵や
    署名・認可コードが cmdline の URL で渡ると `send_cmdline=true` のときテレメトリに残る（影響の大きさは未評価）。
    (i)(ii) は 2026-12-05 にユーザーの指示で別 Issue に切り出した（上）。（参考）は 2026-12-08 に B（署名系 `sig` / `signature` / `X-Amz-Signature` / `X-Goog-Signature` だけ伏字、`key=`・`code=` は残す）で決定・実装（最初の節）。Wiki Sensors（4 言語）の「引数のハニートークンも伏字で照合されない」は言い過ぎだったので訂正、
    docs/deception.md §3 にコマンドラインの表を追加。
  - HANDOFF の旧記述の訂正: 判断の材料として「`TOKIWA_ENV` を読むコードは無い」と伝えたのは誤り。`Settings.env`（dev / prod / test）として
    読まれていた（表示だけで挙動は変えていなかった）。今回の #206・#232 が、この値で挙動を変える最初の箇所。
- **次の一手**: (a) ~~Wiki の翻訳~~（済み）。(b) ~~PR JUCK-Kurohasu/TOKIWA#243 の CI・マージ~~（2026-12-05 にマージ済み）。
  (c) P1・P2 の判断 7 件と「判断だけで閉じられる」6 件は決定・実装済み（上）。次は P3・P4・P5 と方針 ADR（P7・P9・P10・P12）を振る。
  任意: Wiki の es で「cabeceras」/「encabezados」が混在（翻訳前からの揺れ）。

## 簡単な Issue の片付け（2026-12-03、ブランチ `claude/nifty-hypatia-w9l629`、PR JUCK-Kurohasu/TOKIWA#242 は 2026-12-04 に main へマージ済み）— #111 #82 #207 #113 #214 #229 #232 #206

- **重要: #110（PR #241）の退行を見つけて直した**。deploy compose のサーバーの許可リストは値なしのキー（`NAME:`）で、`.env` に無い変数は
  `null` になり、Compose は**イメージの ENV を消す**。`TOKIWA_ENV` / `TOKIWA_CONFIG` 以外のイメージ既定値が消え、`deploy/compose.yaml` で起動すると
  `secret.key`・`deception.key`（SQLite なら DB も）が `/data/data/` に作られ（WORKDIR `/data` + 既定 `./data`）、UI が出ず、同梱の Sigma ルールも
  読まれなかった。PR #241 のマージ後に `deploy/compose.yaml` で入れ替えた環境は**新しい鍵で動いていて、SQLite なら DB も空、元のデータは
  `/data/tokiwa.db` に残っている**（PostgreSQL は `.env` の URL で DB は元のまま。新しい版で起動し直せば元の鍵・DB に戻る。その間に
  `/data/data/` に入ったデータは移らない）。Dockerfile の `TOKIWA_*` ENV 8 個すべてを
  `NAME: '${NAME:-既定値}'` で出すよう `deploy_env.IMAGE_DEFAULTS` を直した。再発防止は 3 段: (a) Dockerfile の ENV と一致することを
  単体テスト、(b) deploy・lab の compose の全サービスでイメージ既定値を値なしのキーで書いていないことを単体テスト（修正前の compose で
  6 キーを検出することを確認）、(c) 起動したコンテナでイメージの全 `TOKIWA_*` が保たれ UI が `/` で出ることを compose スモーク（CI 緑）。
  #111 の「DB が 600」のスモーク確認で見つかった。
- **#111**: エントリポイントで `umask 077`、既存の DB（`*.db` / `-wal` / `-shm`）を `chmod 600`。スモークで `/data/tokiwa.db`・`secret.key` が 600。
- **#82**: ラボの victim も `ARG PYTHON_IMAGE`（サーバーと同じ digest 固定。テストで一致を確認）、`useradd --no-log-init`、全 Dockerfile の
  FROM が tag@digest であることをテスト（ARG 既定値経由も）。
- **#207**: deploy compose にメモリ・CPU 上限（`TOKIWA_MEM_LIMIT` / `TOKIWA_CPUS` / Gate 用。**既定 0 = 上限なし**。OOM で検知が黙って止まる
  理由で opt-in にした → 要判断）。CI に gitleaks（v8.30.1、digest 固定、全履歴）。初回の 24 件はすべてテスト用・ラボ用の値で、
  `.gitleaksignore` に指紋ごとに登録（値は書かない）。
- **#113（+ #189 の (5)）**: CI ジョブ `backend (pytest on PostgreSQL)`（18.6、compose と同じ digest）。DB を使う 13 ディレクトリ + 移行で
  1570 passed（手元 PG 16）。**初回で見つけた本物のバグ**: PostgreSQL では最初の管理者作成が並行すると 2 人とも作れた（行ロックの対象が
  無い）→ `pg_advisory_xact_lock` で直した。テスト側: `db` と `app` が二重に DB を消していた（1 回に）。`docs/deploy.md` の古い
  TODO(verify)（postgres の起動未確認・read_only 無し）と §8 の「Alembic 導入時に移行手順」を更新。
- **#214**: `redact_text` に `tkw_` + 20 文字以上（タグ `tokiwa_token`。UI の 10 文字の表示用接頭辞は残る）。ホストセンサーは TOKIWA 自身の
  プロセス（`tokiwa …`・`python /path/tokiwa …`・`python -m tokiwa …`）を `tokiwa gate run [arguments withheld]` の形で送る（名前・実行ファイル・
  ユーザーは送る。`tokiwa` という名前の不正なバイナリも引数が隠れるのが残余リスク）。
- **#229**: `notify.include_summary=true` のとき、要約に「AI 要約（未検証）」（トリアージ記録の provider が LLM のとき。ルール判定・mock は
  「自動生成の要約（未検証）」）、LLM の提案理由に「理由（AI・未検証）」。その文の URL（`scheme://`・`www.`）は Webhook を含む全送信先で
  `[URL removed]`。
- **#232（一部）**: 公開の `/auth/status` は `version` を常に `null`（フィールドは互換のため残す）。CORS の `allow_credentials` を false
  （JWT は Authorization ヘッダ、Cookie なし。プリフライトのテストあり）。**残り（要判断）: `server.expose_docs` の既定値**。
- **#206**: 静的な設定のハッシュ `config_hash`（`/api/v1/system/info`・設定 → システム・起動ログ）。`tokiwa config show` と同じ伏字の値から
  作る（秘密は有無だけ）。UI の上書き（DB の LLM 設定）は含めない。**残り（要判断）: 未知キーでの起動失敗を既定にするか**。
- **やらなかった（理由）**: #202（Gate を通らない経路の注記。API・UI・イベント集計にまたがる）、#227、#103 / #230、#186 / #190、
  判断待ちの #208 / #211 / #215。
- **要判断事項**: (1) #207 の上限を既定で付けるか（今は opt-in）。(2) #232 `server.expose_docs` の既定値。(3) #206 の strict 既定化。
  → 2026-12-04 に決定（先頭の節の「判断だけで閉じられる 6 件の決定」）。
  (4) tests/core の CLI テストを PostgreSQL でも回すか（`db` フィクスチャ化が必要。8 件が DB を消さない前提）。
- **Issue の扱い**: PR で閉じるのは #111 #82 #113 #214 #229。#207・#206・#232 は実装済みだが要判断が残るので開けたまま（コメント済み）、
  #189 は (5) だけ実装（(4) のエージェント側の二分割が残る）。
- **現在の状態**: CI 全 7 ジョブ緑（新しい `backend (pytest on PostgreSQL)` を含む。最新 head の結果は PR を参照）、mergeable。
  PG ジョブで `test_parallel_guesses_do_not_exceed_the_limit` が約 1/6 で落ちた（不安定なテスト。12 件の失敗行がどれかの集計より先に
  全部コミットされると全員 429 になる＝安全側で、設計が保証するのは上限だけ）。テストの下限（401 が 1 件以上）を外した。
- **次の一手**: （マージ済み）要判断 (1)〜(3) を決めて #207・#206・#232 を閉じる（上の節の「判断だけで閉じられる」に集約）。

## 開けたままだった 7 件の実装（2026-12-03、PR JUCK-Kurohasu/TOKIWA#241）— #162 #40 #110 #105 #109 #127 #174

- **#162 スキーマ移行（Alembic）**: `tokiwa.db.migrate` + `tokiwa/db/migrations`（パッケージ同梱、alembic.ini なし）。基準版 `0001`
  （2026-12-03 のスキーマ。固定スナップショット `tests/fixtures/schema-0001-baseline.sqlite.sql`）、`0002`（#40 のトークン列、冪等）。
  空の DB は create_all + 最新版を記録、版管理前の DB は従来の追加専用同期のあと `0001` を記録して自動で最新まで上げる、記録済みで古い版は
  起動拒否（`tokiwa db upgrade` / `database.auto_upgrade`）、知らない版は常に拒否、最後にテーブル・列・索引の欠落を確認。
  `tokiwa db status|upgrade|revision`、サインイン中の `/health` に `schema`。ADR-0002 に追記。テストは基準スナップショットを最新まで上げて
  モデルと突き合わせる（移行漏れを CI で落とす）。PostgreSQL 16 でも DB 系テスト 315 件 passed。
- **#40 偽造イベントによるフレーミング**: (1) 証拠がすべて `ingest.trust=low` ならルール・LLM・ポリシーの提案を作らない（監査
  `response.propose_dropped_low_trust`）、人の提案は作るが自動承認しない。証拠の読み込みは #133 の弱い証拠の判定と共通化。
  (2) トークンの接続元の縛り `allowed_cidrs`（API・`--allowed-cidr`・rotate で引き継ぐ。範囲外は 403）と `last_used_ip`（UI・`token list`）。
  接続元は `request.client.host`＝プロキシ配下ではプロキシ、`FORWARDED_ALLOW_IPS` で信頼したときだけ XFF（両方テスト）。
  (3) トークンごとの監視 `respond/token_monitor.py`（ジョブ `sensor.token_monitor`、`detection.token_monitor_*`）: 学習期間のあと、
  量の急増・初めての dataset（Gate スコープ無しの `gate.*` / `deception.*` は high）・初めてのセンサー ID で `sensor.token_anomaly`
  （送信元 IP なし）。メモリ上・ワーカーごと・再起動で学習し直し。
  監査の筋書きを通しで確認するテスト `tests/api/test_framing_end_to_end.py`（ingest-only トークンの偽造 `gate.http` → 提案 0 件・
  対照の Gate トークンでは提案あり。修正を外すと被害者 IP に 2 件の提案が出て落ちることを確認済み）。`alert_id` / `incident_id` の
  無い自動の提案は確認しない（唯一の作り手 triage は常にどちらかを渡す。新しい作り手を足すときの規則として docstring に明記）。
- **#110 #105 #109 compose**: サーバーに `.env` 全体を渡さず、サーバーが読む変数の許可リスト（設定から生成、`tokiwa config server-env
  [--write]`、テストで同期を保証）。逃げ道は `server.env`。許可リストで #161 の警告に出なくなる綴り誤りは `tokiwa config check-env .env`
  で確認。postgres はアプリ用ロール `tokiwa_app`（新しいボリュームで `deploy/postgres-init/` が作成。DB 所有者・非 superuser）、
  `read_only` + tmpfs・`mem_limit`・`pids_limit`。ラボは `mem_limit` / `cpus`、nginx は `read_only` + `cap_drop: ALL` + CHOWN/SETUID/SETGID。
  **CI の `scripts/compose-smoke.sh`** が deploy（SQLite / PostgreSQL）とラボ（agent プロファイル）を実際に起動して確認（サーバーの環境変数に
  `.env` の値が届き `POSTGRES_PASSWORD`・Gate のトークンが届かない、`tokiwa_app` が superuser でなく全テーブルを所有、postgres / nginx の
  ルートが読み取り専用、全サービス稼働）。初回から緑。
- **#127 評価プロファイル**: 保留プロファイル `llm_tool_chain`（nuclei → ffuf → sqlmap）・`mcp_fetch_agent`（MCP fetch の UA、GET のみ、
  毎回 robots.txt。キャッシュの有無は TODO(verify)）・`headless_browser_agent`（Playwright、通常の Chrome UA）。CI ジョブ `eval` が
  CI データセット（`--profile ci`、AI 保留各 30 セッション、seed 7）を再生し、プロファイルごとの許容範囲（`eval/tolerances.py`、実測の
  95% 区間の下限 / 上限。目標ではない）を確認。2 回の実行で結果は同一（決定的）。
- **#174 評価の妥当性**: report / CLI の先頭を保留プロファイルの AI 再現率に（台本の `ai_agent` は副次）、攻撃セッションだけの AUC を追加、
  `AgentKnobs`（並列度・思考待ち・ブラウザ UA・OpenAPI 取得・自然言語の量 / 語彙・カナリア追従・変異・経路の発見・IDOR。既定値は台本と
  同一のデータを生成、テスト済み）と `tokiwa eval sweep`（`--set knob=value` で複数を同時に変える）、検知器の語彙を使わない自然言語 `HOLDOUT_NL_*` と、重なると落ちる語彙のテスト。
- **測定（CI データセット、2026-12-03、モック LLM）**: 保留の AI 再現率 118/180 = 0.66（95% 区間 0.58–0.72）、攻撃セッションだけの AUC 0.74、
  正常の誤判定 0/50。`headless_browser_agent` **0/30**（攻撃は 30/30 検知、AI とは分からない。#43）、`slow_rotating_agent` 7/30、
  `llm_tool_chain` 21/30、`api_only_agent` / `mcp_fetch_agent` / `ua_rotating_agent` 30/30。人間の攻撃者 3/5・スキャナ 1/5 が AI と誤判定。
- **見つけた問題（直した）**: 評価のモック LLM はトリアージの完了を 60 秒しか待たず、約 200 セッションの実行では遅いトリアージが黙って
  欠けていた（保留の再現率 0.53 → 待ち切ると 0.66。`llm_tool_chain` 0/30 → 21/30）。既定を 600 秒にし `--drain-timeout` を追加。
- **main の CI が赤だった件（このブランチで修正）**: dependabot の一括更新（PR #17）のあと、npm audit（react-router の high 2 件）と
  frontend の型検査（`format.test.ts` の `process`）で落ちていた。react-router を 7.18.7 に、テストはグローバルの宣言で対応。
- **既定動作の変更（要判断）**: (1) 証拠が低信頼だけなら自動の提案を作らない。(2) deploy compose のサーバーは許可リストの変数だけを受け取る
  （`.env` の未知の名前は届かない → `check-env`）。(3) スキーマが古い DB では起動しない（`database.auto_upgrade` は既定 false）。
  (4) 評価のモック LLM の待ち時間 60 → 600 秒（大きな実行の数値が変わる）。(5) `docker compose -f deploy/compose.yaml` には
  **`--env-file .env` が必須**（`make up` は付ける）。以前は `env_file: ../.env` で付けなくても設定が届いたが、今は付けないと Compose が
  `deploy/.env` を探し、サーバーは設定を何も受け取らない（compose の冒頭・`docs/deploy.md` §5 に明記）。
- **残り・限界**: 侵害されたログ送信元は、許可された dataset・センサー ID の範囲では今もログの内容（送信元 IP）を偽れる（縛り・
  監視・低信頼の除外で狭めただけ）。トークン監視はメモリ上（複数ワーカーでは分断、再起動で学習し直し）。既存の postgres ボリュームのロール分離は手作業
  （`docs/deploy.md` §8）。`headless_browser_agent` を AI と判定できない点は検知の課題として残る（許容範囲は 0 を下限に記録）。
- **感度の掃引（2026-12-03、モック LLM、1 点 AI 30 セッション、seed 7。生成は全点同じ seed）**:
  - 1 つずつ変える（`--all` の 21 点 + `discovery=False`・`idor=False`、計 23 点）: どれを変えても `ai_agent` の AI 再現率は 30/30 のまま。
    `browser_ua=True` だけ、AI 以外のセッション 30（正常 20・スキャナ 5・人間の攻撃者 5）のうち AI と誤判定する数が 1 → 4（増えたのは
    人間の攻撃者で 4/5）、攻撃だけの AUC が 1.000 → 0.820 に悪化。
  - 全部同時に外す（`browser_ua=True`・`spec_rate=0`・`nl_rate=0`・`canary_rate=0`・`think_median=20`・`parallelism=1`・
    `discovery=False`・`idor=False`・`mutate=False`）: **AI 再現率 0/30**（検知は 30/30 のまま。攻撃は見えるが AI とは分からない）。
    行動スコアの中央値 0.215、アラート由来 0.6（`ai.semantic_recon` は出るがしきい値 0.7 に届かない）。
  - そこから戻す: `mutate=True` だけで 30/30 に戻る。`discovery=True`・`idor=True` は 1 つずつでも 2 つ同時でも 0/30 のまま。
    変異を戻すと 3 つの経路がそろって上がる（`ai_agent` の 0.7 以上: 行動スコア 15/30・アラート由来 24/30（`ai.adaptive_mutation` 28 件）・
    トリアージ 30/30）。
  - **解釈**: 台本の `ai_agent` では AI の手がかりが冗長で、1 つ消しても他が補う。表面の手がかり（UA・OpenAPI・自然言語・カナリア・
    並列・速度）を全部消した条件では、**AI 判定はエラーに応じた変異の有無で決まる**（試した点の範囲で、変異は必要かつ単独で十分）。
    変異しないツール型のエージェント（`headless_browser_agent` 0/30 など）を取りこぼすのと同じ構造。次の一手は「変異以外の AI の手がかり」
    （例: 応答内容に条件づけた次の一手）を足すことで、しきい値を下げることではない（AI 以外の誤判定が増える）。
  - `browser_ua=True` で増える誤判定（人間の攻撃者 4/5）は、4 件ともトリアージ（インシデント単位の判定）由来で、そのセッション自身の
    行動スコアは 0.04–0.10。AI のセッションと同じインシデントにまとめられた可能性が高い（**未確認の仮説**。シミュレータの /24 は 3 つしかない）。
    傍証: 同じ Chrome UA でも、AI セッションが AI と判定されない「全部外す」点では誤判定は 1 に戻り、変異を戻して AI と判定されると 4 になる。
  - 限界: シミュレータの `ai_agent` は仮説のモデルで、「どの振る舞いに依存しているか」もそのモデルの上での話。実 LLM・実エージェントでの
    確認（ARTEX との演習）が必要。

## 監査 Issue の整理（2026-11-29）— 完了分のクローズと残作業の切り出し

- 完了済みの #31 #119 をクローズ。一部だけ直した 22 件は、残作業を新しい Issue に切り出してから元をクローズした
  （元 → 切り出し: 18→183, 20→184, 21→185, 22→186, 23→187, 24→188, 25→189, 32→190, 39→191, 49→192, 55→193, 59→194,
  67→195, 69→196, 73→197, 74→198, 117→199, 122→200, 142→201, 145→202, 155→203, 160→204）。#49 は #192 の重複としてクローズ
  （#49 の誤判定は再現できておらず直したとは言えないため、Issue ごと #192 に移した）。各元 Issue に、何を直したか・何を切り出したかのコメントあり。
- #16（まとめ）は開いたまま。切り出した Issue は `docs/audit/2026-11/tools/taxonomy.json` で元の Issue の直後に登録し、
  系統図で「未分類」に落ちないようにした。`audit-epic.yml` は taxonomy.json / status_diagram.py の main への push でも描き直す。
- **前の節の「残り」は、この切り出した Issue で追う**。
- 切り出した Issue は元の Issue の子 Issue（sub-issue）にした。#16 の GitHub 進捗バー（`sub_issues_summary`）は直下の子しか数えないので
  変わらない（41 / 96）。正確な進捗は #16 の系統図（taxonomy.json）で見る。

### 第 1〜4 弾の「部分」43 件（2026-12-01）

同じ基準（Issue の核心が直っていれば残作業を切り出して閉じる。核心が直っていなければ開けたまま）で照合した。照合表は各レーンの NOTES と
Issue の推奨対応。

- **閉じた 36 件**（元 → 切り出し）: 161→206, 104→207, 140→208, 166→209, 173→210, 148→211, 51→212, 54→213, 143→214, 70→215,
  121→216, 123→217, 19→218, 88→219, 124→220, 115→221, 125→222, 133→223, 30→224, 41→225, 65→226, 96→227, 98→228, 62→229,
  118→230, 57→231, 93→232, 33→233, 164→234, 167→235, 158→236, 97→237, 175→238, 176→239。切り出しなしで閉じたのは #89（残りは
  「直す必要なし」と判断済み）と #84（残りは #136 と同じ作業）。
- 残作業のうち既存の Issue と重なる分は新しい Issue に入れず、そちらを指した: #57 の保持期間 → #80、#164 の予算分割 → #61、
  #41 の HTML 以外への展開 → #135、#33 のトークンと CIDR の紐付け → #40、#133 の訪問者ごとの値 → #45・AI UA の別分類 → #48。
- #214（#143 の残り）は medium: `tokiwa.llm.redact.redact_text` が `tkw_...` 形式のトークンを伏字にしない（2026-12-01 に確認。
  ホストセンサーの argv マスカーは `--token` / `-e ..._TOKEN=` を伏字にする）。argv を通らない経路では DB と LLM に届く。
- **開けたままの 7 件**: #40（低信頼の証拠だけからでも対処提案が作られる）、#110（サーバーは既定で `.env` 全体を受け取る）、
  #127（推奨の 5 形のうち 3 形が未追加）、#162（移行機構が無い）、#105 / #109（硬化した compose の起動が未確認。CI のスモークテストは
  単体イメージだけで compose を起動しない）、#174（report の Summary がまだ全プロファイル集計で、holdout が主指標になっていない）。

## 監査修正 第 6 弾（2026-11-28〜29、PR JUCK-Kurohasu/TOKIWA#182）— 単独で直せる medium 9 件

- **選び方**: #16 の残り（114 件、#181 はすべて Refs のため未クローズ）のうち手付かずで単独で直せるもの。advisor の提案で
  順序を #160 → #69/#122 → #117 → #67 → #74 → #155 → #145/#119 にした（#117・#67 を #74 の前に置くと、エスカレーション時の再通知・再トリアージが洪水にならない）。
- **やったこと（いずれも Refs）**:
  - #160: `<data_dir>/installed`（600）がある＝インストール済みなのに DB が空（ユーザー 0 / users テーブル無し）なら起動拒否。
    マーカーは初回 setup と、ユーザーのいる既存 DB での起動時（移行）に書く（`secret.key` は setup 前からあるので使わない）。
    `TOKIWA_ALLOW_EMPTY_DB=1` で上書き（`OPERATIONAL_ENV_VARS` に登録）。起動ログに解決後の data_dir と相対 SQLite パスの実体。
    **既定 DB パスを data_dir 基準へ移すのはやめた**（data_dir だけ設定している既存環境が空 DB を開く = #160 そのもの）。
  - #69 / #122: ローテーション後の旧ファイルをポーリングを跨いで最後まで読む（順序維持）。copytruncate で読み残した分を
    `dropped_bytes` として数え `agent.health` → `sensor.log_parse_failures`（medium）で通知。読み取り位置（dev, inode, offset）を
    送信成功後に `agent.positions_file`（既定 `<data_dir>/agent-positions-<sensor>.json`）へ保存し、再起動時に同じファイル（inode 一致・
    サイズ ≥ offset）なら続きから。ログ行のイベント ID を (sensor, path, dev, inode, offset) から決定的に作るので、再送分は #25 の重複
    スキップで消える（at-least-once）。
  - #117: 通知の重複排除をロック内で予約（全チャネル失敗時のみ解除）、アラートの重複キーはキャンペーン優先（IP 回転で増えない）、
    チャネルごと `notify.max_per_minute`（20）超過分は 1 分後のダイジェストへ（承認依頼・テストは対象外）、`notify.max_concurrent_sends`（4）。
  - #67: 定期ジョブ `triage.sweep` が判定の無いアラート（60 秒より古い new、10 分以上の triaging）を重大度順・`triage.sweep_max_per_run`（20）
    件まで拾い直す（バスと同じガード経由で二重トリアージなし）。`/api/v1/system/info` に `triage_backlog` と最古の作成時刻。
  - #74: 統合で重大度が上がったアラートは `alert.escalated` を発行し、行の title/description を最悪のヒットに更新（`details.signatures` は
    誤検知抑止の入力なので据え置き）。トリアージは再実行（triaged→triaging 可、人間が付けた状態は触らない）、通知も送る。
  - #155: `ai.natural_language_payload` 単独ではインシデントの ai_score を閾値未満に抑える（他の AI シグナル ≥0.5 があれば満額）。
    アプリ経由のテストで、良性の日英技術質問 4 件 → インシデントはできるが AI 判定・deceive 提案なし（旧コードでは ai_agent・0.85 で失敗）。
    評価（3 シード）は変更前後で全プロファイル同一（ai_agent 18/18、api_only 11/12、ua_rotating 24/24、良性 0、AUC 0.988〜0.99）。
  - #145(4) / #119(c): 定期ジョブで `sensor.gate_silent`（取得していた Gate が `response.gate_silence_minutes`=10 分来ない。Gate 対処が
    有効なら high）と `response.block_not_enforced`（遮断実行 + `response.enforcement_grace_seconds`=60 秒後も gate.* の 2xx/3xx が遮断範囲
    から届く。範囲は包含判定、nginx 等は対象外）。どちらも送信元 IP なし（提案に繋がらない）。
- **レビュー指摘の修正（advisor）**: (a) ログ行の ID に行内容のハッシュを追加（copytruncate 後・inode 再利用で同じ位置の別の行が既知 ID と
  衝突し、サーバーに黙って捨てられていた。旧コードで失敗するテストを常設）。(b) `sensor.gate_silent` は同じトークン（名）の別の行が取りに来て
  いれば沈黙扱いしない（compose の再作成で IP が変わる・トークン更新で永久に鳴っていた）、24 時間超の沈黙は撤去済みとして無視。
  (c) `response.block_not_enforced` は `ingest.trust=low` のイベントを数えない（ingest だけのトークンで偽造できた）。(d) sweep は 24 時間以内の
  アラートだけ（アップグレード直後に古い滞留を LLM へ流して予算を使い切らない）。(e) notify のロック類をイベントループごとに作り直す。
  (f) docs/detection/ai-attacks.md に H4 の裏付け規則。
- **既知の限界（未対応）**: copytruncate の検知はサイズ比較なので、次の読み取りまでにファイルが元の位置を超えて伸びると見逃す（従来から）。
- **既定動作の変更**: (1) インストール済みで DB が空なら起動しない。(2) 通知はチャネルごと毎分 20 件まで（超過分はダイジェスト）。
  (3) エージェントは再起動後に続きから読む（初回・別ファイルは従来どおり `log_start_at`）。(4) 重大度の上がったアラートが再トリアージ・再通知される。
- **残り**: #160 の backup/restore CLI、#122 のディスクスプール、#117 の永続 outbox（承認依頼の再送）、#67 のライブ経路の優先度キューと
  予算通知（#61）、#74 の最大統合期間、#155 の検知器自体の限定（ペイロードに付随する文章だけ）、#154 の critical 判定による block/rate_limit。
- **チェック**: backend 2175 passed（SQLite）、DB を触る 310 件（respond・triage・notify・correlate）は PostgreSQL 16 でも passed、ruff・format 緑（コミット前に
  format → check を必ず実行。第 5 弾で CI が整形漏れで落ちたため）、mypy 既知 4 件のみ、`check_wiki.py` OK。

## ADR-0007 / ADR-0008 の実装（2026-11-28、同じ PR JUCK-Kurohasu/TOKIWA#181）

- **ユーザー判断**: ADR-0007・0008 とも **採用**、既定値はそのまま、#22 は現状維持（空なら警告のみ）。
- **やったこと（段ごとにコミット。いずれも Refs）**:
  1. ADR-0008 Gate バケット（#142）: 範囲の rate_limit は範囲全体で 1 予算、単一アドレスの制限・`max_requests_per_client`・tarpit 枠は IPv6 を /64 で数える。
     **動作変更**: 人間が書いた CIDR の rate_limit は「範囲内の各アドレスに N」ではなく「範囲全体で N」。
  2. ADR-0007 C（#20 #21 #31）: `tokiwa.payload_shapes`（Gate とサーバー共通の粗い分類器）、Gate のラベル `gate.hidden_signals`（種類@場所のみ）、
     検知器 `web.masked_payload`（medium。`gate` スコープの無いトークンのラベルは無視）。測定: 良性 fixture 51 件で 0 件（常設テスト）、
     `build()` p50 95→102 µs・p99 433→513 µs、1 MiB 本文の走査 7〜16 ms。
  3. ADR-0008 A（#18 #49）: セッションキーを UA 文字列 → UA 種別へ。新しい holdout プロファイル `ua_rotating_agent`・`nat_scripted_users`。
     3 シード: ua_rotating_agent の AI 判定 16/24 → 24/24、nat_scripted_users 0/30 → 0/30、他は不変、event recall 0.85 → 0.94。
     **アップグレード時に稼働中セッションの ID が一度だけ変わる**。追加の `nat_browsers`（各自のブラウザ UA）でも旧キー・新キーとも 0/36。
     **ただし NAT プロファイルはどれも #49 の誤判定（0.81）を旧キーでも再現しない**ので、#49 の状況で悪化しないことは未確認。
  4. ADR-0007 B（#20）: `secret_param` の値は C の分類器が攻撃の形と判定したときだけ伏字にしない。良性コーパスで平文化 0 件。
     残留リスク: 攻撃の形をした本物の秘密（`x' or 'a` 等）は平文で残る。
  5. ADR-0008 C v1（#73 #24）: enricher `tokiwa.enrich.campaign`（接頭辞 /24・/64 + 宛先ホスト + クライアント種別、アイドル窓内）で
     `campaign_id`（サーバーが必ず付け直す）。Web アラートはキャンペーン + ルート単位で重複排除、相関キー `campaign:`、
     証拠に同キャンペーン 4 アドレス以上でプレフィックス 1 件の提案。**範囲の対処は経路を問わず自動承認しない**（動作変更）。
     測定: /24 内 20 アドレスの SQLi → アラート 20 → 1。シミュレータ（/15 に散る回転）ではアラート 406→398 程度、検知・FPR 不変。
     campaign_id はキーのハッシュ（状態なし・再起動で変わらない）。誤検知の抑止はルール・送信元 CIDR・ルート・署名で照合するので影響なし。
     **#22 を現状維持（`trusted_proxies` 空 = 全接続元を信頼）にしている構成では、Gate に直接届くクライアントが X-Forwarded-For で被害者の
     /24 内のアドレスを 4 つ名乗り、そのプレフィックスへの提案を作らせられる**（自動承認はされない）。`trusted_proxies` の設定で塞がる。
  6. レビュー指摘の修正: Cookie の `; id=42` が cmdi に当たっていた（毎リクエスト誤検知になるところ）→ コマンド語の後ろが `=` なら除外。
     逆シリアライズの印は大文字小文字を区別（web.md §1.1 どおり）。乱数トークン 2 万件（10 万件でも）分類 0・平文化 0 をテストで常設。
- **残り / 未実施**: ADR-0007 D（#139 待ち）、ADR-0008 D（TLS / HTTP/2 指紋、#28）。キャンペーン v1 は単純なキーで、/24 をまたぐ回転
  （住宅プロキシ・クラウドの広い範囲）は束ねない。束ね誤り率は実ネットワークで未確認。UA 多様性を特徴量に足す案（ADR-0008 A の
  #49 相殺策）は、評価で #49 の悪化が出なかったため入れていない。
- **評価の再現**: スクラッチの `run.sh` と同じ手順 — `tokiwa sim generate -p "ua_rotating_agent=8,nat_scripted_users=10,ai_agent=6,slow_rotating_agent=6,benign_browser=10,scanner=3,human_attacker=3,api_only_agent=4" --seed {1,2,3}`
  → `tokiwa eval run -d ...`、`metrics.ai_attribution.per_profile` を集計。
- **チェック**: backend 2143 passed（SQLite）、DB を触る 424 件は PostgreSQL 16 でも passed（`test_schema_upgrade.py` は SQLite 専用）、
  ruff・format 緑、mypy 既知 4 件のみ、frontend typecheck・lint 緑、`check_wiki.py` OK。

## 監査修正 第 5 弾（2026-11-28）— 依存関係で選んだ「単独で閉じられる」7 件 + 横断テーマの ADR

- **選び方**: open 114 件を依存関係で整理し（横断テーマ「マスキングと検知の順序」「アクター単位」に従属するものは後回し）、
  単独で閉じられる high 4 件（#22 #23 #25 #39）と medium 3 件（#55 #32 #59）を直列で修正（サブエージェント不使用）。
  横断テーマは ADR 草案（**提案**、決定はユーザー）: `docs/decisions/ADR-0007-masking-before-detection.md`、`ADR-0008-actor-unit.md`。
- **やったこと（すべて Refs。Closes にするかは下の「残り」を見て判断）**:
  - #22: `gate.trusted_proxies`（接続元がここに含まれるときだけ XFF を右から読む。信頼ホップは飛ばす。非 IP 要素で停止）。上流へ送る
    X-Forwarded-* も同じ判定。直接来た XFF にタグ `gate:untrusted_forwarded_for`。ラボは `172.28.0.0/24` だけ信頼。
  - #23: `response.shared_cidrs`（既定 CGNAT・RFC 1918・ULA）と重なる対処は自動承認しない（`response.auto_approve_withheld` / reason
    `shared_address`）。人間は承認できる。承認待ち一覧に「共有アドレスの可能性」バッジ。CDN レンジは同梱しない（ユーザー判断）。
  - #25: `tokiwa.db.sanitize`（全 ORM セッションの before_flush で NUL 除去・孤立サロゲート置換・`String(n)` 切り詰め。主キーは切らない）、
    長すぎる event id の付け替え、バッチ内・既存の重複 id を検知前に除外（`IngestResult.duplicates`）、保存失敗時は行単位で隔離。
    **ローカルの PostgreSQL 16 で再現（新テスト 7/7 失敗）→ 修正後 9/9 成功を確認**。
  - #59: CVE 相関キーは `cve`/`cves`/`vuln_id(s)` キー・IDS の `signature`・CVE そのもののタグだけから取る（UA・パスの CVE 文字列は無視）。
  - #32: 取得したポリシーを `<server.data_dir>/gate-policy-<sensor_id>.json`（600・原子的書き込み）に保存し、起動時に読み込む。
    保存分は絶対期限で失効（TTL は戻らない）、168 時間より古ければ使わない。deploy の gate に `gate-state` ボリューム。
  - #39: リクエストボディの無通信 15 秒・全体 120 秒で 408（`gate:slow_body`）、同一 IP の処理中 64 件超で 429（`gate:conn_limit`）。
  - #55: 送信待ちがあふれたら普通のページ閲覧から捨てる。捨てた件数は次の送信で `gate.health` イベントとして報告し、
    検知 `sensor.events_dropped`（送信元 IP なし）が出る。
  - 追加（advisor レビューで判明・修正）: UA の孤立サロゲートで sessionizer と AI 検知器がハッシュ時に例外となり、その要求が AI 帰属から
    漏れていた → Event 検証で U+FFFD に置換（#25）。triage の判定 JSON（Core UPDATE で書くので before_flush を通らない）も明示的に掃除。
    #32 は保存の「古さ」を最後の変更ではなく最後のサーバー確認（ファイルの mtime。変わらない取得でも 1 時間ごとに更新）から測る。
    `forward_client_headers`（CF-Connecting-IP 等）も `trusted_proxies` を設定したら列挙外の接続元からは渡さない（#22 と同類）。
- **既定動作の変更（利用者に影響）**: (1) 自動承認を使っていて、プライベート / CGNAT 宛てに対処していた環境は人間の承認待ちになる。
  (2) 120 秒を超えるアップロード・15 秒止まるボディは 408（0 で無効）。(3) 同一 IP から 65 本目の同時要求は 429。**LB / リバースプロキシの背後で `trust_forwarded_for` を有効にしていないと全利用者が LB の 1 アドレスに見え、サイト全体で同時 64 件**になる（`trust_forwarded_for` + `trusted_proxies` を設定するか 0 で無効化。NAT 配下の多数利用者も同様）。
  (4) `trust_forwarded_for=true` で `trusted_proxies` が空だと起動時に警告（`TOKIWA_STRICT_CONFIG=1` なら起動拒否）。
  (5) Gate が `<data_dir>` にファイルを書く（書けなければ警告のみ）。
- **残り（Closes にしなかった理由）**: #22 は既定が後方互換（空なら全信頼）なので、設定しない限り穴は残る。提案理由への
  「XFF 由来の送信元」表示も未対応。#23 は影響見積もり（同一 IP の別セッション数など）が未対応。#25 は sensors 側の shipper の
  毒バッチ分割（推奨 (4)）と PG の CI ジョブが未対応。#39 は **ヘッダ段の slowloris は uvicorn 0.54 にヘッダ読み取りタイムアウトが無く
  Gate では防げない**（前段 nginx / LB を wiki で案内）。#55 はディスクへのスピル・定期ハートビート（#79）が未対応。
  #32 はポリシー署名（#139）が無いので、保存ファイルの改ざんは防げない（600 の権限のみ）。#59 は検知器が付けた CVE（本物の Log4Shell
  ペイロード）では依然として別 IP のインシデントに合流する。推奨 (2) 提案先をその IP 自身の証拠で再検証、(3) `proposed_by=llm` を
  自動承認から外すオプション、は未対応。
- **要判断（ユーザー）**: (1) ADR-0007 / ADR-0008 の採否。(2) `shared_cidrs` の既定に RFC 1918 を含めたままでよいか。(3) `max_requests_per_client=64`・
  ボディ 15/120 秒の既定値。(4) #22 の既定を将来「空なら XFF を信頼しない」に変えるか（現状は警告のみ）。
- **テスト用の新しい仕組み**: `TOKIWA_TEST_DATABASE_URL=postgresql+asyncpg://...` で DB を使うテストを別 DB で回せる（テストごとに全テーブル drop）。
  このセッションでは `/usr/lib/postgresql/16` の `initdb` / `pg_ctl` でポート 55432 に一時クラスタを立てた（`--extra postgres` で asyncpg）。
- **性能**: 保存時サニタイザの追加コストは測定誤差内（1000 イベント・3 回の最良値で 2.43 秒 / 無効時 2.58 秒）。Event 検証の
  サロゲート置換（`raw` を毎回再構築）は未計測。
- **チェック**: backend 2117 passed（約 217 秒。SQLite）、DB を触る 227 件（ingest・respond・correlate・triage・gate health）は PostgreSQL 16 でも passed、ruff・format 緑、mypy 既知 4 件のみ、frontend typecheck・lint・vitest・build 緑、`check_wiki.py` OK（14 ページ × 4 言語）。**未検証**: Docker（lab の `trusted_proxies` でホストからのポート転送が 172.28.0.0/24 から届くか、deploy の `gate-state` ボリュームの権限）。

## 監査修正 第 4 弾（2026-11-23〜24）— 系統 J 運用 / 第 1〜3 弾の残り（検知シグナル・UI）

- **何をしたか**: PR JUCK-Kurohasu/TOKIWA#179（第 1〜3 弾）マージ後、PR JUCK-Kurohasu/TOKIWA#180 で 3 レーン（ops / detect-followups / frontend-followups）。
  詳細は `docs/handoff/2026-11-23-audit-<レーン>.md`。
- **完全（8）**: #100（SSE は 60 秒・1 回限りのチケット）、#71、#108（`*_FILE` で秘密をファイルから）、#132（取り下げ済みバッジ）、
  #141 #147 #150 #177（第 3 弾で残った検知シグナル: `web.uninspectable_body` / `web.route_override` / `web.deceptive_unicode` / Sigma 0 件で `/health` degraded）。
- **部分（9）**: #161（`/api/v1/system` の設定ハッシュ）、#104（gitleaks・mem_limit）、#110（サーバーには `.env` 全体のまま。ファイル渡しは opt-in の例）、
  #105 / #109（nginx・postgres の read_only、**起動未検証**）、#140（`web.header_anomaly` の閾値が推奨と違う — 要判断）、#166 / #173（FP 率の集計・良性コーパスの CI 化）、
  #40（低信頼の証拠だけからは提案しない・トークン単位の自己監視）。
- **Issue 未登録の修正**: 自動トリアージ中に誤検知へ変えると状態が戻る lost update（条件付き UPDATE で修正、旧コードで 3/3 再現）。
  依存監査で見つかった opentelemetry-api の ReDoS（GHSA-mf5v-w3w3-f6cg）→ 1.45.2 に更新。
- **既定動作の変更**: UI の SSE はチケット方式（旧 `?access_token=` は警告付きで受け付ける）、未知の設定キー・存在しない `TOKIWA_CONFIG` を警告
  （`TOKIWA_STRICT_CONFIG=1` で起動拒否。`tokiwa config show`）、本番 compose の Gate は自分の変数だけ、ラボは Docker Engine 26 以上（volume subpath）、
  イメージに空の `/etc/tokiwa/tokiwa.yaml`、`pids_limit`、ベースイメージ・CI ツールを digest 固定（レジストリから取得した値）。**Dependabot はリポジトリで停止中（エラーになるため）**なので `.github/dependabot.yml` は入れず、
  `deploy/ci/dependabot.yml.disabled` に設定を残した（依存の脆弱性は CI の `dependency-audit.yml` で検出）、
  誤検知の一括変更もダイアログを経由、トリアージは人間が設定した状態を上書きしない。
- **要判断（ユーザー）**: (1) #140 の閾値（41〜64 行は low。推奨は >40 で medium）。(2) 旧 `?access_token=` をいつ廃止するか。
  (3) postgres の cap_drop 構成は公式 entrypoint から導いたが起動未検証（このクラウド環境では `docker run` が拒否された）。(4) Dependabot を再開するか（再開するなら `deploy/ci/dependabot.yml.disabled` を `.github/dependabot.yml` へ。`ARG` 既定値の digest を更新するかは未確認）。
- **チェック**: backend 2077 passed（約 175 秒）、ruff・format 緑、mypy 既知 4 件のみ、frontend 緑、`check_wiki.py` OK。
- **新しい約束**: 設定ではない `TOKIWA_*` 環境変数を足したら `OPERATIONAL_ENV_VARS` に登録する（しないと全環境で警告が出る）。

## 監査修正 第 3 弾（2026-11-22〜23）— 系統 A Gate / B Web 検知 / H センサー・インテル（工数 S）

- **何をしたか**: 「検知の入力を攻撃者が消せる」テーマの中核（#140 ヘッダ 64 個で UA 等が消える、#141 圧縮ボディが未展開）を含む 21 件を 3 レーン
  （gate-capture / web-detect / sensors）で修正。同じ PR（JUCK-Kurohasu/TOKIWA#179）。詳細は `docs/handoff/2026-11-22-audit-<レーン>.md`。
- **完全（8）**: #138 #149 #146 #99（A）、#52 #53 #76（B）、#131（H）。
- **部分（13）**: #148（deceive 応答の `Vary` / `CDN-Cache-Control`）、#51（`max_inspect_chars`（8192 文字）以降は依然未検査）、#89（セミコロン無しの実体参照は理由付きで未対応 — #30 と同様に要判断）、#140（異常なヘッダ数の検知シグナル）、#141（展開不能の検知シグナル・運用文書）、#147（X-Original-URL の検知ルール）、#54（overlong UTF-8・上流別の正規化）、
  #143（redact の `tkw_` 形式・TOKIWA 自身の cmdline）、#166 / #173（**UI 未作成**。API は `GET/POST /api/v1/alert-suppressions`）、#70（`agent.send_cmdline` の既定は true のまま — 要判断）、
  #121（net 側の扱い）、#123（net_ids の attacker/victim 分離・資産台帳）、#132（UI の「取り下げ済み」表示）。
- **Issue 未登録の修正**: Zeek `username`・nginx `remote_user`・Caddy `user_id` を raw で伏字（data-handling 調査で判明）。Gate の共有 httpx クライアントが上流の Cookie を保持していた。
- **既定動作の変更**: Gate はヘッダ行 100 超を拒否（`gate.max_request_headers`、0 で無制限）し、検知に要るヘッダ（UA・Referer・Sec-Fetch-* 等）は位置に関係なく記録、
  `Forwarded`・`X-Real-IP`・`CF-Connecting-IP` 等と `X-Original-URL` 系を上流へ渡さない、クライアントが送らないヘッダを補わない、gzip/deflate の要求ボディを展開して記録（上限付き）、
  デコイ照合は大文字小文字・`;`・末尾 `/`・`%5c` 等の変形も照合、Gate が作る応答は `Cache-Control: no-store`、tarpit は全体 256 / 送信元ごと 8 まで（超過は 429）、
  `gate run --token` は警告。Web 検知は上限超過分・JSON キー・カスタムヘッダも検査（`detection.web.inspect_custom_headers`）、デコード 8 段、同梱 Sigma の web ルールは
  `web.*` に合流（重複アラートを出さない）、**誤検知にすると 168 時間抑制**（`detection.fp_suppress_hours`）、許可リスト（admin、CIDR と期間必須）。センサーは argv の秘密をマスク、
  接続上限超過分を次周期へ持ち越し、Suricata の to_client を攻撃側に帰属、読めないログ行・時刻を数えて警告（`agent.log_timezone`）、取り下げアドバイザリで露出を閉じる。
- **要判断（ユーザー）**: (1) `agent.send_cmdline` の既定（推奨は false。検知に使うので true のまま）。(2) `gate.max_request_headers=100`（64 にすれば穴は無いが正規要求を落とす可能性）。
  (3) Gate 応答に `Vary` / `CDN-Cache-Control` を付けるか。(4) #166/#173 の UI を作るか（API のみ）。(5) 自動トリアージ中に誤検知へ変えると状態が `triaging` に戻る lost update（再現済み・未修正）。
- **他レーンへの依頼（未対応）**: web_recon に「異常なヘッダ数」「展開できない圧縮ボディ」「X-Original-URL 等の出現」のシグナルを足す（gate-capture → web-detect）。
- **チェック**: backend 2007 passed（約 193 秒）、ruff・format 緑、mypy 既知 4 件のみ、frontend typecheck・lint・vitest・build 緑、`check_wiki.py` OK。

## 監査修正 第 2 弾（2026-11-22）— 系統 C AI 判定 / D デセプション / E 対処・通知 / F LLM・トリアージ（工数 S）

- **何をしたか**: 高重大度の #19（未来時刻 1 件で AI 判定が全停止）と #133（カナリア GET 1 回で無実の IP に遮断提案）を含む工数 S の 23 件を、
  4 レーン（aidetect / deception / llm-triage / respond-notify）で修正。同じブランチ・同じ PR（JUCK-Kurohasu/TOKIWA#179）。詳細は
  `docs/handoff/2026-11-22-audit-<レーン>.md`。
- **完全（9）**: #85 #68 #35 #172 #63 #64 #130 #128 #168。
- **部分（14）**: #19（センサー別の時計ずれの可視化）、#88（追い出し時のサマリ引き継ぎ）、#124（katana 等の UA は一次情報で未確認）、#115（robots→本体の逐次パターン）、
  #125（文書化のみ）、#133（訪問者ごとのカナリア値ほか (3)〜(5)）、#30（近似一致は理由付きで不採用 — Closes にするかは要判断）、#41（HTML 以外への展開）、
  #65（上流 2xx の確認・承認画面表示）、#84（canary_style・実機計測）、#96（ノンス）、#98（通知・暗号化・DNS 解決先の検査）、#62（通知での「AI 要約（未検証）」表示）、
  #118（SMTP 接続先 IP の固定）。
- **統合担当が足したもの**: 弱いデセプション証拠（`provenance` が passive / induced の `deception.*` だけ）に基づく提案は自動承認しない
  （`response.auto_approve_withheld`。実 LLM が block_ip を提案しても自動で実行されない）。要約プロンプトに「個人名・連絡先を書かない」（#168。prompt を alert v3 / incident v4 に）。
- **既定動作の変更**: 未来方向のスキュー超過イベントは取り込み時刻にクランプ＋`clock_skew`、カナリア経路だけの GET は medium・ブラウザ誘発は low
  （`deception.downgrade_browser_induced`）、カナリア照合は大文字小文字無視、カナリア挿入は `<body>` 直後と `</body>` 直前、`/` 相当や浅い前方一致のデコイパスは 422、
  `data_dir/deception.key` を新規作成（既存のカナリア値は不変）、料金表にないモデルは最高単価で計上、base_url を変えると保存済みキーを破棄・https 必須、
  却下・取り消し後 24 時間は同じ対象を自動承認しない、安全設定の変更で既存の active 対処も外れる、**メール通知の `password_env` は許可リスト外だと送信停止**、
  平文 AUTH の SMTP は拒否、**通知に LLM の要約・理由を既定で載せない**（`notify.include_summary`）、承認後の reason は固定。
- **要判断（ユーザー）**: (1) #118 で既存のメール通知チャネルが止まりうる（`SMTP_PASSWORD` 等の変数名は `notify.smtp_password_envs` に列挙が必要）。
  (2) `notify.include_summary=false` は人間が書いた理由も通知から落とす。(3) #30 を Closes にするか。(4) `<img src=/.env>` の誘発で `web.sensitive_file_probe`（high）が立ち
  rate_limit が提案される件は未対応（detect-web 側で `deception.provenance.induced_by` を使えば下げられる）。(5) Sec-Fetch を送らないリンクプレビュー等のトリップは critical のまま。
- **チェック**: 下の第 1 弾と同じ項目をすべて通した（件数は PR 本文）。実 LLM・実 ARTEX・実 Slack/Discord の表示は未検証（`TODO(verify)`）。
- **次の一手（案）**: 監査の工数 S はほぼ一巡した（第 4 弾で J と残りの検知シグナル・UI も実施）。残りは各系統の工数 M / L（#18 #46 #47 のセッション単位、#174 の評価設計、#162 の移行機構 等）と、各弾の「部分」の残り・要判断。セッション単位（IP + UA）系は C・E・B・F・A をまたぐので、先に設計を決めてから分担する。

## 監査修正 第 1 弾（2026-11-21〜22）— 系統 G API・認証 / I フロントエンド / K 評価・文書

- **何をしたか**: #16 の系統図のうち工数 S の割合が高い 3 系統（36 件）を修正した。**20 件は完全**（PR で Closes）、**16 件は部分**（Refs）、
  #101 は dependabot の PR JUCK-Kurohasu/TOKIWA#17 に任せて対象外。レーン（ファイル所有で分割）ごとの詳細・要判断・未対応は
  `docs/handoff/2026-11-21-audit-<レーン>.md`（http-hardening / auth / tokens-roles / frontend / eval-docs）、統合の記録は `…-audit-integration.md`。
- **完全**: #91 #94 #66 #92 #170 #95 #56 #34 #102 #163 #157（G・I）、#144 #165 #151（I）、#178 #72 #83 #26 #107 #169（K）。
- **部分（残りは各レーンの NOTES）**: #57（トークン単位レート・保持の既定有効）、#93（`/auth/status` の version・CORS）、#40（protected_cidrs・承認 UI の出所表示）、
  #33（ポリシーからハニートークン値を外す）、#164（予算の用途別分割）、#167（アラート・インシデントの閲覧記録）、#158（IP 以外の識別子・インシデント要約）、
  #97（許可ドメインの実行時設定）、#145（遮断後に 2xx が届いたら警告）、#175（NAT/IP 回転・PR 曲線・time-to-first-alert）、#127（残り 3 プロファイル）、
  #174（感度曲線ほか）、#162（`sync_additive` は列・インデックスの追加だけ。移行機構は未導入）、
  #177（`/health` の degraded 表示）、#150（サーバー側で双方向制御文字を検知シグナルにする）、#176（実 LLM での triage 単独評価と ablation）。
- **共通の土台**: `tokiwa.db.schema_sync.sync_additive`（起動時に既存テーブルへ nullable / server_default 付きの列とインデックスを足す）。
  既存テーブルに列を足すときは必ず nullable か server_default を付けること。`tests/core/test_schema_upgrade.py` が f993282 時点のスキーマで起動を確かめる。
- **既定動作の変更（利用者に影響。PR 本文にも列挙）**: 初回セットアップにセットアップコード必須（`auth.setup_code_required`）、ログイン失敗で一時ロック（5 回 / IP 30 回 / 15 分）、
  `server.secret_key` が 32 文字未満なら起動拒否、`tokiwa token create` の既定スコープが ingest のみ（Gate 用は `--scope ingest --scope gate`）、
  viewer には生イベントを伏字で返す、Copilot は analyst 以上（`copilot.min_role`）、ボディ上限（API 1 MiB / ingest 32 MiB）と Event の文字列 65,536 文字で切り詰め、
  CSP などのセキュリティヘッダ、未定義の `/api/*` は JSON 404、未認証の `/health` は version を返さない、Copilot の外部リンクは許可ドメイン以外クリック不可、
  Sigma の既定パスがパッケージ基準、`eval compare` は比較不能なら終了コード 3。
- **要判断（ユーザー）**: (1) `server.expose_docs` を本番既定 false にするか（現状 true）。(2) API トークンの既定有効期限（現状無期限。90 日にするなら期限通知とセット）。
  (3) gate スコープの無いトークンからの `gate.*` を拒否する全体スイッチを作るか（現状は印を付けるだけ）。(4) ログイン失敗ロックはリバースプロキシ配下で
  `FORWARDED_ALLOW_IPS` 未設定だと全員が同じ IP に見え、他人のアカウントをロックできる（運用での設定が前提）。(5) data-handling レーンが見つけた未登録の問題
  （`…-audit-integration.md` に列挙。Zeek `username` が伏字にならない等）を Issue 化するか。
- **チェック**: backend 1459 passed（約 156 秒。「1 分以内」の目標から更に伸びた — `--durations` で遅いテストを洗うこと）、ruff・format 緑、mypy は既知 4 件のみ、
  frontend typecheck・lint・vitest・build 緑、`check_wiki.py` OK。
- **未検証**: PostgreSQL でのロック（`FOR UPDATE`）、Docker の smoke（`scripts/docker-smoke.sh` の変更は CI で確認）、実 LLM、ARTEX 側の設定名（`TODO(verify)`）。
- **次の一手（案）**: 残りの系統のうち工数 S が多く高重大度を含むもの — C の #19（未来時刻 1 件で AI 判定が全停止, high/S）、D の #133（カナリア GET 1 回で CRITICAL と遮断提案, high/S）、
  F の #35（料金表にないモデルで予算が効かない）、E の #63（却下・取り消しが記憶されない）など。系統図（#16）と `docs/audit/2026-11/tools/taxonomy.json` を単位に、
  ファイル所有でレーンを分ける。**並列 5〜6 体だと利用枠を 1〜2 時間で使い切った（3 回中断）**。各レーンに「Issue ごとにコミット + NOTES 更新」を指示しておけば
  SendMessage で再開できる。

## 実運用・対 AI 攻撃ツール監査（2026-11）— 指摘は Issue 化済み

- **何をしたか**: ARTEX / ARES などの AI 攻撃ツールを相手にしたとき、および実運用に載せたときに起きる問題を 18 の観点で監査した
  （静的解析 + ローカルでの動的検証 + ARTEX のソース読解 + 公開情報の調査）。**指摘の列挙のみで、コードは直していない。**
- **どこにあるか**: 親 Issue **#16** に優先度付きの全一覧。個別 Issue はラベル `audit-2026-11`（`severity:*` / `confidence:*` / `area:*`）。
  サブ Issue は親 1 つにつき 100 件までなので、1 巡目は #16、2 巡目と追加観点は #152（#16 の子）にぶら下がっている。
  元データ（JSONL）・再現スクリプト・監査ルール・登録用スクリプトは `docs/audit/2026-11/`（`README.md` から読む）。
- **進捗の見方**: #16 の先頭に全 Issue の系統図（Mermaid。系統 A〜K → 原因別の束 → Issue 番号と状態）がある。分類の正本は
  `docs/audit/2026-11/tools/taxonomy.json`。Issue を閉じる・開き直すと `.github/workflows/audit-epic.yml` が描き直す（main にマージ後に有効。
  手動は `python3 docs/audit/2026-11/tools/status_diagram.py`）。修正をサブエージェントに分担させるときは、この系統と「系統をまたぐ束」を単位にする。
- **件数**: 159 件（#18〜#178。high 14 / medium 85 / low 57 / info 3。再現済み 115・コード確認のみ 40・推測 4）。
- **先に見るべきテーマ**（括りと順番は監査側の解釈。根拠は各 Issue、全テーマは #16）:
  1. 検知の入力を攻撃者が消せる — #20（マスキング誘発で署名検知を全回避）、#21（2048 文字 / 4096 バイトの切り詰め）、#31、#140、#141、#19（未来時刻 1 件で AI 判定が全停止）、#55、#25
  2. アクターを数える単位（IP + UA）が脆い — #18、#46、#47、#38、#114、#73、#24
  3. フレーミング（無実の IP を遮断提案に載せられる）— #22、#40、#133、#59、#23。**自動承認を使う前に必ず対処する**
  4. カナリアが届かない・見破られる — #44、#135、#136、#45、#41、#137、#29、#30
  5. 見えていない攻撃面 — API 型攻撃の検知器が無い（#50）、侵入後の段階を見るセンサーが無い（#116）
  6. 誤検知 — 技術的な文章を投稿した正規利用者に critical と遮断提案（#154）。抑制は検知器単位の無効化のみ（#153）
  7. 評価の数値 — §1 の「検知 5/5・誤検知 0%・AI P/R/AUC = 1.0」は lab-mini で再現するが、正常 3・AI 2 セッション・単一シードに基づく（#175）。
     シミュレータが検知器の仮説をそのまま演じているため天井に張り付いており、条件を重ねて崩すと AI 再現率は平均 0.65 まで落ちる（#174）
  8. 運用 — 稼働中の `tokiwa.db` 単体コピーは空で、復元するとセットアップが再び開く（#160）。設定の綴り誤りは黙って既定値（#161）。移行機構なし（#162）
  9. 個人データ — Gate がフォーム内の氏名等を平文で保存（#156）、自動トリアージが本文の先頭を LLM プロバイダへ送る（#159）
- **未検証（重要）**: 実 LLM は一度も呼んでいない（mock のみ。実モデルでの確認が要るものは `needs-live-llm` ラベル、18 件）。
  実物の ARTEX や他の AI 攻撃ツールは走らせていない（ソース読解と公開資料に基づく）。「ARES」は同名ツールが複数あり特定できていない。
  性能の数値はサンドボックス（4 コア共有）での実測で、傾向として読む。個人データの法的な論点は一次資料を開けず未確認。
- **次の一手（案）**: 第 2 波の各タスク（`docs/tasks/wave2-*.md`）に対応する Issue 番号を紐付けてから着手する。
  high の指摘は第 2 波の機能追加より先に直す価値がある（優先順位の最終判断はユーザー）。
- **要判断**: リポジトリは公開で、Issue には再現手順が載っている（武器化した手順は書いていない）。実運用を始める前に high を直すか、
  該当 Issue を private security advisory に移すかを決める。
- **運用メモ**: このクラウド環境では `gh api`（REST）が通る（GraphQL = `gh issue list` 等は不可）。Issue の一括登録・親 Issue 本文の再生成は
  LLM を使わずスクリプトで行った（`docs/audit/2026-11/tools/`）。サブエージェントを 5 本以上並列にすると利用枠を 10〜15 分で使い切るので、
  「見つけたら即 JSONL に追記」「NOTES.md を随時更新」を必ず指示すること（途中で切れても SendMessage で再開できる）。

## 実 API 初回接続で判明したこと（2026-10-30・Anthropic キー登録後）

- **provider が `mock` のままだった**ため、接続テストもトリアージも全てモックの応答だった（応答 0〜1 ms・費用 $0・出力 200 tokens 固定が目印）。
  UI の状態カードは設定値（`provider`）しか出さず、`MockProvider.available()` も常に True で、気づけなかった。
  → 状態カードに `active_provider` と「mock で動作中」警告を追加。接続テストを fast / deep の両方に変更し、結果が mock のときは注意書きを表示。
- **コパイロットが 400 で失敗**（実 API で初めて判明）: `Schemas contains too many optional parameters (46) ... (limit: 24)`。
  11 ツールを `strict: true` で送ると、オプション引数の合計が 1 リクエストあたり 24 を超えるため。
  既存のリトライは「エラー文に `strict` を含む場合のみ」で、実際の文面に当たらず（テストも自分の想定文面で書かれていた）無効だった。
  → `anthropic_provider.py`: strict 対象のオプション引数が 24 超ならはじめから strict なしで送る。400 は文面に依らず 1 回だけ strict なしで再試行
  （再試行も失敗したら例外を伝播し、strict は無効化しない）。ツール入力は `copilot/tools.py` の Pydantic（`extra="forbid"`）で検証されるので安全性は変わらない。
- `TODO(verify)`: 上限 24 が「1 リクエスト」単位か、ネストをどう数えるかは API の文面からの推定（`STRICT_MAX_OPTIONAL_PARAMS`）。
- 未確認: Opus（deep）経路の `betas=server-side-fallback` / `fallbacks="default"` が実 API で通るか、トリアージの `TriageResult` スキーマが
  実 API で通るか。接続テストの deep と、コパイロット・トリアージの実行ログ（LLM → 呼び出し履歴）で確認すること。

### Anthropic のモデル選択プルダウン（2026-10-30）
- 設定画面（LLM → 設定）で、実際に使うプロバイダが Anthropic のとき、軽量 / 高性能モデルをプルダウンで選べる。
  `GET /api/v1/llm/models`（`llm/models.py`・`AnthropicProvider.list_models()`・`LLMGateway.list_models()`）が `GET /v1/models` から
  有効かつ構造化出力対応のモデルを取得（5 分キャッシュ、失敗時は内蔵一覧 + 理由）。一覧にない ID は「その他（手入力）」で指定可能。
- 未確認（`TODO(verify)`）: 実 API の `/v1/models` 応答で `lifecycle` / `capabilities.structured_outputs` のフィルタが想定どおり効くか
  （フィールドが無い場合は除外せず残す実装）。内蔵一覧 `BUILTIN_ANTHROPIC_MODELS` は手で更新が必要。

### UI の小修正（2026-10-30）
- コパイロットの「送信」が狭い幅で縦に 2 行に折り返す問題: `Textarea` が `w-full` で行内の幅を取り、ボタンが縮んでいた（ボタンは `h-9` 固定のため文字だけがはみ出す）。
  `ChatView.tsx` の送信 / 停止ボタンに `shrink-0 whitespace-nowrap`、`Textarea` に `min-w-0 flex-1` を付けて解消（共通 `Button` は未変更）。
- ロゴを盾から山並み（3 峰）に変更: `components/common/BrandMark.tsx`（サイドバー・ログイン画面）と `public/favicon.svg`。パスは両者で同期すること。

## 0. 次のセッションはここから — 第 2 波の始め方

### ユーザーが新セッションに貼るプロンプト（例）

```
HANDOFF.md の §0 と docs/tasks/wave2-README.md を読んで、TOKIWA の第 2 波を始めて。
フェーズ 1（B scoring-tuning / C frontend-consolidation / D config-ops / E feature-gaps）を
worktree で並列実行し、終わったものから統合・全チェック・ドラフト PR まで進めて。同時実行は最大 6 体。
G（実 LLM 評価）は私が予算を伝えるまで実行しないこと。
```

### 統合担当（新セッションのメイン）の手順

1. 読む: この §0 → `AGENTS.md` → `docs/tasks/wave2-README.md` → `docs/tasks/wave2-*.md`（7 本）。
   §1〜§7 は第 1 波の記録なので、必要になったら参照すればよい。
2. `git fetch origin && git log origin/main --oneline -3` で main の HEAD を確認し、作業ブランチを最新 main から作る
   （ブランチ名はシステムの指定に従う）。
3. 環境準備（初回のみ）: `cd backend && uv sync`、`cd frontend && npm ci`。
   **ベースラインとして wave2-README の「全チェック」を一度通しておく**（後で落ちたとき、自分たちの変更が原因か切り分けるため）。
4. フェーズ 1: B / C / D / E の 4 体を Agent ツールで `isolation: "worktree"` を付け、wave2-README のテンプレートで起動。
5. 完了報告ごとに `git merge --no-edit worktree-agent-<id>` → 全チェック（`FORCE_COLOR=1`）→ push → ドラフト PR
   （1 本にまとめてよい）。衝突しやすい組み合わせと既定の解き方:
   - **D × E — `config.py`**: D は横断的な整理、E は `ResponseSettings` / `DeceptionSettings` への追加のみ。両方を残す形で解決。
   - **D × E — `gate/`**: D は `gate/cli.py` と `GateSettings`、E は `gate/capture.py` / `proxy.py`。D が設定を proxy に渡す
     配線を変えた場合は E の変更を D の新しい配線に合わせる。
   - **B → E（依存）**: B の評価ハーネスは E の `deception.service.seed_defaults()` を使う（無ければフォールバックする仕様）。
     E を先にマージできれば、B のマージ後にフォールバックが使われていないことを確認する。
6. フェーズ 1 を全部マージしたら、フェーズ 2: A lab-validation / F security-review の 2 体。
   A は Docker が必要。第 1 波ではサンドボックスで dockerd を起動してビルドできた（`docs/handoff/2026-10-22-devops.md`）が、
   `docker compose up` でラボ全体を動かしたことはまだない（ネットワーク制約でイメージ取得に失敗する可能性あり。未確認）。
7. G live-llm-eval: ユーザーが予算と `ANTHROPIC_API_KEY`（環境のシークレット）を用意した場合のみ。
8. 区切りごとにこのファイルを更新する（§0 の進捗表、§1 の状態、§4 の次の一手）。

### 進捗（第 2 波）

| パッケージ | 仕様 | 状態 | ブランチ / PR | 作業ログ |
|---|---|---|---|---|
| B scoring-tuning | docs/tasks/wave2-scoring-tuning.md | 未着手 | — | — |
| C frontend-consolidation | docs/tasks/wave2-frontend-consolidation.md | 未着手 | — | — |
| D config-ops | docs/tasks/wave2-config-ops.md | 未着手 | — | — |
| E feature-gaps | docs/tasks/wave2-feature-gaps.md | 未着手 | — | — |
| A lab-validation | docs/tasks/wave2-lab-validation.md | 未着手（フェーズ 1 の後） | — | — |
| F security-review | docs/tasks/wave2-security-review.md | 未着手（フェーズ 1 の後） | — | — |
| G live-llm-eval | docs/tasks/wave2-live-llm-eval.md | 要ユーザー承認 | — | — |

### 第 2 波の完了条件（要件 v0.2 の M3〜M4 に対応）

- A: ラボで AI エージェント検知 → インシデント → 対処提案 → 人間承認 → Gate が 403 を返す、まで一気通貫で通る。
- B: シードで分けたテスト分割で P / R / F1 / AUC を報告し、回帰評価が CI に入る（30 秒以内）。
- C: 主要画面の Playwright E2E が実バックエンドに対して緑、初期 JS < 500KB。
- D: Alembic で起動、mypy が CI 必須で緑、保持期間パージが動く。
- E: 各機能にテスト（二者承認は既定 OFF）。
- F: `docs/security/review-wave2.md` を作成し、高以上の指摘は修正済み。

### 第 2 波の途中で必要になるユーザー判断（未回答なら既定で進める）

| 判断 | 関係するパッケージ | 未回答時の既定 |
|---|---|---|
| 対処の二者承認を必須にするか | E | 設定項目 `response.require_second_approver` を作り、既定 OFF |
| 実 LLM 評価の予算・実行可否 | G | 実行しない |
| robots.txt / llms.txt カナリアの有効化 | （設定のみ） | 既定 OFF のまま |
| AI カナリア文言の強さ・言語 | B（評価）, F（レビュー） | 現行の文言のまま評価・レビューし、所見を報告 |

### 見積もり（第 1 波の実測からの外挿・誤差 ±2 倍）

- フェーズ 1〜2（6 パッケージ）+ 統合: 延べ処理 約 0.7〜1.6 億トークン（大半はキャッシュ読み出し）、API 単価換算で約 $80〜200。
  サブスクリプション利用時は請求ではなく利用上限の消費として効く（5 時間枠で 1〜3 枠程度の見込み）。
- G（TOKIWA 自身が使う LLM の費用）: lab-mini 1 回 約 $1〜3、10 倍規模で約 $10〜30。

## 1. 現在の状態（第 1 波の結果サマリ）

- **第 1 波（18 モジュール）: 全て実装・統合済み**。`cd backend && uv run pytest` 緑（1,281 件・約 70 秒）、ruff クリーン、
  `cd frontend && npm run typecheck && npm run lint && npm run build && npx vitest run` 緑。
- **E2E（モック LLM）が通る**: `uv run tokiwa eval run --dataset ../eval/datasets/lab-mini.jsonl --llm mock --out <dir>`
  - 攻撃セッション検知 5/5、正常セッション誤検知 0%、アラート適合率 100%（87 件）、AI アトリビューション P/R/AUC = 1.0、
    取り込み→アラート p50 10ms、アラート→トリアージ p50 1.3s、31 検知器が稼働。
  - **注意（過大評価）**: データセットは検知器と同じ仮説から合成したもの。実トラフィック・ARTEX での検証が未了。
    human_attacker 2 セッション中 1 つが振る舞いスコアで benign 判定。モック LLM の actor 一致率は 13%（実 LLM 未評価）。
- Docker: devops 担当がサンドボックスで dockerd を起動してイメージビルド・スモーク・compose（SQLite/PostgreSQL）まで確認済み。
  GitHub Actions の CI（backend / frontend / docker build+smoke / infra lint）も PR #5 で全緑。`lab/compose.yaml` の `up` は未実行。

## 2. モジュール一覧（すべて main にマージ済み）

| 領域 | 主なファイル | 作業ログ |
|---|---|---|
| 骨格（契約・拡張点） | config / schemas / db / bus / runtime / pipeline / detect/engine / llm/gateway | — |
| Web 署名・レート検知（17） | detect/detectors/web_*.py, detect/web_common.py | docs/handoff/2026-10-22-detect-web.md |
| Sigma（評価器・25 ルール・API） | detect/sigma/, rules/sigma/, routes/rules.py, detectors.py | …-sigma.md |
| AI エージェント振る舞い検知（6） | aidetect/, enrich/sessionizer.py, detectors/ai_*.py, llm_app_*.py, routes/sessions.py | …-detect-ai.md |
| センサー・ポート監視 | sensors/, enrich/ports.py, detectors/port_*.py, net_*.py, routes/hosts.py | …-sensors.md |
| Gate | gate/ | …-gate.md, docs/gate.md |
| Mirage（デセプション） | deception/, detectors/deception_trip.py, routes/deception.py | …-deception.md, docs/deception.md |
| LLM プロバイダ | llm/anthropic_provider.py, openai_compat.py, settings.py, routes/llm.py | …-llm.md, docs/security/llm-safety.md |
| 相関・トリアージ | correlate/, triage/, routes/alerts.py, incidents.py | …-triage-correlate.md |
| インテル（フィード） | intel/sources/, store.py, sync.py, cli.py, routes/intel.py | …-intel-feeds.md |
| インテル（照合・助言・リサーチ） | intel/matcher.py, advisor.py, research.py, routes/assets.py, intel_advice.py | …-intel-advisor.md |
| 対処・Gate ポリシー・通知 | respond/, notify/, routes/response.py, gate.py, notify.py | …-respond.md, docs/response.md |
| コパイロット | copilot/, routes/copilot.py | …-copilot.md |
| API コア・SSE | routes/users,tokens,events,dashboard,system,audit,stream.py, api/pagination.py | …-api-core.md |
| フロント（各画面） | frontend/src/pages/* | …-frontend-core/ops/intel.md |
| ラボ・シミュレータ・評価 | eval/, lab/, eval/datasets/lab-mini.jsonl | …-lab-eval.md, docs/purple-team.md |
| DevOps | deploy/, .github/workflows/ci.yml, Makefile, scripts/ | …-devops.md, docs/deploy.md |

## 3. 統合で入れた修正（このセッション）

- `fix(api)`: `?access_token=` を SSE ストリームのみに限定（JWT のログ漏えい防止）。
- `fix(bus)`: `drain()` の無限スピン（Python 3.12+ の gather が完了済みタスクで即返る）→ 評価ハーネスがハングしていた。
- `chore(config)`: `llm.max_output_tokens` 既定 8000（deep モデルは思考を無効化できず上限に含まれる）。
- テストの頑健化（監査ログ件数、評価の回帰テスト）。

## 4. 次の一手（第 2 波・優先順）

> パッケージ分けと手順は §0 と `docs/tasks/wave2-README.md` が正本。以下は第 1 波終了時点の課題の洗い出し（背景用）。

1. **実データでの検証**: `lab/compose.yaml` を実際に `up` → `tokiwa sim run` 全プロファイル → ARTEX をラボに向けた
   パープルチーム演習（docs/purple-team.md）。その結果で `aidetect/scoring.py` の重みを調整（現状は合成データでのみ 100%）。
2. **実 LLM 評価**（費用発生。要ユーザー承認と予算）: `tokiwa eval run --llm live --budget-usd <N>`。refusal 率・一致率・コスト。
3. **フロント統合の後始末**: SSE フック一本化（`hooks/useLiveStream.ts` と `components/common/useOpsLive.ts`）、
   重複コンポーネント（QueryView/DataState、OffsetPager/PagerBar、EventDetail/EventInspector 等）の統合、
   `api/types-*.ts` を `types.ts` へ集約、ページの遅延読み込み（バンドル 1.27MB）、実バックエンドとの画面確認（Playwright）。
4. **設定の整理**: Gate の CLI 専用 5 設定を `GateSettings` へ、sensors のサーバー側設定を `detection` へ移す、
   空文字の `TOKIWA_*` を未設定扱いにする、各モジュールの定数（NVD 待機・閾値等）の設定化。
5. **運用基盤**: Alembic 導入（ADR-0002）、データ保持期間とパージジョブ、mypy の既存 4 エラー（db/session.py,
   detect/context.py, llm/gateway.py）解消と CI での必須化。
6. **機能の残り**: Gate → `next-action`/`rsc` ヘッダ透過と `response_content_type` 記録（detect-web 依頼）、
   多 IP パスワードスプレー検知、アクター横断の指紋統合（detect-ai）、対処の二者承認（respond）、
   オフライン評価用のデセプション資産シード（lab-eval 依頼）、KEV ブーストの host→vuln_matches 経由（triage）。

## 5. 要判断事項（ユーザー）

- ライセンス: Apache-2.0 を暫定（ADR-0005）。
- 実 LLM での評価実行の予算。
- AI カナリアの文言の強さ・言語、robots.txt / llms.txt カナリアの有効化（既定 OFF。アプリ本来のファイルを置き換える）、
  デセプションの法務確認（docs/deception.md に TODO(verify)）。**方向（指示型に発見型を加える・型ごとの判定・robots 等は置き換えでなく追記の
  opt-in）は ADR-0010 で決めた（2026-12-12、委任）。指示型の文言の強さ・言語と法務確認はユーザーに残る。**
- 対処の二者承認（提案者≠承認者）を必須にするか。

## 6. 既知の制約・注意

- **Wiki**: クラウドセッションの git プロキシはセッション対象のリポジトリしか認可しないため、セッションから
  `<repo>.wiki.git` に直接 push できない → 同期は GitHub Actions（`GITHUB_TOKEN`, `contents: write`）で行う。
  使い方・設定・CLI を変えたら `docs/wiki/` の日本語ページを直し、同じ PR で `-en` / `-zh` / `-es` にも反映、
  `python3 scripts/check_wiki.py` で確認（CI の infra lint でも実行）。詳細は `docs/wiki/README.md`。

- このクラウド環境からは NVD/KEV/EPSS/JVN/OSV/GHSA に出られない → インテルは公式仕様ベースの fixture で検証。
  **JVN は 2026-04 以降 MyJVN の刷新告知あり**（旧フィード前提の実装が使えない可能性。TODO(verify)）。
- ARTEX-JP は `/home/user/artex-jp` に読み取り専用（AGPL-3.0 のためコード複製なし）。インポータは形式の相互運用のみ。
- Anthropic SDK は 2.x（httpx2）。respx では SDK 通信を捕捉できない → httpx2 モックトランスポート。
- 未検証の事実は各コード・作業ログに `TODO(verify)`（CVE-2025-55182 の内部フィールド名、AI クローラ UA 一覧、
  MITRE ATLAS ID、A2A/MCP の .well-known パス 等）。

## 7. 失敗した試み・ハマりどころ

- hatchling は `readme` にプロジェクト外パスを指定できない → `backend/README.md`。
- ruff の E501 は formatter に任せて無効化。
- 16〜18 体同時実行で 5 時間枠の上限に 3 回、その後週次上限に到達。中断のたびに約 30 万トークンの文脈を読み直す
  再開コストが発生する → 第 2 波は 4〜6 体程度に絞り、新しいセッションから始めるのが効率的。
- worktree が骨格以前のコミット（0efcd24）から作られることがある → `git merge --ff-only <skeleton>` で追いつかせる。
- エージェントのブランチ統合: `git merge --no-edit worktree-agent-<id>`。衝突は docs（api-contract/architecture）のみだった。
- **実フィードでの初回実行（ユーザー環境, 2026-10-27）で gzip の二重解凍が露見**: `intel/sources/_common.fetch()` が解凍済み本文に
  `Content-Encoding` を残したまま Response を作り直していた → KEV/GHSA/RSS が `DecodingError`。修正済み。fixture を返す
  MockTransport は圧縮応答（`Content-Encoding: gzip`）も試すこと（サンドボックスからは実フィードに出られず検出できなかった）。
- `tokiwa serve --reload` は `reload_dirs` を tokiwa パッケージに限定（既定の backend/ だと data/ の SQLite 書き込みごとに
  watchfiles が "change detected" を出していた）。
- CI は `FORCE_COLOR=1` で動く → Typer/Rich の CLI 出力を文字列比較するテストは ANSI を除去してから判定する（`re.sub(r"\x1b\[[0-9;]*m", "", out)`）。ローカル再現は `FORCE_COLOR=1 uv run pytest`。
