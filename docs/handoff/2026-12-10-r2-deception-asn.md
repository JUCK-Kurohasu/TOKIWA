# 2026-12-10 レーン R2: リンクプレビュー bot の passive 化（#223 (1)）と ASN 表示（#250）

担当判断（JUCK、2026-12-10「全部推奨で進めて」）をそのまま実装した。HANDOFF.md は触っていない（コーディネーターが更新する）。

## やったこと

### Task 1: #223 (1) リンクプレビュー bot のトリップを passive にする
- `deception/provenance.py`: `LINK_PREVIEW_BOT_TOKENS`（文書化した定数。Slackbot・Twitterbot・facebookexternalhit・Discordbot・TelegramBot・WhatsApp・LinkedInBot・SkypeUriPreview・Reddit・Embedly・Iframely・Mastodon・Cardyb・VK・Viber）、`LINK_PREVIEW_EVIDENCE_FIELDS`、`link_preview_bot(event)`。
  トークンの部分一致・大文字小文字無視・UA の先頭 512 文字だけ・正規表現なし。メソッドは GET / HEAD、`Sec-Fetch-*` が 1 つでもあれば対象外。
- `deception/matcher.py`: 根拠が URL（`http.path` / `http.query` / `http.host` / `message` / `raw` / `deception.token`）だけで、上の条件を満たす非カナリアのトリップ（デコイパス・迷路・ハニートークン）を `passive`。
  本文・Referer・Origin・任意のリクエストヘッダ（カナリアヘッダ、`Authorization` 内のハニートークン）の一致は `direct` のまま。`Sec-Fetch-*` 等の誘発兆候は従来どおり `induced` が優先。
- `detect/detectors/deception_trip.py`: 非カナリア用の passive 仕様（medium、ai_score なし、`deception_trip:<type>` タグ、`ai_canary` を含まない）。`details.link_preview_bot`。`deception/service.py` のトリップ詳細にも同じ値。
- `config.py` DeceptionSettings: `link_preview_passive: bool = True`（false で従来の critical）。コメントに代償（UA は自己申告。クライアントが bot を名乗ると critical を medium に下げられる。アラートは残り自動承認されない）。
- 検証: aidetect は `decoy_touched` が HOSTILE ヘッドだけ（AI ヘッドに入らない）で、カナリア断定は `decisive_canary_hit`（カナリアヘッダ）だけ → AI 断定なし（テストあり）。`respond/service.py` の `_WEAK_DECEPTION_PROVENANCE` は passive を含み、自動承認の根拠にならない（テストあり）。ルール判定は high 未満で提案を出さない（テストあり）。
  e2e（Gate の EventBuilder → ingest → 自動承認を全種類で有効）: bot はアラート medium・インシデントが high 未満・対処 0 件・Gate ポリシーに載らない。対照の curl は critical・block_ip が自動承認される。
- docs: `docs/deception.md` §5・§8・§9、wiki `Deception*.md` と `Configuration*.md`（4 言語）。

### Task 2: #250 ASN の表示（運用者が置いたファイル、表示専用）
- `config.py` DetectionSettings: `asn_csv_files: list[Path] = []`、`asn_attribution: str = ""`（最大 300 文字）。再読み込み間隔 60 秒は設定にせずモジュール定数。`deploy/compose.yaml` を再生成。
- `enrich/asn.py`（`@register_enricher`、order 56、共有ファイルの編集なし）:
  - 両エンドポイントの送信側 `asn` / `asn_org` を常に破棄（ファイル未設定でも）。`source.ip` だけから `source.asn` / `asn_org` を埋める。IPv4 射影の IPv6 は IPv4 として引く。
  - IP2Location LITE ASN の CSV。行ごとに CIDR 列の `:` で IPv4 / IPv6 を判定（1 つのリストで両方）。`-` は unassigned として別カウントで読み飛ばし。
  - 不正行（列数・整数・範囲・start > end・ASN 範囲・40 桁超の数字列）と重なる行は読み飛ばして**件数だけ**ログ（行の中身・利用者向け API にパスは出さない）。
  - メモリ: `array('I')`（IPv4）、`array('Q')` 2 本ずつ（IPv6）、AS 名は共有。IPv4 は約 20 バイト/行、IPv6 は約 40 バイト/行。`bisect`（IPv6 は `key=` 付き）。
  - 起動時に `asyncio.to_thread` で読み込み、`@periodic("asn.reload", 60s)` で (path, mtime_ns, size) を比較して再読み込み。完成したテーブルは不変のスナップショットを 1 回の代入で差し替え。`enrich()` は読み込まない（最初のスナップショット前は空のまま）。
  - **失敗時は fail-open を選んだ**（起動を止めない）。起動時と変更のたびに ERROR を 1 回（署名が変わらない間は再試行も再ログもしない）。直前に読めたテーブルがあれば、壊れたファイルへの置換後もそれを維持（`stale`）。`status()` / `reason()` を公開。
- `schemas/asn.py`、`api/routes/incident_asn.py`: `GET /api/v1/incidents/{id}/asn-groups`（user ロール、自動登録）→ `{available, reason, attribution, groups:[{asn, asn_org, ips}], unknown, truncated}`。先頭 2000 アドレスまで。404 / 401。
- フロント: `frontend/src/pages/incidents/AsnGroupsCard.tsx`（表示だけの `AsnGroupsView` + クエリのラッパ）、`frontend/src/api/types-asn.ts`、`IncidentDetail.tsx` に 1 行追加。vitest あり。
- docs: `docs/architecture.md`（エンリッチャの一覧）、`docs/detection/web.md` §3.2、`docs/api-contract.md`、wiki `Configuration*.md` と `Web-UI*.md`（4 言語）。

## 判断したこと
- passive の「根拠」は既存の `LINK_REACHABLE_FIELDS` ではなく、より狭い `LINK_PREVIEW_EVIDENCE_FIELDS`（本文・Referer・Origin を含まない）に限った。bot を名乗って本文にハニートークンを POST するクライアントを medium に下げないため（アドバイザー指摘で修正、別コミット）。
- ASN の再読み込みは `@periodic` + 署名比較。読み込み失敗は ERROR ログ + API の `reason` で見える化し、起動拒否にはしない。
- ASN は `triage/evidence.py` の `_endpoint()` が `asn_org` をすでに LLM（信頼しないデータの封筒内）に渡している。今回これが実際に値を持つようになる。変更せず docs に注記した。

## テスト
- `backend/tests/deception/test_link_preview_passive.py`（29 件）、`backend/tests/enrich/test_asn.py`（14 件）、`frontend/src/pages/incidents/AsnGroupsCard.test.tsx`（3 件）。
- ASN: 2 つの /24 が同じ ASN → 1 グループ（エンドポイントと e2e）、IPv6、`-` 行、不正行のカウント（行内容がログに出ない）、送信側 `asn` の破棄、未設定で空 + `available: false`、ファイル欠落の fail-open、mtime での再読み込みと直前のテーブルの維持、`_correlation_keys` に ASN が無い、同じ ASN の 2 アドレスが別インシデントのまま・対処の対象が単一アドレスで ASN を含まない。

## TODO(verify)
- `LINK_PREVIEW_BOT_TOKENS` の UA 綴りはすべて記憶に基づく（作業パッケージ P8）。各社が `Sec-Fetch-*` を送らないという前提も未確認。Teams のプレビュー UA は `skypeuripreview` だけで足りるか未確認。
- IP2Location LITE ASN のライセンス（CC BY-SA 4.0、ip2location.com へのクレジット）・更新頻度（毎月 1 日と 15 日）・CSV の列構成・`-` の意味は、Issue #250 のコメント（IP2Location 社員、開示あり）によるもので、一次情報では未確認。
- 実ファイル（数十万行）での読み込み時間とメモリは未測定（テストは数行の fixture のみ）。

## 他モジュールへの依頼
- `api/routes/health.py` の `system_checks()` に `asn` を足す（`tokiwa.enrich.asn.status()` の `status` が `degraded` なら degraded）。共有ファイルなので手を付けていない。
- ASN を `triage/evidence._endpoint()` の LLM 向け出力から外すかの判断（AS 名は登録者が決める自由文）。
- `deception_trip` の passive 化による影響を見るため、運用後に `details.link_preview_bot` 付きのアラートの件数を確認してほしい（UA を偽って重大度を下げる試みの兆候）。
