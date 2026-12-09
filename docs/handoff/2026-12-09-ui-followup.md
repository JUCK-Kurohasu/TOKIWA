# 2026-12-09 ui-followup（#226 (c) の 409 確認 / 既定シード診断 / #233 の健全性表示）

「UI レーンへの依頼」（`2026-12-08-p9-decoy.md` / `2026-12-08-p9-gate.md`）を仕上げた。backend は変えていない。

## やったこと
- **409 の確認と force 再送**（`frontend/src/pages/deception/`）
  - `upstreamConflict.ts`: `createDeceptionAsset(body, {force})` / `setDeceptionEnabled(asset, {force})` / `upstreamConflictOf(err)`。
    `force` は確認後だけ付く（最初のリクエストに `force` キーは無い。`false` も送らない）。
  - `UpstreamConflictNotice.tsx`: 409 の本文（上流の応答件数・最後の時刻・ステータス）を `SafeText` で出し、
    「それでも作成する / 有効にする（全利用者に影響しうる）」ボタンで再送。
  - `CreateAssetDialog.tsx`: 作成が 409 のとき ErrorState の代わりに上の注意を出す。ボタンは **拒否されたのと同じ本文** に `force: true` を付けて再送。
    ダイアログを閉じると mutation をリセット。
  - `DeceptionPage.tsx`: 有効化トグル（PATCH `{enabled: true}`）も同じ 409 を受けるので、同じ注意と再送（`{enabled: true, force: true}`）。
    ※ 編集 UI（パス変更）は現状の画面に無いので、PATCH は有効化トグルだけ。
- **既定シードの診断**: `SeedDiagnosticsNotice.tsx`。`GET /deception/diagnostics` の `seed_skipped`（作らなかった既定。パス・名前・件数（`at_least` なら「以上」）・ステータス・最後の時刻）と
  `seed_unverified`（確かめられずに作った既定のパス）を、**件数があるときだけ** ページ上部に出す。読み込み中・失敗・両方空は何も出さない（注意であってエラーではない）。
- **健全性の表示（#233）**: 稼働状態カード（設定 > システム、`HealthCards.tsx`）に `GET /health` の `checks.deception_policy` を足した。
  - `checkTone`: ok → accent、**warning → warn（新規）、degraded → danger（以前は warn）**、未知の status → neutral（維持）。
  - `GET /health/ready` は `system_checks()` を呼ばない（呼ぶのは `/health` だけ）ので、`deception_policy` は `/health` から持ってくる。
    クエリキー `["system","health"]` はサイドバー（`AppShell`）と同じ。`/health/ready` に同名があればそちらを優先。
  - カード上部の「すべて正常 / 縮退」の文と見出しバッジは、足した check を含めた最悪の状態（`overallStatus`）で決める（warning なら「注意（warning）のチェックがあります」）。
    `/health` が失敗してもカードは動く（その block が出ないだけ）。
- Wiki: `Deception.md` と `-en` / `-zh` / `-es` に、この画面の動き 1 段落（日本語と同内容の訳）を「主な設定」の見出しの前に追加。`check_wiki.py` OK。

## 状態
- 動く。`npm run typecheck` / `lint` / `build` / `npx vitest run`（26 ファイル 148 件）通過。
- 追加テスト: `deception/upstreamConflict.test.tsx`（409 → 確認 → force 付き再送。最初の本文に `force` が無い。PATCH の再送。
  上流以外の 409・他のステータスには force を出さない。注意の文言・ボタン・pending）、`deception/SeedDiagnosticsNotice.test.tsx`（表示条件）、
  `settings/HealthCards.test.tsx`（tone の対応、warning / degraded / ok / `/health` なし、merge と overall）。

## 注意・判断
- **degraded の色が変わった**: `checkTone("degraded")` は warn → danger。稼働状態カードの既存の degraded チェック（storage・llm_budget など）も赤になる。
  依頼文の「warning は注意の色、degraded は悪い色」に合わせた。以前の warn に戻したいときは `systemStatus.ts` の 1 行。
- **409 の見分けは本文の文字列**: backend は機械可読のコードを返さず、重複（トークン・パス）の 409 も同じ状態コード。
  `UpstreamRouteConflict` の文末 `force=true` を目印にしている（`FORCE_MARKER`）。backend の文言を変えるとボタンが出なくなる（ErrorState の表示に戻るだけで壊れはしない）。
  TODO(verify) をコードに残した。**backend への依頼**: 409 の `detail` を `{code: "upstream_route", ...}` のような構造化にすると文字列依存が消える。
- 画面の操作（ボタンを押す）そのものは、vitest の環境が node（DOM なし）なので自動テストしていない。ロジック（fetch の中身）と表示（SSR）を分けてテストした。
  実画面での目視確認は未実施（TODO(verify)）。
- 稼働状態カードに出すのは `deception_policy` だけ。`/health` の `sigma`（#177）は今もどの画面にも出ていない。出すなら `HEALTH_ONLY_CHECKS`（`systemStatus.ts`）に足すだけ。
- `GatePolicy.honey_derivation` の型は足していない（UI は読まない）。

## 未決
- Wiki の `-en` / `-zh` / `-es` は他レーンが全体を翻訳中。ここでは自分の段落だけを足した（マージ時に位置が衝突したら「主な設定」の見出しの直前に置けばよい）。
