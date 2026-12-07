# 2026-12-07 レーン llm-backup（L6 LLM 監査 #78 + L7 バックアップ #204）

ブランチ: `worktree-agent-a6eb036b034d53c21`（push しない）。決定はユーザー（JUCK）済み（#78 = A + C、#204 = A）。

## やったこと

### #78 LLM 監査の欠落と予算の過少計上
- 新 `backend/src/tokiwa/llm/audit_ledger.py`（プロセス全体で 1 つの `AuditLedger`）。
  - 監査行の書き込みに失敗 → 上限付き（`llm.audit_buffer_max`）のメモリバッファへ。バックグラウンドタスクが指数バックオフ
    （`audit_retry_base_seconds` × 2^n、上限 300 秒、`audit_retry_attempts` 回）で再試行。成功したら `llm.call` をバスへ。
  - 上限超過・再試行の使い切りで捨てた件数（`dropped_total`）と、保留数・復旧数を数える。捨てた行の費用は 5 分バケットで 24 時間保持
    （メモリは有界）。バケット単位なので最大 5 分余計に数える（fail-closed）。
  - 予算 = DB の 24 時間合計 + 書けていない分（バッファ中 + 捨てた分）。DB を読めない場合は、このプロセスが使った額（`record_spend`）で判定
    （他プロセスの分は見えない）。以前は DB 読み取りの例外が `structured()` の呼び出し元へ伝わっていた。
  - シャットダウンフック（`on_shutdown`）で最後に 1 回書き込みを試す（15 秒で打ち切り）。
  - IntegrityError（コミット例外だが実は書けていた）は id の存在確認で「成功」扱い。
- `gateway.py`: `_audit` は値の dict を作って ledger に渡す。`LLMGateway.budget_status()` / モジュール関数 `budget_status()` が `BudgetStatus`
  （`budget_usd, spent_usd, db_spent_usd, unwritten_usd, ratio, enforced, exceeded, db_ok, pending_audit_rows, dropped_audit_rows,
  dropped_cost_usd, recovered_audit_rows`）を返す。`audit_stats()` / `flush_audit()` も追加。`set_gateway(None)` で ledger をリセット
  （設定変更での再構築 `set_gateway(gw)` ではバッファを保持）。
- 設定（`LLMSettings`、UI の上書き対象外）: `audit_buffer_max=500`, `audit_retry_attempts=10`, `audit_retry_base_seconds=2.0`。
  `tokiwa config server-env --write` で `deploy/compose.yaml` を更新。
- C: `docs/deploy.md` §7 冒頭、Wiki `Installation.md`（PostgreSQL の節）、`LLM.md`（監査記録の欠落と予算）。
- テスト `tests/llm/test_llm_audit_ledger.py`（10 件）: 書き込み失敗でも予算に計上 / 再試行で書ける・二重計上しない / バックグラウンド再試行 /
  上限での破棄の件数と費用 / 再試行の使い切り / DB 読み取り失敗のフォールバック / mock / 重複 id / set_gateway のリセット。

### #204 `tokiwa backup`
- 新 `backend/src/tokiwa/backup_cli.py`、`cli.py` の `_SUBCOMMANDS` に `"backup"` を 1 行。`tokiwa backup create|verify|restore`
  （`tokiwa restore` というトップレベルのコマンドは作っていない: 1 行の制約のため `tokiwa backup restore`）。
- create: `sqlite3` のオンラインバックアップ API → `journal_mode=DELETE` の 1 ファイル、`secret.key`・`deception.key`・
  `gate-policy-signing.key`（あれば。docs/deploy.md §7 が挙げているため依頼の 2 つに追加した）、`manifest.json`。
  作成後に `integrity_check` とユーザー数 > 0 を確認。失敗したらディレクトリごと消す。ファイル 600・ディレクトリ 700。
  秘密を含むことを stderr に赤字で警告。秘密の中身は出力しない。
- verify / restore: マニフェストの許可リスト名・サイズ・SHA-256・integrity_check・users > 0。復元先に users がいる / 壊れている /
  `-shm`・`-wal` がある → `--force` なしは終了コード 2 で拒否。置き換える前の DB・鍵は `*.before-restore-<時刻>` に移す（削除しない）。
  一時ファイル → `os.replace`。鍵は 600。
- **PostgreSQL の判断**: `create` は `--keys-only` なしだと拒否（終了コード 2）。理由: 鍵だけのディレクトリが完全なバックアップに見えるのを防ぐ。
  `--keys-only` ではマニフェストに `database.included: false`。SQLite バックアップの PostgreSQL 構成への復元は拒否（`--keys-only` で鍵だけ可）。
- docs: `docs/deploy.md` §7（Docker / `uv run` の手順、秘密の注意、復元手順、PostgreSQL の `pg_dump` と鍵）、Wiki `CLI.md`・`Installation.md`。
- テスト `tests/core/test_backup_cli.py`（14 件）。

## 状態
動く。全体テストの結果は最終報告を参照。

## 未決・推測・TODO(verify)
- 同梱の compose の既定は SQLite（PostgreSQL は `postgres` プロファイル）。依頼文は「同梱の compose は PostgreSQL」とあったが事実に合わせて書いた。
- 「空の DB」の判定はユーザー数だけ（ユーザーなし・他のテーブルにデータあり、は空扱い。ただし置換前のファイルは `*.before-restore-*` に残る）。
- サーバー稼働中の検出は `-shm`/`-wal` の有無のヒューリスティック（SQLite は正常終了で消す）。クラッシュ後は `--force` が要る。
- 実際の SQLite ロック競合では再現していない（書き込みの例外を注入）。接続の `timeout=30` の間は書き込み側が待つので、呼び出しはその間ブロックされる。
- `BaseException`（キャンセル）で書き込みが中断された場合は ledger に入らない（`CancelledError` は捕捉していない）。
- マニフェストのハッシュは改ざん検出ではない（docs に明記）。

## 他レーン・UI への依頼
- L5b（自己監視）: `from tokiwa.llm.gateway import budget_status` を呼んで `ratio >= 0.8` / `exceeded` で通知。`pending_audit_rows` / `dropped_audit_rows` の増加も通知候補。
- L5a（保持）: `llm_calls` の本文の削除は影響なし。
- UI: API・スキーマの変更なし（`GET /llm/config` の `spent_today_usd` と dashboard の `llm_cost_today_usd` は「DB + 書けていない分」になった）。
  `BudgetStatus` を API に出すなら新ルート + `frontend/src/api/types.ts` が要る（未実装）。
- Wiki の英・中・西の翻訳は未更新（Installation / CLI / LLM）。
