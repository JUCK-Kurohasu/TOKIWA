# 2026-12-07 retention レーン（L5a 保持・容量: #80 A+C / #171 / #231 A）

## やったこと
- `backend/src/tokiwa/retention/`（新規パッケージ）
  - `protect.py`: 「消さない集合」を決める唯一の場所（開いているインシデント / 提案中・承認済み・有効な対処 / トリップの証拠 / それに紐づく LLM 呼び出し）。
  - `purge.py`: バッチ削除・本文消去・dry run・圧迫時の短い保持・SQLite の incremental_vacuum。キーセット（timestamp, id）で巡回し、1 ページ 1 トランザクション。
  - `capacity.py`: 空き容量の状態（pressure / degraded、ヒステリシス 1 ポイント）、`slim_event`（縮退モードの保存コピー）。
  - `jobs.py`: `@periodic("retention.purge")`（起動後 `initial_delay_minutes` は計画をログに出すだけ）、`@periodic("retention.capacity")`（30 秒）。
  - `ingest_guard.py`: ingest 失敗率（readiness 用）、トークン単位のトークンバケット（借り入れ式）、`is_storage_error`。
  - `cli.py`: `tokiwa retention run [--dry-run] [--pressure/--no-pressure] [--json]` / `status` / `vacuum [--yes]`。
- `api/routes/readiness.py`: `GET /api/v1/health/ready`（ログイン必須、`?strict=true` で degraded を 503）、`GET /api/v1/retention/status[?plan=true]`（admin）。
  このファイルが `tokiwa.retention.jobs` を import してジョブを登録する（`runtime.SERVICE_PACKAGES` は触っていない。`test_job_registration_*` で固定）。
- `api/routes/ingest.py`: 429（レート制限）と 503（ストレージ失敗）に `Retry-After`。`pipeline/store.py`: ディスク満杯などを行ごとに握りつぶさず再送出（以前は 0 件保存の 200 になりえた）、縮退時に保存コピーを間引く。
- `gate/shipper.py`: 429 / 503 の `Retry-After`（delta-seconds のみ、上限 300 秒、現在のバックオフより短くはしない）。
- `db/session.py`: 新規 SQLite DB に `PRAGMA auto_vacuum=INCREMENTAL`（journal_mode より前。既存 DB は変わらない）。
- `config.py`: `RetentionSettings`（`Settings.retention`）、`ServerSettings.ingest_*` 4 項目。`deploy/compose.yaml` の生成ブロックを更新。
- docs: `docs/deploy.md` 13 章（サイジング表・保持・容量・初回・縮退・レート制限）、Wiki（ja）Configuration / Troubleshooting / Data-Handling / CLI。

## 状態
- 動く。テスト `backend/tests/retention/`（41 件）。全体は最後の報告を参照。
- DB スキーマ変更なし（移行 `0003_retention` は作っていない）。

## API / スキーマの変更（UI レーン向け）
- 新規 `GET /api/v1/health/ready`（認証: ログイン）→ `{"status": "ok"|"degraded", "checks": {"database_write", "storage", "ingest"}}`。`storage` は `free_percent` / `pressure` / `degraded` / `slimmed_events` / `degraded_since` など。
- 新規 `GET /api/v1/retention/status`（admin、`plan=true` で削除予定件数）→ `enabled` / `capacity` / `last_run` / `settings` / `plan`。
- `POST /api/v1/ingest/events`: 429 / 503 + `Retry-After` が増えた（レスポンスの形は変更なし）。
- イベントに新しいタグ `storage_degraded`・`body_scrubbed`、ラベル `ingest.storage=degraded`（UI で縮退イベントの表示が要るなら）。ジョブ一覧に `retention.purge` / `retention.capacity`。
- `frontend/src/api/types.ts` は触っていない。

## 決めたこと・推測（要確認）
- **イベント年齢**は `timestamp < cutoff AND ingested_at < cutoff`（障害後の再送バックログを消さないため）。
- **圧迫時は段階的でなく固定の短い保持**（`pressure_*`）。SQLite は空きページ（freelist）を「空き」に数えるので、パージ後に圧迫が解ける。PostgreSQL の `pg_database_size` は `VACUUM FULL` まで下がらないので、`max_db_mb` 超過はパージ後も続く（docs に明記）。`TODO(verify)`: 実 PostgreSQL では未検証（`pg_database_size` の SQL と asyncpg の例外が SQLAlchemy でどのクラスになるか。`is_storage_error` は `DBAPIError` から Integrity/Data/Programming を除く方式で広めに取っている）。
- `VACUUM` は自動実行しない（空きが無いときに実行するものではない）。`tokiwa retention vacuum --yes` を手動で。
- 手動の `POST /system/jobs/retention.purge/run` は定期実行と区別できず、起動後の待ち時間中は「計画のログだけ」になる。今すぐ消すには CLI。
- 待ち時間は**プロセス起動ごと**（再起動のたびに 60 分待つ）。再起動のたびの計画ログは、削除予定が 0 件なら INFO、あれば WARNING。
- 保持期間を過ぎた**未確認の通常アラート**は消える（ユーザー決定の「守る集合」に含まれないため）。確認前に消したくなければ `alerts_days` を延ばす。インシデント削除時、残ったアラート・セッションの `incident_id` は NULL にする（`response_actions.incident_id` は残す）。
- 既定で消さない: audit_log、deception_trips、access_log（`*_days=0`）。`access_log` は閲覧の監査記録とみなした（変えてよい）。copilot_messages・intel 系は今回対象外。
- 縮退で外すフィールド: `raw` / `http.request_body` / `http.headers` / `http.header_order` / `llm_app.prompt`。検知は保存前の完全なイベントで動く（`event.ingested` を受けるバス購読者にも完全なイベントが渡る）。
- ingest が 503 になったバッチでは、保存前に検知エンジンの内部状態（ウィンドウ集計）が進んでいる。再送で同じバッチが再度数えられうる（アラート自体は DB に書けていない）。
- レート制限のバイト数は `request.body()`（FastAPI が解析時にキャッシュした本文）の長さ。拒否しても本文の受信・解析のコストは掛かる（依存関係はボディ解析の後に解決されるため）。カウンタはワーカーごと。
- readiness の DB 書き込み確認は `settings_kv` の固定キー `health.ready_probe` の upsert（呼ぶたびに 1 行更新）。
- コミットの Co-Authored-By は共通指示のファイル（Opus 5.5）ではなく、セッションのシステム指示にある Sonnet 5.5 を使った。

## 失敗した試み
- `PRAGMA auto_vacuum` を `journal_mode=WAL` の後に実行すると効かない（実測）。順序を逆にして解決。

## 他レーン・他モジュールへの依頼
- L3（`sensors/shipper.py`）: Gate と同じ `Retry-After`（429 / 503、delta-seconds、上限 300 秒）の対応。`gate.shipper.parse_retry_after` を再利用できる。
- UI レーン: 設定画面に縮退・保持の状態表示（`/health/ready` と `/retention/status`）、イベント詳細に `storage_degraded` の注記。
- 翻訳レーン: Wiki の `-en/-zh/-es`（Configuration / Troubleshooting / Data-Handling / CLI の差分）。CLI.md は担当外だが利用者向けコマンドが増えたため ja に追記した。
- L6（`llm/gateway.py`）: llm_calls の本文を消す処理は retention 側（`purge.py`）で完結。gateway には触れていない。
