# ADR-0002: ストア — SQLite（既定）/ PostgreSQL（任意）、マイグレーションは v1.0 前に Alembic

- 状態: 採用（2026-10-22）
- 決定: SQLAlchemy async で SQLite(WAL) を既定、`TOKIWA_DATABASE__URL` で PostgreSQL に切替可能。
  イベントはホット列 + JSON 文書（`events.data`）。起動時 `create_all`（開発フェーズ）。
- 理由: ラボ規模では SQLite で十分、運用が軽い。要件 v0.1 の DuckDB+SQLite 案は二重管理になるため一本化。
  分析需要が増えたら DuckDB を読み取り専用で `events` に向ける / ClickHouse・OpenSearch へ移行（要件 未決 #5）。
- 課題: スキーマ変更時の移行が手動。**v1.0 前に Alembic を導入**（HANDOFF の TODO）。

## 追記（2026-12-03）: Alembic を導入（監査 #162）

- **実装**: `tokiwa.db.migrate` と `tokiwa/db/migrations`（パッケージ同梱、alembic.ini なし）。版は `0001`（基準 = 2026-12-03 の
  スキーマ、空の移行）から 1 本の列で増やす。`0002` は API トークンの接続元制限（#40）。
- **起動時の扱い**: 空の DB は `create_all` + 最新版を記録（Alembic の推奨手順）。版管理の導入前の DB は従来の追加専用の同期
  （`schema_sync`）で基準まで上げてから `0001` を記録し、以降を自動で適用する（利用者の手作業なし）。記録済みで古い版は起動拒否
  （`tokiwa db upgrade`、または `database.auto_upgrade`）。知らない版（新しい TOKIWA が上げた DB）は常に拒否。最後にモデルの
  テーブル・列・索引の欠落を確かめる。
- **作者の規則**: 既存テーブルを変えたら `tokiwa db revision -m "..."` で移行を足す。追加系は `helpers.add_column` などの
  冪等な操作で書く（版管理前の DB では `schema_sync` が先に同じ列を足しているため）。基準スキーマを固定した
  `tests/fixtures/schema-0001-baseline.sqlite.sql` を最新版まで上げてモデルと突き合わせるテストが、移行漏れを CI で落とす。
- **ダウングレードは非対応**（移行前のバックアップから戻す）。SQLite → PostgreSQL のデータ移行ツールは引き続き無い。
