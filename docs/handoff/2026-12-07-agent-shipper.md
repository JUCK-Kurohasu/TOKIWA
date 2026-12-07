# 2026-12-07 レーン agent-shipper（L3 エージェント送信）

担当: #189 (4)=B（毒イベント）、#171/#231 のエージェント側（Retry-After）、#200=C（起動時の未読量の報告）、#196。

## やったこと
1. **毒イベント（#189 (4) B）** `sensors/shipper.py`
   - 同じバッチ（先頭イベント ID で同一性を判定）が「全試行が 5xx」の flush 周期を `agent.poison_after_failures`（既定 3）回続けたら二分割（`Shipper._isolate`）。
   - 半分ずつ 1 回だけ送る（バックオフなし）。成功した半分は配信済み、4xx の半分は従来どおり拒否扱いで破棄、5xx の半分はさらに分割して 1 件まで絞る。
   - 破棄の条件（すべて必要）: (a) 同じパスで他の部分が受理された、(b) その 1 件を単独で再送しても 5xx、(c) その後の対照リクエスト（受理済み 1 件の再送。サーバーは既知 ID を飛ばす #25）が受理された。
   - 5xx だけで判断する。接続エラー・タイムアウト・429・503・502・504・401/403 は分割を中断し、未判定は全てバッファに戻す。**どれも毒とは数えない**。
   - 何も成功しないまま失敗が 6 回（`ISOLATE_MAX_BLIND_FAILURES`）続けば「サーバーが落ちている」とみなして中断。1 パスのリクエストは最大 64 回。
   - 大きなバッチだけ失敗する（サイズ起因）場合は、半分ずつが通るので何も破棄せず全部届く。
   - 報告: `agent.health`（`health.type=poison`, `health.poison_dropped`, `health.poison_events` = `id:kind:dataset:size|...`）。中身は送らない・ログにも書かない。ディスクには退避しない。
2. **Retry-After（エージェント側）** 同ファイル
   - 429 / 503 に `Retry-After`（秒 or HTTP-date）があれば、その周期を打ち切り、次の flush の期限を `min(値, agent.retry_after_max_seconds=120)` にする。**sleep しない**（`Agent.run` は `flush()` を直接 await するため、sleep するとログ読みとホストセンサーが止まる）。ヘッダが無い・解釈できない・過去の日付なら従来の指数バックオフ。
3. **起動時の未読量（#200 C）** `sensors/positions.py` `assess()`、`logtail.py` `LogSource.startup_event()`、`agent.py`
   - 起動時にソースごと 1 件の `agent.health`（`health.type=startup`）: `resume_state`（new/same/rotated/truncated/missing）、`unread_bytes`、`skipped_bytes`（初回 `log_start_at: end` で読み飛ばした量）、`missed_bytes`/`missed_known`、`rotated_path`/`rotated_unread_bytes`。
   - 欠落の見積もり（下限値）: ローテーション後の旧ファイルが同じディレクトリに名前の先頭一致で残っていれば（dev, ino で同定）`size - offset`。無ければ保存時のファイルサイズ − offset（正のときだけ）。保存サイズが無い（旧形式）か 0 なら「不明」。
   - 旧ファイルは**読まない**（報告のみ）。ディスクスプールは作っていない。
4. **#196**
   - 読み残しがあれば間隔を待たず続けて読む（`agent.log_catchup_max_polls`=20 回連続まで。送信がバックオフ中・バッファが `max_buffer_events` の半分超なら待つ。バッファ溢れで古いイベントを捨てないため）。
   - ソースごとの統計: `agent.log_stats_seconds`（60 秒、0 で無効）ごとに `agent.health`（`health.type=stats`）。累計は `_total` 付きラベル（`health.errors_total` など）にして、`sensor.log_parse_failures` が読む `health.unparsed` / `bad_time` / `dropped_bytes` と衝突させない。`health.lag_bytes`、`size_bytes`、`lines`、`lines_window`、`rotations`、`truncations`。
   - 既存の問題報告（解析失敗）には `health.type=parse` を付けた。`sensor.log_parse_failures` は `health.type` が無い（旧エージェント）か `parse` のものだけ読む。
   - サーバー側: `sensors/log_source_stats.py` の `latest_log_source_stats(session, sensor_id=None, within=6h, limit=5000)`。events の `dataset` + `timestamp` で絞り、(sensor, source) ごとの最新を Python で選ぶ（テーブル追加なし・移行なし）。
   - copytruncate: ファイル先頭 4 KiB（それより短ければある分。伸びれば延長）のハッシュを持ち、同じ inode で変われば先頭から読み直す。位置ファイルに `[dev, ino, offset, size, head_len, head_hash]` を保存。旧形式（3 要素）も読める。再起動後も同じハッシュで確認する。
   - 検知器（`sensor_health.py`）: `sensor.log_lag`（遅れ ≥ `agent.log_lag_alert_bytes`）、`sensor.log_gap_at_start`（起動時に既知の欠落 > 0）、`sensor.agent_events_dropped`（毒イベント破棄）。いずれも source_ip なし（対処の提案が出ない）。

- 検知器 ID `sensor.events_dropped` は Gate の検知器（`gate_health.py`）が既に使っているので、エージェントの毒イベント用は `sensor.agent_events_dropped` にした（重複 ID は import 時に例外になり、Gate 側の検知器まで読み込まれなくなる。全体テストで発覚）。

## 現在の状態
- 動く。`tests/sensors/` は全部通る（追加: `test_sensor_shipper_resilience.py`, `test_sensor_log_backlog.py`。`test_sensor_tail_resume.py` は `agent.health` が増えたのでログ行だけに絞るよう更新）。

## 失敗した試み / 設計上の判断
- 初版案「両半分が最初から失敗したら中断」は、2 件の毒が別々の半分にあるとバッチが永久に詰まるので、「成功ゼロのまま失敗 6 回」で中断に変更。
- 502/504 を毒の対象にしない理由: リバースプロキシの背後のサーバー停止・再起動で出る。503 は L5a のサーバー過負荷（Retry-After 付き）。対象は実質 500 などのみ。**ハングする毒（ReDoS 的）がプロキシの 504 になる場合は拾えない**（要判断: 504 も数えるなら `_NOT_CONTENT_5XX` から外す。証拠条件があるので誤破棄の危険は小さいが、停止中の再起動と重なると分割の無駄な往復が増える）。
- 良い半分は元の順序と違う順で届くことがある（サーバーは順序に依存しない前提）。
- 単独 1 件のバッチ（`batch_size=1` 等）は証拠が取れないので破棄しない（他のイベントが後ろに溜まれば通常のバッチになる）。

## 未決・推測
- `TODO(verify)`: 対照リクエストの再送が重複として扱われる前提（`pipeline/service.py` の既知 ID スキップ #25）。重複と扱われなくても 1 件の重複で済む。
- 欠落バイト数は下限値。最後の保存以降にログが伸びた分は見えない。
- stats は既定 60 秒で 1 ソースあたり 1 日 1440 件の events が増える（イベント保持の設定に従って消える）。重ければ `agent.log_stats_seconds` を伸ばす。
- `latest_log_source_stats` の窓（既定 6 時間）より長く沈黙したソースは出ない。必要なら統合時に L4 の API 側で窓を調整する。

## 既定動作が変わる点
- 毒イベントが破棄される（ただし 3 周期連続の 5xx ＋ 証拠がそろったときだけ）。`agent.poison_after_failures: 0` で従来どおり。
- `agent.health` が定期（60 秒/ソース）と起動時（ソースごと 1 件）に増える。`agent.log_stats_seconds: 0` で定期分を止められる。起動時の 1 件は止められない。
- 429/503 に `Retry-After` があると、指数バックオフではなくその秒数（最大 120 秒）待つ。
- 読み残しがあると間隔を待たずに読む（CPU / I/O が一時的に増える）。
- 位置ファイルの書式が拡張される。**新しいエージェントが保存した位置ファイルを古いエージェントに戻すと、古い方はその位置を無視**して `log_start_at` に従う（ダウングレード時のみ）。

## API・スキーマ変更（UI レーン向け）
- 新ファイル `schemas/log_sources.py`（`LogSourceStats`, `LogSourceStartup`）。API ルートは未作成: L4 の `api/routes/sensor_status.py` から `await latest_log_source_stats(session)` を呼んで返す（統合時）。`frontend/src/api/types.ts` は触っていない。
- 新しい `agent.health` ラベル（`health.type` = `parse` / `stats` / `startup` / `poison`）。UI が agent.health を表示するなら `health.type` で分ける。
- 設定キー: `agent.retry_after_max_seconds`(120) / `poison_after_failures`(3) / `log_stats_seconds`(60) / `log_catchup_max_polls`(20) / `log_lag_alert_bytes`(64 MiB)。`deploy/compose.yaml` の生成ブロックを更新済み。

## 他レーンへの依頼
- L4: `sensor_status` API で `latest_log_source_stats()` を使う。ホストセンサーの `agent.health` を出すなら `health.type` を付ける。
- L5a: サーバーの 429/503 は `Retry-After`（秒）を付ける。エージェントはそれを上限 120 秒で守る。500 を返す入力は「毒」としてエージェントが破棄しうる（その場合 `sensor.agent_events_dropped` が出る）。

## その他
- コミットの共同著者の表記は、セッションの指示に従い `Claude Sonnet 5.5`（共通指示の `Opus 5.5` ではない）。
