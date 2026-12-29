# API 契約（/api/v1）

> フロントエンドとバックエンドの約束。スキーマ名は `backend/src/tokiwa/schemas/*.py`、
> TS 型は `frontend/src/api/types.ts`。**エンドポイントを追加・変更したらここを更新**する。
> 「担当」は初期実装の担当モジュール（ルートファイル名）。

共通:
- 認証: ユーザーは `Authorization: Bearer <JWT>`（SSE は `POST /stream/ticket` で得た 1 回限りの `?ticket=`。旧 `?access_token=` は非推奨）。JWT はクレーム `ver` に `users.token_version` を持ち、パスワード・ロール変更／ログアウト／`revoke-sessions` で版数が上がると 401 `token revoked`（`ver` の無い旧 JWT は版数 0 として扱う）。センサーは `X-Tokiwa-Token: tkw_...`。
- 一覧は `Page[T]` = `{items, total, limit, offset}`。クエリ `limit`（既定 50, 最大 500）, `offset`（最大 1,000,000。超過は 422）。
  バックエンドは共通ヘルパ `tokiwa.api.pagination`（`page: PageParams` 依存性 + `await paginate(session, stmt, page, Schema.model_validate)`）を使う。
  独自に `offset` Query を宣言しているルートにも、全ルーターに付く `offset_guard` が同じ上限を課す。
- 時刻は ISO8601 UTC。エラーは FastAPI 標準 `{detail}`。一意制約などの整合性違反（`IntegrityError`）は 409。
- 書き込みは応答の送信前にコミットされる（`DbSession` は `scope="function"`）。2xx を受け取った直後の再読込には反映済み。
- ロール: viewer=閲覧, analyst=アラート/インシデント/対処の操作, admin=ユーザー/トークン/設定。
  viewer にはイベントを **伏字済み射影** で返す（`tokiwa.api.visibility`、監査 #157）: `http.query`・`http.request_body`・
  ヘッダ値（user-agent/host/content-type/accept/content-length 以外）・referrer のクエリ・`raw`・Gate 以外の `message`・
  `process.cmdline`・`llm_app.prompt`・`deception.token` を `[redacted: analyst role required]` に置換（`raw` は null）。
  対象: `GET /events`・`/events/{id}`・`/sessions/{id}` の events・`/alerts/{id}` の evidence・`/deception/trips`。

## 認証・ユーザー（`routes/auth.py` 実装済, `routes/users.py`, `routes/tokens.py`）
| Method | Path | 権限 | 入出力 |
|---|---|---|---|
| GET | /auth/status | public | → `AuthStatus {setup_required, version, setup_code_required}`。`version` は常に `null`（未認証で版を出さない。#232。版はサインイン後の `/health`） |
| POST | /auth/setup | public(初回のみ) | `SetupRequest`（`UserCreate` + `setup_code`。`schemas/auth.py`）→ `TokenResponse`。`auth.setup_code_required`（既定 true）のとき、起動ログと `data_dir/setup-code` に出る 1 回限りのコードが無い・違うと 403。一度セットアップしたら（ユーザーが 0 人になっても）再開しない（409）。同時実行でも作られる管理者は 1 人 |
| POST | /auth/login | public | `LoginRequest`（username ≤128 / password ≤1024 文字）→ `TokenResponse`。失敗は 401 `invalid credentials`（存在しないユーザーでも同じ時間）。同じユーザー名 × 送信元 IP で `auth.login_max_failures` 回、送信元 IP で `auth.login_max_failures_per_ip` 回失敗すると `auth.login_lockout_minutes` の窓の間 429 + `Retry-After`。成功・失敗を `auth.login.success` / `auth.login.failure` として監査に記録 |
| GET | /auth/me | user | → `User` |
| POST | /auth/logout | user | → 204。そのユーザーの **全端末の** JWT を失効（`users.token_version` を上げる）。監査 `auth.logout` |
| GET | /users | admin | → `User[]` |
| POST | /users | admin | `UserCreate` → `User`（201。重複 username は 409） |
| PATCH | /users/{id} | admin | `UserUpdate {role?, password?}`（`schemas/users.py`）→ `User`。最後の admin は降格不可（409。同時実行でも直列化）。待っている間に自分が降格・削除されていたら 403 |
| POST | /users/{id}/revoke-sessions | admin | → 204。対象ユーザーの JWT をすべて失効（404 = いない）。監査 `user.sessions_revoked` |
| DELETE | /users/{id} | admin | → 204。自分自身は削除不可（400）、最後の admin は削除不可（409。同時実行でも直列化）。待っている間に自分が降格・削除されていたら 403 |
| GET | /tokens | admin | → `ApiToken[]` |
| POST | /tokens | admin | `ApiTokenCreate {name, scopes, allowed_sensor_ids?, allowed_datasets?, expires_in_days?}` → `ApiTokenCreated`（201。平文は一度だけ。scopes 省略時は `[ingest]`（`gate` は明示が必要、監査 #33。`metrics` は Prometheus 用で `GET /metrics` だけが読める、#79）、空は 422。`allowed_*` は省略/null=無制限、空配列は 422） |
| POST | /tokens/{id}/rotate | admin | `ApiTokenRotate {grace_hours=24 (0..720), expires_in_days?}` → `ApiTokenCreated`（201。同じ name/scopes/縛りの新トークン、`rotated_from`=旧 id。旧トークンは grace_hours 後に期限切れ、0 なら即失効。失効済み/期限切れは 409） |
| DELETE | /tokens/{id} | admin | revoke → 204（冪等。行は監査のため残す） |

users / tokens の変更はすべて `audit_log` に記録（パスワード・トークン平文は記録しない）。認証イベント: `auth.setup` / `auth.setup.failure`（セットアップコード誤り。送信元 IP 単位で `/auth/login` と同じ 429 制限）/ `auth.login.success` / `auth.login.failure`（details: `client_ip`, `known_user`, `locked`）。
`ApiToken` は `expires_at`（null=無期限。期限切れは token 認証で 401 `API token expired`）、`created_by`（作成者のユーザー名、CLI は `cli`）、
`rotated_from` を持つ。CLI `tokiwa token list|revoke|rotate` も同じ処理（`tokiwa.auth.api_tokens`）で監査に actor `cli` を残す。

## 取り込み（`routes/ingest.py` 実装済）
| POST | /ingest/events | token:ingest | `IngestBatch` → `IngestResult`。トークンに `allowed_datasets` があり範囲外の dataset を含むバッチは **丸ごと 403**（Gate の送信側は 403 を恒久エラーとしてバッチを破棄する）。`Retry-After` 付きの **429**（`server.ingest_events_per_second` 等を設定し、トークンが上限超過。#231）と **503**（DB が書き込めない: ディスク満杯・ロック・接続断。#171）は送信側が保持して再送する（既定 OFF の 429 を除き、保存できなかったバッチが 200 になることはない） |
| POST | /ingest/heartbeat | token:ingest | 本文なし（あっても 1 KiB まで・無視）→ **204**。トークンの `last_used` / `last_used_ip` を進めるだけ（保存・検知・ingest 失敗率の対象外）。送るものが無いエージェントが `agent.heartbeat_seconds`（60 秒）ごとに送り、`system.sensor_silent` が「静かな」センサーと「止まった」センサーを区別できるようにする（#79）。シッパーのバックオフ・`Retry-After` 中は送らない。古いサーバーは 404（エージェントは 1 時間後に再試行）。`/ingest/events` は dataset が **`tokiwa.` で始まるイベントを含むバッチを丸ごと 422**（TOKIWA 自身の内部 dataset 用の予約。401/403 だとシッパーが保持して再送し続けるため 422）。`last_used` は 429 で拒否したリクエストでも進める（巻き戻しで「沈黙」に見えないように。トークンごとに 60 秒に 1 回まで。503 では進めない: DB のロック待ちが 1 件増えて 503 + `Retry-After` が送信側のタイムアウトになるのを避けるため） |

出所の記録（監査 #40）: サーバーは全イベントの `labels` に `ingest.token_id` / `ingest.token`（送ってきたトークンの id / 名前）を
付ける。クライアントが送った `ingest.*` ラベルは先に捨てる。トークンに `allowed_sensor_ids` があれば `sensor_id` をその中に強制し、
主張された値は `ingest.claimed_sensor_id` に残す（無制限トークンは従来どおり、未指定時のみ `token:<name>` で補完）。
`gate` スコープを持たないトークンが `gate.*` / `deception.*` dataset または kind=deception を送ると `ingest.trust=low` を付ける（受理はする）。

## イベント（`routes/events.py`）
| GET | /events | user | `?kind&dataset&source_ip&session_id&host&q&since&until&limit&offset` → `Page[Event]`（新しい順。`q` は HTTP path / UA の部分一致・大小無視） |
| GET | /events/{id} | user | → `Event` |
| GET | /events/stats/timeline | user | `?hours=24&bucket_minutes=60` → `EventTimeline {bucket_minutes, buckets:[{ts, total, by_kind:{}}]}`（hours ≤ 168、バケット ≤ 2000、ts はエポック整列のバケット開始） |

## アラート（`routes/alerts.py`）
| GET | /alerts | user | `?status&severity&category&source_ip&q&min_ai_score&incident_id&limit&offset` → `Page[Alert]` |
| GET | /alerts/{id} | user | → `AlertDetail`（evidence 付き） |
| PATCH | /alerts/{id} | analyst | `AlertUpdate` → `Alert`。`status=false_positive` のとき `suppress?`（省略 = `detection.fp_suppress_hours` > 0 なら抑制を作る）, `suppress_hours?`, `suppress_permanent?`, `suppress_any_source?`, `reason?` で同じ指紋の再発を抑制（#166）。`false_positive` から戻すと抑制を解除 |
| POST | /alerts/{id}/triage | analyst | `?tier=fast|deep` → `Alert`（強制トリアージ） |
| GET | /alert-suppressions | user | `?active=true&kind=false_positive\|allowlist&source_alert_id&limit&offset` → `Page[AlertSuppression]`（#166 / #173） |
| POST | /alert-suppressions | analyst（`kind=allowlist` は admin） | `AlertSuppressionIn {kind?, mode?: downgrade\|suppress, source_cidr?, rule_id?, path?, hours?, reason?, location?, param?}` → `AlertSuppression`。許可リストは `hours`（≤ `detection.allowlist_max_hours`）必須で、`source_cidr`（IPv4 /8・IPv6 /32 以上）が要る。**`source_cidr` を省くときは `rule_id` と `path` の両方が必須の経路例外**（ADR-0012 S3。`location`（query/body/header/path/cookie…）・`param` で絞れ、`match` に保存。`deception.*` / `ai_canary` を含む `rule_id` は 422、照合時もデセプション / カナリアのアラートには効かない）。`location` / `param` は許可リストだけ。違反は 422 |
| POST | /alert-suppressions/{id}/lift | analyst | → `AlertSuppression`（解除済みは 409、無ければ 404） |
| GET | /stats/false-positive-rates | user | `?days=30（1–365）&min_total=1&limit=200（≤500）` → `RuleFalsePositiveRates {since, days, total_alerts, total_false_positive, items:[{rule_id, total, false_positive, resolved, rate, closed_rate}], note}`（#209、`routes/rule_fp_rates.py`）。窓内（`first_seen`）のアラートをルールごとに数え、`rate` = 誤検知 / 全件、`closed_rate` = 誤検知 /（誤検知 + resolved）（クローズ 0 件は null）。**分析者が `false_positive` にした件数だけ**を数えるので実際より低く出る（`note`）。rate 降順 |

## インシデント（`routes/incidents.py`）
| GET | /incidents | user | `?status&severity&actor_type&limit&offset` → `Page[Incident]` |
| GET | /incidents/{id} | user | → `IncidentDetail` |
| PATCH | /incidents/{id} | analyst | `IncidentUpdate` → `Incident` |
| POST | /incidents/{id}/triage | analyst | → `Incident` |
| GET | /incidents/{id}/asn-groups | user | → `AsnGroups` `{available, reason: not_configured\|loading\|load_failed\|null, attribution, groups:[{asn, asn_org, ips}], unknown:[ip], truncated}`（`routes/incident_asn.py`、#250）。インシデントの送信元アドレスを ASN ごとにまとめる**表示専用**の API。データが無いとき `available=false`・`groups` / `unknown` は空。パスは返さない。404 = インシデントなし |

## アクターセッション（`routes/sessions.py`）
| GET | /sessions | user | `?min_ai_score&classification&source_ip&limit&offset` → `Page[ActorSession]` |
| GET | /sessions/{id} | user | → `{session: ActorSession, events: Event[] (最大200), timeline:[{t, path, status, gap_ms, method, kind, event_id, error, band}]}`（`gap_ms` = 直前の HTTP 要求からの ms、`band` = burst/mid/think/long。`features.indicators/scores` は docs/detection/ai-attacks.md）。`features.credentials` は Gate が資格情報の参照を付けているときだけ（ADR-0009 S3）: 共有セッションなら `{seen, max_addresses, judged_apart, own_sessions}`（これまでに見た資格情報の種類数・1 つの資格情報が使われたアドレス数の最大・いまのスコアを資格情報ごとに別々に出したか（真偽）・いま専用セッションに分けている数）、1 つの資格情報だけのセッションなら `{seen, max_addresses, shared_session, returned}`（`shared_session` = 同じアドレスの共有セッションの ID、`returned` = 怪しい要求があって専用セッションを終えた）。参照値そのものは入らない |

## ダッシュボード（`routes/dashboard.py`）
| GET | /dashboard/summary | user | → `{alerts_24h:{total, by_severity:{}}, open_incidents, ai_sessions_24h, events_24h, llm_cost_today_usd, llm_budget_usd, pending_actions, kev_matches, top_sources:[{ip,count,ai_score}], top_rules:[{rule_id,title,count}], recent_incidents: Incident[]}` |
| GET | /dashboard/timeline | user | `?hours=24&bucket_minutes?` → `DashboardTimeline {bucket_minutes, buckets:[{ts, events, alerts, ai_alerts}]}`（bucket 省略時は ≤ 36 本になる幅を自動選択） |

スキーマは `schemas/dashboard.py`（`DashboardSummary` / `DashboardTimeline`）。定義: alerts_24h = last_seen が 24h 以内、
open_incidents = resolved / false_positive 以外、ai_sessions_24h = classification=ai_agent または ai_score ≥ `detection.ai_agent_threshold`、
ai_alerts = category=ai_agent または ai_score ≥ 同閾値（人間でも付く点は除く: `correlate.scoring.UNCORROBORATED_AI_RULES`、`deception.discovery` など）、
top_sources の ai_score = そのアドレスのアラートの最大。ただし人間でも付く点しか無ければ、インシデントと同じく閾値の直下に抑える、llm_cost_today_usd = ゲートウェイの予算判定と同じ直近 24h 合計、
top_* の count = アラートの重複排除カウント合計。テーブルが空でも 0 を返す。応答は 5 秒メモリキャッシュ。

## センサー状態（`routes/sensor_status.py`）
| GET | /sensors/status | user | → `SensorStatusResponse` = `{generated_at, observing_since, threshold_seconds, window_seconds, alert_after_seconds, sensors: SensorStatus[]}`。`SensorStatus` = `{sensor_id, last_seen, clock_state: ok\|ahead\|behind\|unknown, clock_offset_seconds, clock_alerting, datasets: [{dataset, offset_seconds, state, since, alerting, events, clamped_events, last_clamped_at, last_clamped_lead_seconds}]}`。offset はデータセットごとの窓内の最大の（イベント時刻 − 受信時刻）で、正は時計が**少なくともその分進んでいる**（確実）、負は時計の遅れ**または**配送の遅れ（区別不能）。ずれているセンサーが先頭。状態はメモリ内・ワーカーごとで `observing_since` 以降のみ（#218） |

## ホスト・資産（`routes/hosts.py`, `routes/assets.py`）
| GET | /hosts | user | → `HostSummary[]` = `[{host, ports_open, last_seen, deviations}]`（deviations = どのベースラインにも許可されない open listener 数） |
| GET | /hosts/ports | user | `?host&open` → `HostPort[]`（{id,host,protocol,bind_ip,port,pid,process_name,first_seen,last_seen,open,allowed}。closed も含む） |
| GET | /hosts/baselines | user | `?host`（指定時は host と `*` の両方）→ `PortBaseline[]`（{id,host,protocol,port,process_name,allow_public,note,created_at}） |
| POST | /hosts/baselines | analyst | `PortBaselineIn` = `{host?, protocol, port, process_name?, allow_public, note?}` → `PortBaseline`（host 省略は `*`、protocol は tcp/udp に正規化、同一キーは upsert） |
| DELETE | /hosts/baselines/{id} | analyst | → 204（無ければ 404） |
| POST | /hosts/baselines/learn | analyst | `{host}` 現在の open listener のうち未許可のものをベースライン化 → **作成した** `PortBaseline[]`（全 IF バインドは allow_public=true。未知ホストは 404） |
| GET | /assets | user | `?q&kind` → `Page[Asset]` |
| POST | /assets | analyst | `AssetIn` → `Asset`（201。作成後にバックグラウンドで脆弱性照合） |
| GET/PATCH/DELETE | /assets/{id} | user/analyst | PATCH は部分更新（software 変更で再照合）、DELETE は 204（一致も削除）。`protected_from_block`（既定 false）が true の資産の IP と重なる対象への対処は拒否される（#217。null は 422、変更は監査 `asset.update` に old / new） |

## 検知・ルール（`routes/detectors.py`, `routes/rules.py`）
| GET | /detectors | user | → `DetectorInfo[]` |
| PATCH | /detectors/{id} | analyst | `{enabled}` → `DetectorInfo` |
| GET | /rules | user | `?status&source&q&limit&offset` → `Page[Rule]`（`meta`: sigma_id, level, tags, mitre, category, logsource, kinds, falsepositives; builtin は rule_key, path） |
| POST | /rules | analyst | `RuleIn` → `Rule`（Sigma 検証エラーは 422 `{detail: "invalid Sigma rule: ..."}`、Sigma id 重複は 409） |
| GET/PATCH/DELETE | /rules/{id} | user/analyst | PATCH `{content?, status?}` → `Rule`。builtin は content 変更・削除不可（409、status のみ可）。DELETE → 204 |
| POST | /rules/validate | analyst | `{content}` → `{valid, errors[], title?}` |
| POST | /rules/{id}/approve | analyst | proposed → active（再検証。proposed 以外は 409） |
| POST | /rules/reload | analyst | `rules/sigma` を再同期して再読込 → `{active_rules, errors: {source: [msg]}}` |

## インテル（`routes/intel.py`）
| GET | /intel/vulns | user | `?q&kev&min_epss&min_cvss&matched&source&severity&limit&offset` → `Page[VulnRecord]`（既定順: KEV→EPSS→CVSS→modified） |
| GET | /intel/vulns/{id} | user | → `{vuln: VulnRecord, matches: VulnMatch[], advisories: Advisory[]}`（id は CVE または GHSA/JVNDB エイリアス） |
| GET | /intel/version-preview | user | `?version&ecosystem` → `{input, upstream, revision, kind, normalized}`（#120。資産フォームのプレビュー用。`kind` は `distro` / `maven` / `build` / null。規則は `intel.matcher.split_version` だけが持つ） |
| GET | /intel/matches | user | `?status&asset_id&vuln_id&kev&min_confidence` → `Page[VulnMatch]`（追加: `asset_name, asset_criticality, vuln_title, kev, epss, cvss_score, vuln_withdrawn_at, vuln_withdrawn`。後ろ 2 つは監査 #132: 提供元が脆弱性全体を取り下げた日時（`data.withdrawn_at`）と、取り下げられたアドバイザリ ID → 日時（`data.withdrawn`、一部のみのこともある）。KEV→EPSS→confidence 順） |
| PATCH | /intel/matches/{id} | analyst | `{status}` |
| POST | /intel/matches/rescan | analyst | 全資産×全脆弱性を再照合 → `{evaluated_vulns, matches, new, updated, closed}` |
| GET | /intel/advisories | user | `?priority&status&vuln_id&since` → `Page[Advisory]`（新しい順） |
| GET | /intel/advisories/{id} | user | → `Advisory` |
| POST | /intel/advisories/generate | analyst | `{vuln_id, force?}` → `Advisory`（7 日以内の同等アドバイザリがあればそれを返す。force で再生成） |
| PATCH | /intel/advisories/{id} | analyst | `{status}` |
| GET | /intel/news | user | `?source&q&vuln_id` → `Page[IntelItem]`（`source=rss` は `rss:<host>` 全件） |
| GET | /intel/research | user | → `Page[ResearchReport]` |
| GET | /intel/research/{id} | user | → `ResearchReport` |
| POST | /intel/research/run | analyst | `{topic?}` → `ResearchReport`（topic 省略時は設定の全トピックを 1 回で。LLM 失敗は 503） |
| GET | /intel/sources | user | → `[{id, name, enabled, last_sync, last_error, records, last_attempt, vulns_created, vulns_updated, items_created, duration_ms, running, attribution}]` |
| POST | /intel/sync | analyst | `{source?}` → `{started: true, sources: string[]}`（未知 source は 404、実行中/有効ソースなしは 409） |

## 対処（`routes/response.py`）・Gate ポリシー（`routes/gate.py`）
| GET | /response/actions | user | `?status&incident_id&limit&offset` → `Page[ResponseAction]` |
| GET | /response/actions/{id} | user | → `ResponseAction`（#130: `proposed_by_user`＝API 提案者、`notes`＝承認後に来た提案、`result.approval_snapshot`） |
| POST | /response/actions | analyst | `ActionProposal` → `ResponseAction`（status=proposed。重複は既存を返す。検証エラー 422） |
| POST | /response/actions/{id}/approve | analyst | → `ResponseAction` |
| POST | /response/actions/{id}/reject | analyst | `{reason?, suppress_hours?, suppress_permanent?}` → `ResponseAction`。抑止（#63）を記録: 指定時は `suppress`、無指定でも `manual_only`（`response.auto_approve_cooldown_minutes`） |
| POST | /response/actions/{id}/revert | analyst | `{reason?, suppress_hours?, suppress_permanent?}`（任意）→ `ResponseAction`。抑止の扱いは reject と同じ |
| GET | /response/suppressions | user | `?active=true&limit&offset` → `Page[ResponseSuppression]`（`active=false` で期限切れ・解除済みも） |
| POST | /response/suppressions | analyst | `{action_type, target, reason?, suppress_hours? \| suppress_permanent?}` → `ResponseSuppression`（mode=suppress。target 不正は 422） |
| POST | /response/suppressions/{id}/lift | analyst | → `ResponseSuppression`（解除済みは 409、無ければ 404） |
| GET | /gate/policy | token:gate | → `GatePolicy`（`ETag: "<version>"`、`If-None-Match` 一致で 304。現在の設定で拒否される active 行は含めない。`entry_expires_at` = セクション別のエントリ期限（#64）。`canary_mint` = 応答ごとに変える隠しテキストの候補と鍵（ADR-0010 S3、docs/deception.md §6））。200 / 304 とも取得を Gate（トークン + 送信元アドレス）ごとに記録（`gate_polls` テーブル）。署名は応答ヘッダ（Ed25519）。リクエストヘッダ `X-Tokiwa-Policy-Envelope: 1` を付けると、サーバーに ML-DSA-65 鍵があるとき本文が **封筒**（`application/vnd.tokiwa.policy-envelope+json`: `policy_b64` + Ed25519 / ML-DSA-65 の署名 + ML-DSA 公開鍵。#244、docs/gate.md §5）になる。付けない Gate には従来の応答。`GET /gate/policy-key` は任意項目 `mldsa65_pin` を返す |
| GET | /gate/status | user | → `GateStatus`（`schemas/gate_status.py`）: `{generated_at, current_version, stale_after_seconds, gates:[{token_name, source_ip, first_seen, last_seen, last_version, last_status, fetch_count, current, stale}], actions:[{action_id, active_since, gates_applied, gates_applied_fresh, last_applied_at}]}`。`actions` は有効な Gate 系アクション（block_ip / rate_limit / tarpit / deceive）ごとに「有効化後にポリシーを取得した Gate 数」。`stale` は最終取得から `stale_after_seconds`（max(120, gate.policy_refresh_seconds×12)）超 |

## デセプション（`routes/deception.py`）
| GET | /deception/assets | user | `?kind&enabled` → `DeceptionAsset[]` |
| POST | /deception/assets | analyst | `DeceptionAssetIn` + `force`（既定 false）→ `DeceptionAsset`（422 検証 / 409 重複・上流がそのパスに 2xx/3xx を返している（#226、`force: true` で上書き。監査に記録）） |
| GET | /deception/assets/{id} | user | → `DeceptionAsset` |
| PATCH | /deception/assets/{id} | analyst | `DeceptionAssetUpdate`（`schemas/deception.py`。`token: null` でローテーション。パス変更・有効化は上流確認の対象で `force` を受ける） |
| GET | /deception/diagnostics | user | → `DeceptionDiagnostics`（`{upstream_check{enabled, window_days, max_events, gate_events_in_window}, seed_skipped[], seed_unverified[]}`） |
| DELETE | /deception/assets/{id} | analyst | 204 |
| GET | /deception/trips | user | `?asset_id&source_ip&limit&offset` → `Page[Event]`（トリップしたイベント。`deception` 情報付き） |
| GET | /deception/preview/{id} | analyst | `?path` → `DeceptionPreview`（`{asset_id, path, content_type, body, status_code, headers, served, extra_paths, values, variants}`。`values` = 表示する本文に現れるこの資産の値〔カナリア値・ハニートークン〕。画面が強調に使う。`variants` = `[{style: instruction\|discovery, body}]`、HTML への挿入が応答ごとに変わるときの全文面〔値は例〕。`body` はその場合も固定の 1 件〔`canary_per_response` を知らない Gate が入れるもの〕。どちらも ADR-0010 S3 より前のサーバーには無い） |

## 通知（`routes/notify.py`）
| GET | /notify/channels | admin | → `NotificationChannel[]`（秘密はマスク） |
| POST | /notify/channels | admin | `NotificationChannelIn` → `NotificationChannel` |
| PATCH/DELETE | /notify/channels/{id} | admin | |
| POST | /notify/channels/{id}/test | admin | → `{ok, error?}` |
| GET | /notify/outbox | admin | `?status=unreached(既定: pending+failed)\|pending\|failed\|sent\|cancelled\|all&limit&offset` → `Page[OutboxItem]`（`routes/notify_outbox.py`、`schemas/notify_outbox.py`）。`OutboxItem` = `{id, created_at, updated_at, status, channel_id, channel_kind, channel_name, destination, notification_kind, severity, title, action_id?, attempts, next_attempt_at?, last_attempt_at?, expires_at?, sent_at?, last_error?}`。URL・ヘッダ・パスワードは含まない（`destination` は `scheme://host:port` のみ）。承認依頼の再送状況（#199） |

## LLM（`routes/llm.py`）
| Method | Path | 権限 | 入出力 |
|---|---|---|---|
| GET | /llm/config | user | → `LLMConfigOut` `{provider, active_provider, available, model_fast, model_deep, effort_fast, effort_deep, daily_budget_usd, spent_today_usd, output_language, enable_fallbacks, prompt_cache, max_output_tokens, max_input_tokens_per_call, request_timeout_seconds, anthropic_base_url, openai_base_url, anthropic_api_key_set, openai_api_key_set, overridden[], ui_override_allowed, ignored_overrides[], api_key_rebind_required[], api_key_unreadable[], unpriced_models[]}`。`api_key_unreadable`（`anthropic` / `openai_compat`）= 保存済みキーを今の `llm.key`（2026-12-09 より前の `enc:v1` は `secret.key`）で復号できない（入れ直しが必要。mock には切り替わらない、#228） |
| PUT | /llm/config | admin | `LLMConfigUpdate`（部分更新。省略=変更なし、`null`=静的設定に戻す。未知フィールドは 422）→ `LLMConfigOut`。settings_kv `llm.config` に保存し gateway を再構築。`anthropic_api_key` / `openai_api_key` は書き込み専用（`""`/`null` で削除）。`llm.allow_ui_override=false` のとき、または暗号化に使える鍵（`llm.key`、使えなければ `secret.key`）が無いときは 409。base URL のホスト名が内部・リンクローカル・メタデータのアドレスに解決される（または解決できない）ときは 422（#228）。プライベートアドレス（RFC 1918・CGNAT 100.64/10・ULA・サイトローカル）も数値・解決結果とも 422（`llm.runtime_allow_private_endpoints=true` で許可、env / YAML のみ）。キーは DB に `enc:v2:`（鍵は `data_dir/llm.key`）で暗号化保存。成功すると bus `llm.config.changed` → notify が高優先で通知（値は含まない） |
| DELETE | /llm/config | admin | 画面で保存した上書き（settings_kv `llm.config`）をすべて削除して gateway を静的設定（env / YAML / 既定値）で再構築 → `LLMConfigOut`。監査 `llm.config.reset`（`{cleared: [フィールド名]}`）。`allow_ui_override=false` でも可 |
| GET | /llm/models | user | → `{source: api\|builtin, models:[{id, display_name?, max_input_tokens?}], error?}`。設定画面の Anthropic モデル選択用。gateway が Anthropic のときは `GET /v1/models`（有効・構造化出力対応のモデルのみ、5 分キャッシュ）、それ以外・取得失敗時は内蔵一覧（`error` に理由）。LLM 呼び出しではないので予算・監査の対象外 |
| GET | /llm/usage | user | `?days=14`（1〜366, UTC 日単位, 古い順, 0 件の日も含む）→ `{days:[{date, cost_usd, calls, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, by_purpose:{purpose: cost_usd}, by_purpose_calls:{purpose: calls}, unpriced_calls}], unpriced_models[]}` |
| GET | /llm/calls | user | `?purpose&status&limit&offset` → `Page[LLMCall]`（新しい順） |
| GET | /llm/calls/{id} | admin | → `LLMCallDetail`（マスキング済み入力 `request_redacted` と `response_text`） |
| POST | /llm/test | admin | `?tier=fast\|deep`（既定 fast）→ `{ok, provider, model, latency_ms, status, error?}`（最小の構造化呼び出し。予算・監査が適用される） |

- `provider` は設定値（`auto|anthropic|openai_compat|mock`）、`active_provider` は実際に使われているプロバイダ（auto 解決後）。
  フォームの往復では `provider` を使う。`overridden` は実行時オーバーレイで上書き中のフィールド名。
- 優先順位（#172）: 画面で保存した値（DB）> 環境変数 > YAML > 既定値。`llm.allow_ui_override=false`（env / YAML のみで設定可）のときは
  DB の値を無視し（`overridden=[]`、保存済みの項目名は `ignored_overrides`）、`ui_override_allowed=false`。
- **API キーはどのレスポンスにも含まれない**（`*_api_key_set` の真偽のみ）。base URL は資格情報部分をマスクして返す。
- `anthropic_base_url` / `openai_base_url`（#98）: `https://` 必須（`http://` は localhost / 127.0.0.0/8 / ::1 のみ）、リンクローカル・
  メタデータ・0.0.0.0/8・マルチキャストは 422。URL を変えるとそのプロバイダの保存済みキーは破棄され（同じリクエストで新しいキーを
  送った場合を除く）、監査の `changes` に `"cleared (endpoint changed; ...)"`。実行時 URL 用のキーが無いプロバイダは
  `api_key_rebind_required`（`anthropic` / `openai_compat`）に入り、静的・環境変数のキーも送られない。
- `spent_today_usd` は直近 24 時間のローリング合計（予算判定と同じ）。`/llm/usage` の日付は UTC 暦日。
- 費用は fail-closed（#35）: 単価表（`llm/pricing.py` + `llm.pricing`）にないモデルは最も高い既知単価で見積もる。
  `LLMCall.cost_basis` = `table`（表にある ID）/ `snapshot`（日付・版・Bedrock 接頭辞を除いた ID が表にある）/ `unpriced`（見積もり）/
  `null`（課金なし: mock・トークン 0・#35 以前の行）。`unpriced_calls` は `cost_basis=unpriced` の呼び出し数、
  `LLMConfigOut.unpriced_models` は設定中のモデルのうち単価が無いもの（mock では空）。
- `effort_*` は `low|medium|high|xhigh|max`。`output_language` は `ja|en`。

## コパイロット（`routes/copilot.py`）
会話の作成・メッセージ送信は `copilot.min_role`（既定 analyst）以上。送信はユーザーごとに `copilot.messages_per_minute`（既定 6/分、0=無制限）を超えると 429 + `Retry-After`（監査 #164。ワーカーごとの窓）。`copilot.messages_per_day`（既定 0=無制限）を設定すると、UTC の 0 時からの送信数を DB から数え、超えると 429 + `Retry-After`（翌 0 時まで。複数ワーカー・再起動でも共通、#234）。

| GET | /copilot/access | user | → `{enabled, allowed, min_role, messages_per_day, messages_today}`。`allowed=false`（`min_role` 未満、または無効）の利用者には UI がサイドバーの Copilot を表示しない（#234） |
| GET | /copilot/conversations | user | `?all=true`(admin のみ全ユーザー分) → `[{id,title,owner,context,created_at,updated_at}]` |
| POST | /copilot/conversations | `copilot.min_role`（既定 analyst。未満は 403） | `{title?, context?:{incident_id?,alert_id?,session_id?,source_ip?,vuln_id?,asset_id?}}` → conversation (201) |
| GET | /copilot/conversations/{id} | owner/admin | → `{conversation, messages:[{id, role, content, created_at, tool_calls?, tool_results?, llm_call_id?}]}` |
| DELETE | /copilot/conversations/{id} | owner/admin | 204 |
| POST | /copilot/conversations/{id}/messages | owner | `{content}`(1–8000 字) → **SSE**: `data: {"type":"text"|"tool_call"|"tool_result"|"done"|"error", ...}`（403=ロール不足, 409=応答生成中, 429=送信レート超過, 503=copilot.enabled=false） |

コパイロット補足（実装: `tokiwa/copilot/`）:
- `role`: `user` / `assistant` / `tool`（ツール結果。`tool_results:[{tool_use_id,name,ok,summary}]`）/ `notice`（UI 表示専用。LLM 未設定・エラー・上限到達。LLM には再送しない）。他人の会話は 404。
- SSE ペイロード: `text {text, final, message_id}` / `tool_call {id, name, input}` / `tool_result {id, name, ok, summary}`（データ本体は流さず要約のみ）/
  `error {code: error|budget_exceeded|refused|max_tool_iterations|busy|internal, error, message_id?}` / `done {conversation_id, stop_reason: end_turn|llm_not_configured|refused|max_tool_iterations|error|busy, message_id, iterations, llm_call_ids}`。必ず `done` で終わる。
- LLM 未設定（mock）時は設定案内を `text` で返し `stop_reason=llm_not_configured`。
- ツール（参照専用のみ）: search_events, get_alert, list_alerts, get_incident, list_incidents, get_session, top_sources, lookup_vuln, list_vuln_matches, get_asset, list_actions。
- 設定 `copilot.*`: `enabled`, `max_tool_iterations`(chat 呼び出し上限), `max_history_messages`, `tier`(fast|deep, 既定 deep), `max_tool_result_chars`(既定 12000), `min_role`(既定 analyst), `messages_per_minute`(既定 6), `link_allowed_domains`(既定は NVD/MITRE/CISA/JVN/OSV/FIRST。`example.com`=そのホストのみ、`.example.com`=ドメイン+サブドメイン), `block_tool_result_urls`(既定 true)。
- ツール結果由来の URL（issue #237）: `text` / `done` イベントと `GET /copilot/conversations/{id}` に `untrusted_urls: string[]`（その会話のツール結果・文脈スナップショットに現れた URL。生の文字列で、`host`+`path` の組も URL にして含む）と `untrusted_urls_truncated: bool`（上限 500 件で切った。true なら UI はすべての外部リンクを無効にする）を付ける。`text` イベントは「それまでの累積」を毎回送る。UI は正規化（スキーム・フラグメント・ホスト大文字小文字・末尾 `/`・既定ポートを無視）して比較し、一致するリンクを許可ドメイン上でもクリック不可にする。保存済みの assistant メッセージは書き換えない（モデルへそのまま再送するため）。`copilot.block_tool_result_urls=false` なら常に空。

| GET | /copilot/link-policy | user | → `{allowed_domains, default_domains, source: "config"|"runtime", block_tool_result_urls, updated_at?, updated_by?}`（実効の許可ドメイン） |
| PUT | /copilot/link-policy | admin | `{allowed_domains: string[]}`（最大 100。ホスト名のみ・`*`/IP/スキーム/ポート/パス/公開サフィックスは 422）→ 上と同じ。監査 `copilot.link_policy.update`（before/after）。設定キー `copilot.link_policy` |
| DELETE | /copilot/link-policy | admin | 上書きを消して `copilot.link_allowed_domains` に戻す。監査 `copilot.link_policy.reset` |

## システム（`routes/system.py`）・ストリーム（`routes/stream.py`）
| GET | /system/info | user | → `SystemInfo`。`config_hash` = 静的な設定（環境変数・設定ファイル・既定値）の短いハッシュ（複数台の設定のずれの確認用。秘密は有無だけ。#206） |
| GET | /system/jobs | user | → `JobInfo[]` |
| POST | /system/jobs/{name}/run | admin | → `JobInfo`（バックグラウンド起動して即返す。実行中なら二重起動しない。未知は 404） |
| GET | /audit | admin | `?action&actor&limit&offset` → `Page[AuditEntry]`（新しい順） |
| GET | /audit/access | admin | `?actor&route(完全一致 or 末尾*で前方一致)&target&since&limit&offset` → `Page[AccessLogEntry {id, created_at, last_at, actor, actor_id, role, route, target, filters, hits, items}]`（閲覧監査、監査 #167。`routes/access_log.py`） |

閲覧監査（`tokiwa.access_log`、テーブル `access_log`）: `events.list` / `events.get` / `sessions.list` / `sessions.get` /
`llm.calls.get` / `copilot.tool.<name>` に加え、`alerts.list` / `alerts.get` / `incidents.list` / `incidents.get` /
`deception.trips.list`（トリップの詳細用ルートは無い）を記録（監査 #235）。同じ actor(id)・route・target・filter の閲覧は 5 分窓で 1 行にまとめ
（`hits` = 回数、`items` = 返した件数の合計）、窓の最初の 1 回だけ INSERT、以降はメモリ上で加算し窓の切替時と
`GET /audit/access` の直前・正常終了時（シャットダウンフック）に書き戻す（ポーリングで行が増えず、GET が毎回書き込みにならない）。
kill / クラッシュでは最後の窓の加算分（`hits` / `items`）を失うことがある（最初の 1 回は残る）。保持期間は `retention.access_log_days`
（既定 0 = 無期限。消さない）。UI は 設定 →「閲覧記録」タブ。
| POST | /stream/ticket | user（ヘッダの JWT） | `{"ticket": "...", "expires_in": 60}`（`Cache-Control: no-store`）。`GET /stream?ticket=` 用の 1 回限りの券 |
| GET | /stream | user(`?ticket` / `Authorization`) | **SSE**: `data: {"topic": "...", "data": {...}}`（alert/incident/action/deception/llm.call） |

stream の詳細: 接続直後にコメント `: connected`、15 秒ごとに `: ping` コメント。中継トピックは `alert.*` / `incident.*` /
`action.*` / `deception.tripped` / `intel.advisory` / `llm.call`（`request_redacted`・`response_text` は除外）/
`event.ingested`（`{"count": n}` のみ）。

stream の認証（監査 #100）: EventSource はヘッダを送れないので、UI は `POST /stream/ticket`（JWT はヘッダ）で券を得て
`GET /stream?ticket=<券>` を開く。券は 60 秒・1 接続限り（使用済み・期限切れ・不明は 401 `invalid or expired ticket`）で、
使うときに元の JWT を再検証する（間にログアウト・パスワード変更があれば 401）。サーバーのメモリ上に SHA-256 だけを保持し
（ユーザーごと 16・全体 10,000 まで、古い順に捨てる）、プロセス再起動で消える。EventSource の自動再接続は同じ URL を使うので
401 で閉じ、UI が新しい券で繋ぎ直す。旧 `?access_token=<JWT>` は互換のため受け付けるが非推奨（WARNING を最大 10 分に 1 回）—
JWT がリバースプロキシのアクセスログに残るため。`access_token=` と `ticket=` の値は uvicorn のアクセスログでマスクされる。
| GET | /health | public | 未認証（API トークンを含む）は常に `{"status": "ok"}`・200。有効なユーザー JWT 付きのときだけ `version` と `checks` も返し、`checks` のどれかが `degraded` なら `status` も `"degraded"`（HTTP は 200 のまま。DB 障害時も 200）。`checks.sigma`: `status`（`ok` / `degraded` = ルールディレクトリが無い・有効なルールファイルが 0 件 / `disabled` = 検知器を無効化・ディレクトリ未設定 / `starting` / `unknown`）, `rule_dirs`, `missing_dirs`（件数）, `file_rules_found`, `file_rules_invalid`, `rules_active`, `file_rules_active`、admin のみ `missing_dir_paths`（#177） |
| GET | /health/ready | user | 受け入れ可否（#171）。`{status: ok|degraded, checks: {database_write, storage, ingest}}`。`database_write` は `settings_kv` への軽い書き込み、`storage` は空き容量（`free_percent`・`pressure`・`degraded`・`slimmed_events`・`degraded_since`）、`ingest` は直近の ingest 失敗率。`?strict=true` なら degraded で 503。認証なしの `/health` は変わらない 追加（#79）: `checks.llm_budget`（日次予算を使い切ると `degraded`。`enforced=false`（mock / 予算 0）では常に ok。`budget_usd` / `spent_usd` / `ratio` / `db_ok` / `pending_audit_rows`）、`checks.triage_backlog`（`count` / `oldest_age_seconds` / `over_threshold`。**degraded にならない**）、`checks.sensors_silent`（`count` / `silence_minutes`。**degraded にならない**: センサー 1 台の停止で `?strict=true` が 503 にならないように。通知は `system.*` アラートが担う） |
| GET | /metrics | token:metrics | Prometheus テキスト形式（0.0.4）の自己監視指標（#79）。**`metrics` スコープのトークンが必須**（管理者が `POST /tokens` / `tokiwa token create <name> --scope metrics` で作る。未認証 401、スコープ違い 403、セッション JWT は不可）。他の API は読めない。`tokiwa_ingest_*` はワーカープロセスごとのカウンタ。シークレットは出さない（センサーはトークンの**名前**だけ）。Prometheus の `metrics_path` は `/api/v1/metrics`。指標一覧は docs/deploy.md §14 |
| GET | /retention/status | admin | 保持の設定・容量・最後のパージ結果。`?plan=true` で削除予定件数（読み取りのみ。`pressure=true|false` で圧迫時の保持を試算） |

未定義の `/api/*` は SPA の index.html ではなく JSON の 404（`{"detail": "Not Found"}`）。`/api/docs`・`/api/openapi.json` は
`server.expose_docs`（未設定なら `env=prod` で無効・それ以外で有効。#232）で切り替えられる。ReDoc（旧 `/redoc`）は提供しない。
