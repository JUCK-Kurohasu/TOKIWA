# 対処（Respond）・Gate ポリシー・通知

> 担当: respond モジュール。コード: `backend/src/tokiwa/respond/`, `backend/src/tokiwa/notify/`,
> `api/routes/{response,gate,notify}.py`。テスト: `backend/tests/respond/`, `backend/tests/notify/`。

## 1. ライフサイクル

```
proposed ──approve──▶ approved ──executor 成功──▶ active ──expires_at 経過──▶ expired
   │                     │                          └──revert──▶ reverted
   └──reject──▶ rejected  └──executor 失敗──▶ failed
（一回限りの notify / webhook: approved ──成功──▶ expired（result.one_shot = true））
```

| 遷移 | 誰が | 実装 |
|---|---|---|
| 提案 | ルール / LLM（triage）/ ユーザー（API）| `propose_action()` / `create_proposal()` |
| 承認 | analyst 以上（API）、またはポリシー（下記 2 条件）| `approve_action()`（`proposed` からのみ・原子的に） |
| 実行 | 承認直後に自動 | `_execute()`（**唯一の `Executor.apply` 呼び出し元**） |
| 却下 | analyst 以上 | `reject_action()`（`proposed` からのみ） |
| 取り消し | analyst 以上 | `revert_action()`（`active` かつ reversible のみ） |
| 期限切れ | `@periodic("response.expiry", 30s)` | `expire_due_actions()`（`active` のみ。何も実行しない） |

- すべての遷移を `record_audit` に記録（`response.propose / propose_duplicate / propose_rejected / propose_suppressed /
  auto_approve_suppressed / propose_dropped_unsupported_target / approve / execute / execute_failed / reject / revert /
  revert_failed / expire / suppress / suppression_lift`）。
- バス: 新規提案で `action.proposed`、以降の変化（重複マージ含む）は `action.updated`。
- 重複: 同一 `(action_type, 正規化 target)` が `proposed / approved / active` なら新規作成せず既存を返す。`proposed` なら理由を追記
  （incident_id / alert_id が空なら補完）。**`approved` / `active` の行の `reason` は書き換えない**（監査 #130）: 後続の提案は
  `notes`（`[{at, proposed_by, by, reason, incident_id, alert_id}]`、同文は積まない、最新 50 件・各 2000 文字まで）に積む。
- 承認時に `result.approval_snapshot`（type・target・params・TTL・reason・incident/alert ID・提案元・`proposed_by_user`・承認者・時刻・
  `self_approval`）を保存し、監査 `response.approve` の details にも同じ内容（reason は 1000 文字まで）を残す。
- API からの提案は行の `proposed_by_user` に提案者のユーザー名を残す（rule / llm / policy は null）。承認者と同じなら
  UI に「自己承認」と表示する（二人承認の強制はまだ無い）。
- 起動時、`approved` のまま `executed_at` が無い行（実行中にプロセス停止）は `failed` にする（**自動再実行しない**）。
- 却下・取り消しは **抑止**（下記 1.1）を記録する。抑止中の対象は再提案されない／自動承認されない。
- 実行直前に現在の設定で **再検証** する（提案後に protected_cidrs を追加した場合などは `failed`）。
- **有効な対処も現在の設定で再検証する**（監査 #64）。Gate ポリシーは配信のたびに各 `active` 行を
  `validate_network_target` に通し、不合格（後から protected_cidrs に追加した範囲・サーバー自身・min_prefix・
  block_private_targets）は配信しない。行は期限切れジョブ（30 秒ごと）と起動時に `reverted` にし
  （監査 `response.auto_revert`、actor `system:settings`、`result.auto_reverted.reason`）、executor の revert を呼ぶ
  （nftables_block の要素もここで消える）。`GET /gate/status` も同じ行の集合で反映状況を数える。
- 取り消しは先に状態を `reverted` にしてから executor.revert を呼ぶ（Gate は次のポーリングで即解除）。
  revert が失敗したら `active` に戻し `result.revert_error` を記録、API は 502。
- 期限切れは状態を `expired` にしてから revert。revert 失敗は `result.revert_error` に記録（nft 要素はカーネル側 timeout でも消える）。

### 1.1 抑止（suppression、監査 #63）

重複判定は未完了の行（proposed / approved / active）しか見ないので、以前は却下・取り消しした `(型, 対象)` が次のアラートの
トリアージで再提案され、自動承認が有効な型では取り消した誤遮断がすぐ再適用されていた。人間の判断を `response_suppressions`
テーブル（`respond/suppress.py`）に残し、`create_proposal` が同じトランザクション内で照合する。

| mode | いつ作られるか | 提案元 rule / llm / policy | 提案元 user（API） |
|---|---|---|---|
| `suppress` | 却下・取り消しで「N 時間 / 恒久的に再提案しない」を選んだとき、`POST /response/suppressions` | **作らない**（行・バス・承認依頼通知なし。監査 `response.propose_suppressed`、`hits` 加算） | 作るが **自動承認しない**（`result.suppression`） |
| `manual_only` | 上記の指定がない却下・取り消し **すべて**（`response.auto_approve_cooldown_minutes`、既定 1440 分。0 で無効） | 作るが自動承認しない | 同左 |

- 照合: 型が同じで、対象が一致（IP / CIDR は **重なり**: 抑止した /24 の中のホスト、抑止したホストを含む広い CIDR も該当）。
  型が違えば別扱い（block_ip を抑止しても rate_limit は提案される）。期限切れ・解除済みは無視。
- 自動承認されなかった場合は `response.auto_approve_suppressed`（自動承認が許可されている型のときだけ）。
- 監査 #133: 提案の根拠（`alert_id` のアラート、なければ `incident_id` の全アラート）が、`details.provenance` が `passive` / `induced` の
  `deception.*` か、証拠イベントがすべてブラウザ誘発（`deception.provenance.induced_by`。第三者ページの `<img src=/.env>` で立つ
  `web.sensitive_file_probe` など）のアラートだけなら、自動承認しない（`response.auto_approve_withheld`、details に該当アラート ID）。
  クライアントは `Sec-Fetch-*` を自分で付けられるので、重大度は下げず提案も残す（人間が判断する）。
- 監査 #40: 根拠（同上）の証拠イベントが **すべて** `ingest.trust=low`（`gate` スコープの無いトークンから届いた `gate.*` /
  `deception.*`。普通の取り込みトークンでも任意の送信元 IP を書ける）なら、ルール・LLM・ポリシーの提案は **作らない**
  （`LowTrustEvidence`、監査 `response.propose_dropped_low_trust`）。人間の提案（API）は作るが自動承認しない
  （`response.auto_approve_withheld`、`reason: low_trust_evidence`）。証拠の無いアラート・消えた証拠は低信頼とみなさない。
  トークンを接続元で縛る `allowed_cidrs` と、トークンごとの振る舞いの監視（`sensor.token_anomaly`、
  `tokiwa/respond/token_monitor.py`）も #40 の一部。
- ADR-0012 S2（#154）: **`block_ip` の提案には裏付けが要る**（`triage.service._propose_actions`、LLM の推奨もルール判定も共通）。
  裏付け = デセプション / AI カナリアのトリップ（`deception.*` / `ai_canary`。`provenance` が passive / induced の弱いトリップは除く）、
  ルールによるアクター判定が `automated_scanner` か `ai_agent`（LLM 自身の `actor_type` は数えない。読んだテレメトリは攻撃者が書けるので、プロンプトインジェクションで裏付けを作れてしまう）、または攻撃のアラートが **異なる 2 つ以上の経路（route key）** にまたがること
  （送信元＝キャンペーンなら構成アドレスの過去 `triage.corroboration_window_hours` 時間のアラートとインシデントのアラートから数える。
  false_positive・info のアラートは数えない）。なければ `rate_limit` の提案に下げ、理由の末尾に「裏付けなし」を付ける。アラート件数・
  ルールの種類数は裏付けにしない（#154 の良性の利用者は 1 つの投稿欄で 26 件・複数ルールになる）。`triage.block_requires_corroboration:
  false` で無効。`triage.no_proposal_cidrs`（既定 空）の範囲は検知・記録はするが提案しない。提案は従来どおり人間の承認待ち（FR-12）。
- Issue #194 (2): 送信元 IP が複数あるインシデント（アラートの `source_ip` が 2 種類以上）で、**LLM が提案したネットワーク対処**
  （block_ip / rate_limit / tarpit / deceive / nftables_block）は、対象がそのインシデント自身の証拠で裏付けられるときだけ作る。
  裏付け = 対象の IP と等しい、または対象の CIDR（キャンペーンの /24・/64）に **含まれる** `source_ip` を持つアラートがあり、その
  アラートの証拠イベント（`evidence_event_ids`）に、実際にその IP を送信元とするイベントがあること。裏付けが無ければ提案を
  保存せず（`UnsupportedLlmTarget`）、警告ログと監査 `response.propose_dropped_unsupported_target`（details: `incident_id`・
  インシデントの送信元 IP）を残す。検知器が付けた CVE キーで別 IP のアラートが合流しても、第三者の IP を「証拠付き」で遮断提案
  させない狙い。対象外（従来どおり）: 単一送信元のインシデント、`alert_id` 付きの提案（triage のアラート単位の呼び出し。根拠はそのアラート
  自身の証拠だけで、LLM が見たのもそれだけ）、incident / alert の無い提案、非ネットワークの対処、ルール / ポリシー / 人間の提案。
  読むのはアラート 500 件・アラートあたり証拠 200 件まで（超えると裏付けを見落として落とす側に倒れる）。
- Issue #194 (3): `proposed_by=llm` の提案は、`response.auto_approve_llm_proposals = true` にしない限り自動承認しない
  （`response.auto_approve_withheld`、`reason: llm_proposal`）。理由の優先順は `shared_address` → `range_target` →
  `low_trust_evidence` → `weak_deception_evidence` → `high_impact` → `llm_proposal`（末尾）。**挙動変更**: 以前は自動承認が有効な型なら
  LLM 提案も自動承認できた。
- 一覧 `GET /response/suppressions`、解除 `POST /response/suppressions/{id}/lift`（analyst）。対処画面の「抑止」タブから解除できる。
- 取り消しの executor が失敗して `active` に戻っても抑止は残る（抑止は提案を止めるだけで何も実行しない）。
- 期限切れ（TTL）は人間の判断ではないので抑止を作らない。

### 1.2 提案時の判断材料と TTL の段階延長（監査 #129 / #186 / #187 / #202 / #217）

ネットワーク対象（block_ip / rate_limit / tarpit / deceive / nftables_block）の提案は、作る時点で次を集めて
`result`（API では `ResponseAction.result`）に記録し、`result.validation_notes` と `reason` の末尾にも日本語で書く。承認する人は
これを見てから承認できる。**どれも承認を省かない**。変えるのは TTL と、自動承認が止まるかどうかだけ。

| `result` のキー | 内容 | 自動承認への影響 |
|---|---|---|
| `ttl_escalation` | `nth_block`（この対象への何回目の遮断か）、`prior_blocks`、`base_ttl_minutes`、`applied`、`ttl_minutes`、`step_minutes`、`skipped`（`auto_approved` / `explicit_ttl` / `not_longer`） | なし |
| `impact_estimate` | 直近 `impact_window_hours` の `sessions`・`other_sessions`（証拠のセッションを除く）、`user_agents`・`other_user_agents`、`login_users`（認証イベントが無ければ null）、`auth_events`、`limits`、`exceeded`、`truncated` | `exceeded` が空でなければ **自動承認しない**（監査 `response.auto_approve_withheld`、`reason: high_impact`） |
| `xff_derived` / `xff` | 証拠イベントの送信元が `X-Forwarded-For` 由来（ラベル `gate.peer_ip` があって送信元と違う）。`xff` に件数と TCP 接続元 | なし（フラグと理由文のみ） |
| `gate_coverage` | 同じ IP の直近 `gate_coverage_window_hours` の dataset 別件数、`non_gate_datasets`、`covered_by_gate`。Gate 以外の dataset があれば注記「この経路は Gate を通らないので遮断されません」 | なし |
| `flags` | 上のうち該当したもの: `xff_derived` / `high_impact` / `non_gate_path` | - |

**TTL の段階延長（#129 (b)、既定で有効）**: 同じ型・同じ対象（完全一致。重なるプレフィックスは数えない: 期限切れの /24 は
その中の 1 アドレスの再犯を意味せず、逆も同様）に、過去 `ttl_escalation_lookback_days`（30）日に **実行されて期限切れになった**
遮断があれば、n 回目の TTL は `max(要求された TTL, steps[n-1])`（既定 steps = 60 → 360 → 1440 分、最後の値を繰り返す）を
`max_ttl_minutes` で頭打ちにしたもの。初回は要求どおり（60 分）。数えない: 却下・失敗・取り消し（人間か設定が「誤り」と判断した）。
人が API で明示した TTL は変えない。**自動承認される提案には適用しない**（人が見ていない延長をしないため。`ttl_escalation.skipped =
auto_approved`、理由文に明記）。実行された対処の期限は実行時に決まる（`expires_at = executed_at + ttl`）。

**期限の延長（#129 (a)、既定 off: `extend_on_evidence`）**: 有効な Gate 対処と同じ型・対象に、**まだ見ていないアラート / インシデント**
（`alert_id`、なければ `incident_id`）の提案が来たら、期限を `max(今の期限, 今 + default_ttl_minutes)` に延ばす（アラートごとの加算ではなく
スライド）。`executed_at + max_ttl_minutes` を超えない。監査 `response.extend`（from / to / ref / capped）と `result.extensions`。
nftables_block は延ばさない（nft の element が自前のカーネル側タイムアウトを持つため）。期限切れ直後の再提案を自動承認する案 (d) は採らない。

**自動承認の推奨範囲（#187）**: 自動承認は `block_ip` ではなく `tarpit` / `rate_limit` / `deceive` に限ることを勧める。遮断は
共有 IP（公開 VPN・Tor 出口・クラウド NAT。`shared_cidrs` に載っていないもの）で無関係の利用者を巻き込むと影響が大きい。
`impact_*` のしきい値はその安全弁だが、検出できるのは自分のテレメトリに映った範囲だけ。

**資産の保護（#217）**: 資産台帳の `protected_from_block`（既定 false）が true の資産の IP / CIDR と重なる対象は、`protected_cidrs` と
同じく提案時・実行直前・Gate への配信時に拒否され（理由に資産名）、有効な対処は 30 秒以内に `reverted`（監査 `response.auto_revert`）。
侵害された自社サーバーを遮断したいことがあるので既定は off。net_ids 由来のアラートは、エンティティ `attacker_ip` があればそれを対象にし、
`victim_ip` は決して対象にしない。IDS アラート（`net.ids_alert`）で `attacker_ip` が無いものは、`source_ip`（自組織のホストかもしれない）に
フォールバックせず対象なしにする。

## 2. 安全性（FR-12）

1. **承認なしに実行されない**。`_execute()` は DB の行が `approved` かつ `approved_by` / `approved_at` 付きでなければ拒否。
   `approved` にするのは `approve_action()` だけで、呼び出し元は
   (a) `POST /response/actions/{id}/approve`（`AnalystUser`）と
   (b) `create_proposal()` 内の `if auto_approve_allowed(...) and hold is None`（一致する抑止が無いとき）のみ。
2. 自動承認は **2 キー**: `response.auto_approve_enabled = true` **かつ** 型が `response.auto_approve_actions` に含まれる。
   既定は off / 空。さらに LLM の提案は `response.auto_approve_llm_proposals = true`（既定 false）が無ければ自動承認しない。承認者は `approved_by = "policy"`。
3. executor が受け取るのは `ExecutionRequest`（正規化 IP/CIDR・パス・識別子、許可キーの型付き params、TTL 秒、
   incident/alert ID、前回 apply の結果）だけ。**提案理由（LLM の自由文かもしれない）は渡らない**。
   シェル文字列は作らない（nft は固定 argv テンプレート + `create_subprocess_exec`）。
4. API からの提案は `proposed_by` を強制的に `user` にする（`policy` / `llm` の詐称不可）。
5. 証明するテスト（`tests/respond/test_respond_safety.py`）:
   - 全 ActionType × 全提案元 × 自動承認が成立しない 3 パターンで、提案・バス・期限切れジョブ・Gate ポリシーを
     通しても executor が一度も呼ばれない。
   - 列挙された型だけが自動承認され、他は `proposed` のまま。
   - 未承認/却下済みの行で `_execute()` が拒否。同時承認 5 本でも実行は 1 回。
   - AST 検査: `Executor.apply` の呼び出しは `_execute` だけ、`_execute` は `approve_action` だけ、
     `approve_action` は API ルートと `auto_approve_allowed` ガード内だけ。respond 配下にシェル実行が無い。
   - API: 未認証 401、センサートークン 401、viewer 403。

## 3. 提案の検証（`respond/validate.py`）

| 型 | target | params（許可キー・既定） | TTL |
|---|---|---|---|
| block_ip | IP / CIDR | なし | 必須（既定 `default_ttl_minutes`、上限 `max_ttl_minutes` で切り詰め） |
| rate_limit | IP / CIDR | `requests_per_minute` int 1..100000（既定 `default_rate_limit_rpm`=60） | 同上 |
| tarpit | IP / CIDR | `delay_ms` int 1..30000（既定 `default_tarpit_delay_ms`=2000） | 同上 |
| deceive | IP / CIDR | なし | 同上 |
| nftables_block | **単一 IP** | なし | 同上（nft の element timeout にも使う） |
| deploy_canary | 絶対パス `/[A-Za-z0-9._~/-]*`（`..` `//` 不可） | `kind` ∈ decoy_path / honeytoken / ai_canary（既定 decoy_path） | 同上 |
| notify | IP / CIDR（正規化のみ）または識別子 `[A-Za-z0-9][A-Za-z0-9._:/@-]*` | `channel_id`（32 hex または `default`、任意） | なし（指定は無視・note） |
| webhook | IP / CIDR（ネットワーク対象と同じ保護チェック）または識別子 | `endpoint` = `response.webhook_urls` のキー（既定 `default`） | なし |

tarpit は **防御側の資源も消費する**（Gate は要求ごとに接続とタスクを最大 30 秒保持する）。Gate は同時に保持する数を
`gate.tarpit_max_concurrent`（既定 256）/ `gate.tarpit_max_per_client`（同じ IP、既定 8）で制限し、超えた分には 429 を返す。
待っている間にクライアントが切断すれば保持をやめる（監査 #99。docs/gate.md §2）。共有 IP（NAT）や大量の IP に tarpit を
かけるより、rate_limit / block_ip の方が安い場面が多い。

ネットワーク対象の拒否条件:
- IP/CIDR として解釈できない（ホスト名・空白・`;`・スコープ ID `%` 等）。
- `min_prefix_v4`（16）/ `min_prefix_v6`（48）より広い（`0.0.0.0/0` 等）。
- 未指定アドレス・マルチキャスト・`255.255.255.255`。
- `protected_cidrs`（既定 `127.0.0.0/8`, `::1/128`）と **重なる**（内包・被内包の両方向）。
- `protect_server_addresses=true`（既定）のとき、サーバー自身のインタフェースアドレス（psutil、キャッシュ）。
- `block_private_targets=true` のとき、プライベート / ULA / リンクローカル（管理網保護。ラボでは既定 off）。
- 資産台帳で `protected_from_block` が true の資産の IP / CIDR と重なる（#217。理由に資産名）。

正規化: ホストビットを落とす（`203.0.113.77/24` → `203.0.113.0/24`）、/32・/128 は素のアドレス、
IPv4-mapped IPv6 は IPv4 に。未知の params キー、型違い（bool / 文字列の数値）は拒否。

`propose_action()` は検証失敗で `None` を返し `response.propose_rejected` を監査に残す。API は 422 + 理由。

## 4. 実行器（`respond/executors.py`）

| 型 | 動作 | revert |
|---|---|---|
| block_ip / rate_limit / tarpit / deceive | DB 状態のみ（`active` 行が Gate ポリシーに入る）。冪等 | 状態変更で解除 |
| deploy_canary | `tokiwa.deception.service.create_asset(DeceptionAssetIn)` を呼び `result.asset_id` を保存。モジュール/関数が無ければ失敗 | `delete_asset(id)`（無ければ `disable_asset(id)`） |
| notify | `notify.service.send_action_notice()`: 全有効チャネル（または `channel_id`）へ。閾値・重複抑制を無視。本文は検証済みフィールドのみ | 不可 |
| webhook | `response.webhook_urls[endpoint]` へ固定 JSON（`source, event, action_id, action_type, target, ttl_seconds, incident_id, alert_id`）。SSRF ガード | 不可 |
| nftables_block | `response.nftables_enabled=false` なら **必ず失敗**。true なら `nft add element inet tokiwa blocklist { <ip> timeout <ttl>s }`（IPv6 は `blocklist6`）を argv 配列で実行 | `nft delete element ...`（無効化中は実行せずスキップ） |

### nftables を使う場合の事前準備（管理者が手動で）

TOKIWA はテーブル/セット/ルールを作らない（要素の追加・削除だけ）。例:

```bash
nft add table inet tokiwa
nft add set inet tokiwa blocklist  '{ type ipv4_addr; flags timeout; }'
nft add set inet tokiwa blocklist6 '{ type ipv6_addr; flags timeout; }'
nft add chain inet tokiwa input '{ type filter hook input priority 0; policy accept; }'
nft add rule inet tokiwa input ip  saddr @blocklist  drop
nft add rule inet tokiwa input ip6 saddr @blocklist6 drop
```

TODO(verify): 対象ディストリの nft バージョンで上記構文と、非 root 実行時の権限付与（`CAP_NET_ADMIN` 等）を確認すること。

## 5. Gate ポリシー（`GET /api/v1/gate/policy`, token scope `gate`）

- 対象: `status=active` かつ `expires_at` が未来（または無し）の block_ip / rate_limit / tarpit / deceive。
  期限切れジョブ実行前でも期限を過ぎたものは含めない。
- `blocked` / `deceive`: アドレスファミリごとに `ipaddress.collapse_addresses`（重複・内包・隣接を統合）、v4 → v6 の昇順。
- `rate_limited`: 同一キーは最小 rpm（厳しい方）。`tarpit`: 同一キーは最大 ms（上限 30000）。
- `decoys` / `html_injection`: `tokiwa.deception.policy.build_gate_decoys()` の結果。`html_injection_positions`: `deception.policy.html_injection_positions()`（挿入があるときだけ。version に含む）。`html_injection_exclude_paths`（監査 #223）: `deception.policy.html_injection_exclude_paths()`（挿入があるときだけ。空なら version に含めない）。`canary_mint`（ADR-0010 S3）: `deception.policy.canary_mint()`（応答ごとに変える隠しテキストの候補と鍵。HTML へ挿入する資産があるときだけ。`gate_derive_key` を設定していれば鍵は入らない）。例外時はデコイ無しで配信（遮断は止めない）。
- `entry_expires_at`（監査 #64）: `{"blocked"|"rate_limited"|"tarpit"|"deceive": {エントリ: expires_at}}`。
  統合されたエントリは寄与した行の **最も遅い** 期限、期限なしの行が 1 つでもあればエントリごと省略（期限なし）。
  Gate は `受信時刻 + (expires_at - generated_at)`（単調時計）でエントリを外すので、サーバーに届かない間
  （fail-static）も、Gate の時計がずれていても TTL を超えて強制しない。古い Gate はこのフィールドを無視する。
- `version`: 上記内容（`generated_at` を除く。`entry_expires_at` は空でなければ、`html_injection_positions` は挿入があるときに含む）の
  正規化 JSON の SHA-256。内容が同じなら同じ値。同じエントリの期限だけが延びた場合も変わる。デコイの `challenge`（ヘッダが無いときに返す 401。
  発見型カナリアの着地だけが持つ）と `canary_mint` は、あるときだけ計算に入る。`canary_mint` は既定の設定で入るので、これを知らない版から
  サーバーを更新すると版が 1 度変わり、Gate は次の取得で新しいポリシーを受け取る。版は配った値の数や時刻では変わらない。
- `ETag: "<version>"` を返す。`If-None-Match` が一致すれば 304（本文なし）。Gate は使わなくてもよい。

## 6. 通知（`notify/`）

| 購読トピック | 送信条件 | 重複抑制キー |
|---|---|---|
| `alert.created` | チャネルの `min_severity` 以上（自己監視の `system.*` は `notify.system_alerts_ignore_min_severity` なら全チャネル） | `alert:<source_ip>`（無ければ fingerprint） |
| `incident.created` | 同上 | `incident:<id>` |
| `incident.updated` | **重大度が上がった時のみ**（直前の重大度はメモリ保持。再起動直後は基準なしで送らない） | `incident:<id>` |
| `action.proposed` | 承認依頼（severity=high 扱い）。`notify_action_proposals=false` で停止。ポリシーで自動承認済みなら「自動承認」文面。同じキャンペーン / インシデントの 2 件目以降は窓内でまとめる（下記）。届かなければ outbox で再送 | `action:<type>:<target>` |

- 重複抑制: 同じキーは `notify.dedup_minutes`（既定 10 分）に 1 回。ただし **前回より重大度が高ければ送る**。
  少なくとも 1 チャネルへ配送成功した時だけ窓を開始。状態はメモリ（再起動で最大 1 通余分に送る程度）。
- チャネル: DB の有効チャネル + `notify.default_webhook_url`（暗黙の webhook、id `default`、閾値 `default_min_severity`、
  API の一覧には出ない。`POST /notify/channels/default/test` でテスト可）。
- 本文: 日英テンプレート（`notify.language` = ja / en / both）。UI リンクは `notify.public_ui_url` +
  `/alerts/<id>`, `/incidents/<id>`, `/response?action=<id>`。制御文字除去・長さ上限。

### チャネル設定とペイロード

| kind | config | ペイロード |
|---|---|---|
| webhook | `url`, `headers`（任意、値は秘密） | `{source:"tokiwa", kind, severity, title, text, url, fields, data, sent_at}` |
| slack | `url`（Incoming Webhook） | `{text, mrkdwn:false, blocks:[header, section(plain_text), section(plain_text fields), context(link)]}`。`< > &` をエスケープ（`<!channel>` 等を無効化） |
| discord | `url` | `{username:"TOKIWA", embeds:[{title, description, url, color, fields, timestamp}], allowed_mentions:{parse:[]}}`。title・description・field 値は Markdown をバックスラッシュでエスケープ |
| email | `host, port(587), from_addr, to_addrs[], username?, password? / password_env?, starttls(true), ssl(false), timeout_seconds` | text/plain。smtplib を `asyncio.to_thread` で実行 |

- **非信頼テキスト（監査 #128 / #168）**: タイトル・本文・フィールド値には攻撃者が制御できる断片（パス、IDS の message、LLM が書いた
  理由）が入りうる。人が読むチャネル（Slack・Discord・メール）では本文中の URL を無害化（`https://` → `hxxps://`、自動リンクさせない）、
  Discord は Markdown（マスクリンク `[文言](URL)`・強調・見出し）をエスケープ、Slack は `plain_text` で送る。TOKIWA 自身の UI リンク
  （`notify.public_ui_url`）だけはリンクのまま。Webhook は機械向けなので生の文字列。双方向制御文字・ゼロ幅文字は全チャネルで除去。
  TODO(verify): Discord の embed タイトルで Markdown が描画されるか（されなければバックスラッシュが見える）、Slack の plain_text で
  `&amp;` が復号されるか・スキーム無しのドメインが自動リンクされるか、Incoming Webhook が最上位の `mrkdwn:false` を解釈するか。
- **LLM の自由文**（インシデント要約・対処の `reason`）は `notify.include_summary=true` のときだけ載せる（既定 false。承認依頼は
  種類・対象・TTL・提案元・状態と UI リンクのみ）。`notify.include_source_ip=false` で送信元 IP と IP / CIDR の対処対象を `(hidden)` に
  （Webhook の `data` からも外す。重複抑制のキーには内部で使う）。
- 秘密のマスク: `url` → `https://<host>/********`、`password` → `********`、`headers` の値 → `********`。
  PATCH でマスク値をそのまま返すと既存の秘密を保持する。ただし **宛先が同じときだけ**（監査 #118）: メールは host / port /
  username、webhook は url が変わったらマスク値の秘密は引き継がず 422（再入力を求める）。エラーメッセージに URL のパス（トークン）を含めない。
- 監査ログ: チャネルの作成・削除に `destination`（`scheme://host[:port]` / `smtp://host:port`）、更新で宛先が変わったら
  `destination: {before, after}`。
- メールのパスワードは `password_env`（環境変数名）推奨（DB に秘密を置かないため）。**使える名前は `TOKIWA_NOTIFY_SMTP_*` /
  `TOKIWA_SMTP_PASSWORD*` と `notify.smtp_password_envs` に列挙したものだけ**（#118。以前は任意の環境変数を読めたため、
  admin セッションから `ANTHROPIC_API_KEY` や `TOKIWA_DATABASE__URL` を任意の SMTP サーバーへ送らせられた）。
  `TOKIWA_<セクション>__*`（TOKIWA 自身の設定）と `ANTHROPIC_` / `OPENAI_` / `AWS_` / `AZURE_` / `GOOGLE_` / `GCP_` / `GITHUB_` /
  `GH_` / `HF_` / `HUGGING` / `NVD_` / `DATABASE_` / `POSTGRES` / `PG` で始まる名前は列挙しても拒否。保存時は 422、
  許可リスト導入前に保存されたチャネルは送信時に理由付きで失敗（ログイン・接続をしない）。
- ユーザー名付き（SMTP AUTH）は `starttls` か `ssl` が必須（`notify.smtp_allow_plaintext_auth=true` で平文 AUTH を許可）。
- SMTP ホストの制限: `notify.smtp_allowed_hosts`（空なら制限なし）、`notify.smtp_block_private`（既定 false。社内リレーが
  一般的なため）。true のとき、検査した公開アドレスにそのまま接続する（#230。smtplib の再名前解決をさせない）。
  STARTTLS / SMTPS の証明書検証（`server_hostname`）は元のホスト名で行う。
- 送信エラーは種類だけ返す（`SMTP connection failed` / `SMTP authentication failed` / `SMTP error`）。例外型を返すと
  テスト送信ボタンが内部ポートの探索に使えるため。

### SSRF ガード（webhook / slack / discord / webhook executor 共通: `notify/outbound.py`）

- スキームは http / https のみ。リダイレクトは追わない（3xx は失敗）。
- 許可ホスト（`notify.allowed_hosts` / `response.webhook_allowed_hosts`）: `example.com` は完全一致、`.example.com` はサブドメイン含む。空なら制限なし。
- `notify.block_private_destinations` / `response.webhook_block_private`（既定 true）: 名前解決した **全** アドレスが
  グローバルユニキャストでなければ拒否（ループバック・RFC1918・リンクローカル/メタデータ・CGNAT・ULA・予約・IPv4-mapped）。
- **DNS リバインディング対策（#103）**: 検査（名前解決 1 回）で通ったアドレスにそのまま TCP 接続する（httpcore の network backend で
  接続先だけ差し替え。名前解決は再度行わない）。`Host` ヘッダ・TLS の SNI・証明書検証は元のホスト名のまま。複数アドレスは順に試す。
  検査後に DNS の答えが内部アドレスに変わっても届かない。
- 固定しない場合: `block_private` が false（検査で名前解決をしていない）、または環境プロキシ（`HTTPS_PROXY` など。`NO_PROXY` に当たる宛先を除く）
  経由のとき。後者は接続も名前解決もプロキシが行うので、その出口ポリシー側で制限する（TOKIWA はプロキシ設定があると従来どおりプロキシを使う）。
  `respond` の webhook executor も同じ `post_json` を通るので同様に固定される。

### 承認依頼の再送キュー（outbox、#199）

- `action.proposed`（承認待ちのもの）の通知が、あるチャネルで 429 / タイムアウト / 接続エラー / 5xx などで届かなかったとき、そのチャネル宛の
  通知を DB の `notify_outbox` に残し、定期ジョブ `notify.outbox`（30 秒ごと）が **指数バックオフ（30 秒 × 2^n、上限 1 時間、±20 % ジッタ）**
  で再送する。`Retry-After` があれば下限として守る。`notify.outbox_give_up_hours`（既定 24）を過ぎたら `failed` にして諦め、
  監査ログ `notify.outbox_failed` に残す。401 / 404 などの再送しても直らない失敗や、拒否された送信先は再送せず、最初から `failed`。
- 対象は承認依頼（と下記のまとめ通知）だけ。アラート・インシデント通知は従来どおり（ダイジェストと画面でカバー）。自動承認の通知も対象外。
- **秘密は保存しない**: 行にはチャネル ID・種別・名前・`scheme://host:port` と、送信用に整形済み（制御文字除去・長さ上限・IP 非表示設定の反映）の
  通知本文だけ。Webhook URL・ヘッダ値・SMTP パスワードは再送時にチャネルの現在の設定から読む（URL を変えれば新しい URL に送られ、
  チャネルを消せば行は `cancelled`、無効にしている間は待つ）。
- 重複抑制との関係（#117）: 再送が予約されている間は重複抑制の予約を残す（同じ対象の 2 通目が来ても二重に送らない）。再送されない失敗は
  従来どおり予約を解除する。**配送は at-least-once**（タイムアウトしたが実は届いていた場合は 2 通届きうる）。
- 一覧: `GET /api/v1/notify/outbox`（admin のみ。既定は再送中 + 諦めた分）。終端の行（sent / failed / cancelled）は
  `notify.outbox_retention_days`（30）で削除。`notify.outbox_enabled=false` で無効（従来の「警告ログだけ」）。

### 承認依頼のまとめ送り（#188 ii）

- 同じキャンペーン（`alert.entities.campaign`。なければインシデント）の承認依頼は、**最初の 1 件を即時**に送り、その後
  `notify.proposal_group_seconds`（既定 60 秒。0 で無効）の間に来た分を、窓の終わりに「同じキャンペーンで新たに N 件の承認依頼
  （対象の一部: …）」の 1 通にまとめる（種類と対象のみ。理由の文は載せない）。窓が終わった後に新しい窓が始まり、続く分はまた
  まとめる（キャンペーンごと・窓ごとに最大 1 通）。まとめている間に承認・却下された提案は数えず、残りが 1 件なら通常の承認依頼として送る。
- 提案そのものは 1 件ずつ画面に出る・承認できる。まとめるのは通知だけ。まとめた通知も outbox を通る。窓の状態はメモリ（再起動で
  最大 1 通余分に送る。停止時は集めた分を送ってから止まる）。キャンペーンもインシデントも無い提案は従来どおり 1 件ずつ送る。

## 7. 設定（調整できるところ）

`response.*`（`ResponseSettings`）:

| キー | 既定 | 意味 |
|---|---|---|
| auto_approve_enabled / auto_approve_actions | false / [] | 自動承認の 2 キー |
| auto_approve_llm_proposals | false | true にすると LLM 提案（`proposed_by=llm`）も自動承認の対象になる（既定は人間の承認待ち。Issue #194） |
| auto_approve_cooldown_minutes | 1440 | 人間が却下・取り消した型 + 対象は、この時間自動承認しない（0 で無効。§1.1） |
| default_ttl_minutes / max_ttl_minutes | 60 / 10080 | TTL 既定と上限（超過は切り詰め、`result.validation_notes` に記録） |
| ttl_escalation_enabled / ttl_escalation_steps_minutes / ttl_escalation_lookback_days | true / [60, 360, 1440] / 30 | 再犯の TTL 段階延長（§1.2。値は `TODO(verify)`: 実運用の再犯データで調整） |
| extend_on_evidence | false | 有効な Gate 対処に新しい証拠が来たら期限を延ばす（§1.2） |
| impact_window_hours / impact_max_sessions / impact_max_user_agents / impact_max_login_users | 24 / 10 / 4 / 1 | 影響見積もりの窓としきい値（超過で自動承認しない。0 時間で無効。`TODO(verify)`） |
| gate_coverage_window_hours | 24 | 「Gate を通らない dataset」を調べる窓（0 で無効） |
| protected_cidrs | 127.0.0.0/8, ::1/128 | 絶対に対象にしない範囲（管理端末・監視系・上流 LB を足す）。追加すると **有効な対処からも** 次の配信で外れ、30 秒以内（または再起動時）に `reverted` |
| protect_server_addresses | true | サーバー自身の IP を保護 |
| block_private_targets | false | プライベート宛を拒否（本番の管理網保護） |
| min_prefix_v4 / min_prefix_v6 | 16 / 48 | 広すぎる CIDR の拒否 |
| default_rate_limit_rpm / default_tarpit_delay_ms | 60 / 2000 | params 省略時の値 |
| webhook_urls | {} | webhook executor の名前付き宛先 |
| webhook_allowed_hosts / webhook_block_private / webhook_timeout_seconds | [] / true / 10 | SSRF ガード・タイムアウト |
| nftables_enabled / nftables_binary | false / nft | nft executor |

`notify.*`（`NotifySettings`）: `default_webhook_url`, `default_min_severity`, `system_alerts_ignore_min_severity`（true）, `public_ui_url`, `language`（both）,
`dedup_minutes`（10）, `notify_action_proposals`（true）, `include_summary`（false）, `include_source_ip`（true）,
`allowed_hosts`, `block_private_destinations`（true）,
`http_timeout_seconds`（10）, `smtp_password_envs`（[]）, `smtp_allowed_hosts`（[]）, `smtp_block_private`（false）,
`smtp_allow_plaintext_auth`（false）, `outbox_enabled`（true）, `outbox_give_up_hours`（24）,
`outbox_initial_backoff_seconds`（30）, `outbox_max_backoff_seconds`（3600）, `outbox_retention_days`（30）,
`proposal_group_seconds`（60。`TODO(verify)`: 既定値は実運用で調整する）。

## 8. API

`docs/api-contract.md`「対処」「Gate ポリシー」「通知」を参照。補足:
- `GET /response/actions/{id}`（user）を追加。
- 状態違反は 409、検証エラーは 422、revert の executor 失敗は 502、見つからない 404。
- `POST /response/actions/{id}/approve` は実行結果を含めて返す（`active` / `expired`(one-shot) / `failed`）。
- `DELETE /notify/channels/{id}` は 204。

## 9. 既知の制約・今後

- 二人承認（提案者と別人の承認）は未実装。自己承認は `proposed_by_user == approved_by`（UI のバッジ・
  `approval_snapshot.self_approval`）で見えるようにした（#130）。強制するなら `approve_action` で `actor != proposed_by_user` を拒否する。
- deception の `create_asset` / `delete_asset` の正式な関数名は deception モジュールと要合意（現状はダックタイピング）。
- 通知の重複抑制・インシデント重大度の記憶はプロセス内メモリ（複数プロセス構成では共有されない）。
- `action.proposed` の承認依頼に提案理由（LLM 由来の可能性あり）を含めるのは `notify.include_summary=true` のときだけ。
  含める場合もチャネルごとにエスケープ・URL 無害化・長さ制限済み。
