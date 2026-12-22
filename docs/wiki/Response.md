> 🌐 **日本語** · [English](Response-en) · [中文](Response-zh) · [Español](Response-es)

# 対処（承認ワークフロー）

TOKIWA は脅威を見つけると対処を **提案** しますが、**人間が承認するまで何も実行しません**。
すべての遮断は期限付き（TTL）で、取り消せます。

## ライフサイクル

```
proposed（提案）──承認──▶ approved ──実行成功──▶ active（有効）──期限切れ──▶ expired
    │                        │                       └──取り消し──▶ reverted
    └──却下──▶ rejected      └──実行失敗──▶ failed
```

| 操作 | 誰が | 備考 |
|---|---|---|
| 提案 | LLM（トリアージ）/ ルール / ユーザー | 同じ種類・同じ対象の提案が既にあれば新規に作らない。承認待ちなら理由を追記し、承認後は理由を変えず「承認後に届いた提案」として別に記録する |
| 承認・却下 | `analyst` 以上 | 承認すると即座に実行される |
| 取り消し | `analyst` 以上 | `active` かつ取り消し可能なもの |
| 期限切れ | 自動（30 秒ごとに確認） | TTL を過ぎたら解除 |

すべての操作は監査ログに記録されます。

## 対処の種類

| 種類 | 対象 | 何が起きるか |
|---|---|---|
| `block_ip` | IP / CIDR | Gate がその送信元に 403 を返す |
| `rate_limit` | IP / CIDR | Gate が 1 分あたりのリクエスト数を制限（既定 60）。超えると 429 |
| `tarpit` | IP / CIDR | Gate が応答を遅らせる（既定 2,000 ms、上限 30 秒） |
| `deceive` | IP / CIDR | Gate がその送信元へのすべての応答をデコイにする |
| `nftables_block` | 単一 IP | ホストの nftables のセットに追加（**既定で無効**） |
| `deploy_canary` | パス | デセプション資産（デコイ・ハニートークン・AI カナリア）を配置 |
| `notify` | — | 通知チャネルへ送信 |
| `webhook` | — | 設定済みの Webhook に固定形式の JSON を送信 |

Gate に関わる対処は、Gate が次にポリシーを取得したときに反映されます。Gate は `policy_refresh_seconds`（既定 5 秒、±10% のゆらぎ）ごとに
取得するので、**承認から遮断が効くまでは最大で約 5.5 秒**（既定。ラボの実測は約 4〜8 秒）かかります。承認の直後のリクエストが通るのは不具合ではありません。
サーバーに繋がらない Gate は直前のポリシーのまま動くので、その間の遅延に上限はありません。
**承認して「実行中」になっても、Gate がポリシーを取得するまでは強制されません。** 間隔を短くするには Gate の `TOKIWA_GATE__POLICY_REFRESH_SECONDS`
（と、サーバー側の同じ設定）を小さくします（下限 0.5 秒）。代償は、取得のたびにサーバーがポリシーを組み立てて取得記録を書くので、
負荷が「Gate の台数 ÷ 間隔」に比例して増えることです。逆に長くするなら `response.enforcement_grace_seconds`（既定 60 秒）も伸ばさないと、
「遮断したのに通っている」アラートが誤って出ます。詳細は [センサー](Sensors) と `docs/gate.md` の §9 を参照。なお、遮断が効くのは Gate を経由するリクエストだけで、
Gate を通らない経路（ログ取り込みだけの構成や Gate を迂回する直アクセス）は遮断されません。

対処画面の各カードには Gate への反映状況が表示されます。

| 表示 | 意味 |
|---|---|
| 反映先 Gate なし | ポリシーを取得した Gate が 1 台もない。この対処は強制されていない |
| 承認済み（未反映） | Gate はあるが、承認後にまだポリシーを取得していない |
| Gate n 台に反映済み（hh:mm） | 承認後にポリシーを取得した Gate の台数と最終取得時刻 |
| …最終取得から N 分以上経過 | 反映済みだが、その Gate が一定時間ポリシーを取得していない（停止の可能性） |

「実行中」タブには Gate 全体の状況（取得中の台数、取得が途絶えている Gate）も表示されます。取得が途絶えたとみなす時間は
`max(120 秒, gate.policy_refresh_seconds × 12)` です。この情報は `GET /api/v1/gate/status` でも取得できます。
Gate は「トークン + 送信元アドレス」で区別するため、リバースプロキシの後ろにある複数の Gate は 1 台として数えられます。

## 遮断提案の裏付け

`block_ip` の提案（LLM の推奨もルール判定も）は、次のどれかがあるときだけ `block_ip` のままになります: デセプション / AI カナリアのトリップ、アクター判定が `automated_scanner` か `ai_agent`、攻撃のアラートが **2 つ以上の異なる経路** にまたがること。どれもなければ **`rate_limit` の提案に下げ**、理由に「裏付けなし」と書きます。通常の利用者が 1 つの投稿欄に技術的な文章を何度も投稿しても、その IP の遮断提案にはなりません（アラートの件数・ルールの種類数は裏付けにしません）。1 つの経路だけを手作業で攻める攻撃者も `rate_limit` の提案になるので、分析者が必要に応じて遮断を作ってください。提案はこれまでどおり人間の承認待ちです。`triage.block_requires_corroboration: false` で従来の動作に戻せます。`triage.no_proposal_cidrs` に入れた範囲は、検知・記録はされますが提案は出ません（既定は空）。

## 安全装置

1. **承認なしには実行されません**。実行処理は、承認済み（承認者と承認時刻つき）の行しか受け付けません。
   これはテスト（全種類 × 全提案元の組み合わせ、同時承認、コードの静的検査）で保証しています。
2. **LLM の自由文は実行系に渡りません**。実行器が受け取るのは、検証済みの種類・正規化された IP / CIDR・型付きパラメータ・TTL だけです。
   シェルのコマンド文字列は作りません。
3. 提案の検証で次のような対象は拒否されます。
   - IP / CIDR として解釈できないもの（ホスト名や `;` を含むものなど）
   - 広すぎる範囲（IPv4 で /16 より広い、IPv6 で /48 より広い。`0.0.0.0/0` など）
   - **保護対象**（`response.protected_cidrs`。既定 `127.0.0.0/8`、`::1/128`）と重なるもの
   - サーバー自身の IP アドレス（`response.protect_server_addresses`、既定 ON）
4. 実行の直前に、現在の設定で **もう一度検証** します（提案後に保護対象を追加した場合などは `failed` になります）。
5. **実行中の対処も、現在の設定で検証し直します**。後から `response.protected_cidrs` などに追加した範囲に当たる対処は、次に Gate がポリシーを取得した時点で配信から外れ、30 秒以内（または再起動時）に `reverted`（取り消し済み）になります（監査ログに `response.auto_revert`）。

> 💡 管理端末・監視システム・上流のロードバランサの IP は `response.protected_cidrs` に追加しておくことを強く勧めます。

## TTL（有効期間）

- 既定 60 分（`response.default_ttl_minutes`）、上限 7 日（`response.max_ttl_minutes`）。上限を超える指定は切り詰められます。
- 期限が来ると自動的に解除されます。
- **再犯は TTL が延びます（既定で有効）**。同じ種類・同じ対象に、過去 30 日（`response.ttl_escalation_lookback_days`）に実行されて期限切れになった対処があると、n 回目の TTL は段階（`response.ttl_escalation_steps_minutes`、既定は 60 → 360 → 1440 分で最後の値を繰り返す）まで長くなります。「2 回目の遮断 → TTL 360 分」のように **提案の理由に書かれる**ので、承認する人はその値を見てから承認できます。却下・失敗・取り消しは数えません。人が TTL を明示した提案は変えません。**自動承認される提案には段階延長を適用しません**（人が見ていない延長をしないため）。`response.ttl_escalation_enabled: false` で無効にできます。
- **攻撃が続く間の延長（既定 OFF）**: `response.extend_on_evidence` を有効にすると、有効な Gate 対処と同じ対象に新しいアラートの証拠が来たとき、期限を「今 + 基本 TTL」まで延ばします（最長で実行から `max_ttl_minutes`）。延長は監査ログ（`response.extend`）に残ります。nftables の遮断は延長しません。

## 承認前に表示される判断材料

ネットワーク対象の提案には、作る時点の調査結果が付きます（承認画面で確認できるよう、API の `result` と提案の理由に記録）。

- **影響見積もり**: 直近 24 時間（`response.impact_window_hours`）に同じ IP を使った別のセッション数・User-Agent の種類数・ログインに成功したユーザー数。どれかが控えめなしきい値（`impact_max_sessions` 10、`impact_max_user_agents` 4、`impact_max_login_users` 1）を超えると、**自動承認せず**警告を付けます。`shared_cidrs` に載っていない共有 IP（公開 VPN・Tor 出口・クラウド NAT）への安全弁です。ログイン成功ユーザー数は、認証イベントがテレメトリにあるときだけ数えます（無ければ「不明」）。
- **X-Forwarded-For 由来**: 証拠の送信元が `X-Forwarded-For` から決まったもの（Gate のラベル `gate.peer_ip` が送信元と違う）なら、フラグ `xff_derived` と理由文「X-Forwarded-For 由来」を付けます。ヘッダは詐称され得ます。`gate.trust_forwarded_for` が有効で `gate.trusted_proxies` が空、かつ全アドレスで待ち受けている Gate は、起動時にエラーログで警告します（既定の挙動は変えていません）。
- **Gate を通らない経路**: 同じ IP のイベントに `gate.*` 以外の dataset（nginx.access など）があると、「この経路は Gate を通らないので遮断されません」と dataset の一覧を付けます。

> 💡 自動承認は `block_ip` ではなく `tarpit` / `rate_limit` / `deceive` に限ることを勧めます。遮断は、共有 IP で無関係の利用者を巻き込むと影響が大きいためです。

## 資産を遮断から守る

資産台帳の資産ごとに「遮断から保護」（`protected_from_block`、既定 OFF）を設定できます。ON の資産の IP と重なる対象は、`protected_cidrs` と同じく提案・実行・配信のどの段階でも拒否され（理由に資産名）、すでに有効な対処は 30 秒以内に取り消されます。侵害された自社サーバーを遮断したい場面があるので、既定は OFF です。Suricata / Zeek 由来のアラートでは、攻撃元（`attacker_ip`）だけが対処の対象になり、被害側（`victim_ip`）や攻撃元の分からない IDS アラートの送信元は対象になりません。

## 自動承認（既定 OFF）

特定の種類だけ承認を省略できます。**2 つの設定を両方** 有効にしたときだけ働きます。

```yaml
response:
  auto_approve_enabled: true
  auto_approve_actions: ["rate_limit", "tarpit"]   # ここに列挙した種類だけ
```

自動承認された対処の承認者は `policy` と記録されます。遮断（`block_ip`）の自動承認は、誤検知の影響が大きいので慎重に判断してください。

根拠のイベントが **すべて低信頼**（`ingest.trust=low`: Gate スコープの無いトークンから届いた `gate.*` / `deception.*`）のときは、
ルール・LLM・ポリシーからの提案そのものを作りません（監査ログ `response.propose_dropped_low_trust`。普通の取り込みトークンでも任意の
送信元 IP のイベントを書けるため、#40）。人が手動で提案することはできますが、自動承認はされません。

LLM が提案した対処は、`response.auto_approve_llm_proposals: true` にしない限り、自動承認が有効でも承認待ちのままです（既定 false。監査ログ `response.auto_approve_withheld`、`reason: llm_proposal`）。LLM はテレメトリ（攻撃者が内容を左右できる）を読んで提案するため、確認なしでは実行しない設計です。

送信元 IP が複数あるインシデントで LLM が遮断・レート制限などを提案した場合、対象がそのインシデント自身の証拠（その IP、またはそれを含む /24・/64 などの範囲を送信元とするアラートの証拠イベント）で裏付けられなければ、提案を作りません（監査ログ `response.propose_dropped_unsupported_target`）。単一送信元のインシデントや、ルール・人間の提案は従来どおりです。

根拠が「第三者がブラウザに踏ませられるもの」だけの場合は、自動承認が有効でも承認待ちのままにします（監査ログ `response.auto_approve_withheld`）。対象は、誘発（第三者のページの `<img>` など）または受動（リンクで届く値だけ）のデセプションのトリップと、証拠のリクエストがすべてブラウザ誘発のアラート（例: `<img src="…/.env">` で立つ機密ファイル探索の検知）です。

> 提案者と承認者を別人にする「二者承認」は、v0.1 ではまだ強制されません（次の開発フェーズで設定項目として追加予定）。画面から提案した人が自分で承認した対処には「自己承認」と表示され、承認時の内容（理由・対象・TTL など）は監査ログと対処の記録に残ります。

## 却下・取り消しと抑止（再提案を止める）

却下・取り消しの画面で「同じ対象への再提案」を選べます。

| 選択 | ルール・LLM からの同じ種類・同じ対象の提案 | 自動承認 |
|---|---|---|
| 抑止しない（既定） | 提案される | **24 時間はしない**（`response.auto_approve_cooldown_minutes`、0 で無効） |
| 指定した時間 / 恒久的に再提案しない | **作られない**（監査ログに `response.propose_suppressed`。承認依頼の通知も送らない） | しない |

- 対象が IP / CIDR のときは重なりで判定します（抑止した /24 の中の IP、抑止した IP を含む広い CIDR も該当）。種類が違えば別扱いです。
- 人間が手動で提案した場合は、抑止中でも提案は作られます（自動承認はされません）。
- 対処画面の **抑止** タブで一覧・解除できます（API: `GET /api/v1/response/suppressions`、解除は `POST /api/v1/response/suppressions/{id}/lift`）。
- 共有 NAT や監視サービスの IP を前もって抑止するには `POST /api/v1/response/suppressions` を使います。

## nftables で遮断する（任意）

Gate を通らない通信も止めたい場合に使います。**既定では無効** で、有効にしない限り必ず失敗します。
TOKIWA はテーブル・セット・ルールを作らず、セットへの要素の追加・削除だけを行うので、管理者が事前に準備します。

```bash
nft add table inet tokiwa
nft add set inet tokiwa blocklist  '{ type ipv4_addr; flags timeout; }'
nft add set inet tokiwa blocklist6 '{ type ipv6_addr; flags timeout; }'
nft add chain inet tokiwa input '{ type filter hook input priority 0; policy accept; }'
nft add rule inet tokiwa input ip  saddr @blocklist  drop
nft add rule inet tokiwa input ip6 saddr @blocklist6 drop
```

その上で `TOKIWA_RESPONSE__NFTABLES_ENABLED=true` を設定します。上記の構文と、root 以外で実行する場合の権限
（`CAP_NET_ADMIN` など）は、お使いのディストリビューションで確認してください（未検証）。

## 通知

**設定 → 通知チャネル** で Webhook / Slack / Discord / メールを登録すると、次のタイミングで通知されます。

| きっかけ | 条件 |
|---|---|
| アラート作成 | チャネルの最低重大度以上（自己監視の `system.*` は重大度に関係なく全チャネル: `notify.system_alerts_ignore_min_severity`） |
| インシデント作成 | 同上 |
| インシデント更新 | 重大度が上がったときだけ |
| 対処の提案 | 承認依頼として送る（`notify.notify_action_proposals` で停止可） |

- 同じ内容は 10 分に 1 回まで（`notify.dedup_minutes`）。ただし重大度が上がった場合は送ります。
- **承認依頼が届かなかったとき**: Slack などが 429・タイムアウト・5xx を返して承認依頼が届かないと、人が承認できず対処が止まります。そのため承認依頼だけは DB の送信キュー（outbox）に残し、間隔をだんだん空けながら（30 秒から最大 1 時間、ゆらぎ付き）再送します。`notify.outbox_give_up_hours`（既定 24 時間）を過ぎると諦めて `failed` にし、監査ログに残します。再送しても直らない失敗（401・404 など）は最初から `failed` です。再送中と諦めた通知は、管理者が API `GET /api/v1/notify/outbox` で確認できます（画面は今後）。キューには Webhook の URL やパスワードは保存せず、送るときにチャネルの現在の設定から読みます。まれに二重に届くことがあります（タイムアウトしたが実は届いていた場合）。
- **同じキャンペーンの承認依頼はまとめて送ります**: 最初の 1 件はすぐ送り、同じキャンペーン（なければ同じインシデント）で `notify.proposal_group_seconds`（既定 60 秒、0 でまとめない）以内に増えた分は「新たに N 件の承認依頼」の 1 通にまとめます。提案は 1 件ずつ画面に出て、個別に承認・却下できます。まとめるのは通知だけです。
- 通知の言語は `notify.language`（`ja` / `en` / `both`）。リンクには `notify.public_ui_url` を使います。
- 対処の承認依頼には、既定で種類・対象・TTL・提案元と画面へのリンクだけを載せます。LLM が書いた理由やインシデントの要約は攻撃者に誘導されうる・個人情報を含みうるため、`notify.include_summary=true` のときだけ載せます。送信元 IP を載せたくない場合は `notify.include_source_ip=false`。Slack・Discord・メールでは本文中の URL をリンクにならない形（`hxxps://`）にし、Discord の書式は無効化します。
- **SSRF 対策**: 送信先は http / https のみで、リダイレクトは追いません。既定では、名前解決した結果がプライベート
  アドレス（ループバック・社内網・クラウドのメタデータなど）なら拒否します。許可するホストを
  `notify.allowed_hosts` で限定することもできます。検査したアドレスにそのまま接続するので、検査のあとに DNS の答えを内部アドレスに変えられても届きません（DNS リバインディング対策。Host・TLS の名前・証明書の確認は元のホスト名のままです）。メールの送信先（`notify.smtp_block_private` を有効にしたとき）も同じです。環境プロキシ（`HTTPS_PROXY`）を使う場合は、接続も名前解決もプロキシが行うため固定できません。
- メールのパスワードは DB に保存せず、`password_env`（環境変数名）で渡すことを勧めます。使える環境変数名は `TOKIWA_NOTIFY_SMTP_*` / `TOKIWA_SMTP_PASSWORD*` と、設定 `notify.smtp_password_envs` に列挙した名前だけです（TOKIWA 自身の設定 `TOKIWA_*__*` や `ANTHROPIC_*` などの API キーは列挙しても使えません）。以前の任意の名前を使っている場合は、名前を変えるか `notify.smtp_password_envs` に追加してください（そのままでは送信が理由付きで失敗します）。
- ユーザー名を指定する（SMTP 認証する）チャネルは STARTTLS か SSL が必要です。送信先ホスト・ポート・ユーザー名を変えたときはパスワードを入力し直してください（Webhook のヘッダ値も URL を変えたら入力し直し）。
