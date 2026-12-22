> 🌐 [日本語](Response) · **English** · [中文](Response-zh) · [Español](Response-es)

# Response (approval workflow)

When TOKIWA finds a threat, it **proposes** response actions, but **it executes nothing until a human approves**.
Every block has an expiry (TTL) and can be reverted.

## Lifecycle

```
proposed ──approve──▶ approved ──execution succeeds──▶ active ──expires──▶ expired
    │                       │                             └──revert──▶ reverted
    └──reject──▶ rejected   └──execution fails──▶ failed
```

| Operation | Who | Notes |
|---|---|---|
| Propose | LLM (triage) / rules / users | If a proposal of the same type for the same target already exists, no new one is created. While it awaits approval the reason is appended; after approval the reason is left as approved and the new proposal is recorded separately ("proposals received after approval") |
| Approve / reject | `analyst` or higher | Approving executes the action immediately |
| Revert | `analyst` or higher | Actions that are `active` and revertible |
| Expire | Automatic (checked every 30 seconds) | Lifted once the TTL has passed |

Every operation is recorded in the audit log.

## Response action types

| Type | Target | What happens |
|---|---|---|
| `block_ip` | IP / CIDR | The Gate returns 403 to that source |
| `rate_limit` | IP / CIDR | The Gate limits requests per minute (default 60). Over the limit, it returns 429 |
| `tarpit` | IP / CIDR | The Gate delays responses (default 2,000 ms, max 30 seconds) |
| `deceive` | IP / CIDR | The Gate turns every response to that source into a decoy |
| `nftables_block` | Single IP | Adds the IP to a set in the host's nftables (**disabled by default**) |
| `deploy_canary` | Path | Deploys a deception asset (decoy, honeytoken, AI canary) |
| `notify` | — | Sends to notification channels |
| `webhook` | — | Sends fixed-format JSON to a configured webhook |

Response actions that involve the Gate take effect the next time the Gate pulls its policy. The Gate pulls every `policy_refresh_seconds` (5 seconds by default, ±10% jitter),
so **it takes at most about 5.5 seconds from approval until the block takes effect** (by default; measured in the lab at about 4–8 seconds). A request that gets through right after approval is not a bug.
A Gate that cannot reach the server keeps running on its previous policy, so the delay has no upper bound in that case.
**An approved action shown as "Active" is not enforced until a Gate pulls the policy.** To shorten the interval, lower the Gate's `TOKIWA_GATE__POLICY_REFRESH_SECONDS`
(and the same setting on the server side) (minimum 0.5 seconds). The cost is that each pull makes the server build the policy and write a pull record, so
the load grows in proportion to "number of Gates ÷ interval". Conversely, if you lengthen it, also lengthen `response.enforcement_grace_seconds` (60 seconds by default); otherwise
the "blocked but still getting through" alert fires by mistake. For details see [Connecting sensors](Sensors-en) and §9 of `docs/gate.md`. Note that a block only affects requests that pass through a Gate;
paths that bypass the Gate (log-ingestion-only setups, direct access around the Gate) are not blocked.

Each card on the Response screen shows whether a Gate has applied the action.

| Display | Meaning |
|---|---|
| No Gate to apply it | No Gate has pulled the policy. The action is not enforced |
| Approved (not applied yet) | There is a Gate, but it has not pulled the policy since the approval |
| Applied by n Gate(s) (hh:mm) | The number of Gates that pulled the policy after the approval, and the latest pull time |
| … none has polled for over N min | Applied, but those Gates have stopped pulling the policy (they may be down) |

The "Active" tab also shows the overall Gate status (how many Gates are pulling, which ones stopped). A Gate counts as stopped after
`max(120 s, gate.policy_refresh_seconds × 12)` without a pull. The same information is available from `GET /api/v1/gate/status`.
Gates are told apart by "token + source address", so several Gates behind one reverse proxy count as one.

## Corroboration of block proposals

A `block_ip` proposal (an LLM recommendation or the rule verdict) stays a `block_ip` only when there is a deception / AI-canary trip, a rule-based actor verdict of `automated_scanner` or `ai_agent` (the LLM's own verdict does not count, because the telemetry it reads can carry attacker-written instructions), or attack alerts on **two or more distinct routes**. Otherwise it is **downgraded to a `rate_limit` proposal** and its reason says "no corroboration". An ordinary user who pastes technical text into one free-text field many times is no longer offered for blocking (the number of alerts or rules does not count as corroboration). A human attacker who works on a single route also gets a `rate_limit` proposal, so an analyst should create a block when needed. Proposals still wait for human approval. `triage.block_requires_corroboration: false` restores the earlier behaviour. Ranges in `triage.no_proposal_cidrs` are detected and recorded but get no proposal (empty by default).

## Safeguards

1. **Nothing executes without approval**. The executor accepts only approved rows (with the approver and approval time).
   This is guaranteed by tests (every action type × every proposal source, concurrent approvals, static checks of the code).
2. **Free-form LLM text never reaches anything that executes**. The executor receives only the validated type, normalized IP / CIDR, typed parameters, and TTL.
   No shell command strings are built.
3. Proposal validation rejects targets such as:
   - Anything that cannot be parsed as an IP / CIDR (hostnames, anything containing `;`, and so on)
   - Ranges that are too broad (broader than /16 for IPv4 or /48 for IPv6, such as `0.0.0.0/0`)
   - Anything that overlaps the **protected ranges** (`response.protected_cidrs`; default `127.0.0.0/8`, `::1/128`)
   - The server's own IP addresses (`response.protect_server_addresses`, on by default)
4. Right before execution, the action is **validated again** against the current settings (for example, if you added a protected range after the proposal, it becomes `failed`).
5. **Active actions are re-checked against the current settings too.** An action that falls in a range you later added to `response.protected_cidrs` (or similar) is dropped from the policy on the Gate's next pull and becomes `reverted` within 30 seconds (or at restart), with `response.auto_revert` in the audit log.

> 💡 We strongly recommend adding the IPs of admin workstations, monitoring systems, and upstream load balancers to `response.protected_cidrs`.

## TTL (validity period)

- Default 60 minutes (`response.default_ttl_minutes`), max 7 days (`response.max_ttl_minutes`). Values above the max are truncated.
- When the TTL is reached, the action is lifted automatically.
- **A repeat offender gets a longer TTL (enabled by default)**. If an action of the same type on the same target was executed and expired within the last 30 days (`response.ttl_escalation_lookback_days`), the TTL of the n-th time grows along the steps (`response.ttl_escalation_steps_minutes`; default 60 → 360 → 1440 minutes, repeating the last value). It is **written in the proposal's reason**, such as "second block → TTL 360 minutes", so the approver can see the value before approving. Rejected, failed and reverted actions are not counted. A proposal whose TTL a person specified explicitly is left as is. **The step extension is not applied to auto-approved proposals** (so that no extension happens without a person looking). You can disable it with `response.ttl_escalation_enabled: false`.
- **Extension while the attack continues (off by default)**: when `response.extend_on_evidence` is enabled and evidence of a new alert arrives for the same target as an active Gate action, the expiry is extended to "now + the base TTL" (at most `max_ttl_minutes` from execution). Extensions are recorded in the audit log (`response.extend`). nftables blocks are not extended.

## Information shown before approval

A proposal for a network target comes with findings gathered at the time it is created (recorded in the API's `result` and in the proposal's reason, so you can check them on the approval screen).

- **Impact estimate**: over the last 24 hours (`response.impact_window_hours`), the number of other sessions, the number of distinct User-Agents and the number of users who logged in successfully from the same IP. If any of them exceeds a conservative threshold (`impact_max_sessions` 10, `impact_max_user_agents` 4, `impact_max_login_users` 1), the proposal is **not auto-approved** and a warning is attached. This is a safety valve for shared IPs (public VPNs, Tor exits, cloud NAT) that are not listed in `shared_cidrs`. The number of users who logged in successfully is counted only when authentication events are in the telemetry (otherwise it is "unknown").
- **Derived from X-Forwarded-For**: if the evidence's source was decided from `X-Forwarded-For` (the Gate's label `gate.peer_ip` differs from the source), the flag `xff_derived` and the reason text "derived from X-Forwarded-For" are attached. The header can be spoofed. A Gate with `gate.trust_forwarded_for` enabled, an empty `gate.trusted_proxies` and listening on all addresses logs an error warning at startup (the default behavior is not changed).
- **A path that does not go through the Gate**: if events from the same IP include a dataset other than `gate.*` (such as nginx.access), the proposal gets "this path does not go through the Gate, so it is not blocked" with the list of datasets.

> 💡 We recommend limiting auto-approval to `tarpit` / `rate_limit` / `deceive` rather than `block_ip`. A block has a large impact if it catches unrelated users behind a shared IP.

## Protecting assets from blocking

For each asset in the asset inventory you can set "Protect from blocking" (`protected_from_block`, off by default). A target that overlaps the IP of an asset with it on is rejected at every stage (proposal, execution and delivery), as with `protected_cidrs` (the reason names the asset), and actions that are already active are reverted within 30 seconds. It is off by default because there are cases where you want to block a compromised server of your own. For alerts originating from Suricata / Zeek, only the attacker (`attacker_ip`) can be the target of an action; the victim side (`victim_ip`) and the source of an IDS alert whose attacker is unknown cannot.

## Auto-approval (off by default)

You can skip approval for specific action types only. It works only when you enable **both settings**.

```yaml
response:
  auto_approve_enabled: true
  auto_approve_actions: ["rate_limit", "tarpit"]   # Only the types listed here
```

The approver of an auto-approved response action is recorded as `policy`. Think carefully before auto-approving blocks (`block_ip`), because false positives have a large impact.

When **all** evidence events are low-trust (`ingest.trust=low`: `gate.*` / `deception.*` from a token without the gate scope), rule, LLM and policy proposals are not created at all (audit log `response.propose_dropped_low_trust`; an ordinary ingest token can write events with any source IP, #40). A person can still propose manually; such a proposal is never auto-approved.

An LLM-proposed action stays pending even when auto-approval is on, unless you set `response.auto_approve_llm_proposals: true` (default false; audit log `response.auto_approve_withheld`, `reason: llm_proposal`). The model reads telemetry an attacker can influence, so by default it is not executed without a person.

When an LLM proposes a block, rate limit or similar in an incident with several source IPs, the proposal is not created unless the target is supported by the incident's own evidence (an alert whose source is that IP, or lies inside the proposed range such as a /24 or /64, with evidence events that really come from it); audit log `response.propose_dropped_unsupported_target`. Single-source incidents and rule or person proposals are unchanged.

If the only evidence is something a third party can make a browser trigger, the action stays pending even when auto-approval is on (audit log `response.auto_approve_withheld`). This covers deception trips that are "induced" (e.g. by an `<img>` on a third-party page) or "passive" (only values reachable through a link), and alerts whose evidence requests all look browser-induced (e.g. the sensitive-file probe raised by `<img src="…/.env">`).

> "Two-person approval", which requires the proposer and the approver to be different people, is not yet enforced in v0.1 (planned as a setting in the next development phase). An action approved by the same user who proposed it in the UI is labelled "Self-approved", and what was approved (reason, target, TTL, etc.) is kept in the audit log and in the action's record.

## Reject, revert and suppression (stopping re-proposals)

The reject and revert dialogs let you choose what happens to "re-proposals for this target".

| Choice | Rule / LLM proposals of the same type for the same target | Auto-approval |
|---|---|---|
| Don't suppress (default) | Still proposed | **Not for 24 hours** (`response.auto_approve_cooldown_minutes`, 0 disables) |
| Don't re-propose for N hours / never | **Not created** (`response.propose_suppressed` in the audit log; no approval-request notification either) | No |

- IP / CIDR targets match by overlap (an IP inside a suppressed /24, or a broader CIDR containing a suppressed IP, also matches). A different action type is treated separately.
- A proposal a human makes manually is still created while suppressed (it is never auto-approved).
- List and lift suppressions on the **Suppressions** tab of the Response page (API: `GET /api/v1/response/suppressions`, lift with `POST /api/v1/response/suppressions/{id}/lift`).
- To suppress a shared NAT or monitoring-service IP in advance, use `POST /api/v1/response/suppressions`.

## Blocking with nftables (optional)

Use this when you also want to stop traffic that does not go through the Gate. It is **disabled by default**, and it always fails unless you enable it.
TOKIWA does not create tables, sets, or rules; it only adds and removes elements in a set, so an administrator must prepare them beforehand.

```bash
nft add table inet tokiwa
nft add set inet tokiwa blocklist  '{ type ipv4_addr; flags timeout; }'
nft add set inet tokiwa blocklist6 '{ type ipv6_addr; flags timeout; }'
nft add chain inet tokiwa input '{ type filter hook input priority 0; policy accept; }'
nft add rule inet tokiwa input ip  saddr @blocklist  drop
nft add rule inet tokiwa input ip6 saddr @blocklist6 drop
```

Then set `TOKIWA_RESPONSE__NFTABLES_ENABLED=true`. Check the syntax above, and the privileges needed when running as non-root
(`CAP_NET_ADMIN` and so on), on your distribution (not yet verified).

## Notifications

When you register Webhook / Slack / Discord / email under **Settings → Notifications**, TOKIWA sends notifications at the following points.

| Trigger | Condition |
|---|---|
| Alert created | At or above the channel's minimum severity (self-monitoring `system.*` alerts go to every channel whatever their severity: `notify.system_alerts_ignore_min_severity`) |
| Incident created | Same as above |
| Incident updated | Only when the severity increases |
| Response action proposed | Sent as an approval request (can be turned off with `notify.notify_action_proposals`) |

- The same content is sent at most once every 10 minutes (`notify.dedup_minutes`). However, it is sent if the severity increases.
- **When an approval request does not arrive**: if Slack or the like returns 429, a timeout or 5xx and the approval request is not delivered, nobody can approve and the action stalls. So approval requests alone are kept in the DB's outbox and resent with gradually widening intervals (30 seconds up to 1 hour, with jitter). Past `notify.outbox_give_up_hours` (default 24 hours) it gives up, marks the notification `failed` and records it in the audit log. Failures that resending cannot fix (401, 404 and so on) are `failed` from the start. An administrator can check notifications being resent and ones given up on with the API `GET /api/v1/notify/outbox` (a UI screen is planned). The queue does not store the webhook URL or passwords; they are read from the channel's current settings at send time. A notification may occasionally arrive twice (when it timed out but had actually been delivered).
- **Approval requests of the same campaign are sent together**: the first one is sent immediately, and those that increase within `notify.proposal_group_seconds` (default 60 seconds; 0 means no grouping) for the same campaign (or the same incident if there is none) are combined into one message, "N new approval requests". The proposals appear one by one in the UI and can be approved or rejected individually. Only the notification is grouped.
- The notification language is `notify.language` (`ja` / `en` / `both`). Links use `notify.public_ui_url`.
- By default, approval requests carry only the action type, target, TTL, proposer and the link to the UI. Reasons written by the LLM and incident summaries can be steered by an attacker and may contain personal data, so they are included only with `notify.include_summary=true`. To leave source IPs out, set `notify.include_source_ip=false`. In Slack, Discord and email, URLs in the text are made non-clickable (`hxxps://`) and Discord formatting is disabled.
- **SSRF protection**: Destinations must be http / https, and redirects are not followed. By default, a destination is rejected if its name resolves
  to a private address (loopback, internal network, cloud metadata, and so on). You can also restrict the allowed hosts with
  `notify.allowed_hosts`. The connection goes straight to the address that was checked, so even if the DNS answer is changed to an internal address after the check, it does not get through (DNS rebinding protection; the Host, the TLS name and the certificate check stay on the original host name). The same applies to email destinations (when `notify.smtp_block_private` is enabled). When an environment proxy (`HTTPS_PROXY`) is used, the proxy does both the connecting and the name resolution, so the address cannot be pinned.
- We recommend not storing email passwords in the DB and passing them through `password_env` (the name of an environment variable) instead. Only `TOKIWA_NOTIFY_SMTP_*` / `TOKIWA_SMTP_PASSWORD*` names and the names listed in `notify.smtp_password_envs` are accepted (TOKIWA's own settings `TOKIWA_*__*` and API keys such as `ANTHROPIC_*` are refused even if listed). If you used another name before, rename the variable or add it to `notify.smtp_password_envs` (otherwise sending fails with an explanation).
- A channel with a username (SMTP AUTH) requires STARTTLS or SSL. Re-enter the password when you change the host, port or username (and webhook header values when you change the URL).
