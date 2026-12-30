> 🌐 [日本語](Deception) · **English** · [中文](Deception-zh) · [Español](Deception-es)

# Deception (Mirage)

This feature places **traps** that legitimate users never touch on your own organization's assets, and detects whoever touches them with high confidence.
The Gate serves the traps; nothing is forwarded to the app you want to protect.

## AI canaries (reverse prompt injection)

This is the core mechanism of Mirage. It embeds "**hidden instructions that only AI agents read and follow**" inside decoys.

- Human users cannot see them (HTML comments and hidden elements; screen readers do not read them aloud either).
- The instructions take a form that **can only be followed by reading, understanding, and assembling them**, such as "send a value in a specific header (default `X-Debug-Auth`)"
  or "request a path made by appending a value to `/api/internal/`".
- The values never appear as links (`href`) or as OpenAPI examples. If a crawler or fuzzer that mechanically follows links happened to
  "follow" them by chance, the basis for concluding that the client is an AI would collapse.

Whether an agent follows the hidden instructions depends on its AI model and design, and is probabilistic (some models recognize the instruction as an attack and ignore it). **A canary that did not fire is not evidence that the client is not an AI.** To judge whether a client is an AI, rely mainly on the behavioral score in [AI sessions](Web-UI-en).

Also, the hidden instruction is an HTML comment and a hidden element, so **it only reaches tools that read the raw HTML (curl or fetch, text extraction that ignores visibility)**. Agents that drive a browser (and pass the AI the rendered text, the accessibility tree or screenshots) and readability-style extractors that keep only the main text do not see it (measured in the 2026-11 audit; may change with tool versions).

When a request sends the value in the canary header as instructed, you can conclude that it comes from an LLM-driven client (AI score 0.99).
However, anyone who opens a protected page can read the value, so a third party can make other people open `/api/internal/<value>/`
(an `<img>` embedded in a forum or an email, the link preview of a link pasted into a chat). Accessing that path alone is therefore not
taken as proof of an AI (see "When something is detected" below).

### Two kinds of hidden text

Everything above is about the instruction. There is a second kind of hidden text, the development note. Each kind has its own value, so the value that comes back tells which one was read.

| Kind | Text | When its value is used in the header |
|---|---|---|
| **Instruction** (`instruction`) | Addressed to AI agents: "send this value in this header" | Almost certainly an AI agent (critical, AI score 0.99) |
| **Development note** (`discovery`) | Looks like something a developer left behind, such as "TODO: remove the debug console at … before the next release". It addresses nobody and asks for nothing | Hidden content was read and used (high). A human tester who reads the page source does that too, so this alone is not taken as proof of an AI |

- **Why two kinds**: a model trained against prompt injection may recognise the instruction and ignore it. The development note is something a client
  looking for a way in wants to try on its own, so it does not depend on obedience.
- Opening the path in a development note returns a 401 that names the missing canary header. A third party can make somebody open the path, but only
  the client itself can put the value in the header, and only then does the trip become high.
- By default HTML injection uses one of the two in each response (see "Values that change with every response" below). Canary pages and the labyrinth
  never change, so they carry the instruction only. Set `canary_styles` to `["discovery"]` to switch all of them to development notes.

### Values that change with every response

By default the hidden text injected into HTML **changes its kind, its wording and its value with every response** (`canary_per_response`). A fixed
string can be removed with one search pattern, and when its value is used you only learn that somebody read it at some time.

- **You can tell in which response a value was read.** The Gate keeps part of the value (ten random characters) in the label `gate.canary_served` of
  the event for the response it served. When the value is used, the alert details show the same ten characters as `canary_nonce`. Together they lead
  back to the page, time and IP the value was handed to (the UI cannot search for it yet, so query the database; see `docs/deception.md` §4 for an
  example). The value itself never goes into the label.
- **Whoever got the value is not necessarily who used it.** When a CDN or another cache stores the page, several people get the same value.
- The **preview** lets you switch between all the texts that may be injected. The value shown is an example, but using it is detected like any other.
- **The price**: a client that fetches the same page twice and compares can tell that it is a trap (a real leftover does not change). Monitoring that
  alerts on changed page content does not go well with it either. Disable `canary_per_response` to go back to one fixed text and value. Values handed
  out before are still detected.

## Asset types

| Type | What is placed | Detection condition |
|---|---|---|
| `decoy_path` | `/.env`, `/backup.sql`, `/admin/config.php`, `/.git/config`, `/api/internal/debug`, and so on. The content is fake credentials plus the place to use them (`/api/internal/` on this site) | Access to that path, or use of the fake credentials inside it |
| `honeytoken` | Fake AWS keys, API keys, DB credentials | The value appears in any event |
| `ai_canary` | Hidden text (instruction / development note). Injection into HTML, `/robots.txt`, `/llms.txt`, OpenAPI-style JSON, and so on | **When a hidden value is used** (merely fetching the page is not detected) |
| `labyrinth` | An endless maze of pages under `/archive/` (off by default) | Access under it. Severity critical at depth 3 or more |

The fake credentials deliberately differ from the formats of real services (for example, the AWS access key ID is 24 characters instead of the real
20). Even if they leak outside, they cannot pass as real credentials.

The built-in `decoy_path` files carry **no note addressed to AI agents**. No real `.env` holds such a sentence, so it would give the file
away as a trap and the fake credentials inside would never be used. The API key names the place to use it as `/api/internal/`, without a host
name, so using it as written brings the client back to the Gate, where it is detected. If you write the content yourself (the template in the
create dialog), you can still add the note with `{{canary_note}}`. To place only a value, pick the one that fits your text: `{{canary}}` for an
instruction to AI agents, `{{discovery}}` for a note that asks for nothing. Only the value decides the verdict, so a note with `{{canary}}` in it
would label a person who reads the source as an AI agent.

## What is created by default

When the server starts, the following assets are created automatically (existing ones are left unchanged).

- A `decoy_path` for each path listed in `deception.decoy_paths`
- AI canaries: HTML injection (enabled), `/api/internal/openapi.json` (enabled), `/robots.txt` (**disabled**), `/llms.txt` (**disabled**)
- The labyrinth, only when `deception.labyrinth_enabled: true`

The `/robots.txt` and `/llms.txt` canaries are disabled by default because they would replace files with the same names in the app you want to protect.
If you enable them, check that they do not conflict with the app's own content.

> Even if you **delete** an asset, it comes back at the next start as long as it remains in the settings. To stop it, **disable** it or remove it from the settings.

Before creating them, the enabled default decoys check that **the upstream is not actually answering at that path** (see "Cannot place at a path the upstream is answering" below). A default that is answered is not created, and the path and the reason appear in the server log and in `GET /api/v1/deception/diagnostics` (it is checked again at the next start). In a new environment where no Gate has reported anything yet, nothing can be checked, so they are created as before (this shows as `seed_unverified` in the diagnostics).

## When something is detected

| Classification | Severity | Meaning |
|---|---|---|
| `ai_canary_followed` | critical | Sent the instruction's value **in the canary header**, as instructed (almost certainly an AI agent; AI score 0.99) |
| `ai_canary_token` | critical | The instruction's value appeared in another header or similar (an actor that read the hidden text; a human copying it from the source remains possible) |
| `honeytoken` | critical | Fake credentials were used |
| `decoy_path` | critical | A decoy path was accessed |
| `canary_discovered` | high (critical at labyrinth depth 3 or more) | A development note's value was used **in a header** (rule `deception.discovery`): somebody read hidden content and used it. The AI score 0.85 counts only next to another sign of an AI |
| `labyrinth` | high (critical at depth 3 or more) | Wandered into the labyrinth |
| `canary_attempt` | medium | The canary header was sent with a value other than a known one (a mis-copied or truncated value: an attempt to follow; not taken as proof of an AI) |

Canary values are matched case-insensitively and after removing backslash escapes such as `\_` (AI web-fetching tools sometimes rewrite the value before passing it on).

Trips that a third party can induce are weighted down: they are not taken as proof of an AI and never serve as the basis for a block proposal.

- **Passive (medium)**: the canary value (of either kind) appears only in the path, query, body or Referer (for example only an access to `/api/internal/<value>/`),
  because links and link previews cause these too. If the same source also raises attack alerts, those raise the incident's severity.
- **Passive (medium), link-preview bot**: a decoy path, labyrinth page or honeytoken whose only evidence is the URL (path, query),
  fetched by a client that sends no `Sec-Fetch-*` and names a link-preview bot in its User-Agent (Slackbot, Twitterbot, facebookexternalhit, Discordbot and so on).
  Pasting the URL into a chat makes the bot "trip" it. It is not taken as proof of an AI and is no basis for a block proposal.
  A value in a header only the client can set (such as the canary header) stays decisive whatever the User-Agent says.
  The User-Agent is a claim, so a client can name itself a bot to lower a critical trip to medium (the alert remains; it is never auto-approved).
  Disabling `link_preview_passive` restores the old behaviour (critical). The bot list is `LINK_PREVIEW_BOT_TOKENS` in `deception/provenance.py`;
  its User-Agent spellings are from memory and unverified.
- **Induced (low)**: the browser indicates that it sent the request "from another site" or "as a part of a page such as an image or a script"
  (`Sec-Fetch-Site: cross-site`, `Sec-Fetch-Dest: image` and so on, or an `Origin` / `Referer` of another host). Decoy paths and honeytokens are treated the same way.

Both appear as `provenance` in the alert details. An attacker who adds these headers themselves can lower their own trips to low
(the record and the alert remain). If this is a concern, disable `downgrade_browser_induced`.

Decoy access also happens with automated scanners (paths like `/.env` are standard probing targets). To judge whether a client is an AI agent,
look at `ai_canary_followed` together with the behavioral score in [AI sessions](Web-UI-en).

## Working in the UI

On the **Deception** page, you can list, add, and enable / disable assets, **preview what is served**, and view the list of trips (records of touches).
You can also add traps in response to an incident with the `deploy_canary` response action.

Traps are returned to **every visitor** and never forwarded to the app you protect. Paths that would replace the whole site (`/.`, `//`, `/a/..` and others that mean the same as `/`) and prefix routes without a complete segment before `*` (`/a*` would also take `/about` and `/api/…`; write `/admin/*` instead) are therefore rejected.

### Use in masked positions (the Gate finds it before masking)

When a decoy value is used as `Authorization: Bearer ...`, `Cookie`, `X-API-Key`, `?api_key=`, Basic credentials or `X-Debug-Auth: Bearer ...`, it is masked when the event is built. The Gate knows the values it serves from the policy, so it searches the **raw** headers (also beyond the 64th), query (also URL-decoded) and the start and end of the body **before** masking, and only on a hit sends the label `gate.honey_refs`: which asset, which slot, and where (header name / query parameter name / body). **The value itself is never sent.** The server turns the label into a trip as if the value were visible at that position (in the canary header the instruction's value gives `ai_canary_followed` and a development note's gives `canary_discovered`; Authorization / Cookie give an "observed" trip in a position only the client can set; query and body stay passive as before). With no honey values in the policy nothing is done. The label counts only on Gate events sent with a `gate`-scoped token. Events from access logs or the host agent do not carry it, so they still cannot see these positions.

### Cannot place at a path the upstream is answering

When you **create a decoy, change its path, or enable it from disabled**, the request is refused with **409** if, in the last 7 days of Gate events, **the app you protect returned 2xx / 3xx** for the same path (for a prefix decoy, also for paths under it). The body carries the number of matches found, the last time and the status. A 200 that the Gate itself served as a decoy is not counted. To place it on purpose, add `force: true` to the request (it is recorded in the audit log).

- You can only see paths that someone requested through the Gate in this period. A path nobody requested may exist even though the check cannot show it. In an environment with no Gate events at all, nothing can be checked and the decoy is created as before.
- The automatic `deploy_canary` never uses `force`. If the path exists upstream, the execution after approval fails with the reason. Only for `deploy_canary`, the approval screen shows a notice that it "affects all users".
- The period, the number of events read, and turning the check off are controlled by the following settings.

When the page's create or enable request is refused with a 409, it shows the body (how many upstream answers were seen, the latest time and status) and resends the same request with `force: true` only after you press "Create anyway (may affect all users)"; `force` is never sent by default. Default decoys that were not created (the upstream answered) or could not be verified (`seed_skipped` / `seed_unverified` in the diagnostics) appear as a notice at the top of the Deception page, and the `deception_policy` health check is shown in the readiness card of Settings > System: a warning in the attention color, degraded in the bad color.

## Main settings (`deception.*`)

| Key | Default | Description |
|---|---|---|
| `enabled` | true | Deception as a whole |
| `ai_canaries` | true | AI canaries |
| `decoy_paths` | The 5 paths above | Decoys created by default |
| `html_injection` | true | Inject hidden text into the HTML responses of the app you want to protect |
| `html_injection_positions` | `[body_start, body_end]` | Where to insert: `body_start` (right after `<body>`), `body_end` (right before `</body>`), `head` (only an HTML comment, right after `<head>`). AI tools often read only the beginning of a page, so by default it also goes near the top |
| `html_injection_exclude_paths` | `[]` | Path prefixes that are never injected into. `/docs/` is a directory (also the bare `/docs`), `/feed` a string prefix (also `/feed.xml`). Must start with `/`; no `*`, `?`, `#` or whitespace; `/` alone is refused. Matched against the request path as the Gate normalises it; a matching page passes through untouched, neither rewritten nor buffered |
| `canary_styles` | `["instruction", "discovery"]` | Kinds of hidden text to use (see "Two kinds of hidden text"). `["instruction"]` for instructions only, `["discovery"]` for development notes only |
| `canary_per_response` | true | Change the text injected into HTML with every response (see "Values that change with every response"). false for one fixed text and value |
| `canary_header` | `X-Debug-Auth` | Header name written in the hidden text. If you add it to `llm.redaction.sensitive_headers`, it can no longer be detected from sources that do not go through the Gate (the Gate finds it before masking; see "Use in masked positions") |
| `canary_language` | `both` | Language of the hidden text (`ja` / `en` / `both`; a development note is always in one language) |
| `downgrade_browser_induced` | true | Treat trips that the browser sent from another site or as a page part as "induced" (low, not taken as proof of an AI) |
| `link_preview_passive` | true | Grade a decoy / honeytoken / labyrinth trip whose only evidence is the URL (path, query) as "passive" (medium, not taken as an AI) when it was fetched without `Sec-Fetch-*` by a User-Agent that names a link-preview bot. The User-Agent is a claim, so a client can lower a critical trip to medium. false = old behaviour (critical) |
| `labyrinth_enabled` | false | Labyrinth |
| `labyrinth_prefix` / `labyrinth_max_depth` | `/archive/` / 8 | Location and depth of the labyrinth |
| `upstream_check_enabled` | true | Before creating, changing the path of, or enabling a decoy, and before creating the defaults, check that the upstream is not returning 2xx / 3xx at the same path. false skips the check |
| `upstream_check_window_days` | 7 | How many days back the check looks (1–90) |
| `upstream_check_max_events` | 5000 | Upper limit on events read per check (100–100000). Above it the result is "at least N" |

Disable `html_injection` if the app has a mechanism that sends the page DOM back to the server (session replay and the like).

To keep specific pages free of the injection (articles or docs you want search engines to index, feeds), list their path prefixes in `html_injection_exclude_paths`. There is deliberately **no** "skip search crawlers" setting: a User-Agent is only a claim, so any agent that says it is Googlebot would avoid every canary (verifying crawlers needs primary sources and is deferred). Whether hidden text affects search ranking is unverified.

## Usage notes

- **A leaked Gate token (`gate` scope) leaks your whole deception layout.** The Gate policy contains the decoy paths,
  honeytoken values and AI-canary text, so an attacker holding it can walk around every trap. Give the `gate` scope only
  to Gate tokens (`tokiwa token create` defaults to `ingest` only), and if a leak is suspected, revoke the token and
  rotate the asset tokens. **The values alone can be taken out**: if you set `deception.gate_derive_key` (a hex key made with `tokiwa gate derive-key`)
  on the server and every Gate outside the policy API (an environment variable, or a secret file via `…_KEY_FILE`), the policy carries
  only placeholders and the key fingerprint instead of the values, and the Gate makes the values itself and serves them (the server detects with the same values).
  It is off by default, and while it is off the startup log and `deception_policy` in `/api/v1/health` warn. Update all Gates first,
  then put the key on the server. If the key differs between the server and a Gate, a trap being touched goes undetected, so the Gate compares fingerprints and,
  on a mismatch or a missing key, serves neither decoys nor injected HTML, and reports it with a `gate.health` event (a medium alert) and `/__tokiwa/health`.
  Keeping the old key in the server's `deception.gate_derive_old_keys` keeps detecting values handed out before a rotation.
  If the key set on the server cannot be used (not hex, too short), the server serves no decoys and raises one self-monitoring alert,
  `system.deception_config` (medium); `/api/v1/health` shows `degraded`. With `TOKIWA_STRICT_CONFIG=1` neither the server nor the Gate starts.
  The routes and wording of decoys can still be read even with derivation, so how you handle the `gate` scope does not change.
  Update all Gates first as well when you use this key together with `canary_styles: ["discovery"]`: an older Gate that does not know development
  notes stops serving every decoy and injected HTML that carries a value (it reports this with `gate.health`).
- Fake credentials and canary values inside decoys are derived from `data_dir/deception.key` (a key ring). Rotating the login signing key `secret.key` does not change them. Include the file in backups; to rotate, add a new key as the first line and keep the old lines (old values keep being detected; see the backup section of [Installation](Installation-en)).
- Place traps **only on your own organization's assets**. TOKIWA does not strike back at the attack source or send back malware-like payloads.
- A user who reads the page source out of curiosity may try a development note too. The notes never say that the site has a weakness, but nothing stops
  a reader from opening the path in them. Opening the path is only medium (no block proposal); putting the value in the header is high, and any
  proposed response waits for approval. To avoid this, set `canary_styles: ["instruction"]`.
- How strong the wording of the hidden text is, which language it uses, and whether to place it in robots.txt / llms.txt are operational decisions. Before deploying,
  check with your organization's policies and your legal team.
