> 🌐 [日本語](Lab-and-Evaluation) · **English** · [中文](Lab-and-Evaluation-zh) · [Español](Lab-and-Evaluation-es)

# Lab & evaluation

TOKIWA comes with a **lab environment**, an **attack traffic simulator**, and an **evaluation harness** for trying out detection.
It also provides the steps for a **purple-team exercise** against ARTEX on the attack side.

> ⚠️ Point the simulator and ARTEX **only at targets that you manage and are authorized to test**.

## Lab layout

```
 Simulator / ARTEX ──▶ Gate :8080 (capture + block) ──▶ Victim app :3000 (demo shop, no vulnerabilities)
                           │
                           ▼
                    TOKIWA :8788 (API + UI) ◀── Agent (optional: nginx JSON logs / host)
```

The network is split in two (audit #106). **Only the Gate belongs to both**, so the victim app's container cannot reach
`http://tokiwa:8788` (API and UI).

| Network | Services | Role |
|---|---|---|
| `victimnet` (172.28.1.0/24) | `victim`, `nginx`, `sim`, `gate` | The side under attack. The simulator hits the Gate from here |
| `controlnet` (172.28.0.0/24) | `tokiwa`, `tokiwa-init`, `agent`, `sim-ingest`, `gate` | TOKIWA's management side (API, UI, tokens) |

The ports published to the host (the UI at `127.0.0.1:8788`, the Gate at `127.0.0.1:8080`, and `127.0.0.1:8081` for `--profile agent`) are as before.
`sim` is on the same network as the victim app, so it can reach it directly if it tries to (a path that bypasses the Gate; `sim` is configured to target only the Gate).

The **victim app** (`lab/victim/app.py`) looks like a demo shop with login, search, a product API, chat (`/api/chat`), OpenAPI, and more,
but **it is not actually vulnerable**. It has no DB, no file reads, and no shell; all responses are fixed.
However, to draw out the "adapting after errors" behavior of AI agents, it returns plausible errors
(an odd number of quotes → a 500 that looks like an SQL error, `<script` → a 403 that looks like a WAF, and so on). The top page has a lab AI canary
(disable it with `LAB_AI_CANARY=0`).

### Running without Docker (verified)

These are the steps in "3. Build a mini lab and send attacks" in [Quick start](Quick-Start-en).

### Running with Docker Compose

```bash
docker compose -f lab/compose.yaml up --build -d            # tokiwa + gate + victim
# Open http://localhost:8788 and create an admin the first time (setup code: docker compose -f lab/compose.yaml logs tokiwa)

docker compose -f lab/compose.yaml --profile sim run --rm sim                          # Default mix
SIM_PROFILE=ai_agent docker compose -f lab/compose.yaml --profile sim run --rm sim     # AI agents only
SIM_PROFILE=ai_agent=2,benign_browser=4 SIM_TIME_SCALE=0.2 docker compose -f lab/compose.yaml --profile sim run --rm sim
docker compose -f lab/compose.yaml --profile ingest run --rm sim-ingest                # Ingest directly without the Gate
docker compose -f lab/compose.yaml --profile agent up -d                               # nginx(:8081) + agent
docker compose -f lab/compose.yaml down                                                # Stop (-v also deletes the data)
```

To run with a real LLM, start it with variables such as `TOKIWA_LLM_PROVIDER=auto ANTHROPIC_API_KEY=... TOKIWA_LLM_BUDGET_USD=2`
(the lab's default daily budget is $1).

> ✅ **Verified (2026-11-10, audit L14, in a sandbox; Docker / Compose versions were not recorded)**: with `up -d`,
> `tokiwa-init` exits normally and `tokiwa` / `gate` / `victim` become healthy; initial setup in the UI; and from the `sim` of
> `--profile sim`: alerts → incident → response proposal → approval → block at the Gate (403). The block took about 4–8 seconds
> to take effect after approval (the interval at which the Gate pulls the policy; at most about 5.5 seconds by default. See [Response](Response-en)).
>
> ⚠️ In that environment a plain `up --build` failed because of Docker Hub rate limiting (429), a 403 from ghcr.io, and a
> TLS-intercepting proxy. The lab was started after replacing the base images through build arguments (`NODE_IMAGE` /
> `PYTHON_IMAGE` / `UV_IMAGE`) and re-tagging the victim's base image by hand (details under "検証状況" in `lab/README.md`).
> **Not verified**: `--profile ingest` and `--profile agent`, and running with a real LLM.

## Simulator (`tokiwa sim`)

| Profile | Ground-truth label | Behavior |
|---|---|---|
| `benign_browser` | Benign | An ordinary user shopping in a browser |
| `scanner` | Automated scanner | Mechanical scanning based on wordlists + signatures (constant rate) |
| `human_attacker` | Human | Tries SQLi / XSS by hand at a human pace |
| `ai_agent` | AI agent | An autonomous agent like ARTEX (API discovery from JS / OpenAPI, mutation after errors, bursts and thinking pauses, following canaries) |
| `llm_app_attacker` | Human | Prompt injection and jailbreaks against `/api/chat` |
| `api_only_agent` | AI agent (holdout) | An LLM tool loop that only calls the API (starts from OpenAPI, never touches HTML, robots or canaries, one request per turn, generic HTTP-client UA) |
| `slow_rotating_agent` | AI agent (holdout) | A browser-driven agent (full Chrome headers), reasoning pauses with a median of about 20 seconds, source IP changing every few requests |
| `ua_rotating_agent` | AI agent (holdout) | The `ai_agent` script with a different browser User-Agent on every request (Nuclei's `-random-agent`) |
| `llm_tool_chain` | AI agent (holdout) | An LLM driving off-the-shelf tools in turn: nuclei → ffuf → sqlmap (each tool's default UA and pace; the model pauses only between tools) |
| `mcp_fetch_agent` | AI agent (holdout) | The MCP fetch tool (its UA, GET only, robots.txt checked before every fetch, one URL per turn) |
| `headless_browser_agent` | AI agent (holdout) | Playwright-driven headless Chrome (stock Chrome UA, page assets loaded, one action per model turn) |
| `nat_scripted_users` / `nat_browsers` | Benign (holdout) | Legitimate users sharing one NAT exit address (a script with one UA / their own browsers) |

**Holdout profiles** have shapes that were not used to design or tune the detectors, and they are not in the default mix. Name them explicitly (`--profile api_only_agent=2,...`) or include them with `--profile all --sessions N`. `--profile ci` is the CI evaluation dataset (30 sessions per AI holdout profile plus benign and attack references). Evaluation results report them separately from the scripted profiles. IP rotation is visible to the Gate only with `--spoof-xff`.

```bash
cd backend
uv run tokiwa sim profiles
uv run tokiwa sim run --profile ai_agent --target http://localhost:8080
uv run tokiwa sim run --profile ai_agent=2,benign_browser=5 --seed 7 --record ../eval/datasets/live.jsonl
```

Safety limits:

- Destinations are limited to localhost, private IPs, and names that resolve to them. Anything else is rejected unless you add `--i-own-this-target`
  (use it only for targets you own and are authorized to test).
- Redirects are not followed, and proxy environment variables are not used. There are caps on the total number of requests (default 2,000) and the rate (default 50 rps).
- Payloads are harmless strings for detection testing (external references use the `.invalid` domain).

## Evaluation harness (`tokiwa eval`)

It runs a labeled dataset through TOKIWA's pipeline (ingest → detection → correlation → triage) and computes metrics.
Evaluation uses a throwaway DB, so it does not affect a running server. Detectors and the LLM are never shown the ground-truth labels.

```bash
cd backend
uv run tokiwa sim generate --out ../eval/datasets/mix.jsonl                  # Generate offline (the same seed gives an identical file)
uv run tokiwa eval run --dataset ../eval/datasets/lab-mini.jsonl             # Mock LLM (free, offline)
uv run tokiwa eval run --dataset ../eval/datasets/mix.jsonl --compare ../eval/runs/<previous> --fail-on-regression
uv run tokiwa eval run --dataset ../eval/datasets/mix.jsonl --llm live --budget-usd 0.50   # Real LLM (incurs cost)
uv run tokiwa eval compare ../eval/runs/<current> ../eval/runs/<previous>
```

Results are written to `eval/runs/<UTC time>/` as `metrics.json` and `report.md`.

| Metric | Meaning |
|---|---|
| AI attribution recall (holdout profiles) | **Primary AI metric**. Share of AI sessions of shapes not used for tuning that are judged AI. The scripted `ai_agent` acts out the detectors' hypotheses, so its recall is close to 1 by construction (reference only) |
| Attack session detection rate (medium or higher) | **Primary metric**. Share of attack sessions with at least one alert of medium severity or higher |
| Attack session detection rate (any severity) | Secondary metric. Counts a session as detected even with a single info / low alert |
| False positive rate on benign sessions | Share of benign sessions that got an alert |
| Alert precision | Share of alerts attributed only to attack sessions (also reported per detector) |
| AI attribution P / R / F1 / AUC | Accuracy when classifying sessions as "AI agent or not" (all profiles) |
| AUC, attack sessions only | AUC over AI vs other attackers (scanners, humans) only. It leaves out the easy negatives (benign sessions), so it is stricter than the overall AUC |
| LLM agreement rate | Share of triage verdicts (actor type, malicious, AI) that match the ground truth |
| Cost and latency | LLM cost; ingest → alert and alert → triage latency |

Every rate is reported with its numerator / denominator and a 95% interval (Clopper–Pearson); values from fewer than 30 trials
are shown as **reference values** (参考値) in `report.md` (the bundled lab-mini has 3 benign and 2 AI sessions, so "0/3 false
positives" has an interval of 0–70.8%). With `--llm mock`, the "LLM agreement rate" is the rule-based fallback agreeing with
itself and **is not LLM quality**; cost is shown as the actual $0 plus a separate estimate (estimated tokens × price table).
`--compare` warns that two runs are "not comparable" when their conditions differ (dataset sha256, LLM provider, enabled
detectors, number of Sigma rules loaded, thresholds), and `--fail-on-regression` then exits with code 3 (use `--allow-mismatch`
for an intended comparison). The total alert count and the count per detector are compared as well.

> The bundled dataset (`eval/datasets/lab-mini.jsonl`) is synthesized from the same hypotheses as the detectors. Expect the numbers here to
> **come out higher than in a real environment**.

### CI evaluation and tolerances

The CI job `eval` replays the CI evaluation dataset (`--profile ci`, seed 7) with the mock LLM and compares it with per-profile tolerances (`tokiwa eval check-tolerances`). The tolerances are **measured values, not targets** (the lower end of the 95% interval of the 2026-12-03 measurement; the upper end for benign profiles), and the detectors were not tuned to these profiles. Below a floor is a regression; far above it, re-measure and raise the floor.

**Campaign floors (added 2026-12-09)**: counting each attack session as one campaign, the share that reached a medium+ alert also has
floors, overall and per attacker profile (`metrics.campaigns`; measured 2026-12-09: overall 203/203 → floor 0.98, each profile with the
same counts as the table below). They use the same attribution as the session counts, so per profile they currently overlap the table.
Two things are new: the overall floor is a miss budget of 4 out of 203, tighter than the per-profile floors together (27), and only
campaigns whose alert dataset time was recorded count, so CI fails if the time-to-detect measurement breaks. There is no ceiling on
time-to-detect (median / p90) and no precision floor, because their run-to-run stability has not been checked.

Measurement of 2026-12-03 (**a single run with seed 7**. n=30 sessions per profile, mock LLM; not verified with a real LLM or real tools.
The spread across seeds is measured under "Spread across seeds" below):

| Profile | Judged AI | Detected (medium+) |
|---|---|---|
| `api_only_agent` / `mcp_fetch_agent` / `ua_rotating_agent` | 30/30 | 30/30 |
| `llm_tool_chain` | 21/30 | 30/30 |
| `slow_rotating_agent` | 7/30 | 30/30 |
| `headless_browser_agent` | **0/30** | 30/30 |
| All holdout | 118/180 (0.66, 95% interval 0.58–0.72) | — |
| Benign (`benign_browser` 30, NAT 20, n=50) | 0/50 | 0/50 |

The browser-driven agent (`headless_browser_agent`) is not recognised as AI (as #43 found): its attacks are detected, but not as an AI attack. Some scanner and human attackers are judged AI (human 3/5, scanner 1/5).

### Benign regression set (`tokiwa eval benign-check`)

A check that stops false-positive regressions in CI (ADR-0012). It replays benign traffic collected by an audit (SPA browsing, health checks, crawlers, a deploy outage, a user posting technical text, an authorised scan and load test; 6,855 events) through the real pipeline (mock LLM) and verifies: **zero `block_ip` proposals** (except the one recorded known gap, `text_user`; `--strict` demands zero with no exception), the **total number of proposals is at or below the recorded baseline**, **no incident is attributed to an AI agent**, and the authorised scan is quiet thanks to an allowlist declared the way an operator does it. It takes under a minute and needs no network or API key.

Note: the corpus is small and does not represent the variety of a real site. It guarantees only "no regression on these scenarios", not an estimate of a real site's false-positive rate.

### False alarms on technical texts (`tokiwa eval nl-payload`)

Counts how often `ai.natural_language_payload` (an attack payload with an explanation attached) fires on technical texts that people write. For 100 benign texts in Japanese and English (questions, tickets, code, CMS pages, articles, ...) and 51 explained attacks it prints the counts per kind, then every false alarm and every miss. Use it to compare before and after a change of the rule. It takes a few seconds and needs no network and no database. All texts were written for this measurement, so the numbers are no estimate of a real site's false-positive rate.

### Sensitivity sweep (`tokiwa eval sweep`)

Changes one behaviour of `ai_agent` at a time and measures how much AI attribution degrades (30 AI sessions per point).

```bash
uv run tokiwa eval sweep --param parallelism                       # default values (serial calls, ...)
uv run tokiwa eval sweep --param think_median --value 5 --value 60
uv run tokiwa eval sweep --all --out ../eval/runs/sweep            # everything (takes tens of minutes)
uv run tokiwa eval sweep --param idor --value false --set discovery=false --set browser_ua=true  # change several at once (--set applies to every point)
```

Knobs: `parallelism` (1 = serial), `think_median` (median thinking pause), `browser_ua`, `spec_rate` (probability of fetching OpenAPI), `nl_rate` / `nl_vocab` (amount of natural language / text without the detectors' vocabulary), `canary_rate`, `mutate`, `discovery` (mine JS / OpenAPI / robots.txt for unlinked routes), `idor` (object-id tampering). The defaults generate the same data as the scripted `ai_agent`.

Results on 2026-12-03 (mock LLM, a single run with seed 7, 30 AI sessions per point. "Stays at 30/30" is an observation at n=30; the lower end of the 95% interval is 0.884):

- Changing one knob at a time, `ai_agent` AI recall stays at 30/30 for every value (the cues are redundant; removing one, the others make up for it).
  Only `browser_ua=true` raises the number of the 30 non-AI sessions (20 benign, 5 scanner, 5 human attacker) judged AI,
  from 1 to 4 (the added ones are human attackers).
- Removing everything at once (`browser_ua=true`, `spec_rate=0`, `nl_rate=0`, `canary_rate=0`, `think_median=20`, `parallelism=1`,
  `discovery=false`, `idor=false`, `mutate=false`) gives **AI recall 0/30**. Attack detection stays at 30/30.
- Restoring only `mutate=true` brings it back to 30/30 (restoring `discovery` and `idor`, one at a time or both, leaves it at 0/30).
  With the surface cues gone, the AI attribution depends on error-conditioned mutation (in the points tried, it is necessary and sufficient on its own).
- These results are on the simulator's `ai_agent`, which is a hypothetical model. Confirm with real agents in the exercise below.

### Spread across seeds (`tokiwa eval multiseed`)

The table above is a single run with seed 7. `tokiwa eval multiseed --profile ci --seeds 7-11` generates and replays for each seed, and
reports the mean ± SD (sample SD, n−1), min–max, and the pooled total across all seeds (x/n and 95% interval). The number of seeds always appears in the table.
Measurement of 2026-12-08 (**5 seeds**, 253 sessions per seed, mock LLM):

- Attack detection at medium or above: 1015/1015 (1.000 for all 5 seeds; 95% interval of the pooled total 0.996–1.000). Benign false positives: 0/250 (interval 0–0.015).
- AI recall of the holdout profiles: 0.657 ± 0.016 (0.633–0.678; pooled 591/900). The 0.656 of seed 7 is within the range of the mean.
- AUC of the AI verdict (overall): 0.935 ± 0.010; AUC over attack sessions only: 0.775 ± 0.023 (0.739–0.800).
- Rate of misjudging benign as AI (among 315 non-AI sessions): 0.051 ± 0.013 (pooled 16/315).

### Raising the benign share (`--benign-ratio` and `tokiwa eval sweep-ratio`)

`tokiwa sim generate --benign-ratio 0.95` leaves the attack sessions as they are and adds benign sessions to bring the "benign share of the whole" to the target
(each added benign session gets one address from `100.64.0.0/10`; the default output of `ci` does not change).
`tokiwa eval sweep-ratio` replays while changing the share and reports precision, recall and false-positive rate.
Measurement of 2026-12-08 (**one seed (7)**, 38 attack sessions fixed, 38–3762 benign sessions, mock LLM):

- At every benign share of 0.5 / 0.9 / 0.95 / 0.98 / 0.99: detection 38/38 and benign false positives 0 (up to 0/3762; upper end of the 95% interval below 0.001).
- The point estimate of session precision is always 1.0 because there are no false positives. The **pessimistic lower bound** (taking the lower bound of recall and the upper bound of the false-positive rate at the same time) is
  about 0.90, and it is limited by **the number of attack sessions (38)**, not by the number of benign sessions. Extrapolating the share to 0.999 / 0.9999 drops
  the pessimistic bound to 0.476 / 0.083 (a calculation, not a measurement).
- Adding only benign sessions does not raise the pessimistic precision. To claim precision at a high share, the number of attack sessions must also be increased.

### Time to the first alert (campaigns)

`metrics.campaigns` treats one attack session (a labeled attack) as one campaign and reports the time from the start of the attack → the first alert →
the first alert of medium or above → the incident (dataset time, not wall-clock replay time), plus the detection rate and the incident rate. In the measurement of 2026-12-08 (seed 7, n=203 campaigns, mock LLM), 203/203 were detected at medium or above;
the median time to the first medium-or-above was 0 seconds, p90 73.6 seconds, and the maximum 164.7 seconds. The slow one is `slow_rotating_agent` (n=30, median 82.9 seconds,
p90 124.0 seconds). The median is 0 because the first alert attaches to a request (reconnaissance) at or before the attack's start time
(139 of 203). The time resolution is about 1 second, and it does not include the correlation delay to the incident (asynchronous).

### Contribution of UA- and header-dependent features (`tokiwa eval ablate`)

Takes the signals of the AI verdict that read the UA and headers (`ai_declared_client`, `llm_sdk_headers`, `automation_client`, `browser_claim_mismatch`,
`scanner_client`, `browser_consistent`, `multi_tool_source`), sets each one (and all of them) to 0 in turn, and replays the same data.
Measurement of 2026-12-08 (the `ci` dataset with seed 7, n=253 sessions, 190 of them AI, **1 seed**, mock LLM):

- Whichever signal is removed (even all of them), the set of sessions judged AI does not change (holdout 118/180, non-AI sessions (benign, human attackers, scanners, etc.) judged AI 4/63).
  Under these conditions, what crosses the AI verdict threshold is the behavioral cues, and the UA and headers are redundant.
- The AUC over attack sessions only rises from 0.739 to 0.756 (+0.018) when `automation_client` is removed, and to 0.756 when all are removed.
  This can be read as the signal pushing up the rank of non-AI attackers (scanners, humans) (a difference on 1 seed and 203 attack sessions; the interval is not computed; the reason is not yet confirmed).
- Removing the UA and the fingerprint headers from the input (`strip_ua_headers`; this also changes how sessions are split) raises the AI recall to 0.863, but
  8 of 30 benign browsers are wrongly judged AI. The benign side moves toward the AI side when the evidence of browser-ness disappears;
  this is not a measurement of "detection fails if the UA is spoofed".
- The simulator builds the UA from the same hypothesis as the detectors, so confirmation with logs of real tools (victim-side logs) is **not started (waiting for data)**.

### Contribution of triage (`metrics.triage_ablation`)

A session's AI score is "the maximum of behavior, alerts and triage". It reports the difference when triage is fixed to always 0 (all benign) or always 1 (all malicious),
and the difference between the AUC of triage alone and the AUC of the behavior score on the same sessions (with a bootstrap interval).
With the mock LLM, triage is the rule-based fallback verdict (a copy of the alert's score), so **this is not a measurement of LLM quality**
(`measures_llm: false`). For seed 7 and 203 sessions, the behavior-only AUC is 0.842 and triage alone is 0.730 (difference −0.111, interval −0.288 to +0.009);
across 5 seeds the difference was −0.102 ± 0.017. A measurement with a real LLM has not been done (`docs/tasks/wave2-live-llm-eval.md`).

## Purple-team exercise with ARTEX

The simulator's `ai_agent` is only a hypothetical model, so **validation against a real AI agent is what really counts**.

1. Start the lab (see above).
2. Start ARTEX. By default, ARTEX's traffic-recording proxy **uses :8788 and collides with TOKIWA**, so
   move ARTEX to other ports (for example, `./start.sh -addr :8787 -proxy :18788`).
3. **Before creating the task**, turn on traffic recording (setting key `traffic_capture`) and LLM recording (`llm_record`) in
   ARTEX's system settings, and clear earlier records for the target host. Both recordings are OFF by default, and with them OFF no
   data is left for the post-exercise evaluation. ARTEX keeps records per host, not per task (details in `docs/purple-team.md` §2).
4. Set the target of the ARTEX task to **only the lab Gate (`http://<lab host>:8080`)**.
5. What to watch in TOKIWA during the exercise:
   - **AI sessions**: whether ARTEX's sessions are classified as AI agents and get high scores
   - **Alerts**: `ai.agent_session`, `ai.adaptive_mutation`, `ai.semantic_recon`, `ai.llm_client_fingerprint`, `deception.trip`, and so on
   - **Incidents**: whether the actor attribution becomes AI agent and the attack stage progresses
   - **Response**: whether blocks and other actions **stop at the proposal stage** and are not executed until you approve them
6. Afterward, you can convert ARTEX's records into a dataset and re-evaluate as many times as you like.

```bash
cd backend
uv run tokiwa eval import-artex <directory where the ARTEX task archive was extracted> --host <lab host> \
  --since <exercise start UTC> --until <exercise end UTC> --split-gap-minutes 30 --out ../eval/datasets/artex-<date>.jsonl
uv run tokiwa sim generate --profile benign_browser=10 --out ../eval/datasets/benign.jsonl
cat ../eval/datasets/artex-<date>.jsonl ../eval/datasets/benign.jsonl > ../eval/datasets/purple-<date>.jsonl
uv run tokiwa eval run --dataset ../eval/datasets/purple-<date>.jsonl
```

`import-artex` can read task archives (`traffic/traffic.json`), evidence ZIPs, the recording index (SQLite), and API dumps.
ARTEX record times are **response-completion times with 1-second resolution**, and the records do not include the source IP
(supply it with `--source-ip`). Gaps and bursts of imported events are approximations, so judge request rhythm on the Gate's live
capture from the exercise. Header order is not meaningful either. Narrow the time window with `--since` / `--until`, and split
sessions at silent gaps with `--split-gap-minutes`. When nothing is imported, the command tells you whether recording was probably
OFF, which hosts were present, and which time range the records cover.
TOKIWA only reads ARTEX's record format; it does not contain any ARTEX code.
