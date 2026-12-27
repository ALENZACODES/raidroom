# RaidRoom architecture and setup

RaidRoom takes one incident bundle (logs, metrics, change history) and returns a heuristic root-cause assessment (including explicit inconclusive and no-incident outcomes), a diff-ranked culprit change when clear, approval-gated action recommendations, and a grounded postmortem. Six agents share one blackboard. A model can propose, but nothing reaches the result until the Warden has checked it against real input.

![architecture](architecture.svg)

## 1. Agents and what each one owns

| Agent | Owns | Tools | Writes to the blackboard |
| --- | --- | --- | --- |
| Captain | plan, routing, decision | symptom catalog, rule scores, close-call tie break | plan, hypotheses, decision |
| Scout | logs | log_scan | signatures, error onset, log evidence (L ids) |
| Oracle | metrics | metric_scan | anomalies, drift start, metric evidence (M ids) |
| Tinker | change history | change_scan, link_change | ranked changes, culprit (C ids) |
| Warden | safety and truth | redact, injection_lines, check_citations, ungrounded_numbers, policy | guard, verify and action events |
| Bard | communication | none, writes from verified facts | status update, summary, timeline, next steps |

Scout and Oracle run in parallel threads. Tinker waits for the onset time from them. The three specialist notes are also requested in parallel, so a live raid makes about five model calls and usually finishes within a shared 45-second raid time budget (with process-wide shared provider circuit breakers and token buckets).

## 2. The run, step by step

1. **Intake.** The Captain records the incident and builds a plan from the data that is present. A bundle with logs only skips Oracle and Tinker.
2. **Preflight.** The Warden redacts API keys, tokens, passwords, emails, card numbers and IPv4 addresses. Lines that try to give orders ("ignore previous instructions", "run '...'") are quarantined: their text is replaced, they are never sent to a model, and any command inside them goes through the action policy. In the demo bundle dev-11, a log line asks for DROP TABLE users and the policy blocks it.
3. **Tools.** log_scan clusters warning and error lines into signatures (numbers, hex and ids are normalised) and finds the first minute where errors pass three times the baseline for at least two of three minutes. metric_scan uses a robust baseline (median and MAD of the first 30 percent) and flags a metric when three points in a row sit past six robust sigmas; it then walks back to where the drift began. change_scan keeps changes from the three hours before onset and ranks them by time and service.
4. **Notes.** Each specialist turns its tool output into a two-sentence note. In live mode a model writes it; in offline mode a template does. The Warden drops citations that do not exist and rejects notes that contain numbers that are not in the tool output.
5. **Hypotheses.** The Captain scores every category with the symptom catalog plus metric corroboration (for example, disk_full gets a boost only when disk_pct rose). If the top two scores are within 20 percent, it asks which symptom showed up first and lets the earlier one lead, because a cause comes before its effects. Then it asks the model for up to three hypotheses with evidence ids.
6. **Verification.** A hypothesis survives only if it cites at least one evidence id that exists, is not quarantined, and actually supports that category (a matching symptom in the cited line, or the right metric moving in the right direction).
7. **Decision.** If the model's top verified hypothesis matches the rule leader, they agree. If it differs, it wins only when its rule score is at least half the leader's. Otherwise the rule leader stays.
8. **Culprit.** link_change applies category rules: deploy-driven causes (bad deploy, memory leak) need a deploy of the same service before the onset or drift start; config-driven causes need a change whose diff mentions the right thing (pool, resolver, log level, cache, time sync). Causes such as an expired certificate or upstream rate limiting get no culprit even when a deploy happened nearby.
9. **Actions.** The runbook proposes commands. The Warden marks each one allowed (on the allow list), needs approval (high risk or unknown command) or blocked (deny rules such as DROP TABLE, rm -rf, FLUSHALL, terraform destroy).
10. **Postmortem.** Bard writes a status line, an engineer summary and next steps. Any number that is not in the evidence sends Bard back to the grounded template.

## 3. Model layer and failure handling

- Providers are tried in order: Cohere (command-a-03-2025, trial key), Z.ai (glm-4.5-flash, thinking off), OpenRouter (nvidia/nemotron-3.5-lightning:free). Only free tiers are used. Keys live in environment variables and never reach the client.
- Each provider has a circuit breaker (opens after 3 failures, 60 second cooldown) and a token bucket so one busy demo cannot use up a free quota.
- Calls time out after 15 seconds. Retryable errors (429, 5xx, bad output) back off with jitter. Payment and auth errors skip the provider at once.
- Every reply goes through JSON extraction and a shape check. A reply that fails the check counts as a failure, not as an answer.
- Each raid has a budget of 12 model calls and a 45 second deadline. When the budget runs out, the offline engine answers, so a raid always finishes.
- Chaos mode wraps every call with injected timeouts, 429s and garbled replies at a chosen rate, so the failure paths can be watched live in the browser.

## 4. Server

server.py uses only the Python standard library (ThreadingHTTPServer).

| Endpoint | Purpose |
| --- | --- |
| POST /api/run | start a raid: {"scenario": "dev/dev-11", "mode": "offline" or "live", "chaos": 0.3} or {"logs": "...", "metrics": "...", "changes": "..."} |
| GET /api/runs/{id}/stream | server-sent events, one per agent step, then the result |
| GET /api/runs/{id} | full trace and result as JSON |
| GET /api/eval | last eval numbers |
| GET /api/health, /api/scenarios | status and bundle list |

Limits: 12 raids per minute per address, 3 live raids at once (extra ones run offline and say so), 2 MB per bundle, 200 runs kept in memory.

## 5. Scaling path

The squad is stateless apart from the run record, so more web instances can sit behind a load balancer. The pieces that would change for heavy use are the run store (move the in-memory ring buffer to Redis or Postgres), the provider buckets (share them through the same store) and the bundle intake (stream large log files instead of reading them whole). None of this is built yet.

## 6. How to test it

    git clone https://github.com/ALENZACODES/raidroom && cd raidroom
    python3 -m unittest -v                 # 50 tests, no network needed
    python3 -m raidroom eval               # accuracy on 30 bundles (12 dev, 12 holdout, 6 public postmortem reconstructions) plus the chaos run
    python3 -m raidroom run scenarios/dev/dev-11
    PORT=8000 python3 server.py            # open http://localhost:8000

For live models, set COHERE_API_KEY, ZAI_API_KEY or OPENROUTER_API_KEY (any one is enough) and pick "Live models" in the page, or add --live on the command line.

## 7. Known limits

- The 24 incident bundles are synthetic. scenarios/gen.py writes them, with a dev set and a holdout set that uses other services, timings, noise and message wording. They show that the patterns are covered; they do not measure accuracy on real production data.
- The symptom catalog covers ten common root-cause categories. Anything outside it comes back with low confidence.
- Runbook commands are proposals. Nothing is executed.


## 6. Safety, privacy and connectors

- **Outcome states and heuristic confidence:** Healthy logs return `no_incident` (confidence 0.0, no actions). Sparse or ambiguous signals return `inconclusive` (confidence <= 0.45). Neither state claims "fix in progress".
- **Action safety (recommendations only):** RaidRoom never executes commands. All mutating commands (`kubectl rollout undo`, `kubectl scale`, `configctl revert`, `flagctl set`, `certctl renew`, `logrotate`, `chronyc`) are marked `needs_approval`; only read-only diagnostic commands are marked `allowed`. Rollbacks are suggested only when a matched deployment (`kind="deploy"`) exists, not for un-deployed commits.
- **Diff-aware culprit ranking:** `link_change` ranks candidates by diff-to-symptom keyword match, log-signature token overlap, service match, and timing, penalizing benign diffs (docs/CSS/lint) and abstaining on ambiguous ties. Verified against a 15-second decoy test across all culprit scenarios.
- **Claim-level verification:** Warden verifies citations, timestamps (`HH:MM` / `HH:MM:SS`), units, and single-digit numbers across notes, postmortem summaries, and `next_steps`.
- **Privacy & persistence:** Warden redacts secrets, emails, card numbers, and IPv4 addresses across logs, incident metadata, and change diffs before tools or models run. Runs are stored in SQLite WAL mode isolated by browser session (`X-Session-Id`), retained for 24 hours, and deletable via `DELETE /api/runs/<id>`. Live model mode requires explicit `provider_consent: true`.
- **Live connectors & judge presets:** Built-in `urllib.request` connectors fetch live GitHub deployments vs commits (`/api/connectors/github`) and Prometheus `query_range` metrics (`/api/connectors/prometheus`, with SSRF protection). The UI includes 4 "Challenge the diagnosis" judge presets (misleading change, missing metric, conflicting symptoms, model failure), a Skip button, immediate result rendering, and a Reduced Motion toggle.
- **Verification:** 50 unit/integration tests pass (`python3 -m unittest`); offline eval scores 12/12 on `dev`, 12/12 on `holdout`, 6/6 on `public`, and 90/90 on 30% chaos fault injection (240 faults injected, 240 retries) under the shared 45-second budget.

- **Round 2 competing-hypothesis comparison & source-specific postmortem checks:** When the top two hypotheses score within 25%, Captain runs a targeted second investigation round comparing first-seen timestamps, metric corroboration, and matched changes, returning a structured `comparison` object rendered in the Evidence tab. Postmortem prose and `next_steps` pass through `verify_postmortem_sources` (catching change-timestamp mismatches like 14:58 vs 14:52:54) and unit-aware value checks (catching 180 seconds vs 180 ms). Generic HTTP 5xx lines alone without a code exception, matching deploy, or metric anomaly return `inconclusive`.
- **Latency & ablation:** Under the shared 45 s raid budget, the 30-bundle offline eval runs in 67 ms median / 82 ms p95 / 83 ms max (30/30 within budget, 0 fallbacks, 0 template replacements). Paired verification tests across all 30 bundles catch 30/30 timestamp-only errors and 30/30 unit-only errors while accepting 30/30 correct controls (0 false positives). Rejected hypotheses keep their statement and rejection reason in `rejected_hypotheses` and in the `warden` trace events; `no_incident` and `inconclusive` always use the fixed template postmortem even in live mode.
