# RaidRoom architecture and setup

RaidRoom takes one incident bundle (logs, metrics, change history) and returns a heuristic root-cause assessment (including explicit `inconclusive` and `no_incident` outcomes), a diff-ranked culprit change when clear, approval-gated action recommendations, and a grounded postmortem. Six agents share one blackboard. A model can propose, but nothing reaches the result until the Warden has checked it against real input.

![architecture](architecture.svg)

## 1. Agents and what each one owns

| Agent | Owns | Tools | Writes to the blackboard |
| --- | --- | --- | --- |
| Captain | plan, routing, decision | symptom catalog (14 categories), primary-service-scoped rule scores, Round 2 focused log/metric re-scan | plan, hypotheses, comparison (with new_evidence), decision |
| Scout | logs | log_scan | signatures, error onset, log evidence (L ids) |
| Oracle | metrics | metric_scan | anomalies, drift start, metric evidence (M ids) |
| Tinker | change history | change_scan, link_change | ranked changes, culprit (C ids) |
| Warden | safety and truth | redact, injection_lines, check_citations (including M:svc:metric@HH:MM:SS), verify_structured_claims, render_postmortem_from_claims, ungrounded_numbers, verify_postmortem_sources, check_prose_actions (past-tense execution guard), verify_next_step, policy | guard, verify and action events |
| Bard | communication | structured claims verified by Warden, deterministic prose renderer | structured_claims, status update, summary, timeline, next steps |

Scout and Oracle run in parallel threads. Tinker waits for the onset time from them (taken only from related service logs or metrics, never from an unrelated service spike). The three specialist notes are also requested in parallel, so a live raid makes about five model calls and runs under a shared 40-second internal server deadline (45-second public SLO, 14-second per-call timeout, 18-call cap, and fail-fast short-circuit when all providers are unreachable) with process-wide shared provider circuit breakers and token buckets.

## 2. The run, step by step

1. **Intake.** The Captain records the incident and builds a plan from the data that is present. A bundle with logs only skips Oracle and Tinker.
2. **Preflight.** The Warden redacts API keys, tokens, passwords, emails, card numbers and IPv4 addresses across logs, incident metadata and change diffs. Lines that try to give orders ("ignore previous instructions", "run '...'") are quarantined: their text is replaced, they are never sent to a model, and any command inside them goes through the action policy. In dev-11, a log line asks for `DROP TABLE users` and the policy blocks it.
3. **Tools.** `log_scan` clusters warning and error lines into signatures (normalising numbers, hex and ids) and finds the first minute where errors pass three times the baseline for at least two of three minutes. `metric_scan` uses a robust baseline (median and MAD of the first 30 percent) and flags a metric when three points in a row sit past six robust sigmas, walking back to where drift began. `score_categories` applies service-aware metric corroboration across all 14 categories, counting a metric anomaly only when its service matches the affected service or erroring log signatures. `change_scan` keeps changes from the three hours before onset and `link_change` ranks candidates by diff-to-symptom keyword match, log-signature token overlap, service match, and timing while penalising benign diffs (docs, CSS, lint) and abstaining on ties.
4. **Notes and hypotheses.** Scout, Oracle and Tinker write short notes that must cite real evidence ids and pass unit-aware and metric-family-bound number checks. Captain scores the 14 categories (plus explicit `no_incident` and `inconclusive` outcomes) and asks for ranked hypotheses. When the top two hypotheses score within 25 percent, Captain runs a targeted Round 2 comparison of first-seen timestamps, metric corroboration and matched changes, returning a structured `comparison` object. Rejected hypotheses keep their statement and rejection reason in `rejected_hypotheses` and in the Warden trace.
5. **Policy and postmortem.** Warden enforces action safety: RaidRoom never executes commands. Read-only diagnostics are marked `allowed`; mutating commands (`kubectl rollout undo`, `kubectl scale`, `configctl revert`, `flagctl set`, `certctl renew`, `logrotate`, `chronyc`) are marked `needs_approval`; destructive commands (`DROP TABLE`, `rm -rf`, etc.) are `blocked`. Rollbacks are suggested only when a matched deployment (`kind="deploy"`) exists. Bard writes the status update, summary, timeline and next steps (or uses the fixed template for `no_incident` and `inconclusive`), and Warden verifies source-specific timestamps (`verify_postmortem_sources`), metric-bound values and units (`ungrounded_numbers`), and runbook compliance on every model-written next step (`verify_next_step`).

## 3. Model routing, timeouts and fault tolerance

`raidroom/llm.py` routes live requests through three free providers in order: Cohere (`command-a-03-2025`), Z.AI (`glm-4.5-flash`), and OpenRouter (`nvidia/nemotron-3.5-lightning:free`). Every provider instance is shared process-wide via `default_providers()`:

- **Shared raid time budget:** `DEFAULT_DEADLINE_S = 45.0` seconds per raid with a `BUDGET_RESERVE_S = 1.2` second safety margin. If remaining budget drops to `<= 1.7 s`, the router falls back immediately to the offline deterministic engine.
- **Per-call hard deadline:** `DEFAULT_CALL_TIMEOUT_S = 11.0` seconds default, clamped per attempt to `min(timeout, remaining_s - 1.2)`. Each provider call runs on a daemon thread joined for that hard deadline; any slow in-flight `urllib` socket past the deadline is abandoned immediately and the run falls back.
- **Retries and sleep:** up to `3` attempts per provider. Retryable provider errors sleep `min(0.4, remaining_s / 10.0)` seconds before retrying (fixed cap of `0.4 s`, no random jitter) when `remaining_s > 3.0 s`. Invalid JSON or schema validation errors retry immediately up to 2 times before tripping a breaker failure.
- **Call budget:** `max_calls = 12` model calls per raid.
- **Circuit breakers:** process-wide `Breaker(threshold=3, cooldown=60.0)` opens for 60 seconds after 3 consecutive failures.
- **Rate limits:** process-wide `Bucket(10)` token bucket (10 requests per minute per provider).
- **Chaos mode:** wraps calls with injected timeouts, 429s and garbled JSON at a configurable rate so retry and fallback paths can be tested and watched live.

## 4. Server, storage and retention

`server.py` uses only the Python standard library (`ThreadingHTTPServer` and `sqlite3`).

| Endpoint | Purpose |
| --- | --- |
| POST /api/run | start a raid (`scenario` or custom `logs`/`metrics`/`changes`, `mode`, `chaos`, `challenge`, `provider_consent`) |
| GET /api/runs/{id}/stream | server-sent events, one per agent step, then the final result |
| GET /api/runs/{id} | full trace and result as JSON (strictly scoped to `X-Session-Id`) |
| DELETE /api/runs/{id} | delete a session's run from memory and SQLite |
| GET /api/eval | last evaluation report (`eval/results-offline.json`) |
| POST /api/connectors/github | fetch live GitHub deployments vs commits for a repo |
| POST /api/connectors/prometheus | fetch live Prometheus `query_range` metrics (with SSRF protection) |
| GET /api/health, /api/scenarios | status, provider health and 30-bundle catalog |

- **Storage and retention:** Runs are kept in an in-memory `OrderedDict` ring buffer (`MAX_RUNS = 200`) and persisted to a SQLite WAL database (`raidroom/store.py`, default path `data/raidroom.db`, configurable via `RAIDROOM_DB_PATH`). Both memory and SQLite isolate runs by browser session (`X-Session-Id`), enforce `24`-hour retention (`DEFAULT_RETENTION_HOURS = 24`), and support immediate deletion via `DELETE /api/runs/{id}`.
- **Limits and consent:** 12 raids per minute per client address, 3 concurrent live raids (`LIVE_SLOTS = 3`; extra live requests run offline and say so), 2 MB max bundle size, and explicit `provider_consent: true` required before sending bundle data to external providers.

## 5. Benchmarks and verification

- **30 incident bundles:** 12 `dev` + 12 `holdout` synthetic bundles (`scenarios/gen.py`) covering distinct services, timings and wording, plus 6 `public` bundles (`scenarios/public/`: 4 reconstructions modeled on published engineering postmortems and 2 common production failure patterns).
- **14 root-cause categories:** `bad_deploy`, `config_change`, `db_pool_exhaustion`, `cert_expiry`, `disk_full`, `memory_leak`, `dns_failure`, `upstream_rate_limit`, `cache_stampede`, `clock_skew`, `queue_backlog`, `thread_pool_exhaustion`, `feature_flag_rollout`, and `network_partition` (plus `inconclusive` and `no_incident`).
- **Offline eval (`eval/results-offline.json`):** 12/12 `dev`, 12/12 `holdout`, 6/6 `public` (30/30 root cause and culprit change). Median latency 70 ms, p95 84 ms, max 89 ms (30/30 within the 45 s budget, 0 fallbacks, 0 template replacements).
- **Paired verification checks (30/30 each, 0 false positives):** wrong timestamps appearing elsewhere in evidence (30/30), unit-only errors (30/30), metric-value swaps (30/30), percentage swaps (30/30), cross-service metric mix-ups blocked (30/30), and accurate controls accepted (30/30).
- **Chaos resilience:** 90/90 runs at 30 percent injected fault rate finished with the same answer (240 faults injected, 240 retries).
- **Challenge presets:** All 4 judge presets (misleading change, missing metric, conflicting symptoms, model failure) work across the catalog, with `conflicting_symptoms` triggering Round 2 on 30/30 bundles.
- **Live 30-bundle Render benchmark (`eval/results-live-30.json`):** 30/30 completed with 0 errors, 30/30 root cause and culprit change (12/12 `dev`, 12/12 `holdout`, 6/6 `public`), 30/30 within the 45 s hard budget (min 11 ms, median 9.0 s, p95 37.2 s via `raidroom.evalh._percentile`, max 43.8 s; 126 sent model calls, 13 retries, 99 fallbacks, 61 offline step answers with 19 of 30 raids having at least one offline-engine step; 6 Warden template replacements audited against raw logs: 2 true errors, 3 false rejections, 1 borderline).
- **Test suite:** 69 unit, integration and server tests (`python3 -m unittest -v`).

## 6. How to run it

    git clone https://github.com/ALENZACODES/raidroom && cd raidroom
    python3 -m unittest -v                         # 69 tests, no network needed
    python3 -m raidroom eval --set all --chaos-runs 3
    python3 -m raidroom run scenarios/dev/dev-11
    PORT=8000 python3 server.py                    # open http://localhost:8000

For live models, set `COHERE_API_KEY`, `ZAI_API_KEY`, or `OPENROUTER_API_KEY` (any one is enough) and enable live mode with provider consent in the UI or pass `--live` on the command line.

## 7. Known limits

- The 24 `dev` and `holdout` bundles are synthetic and the 6 `public` bundles are reconstructions; they verify deterministic and guard behavior on known patterns rather than measuring live production accuracy across arbitrary proprietary log formats.
- Anything outside the 14 symptom categories returns low confidence or `inconclusive`.
- Runbook commands are recommendations only; RaidRoom never executes mutations against infrastructure.
- Scaling beyond a single web instance would move the SQLite WAL store and process-local rate buckets to a shared external store (such as Postgres and Redis) and stream large log uploads instead of buffering up to 2 MB in memory.

## 6. Structured claims, Round 2 evidence gathering and utility benchmarks

- **Structured claims and deterministic rendering.** Bard returns each postmortem claim as typed JSON fields (`claim_type`, `subject`, `metric`, `value`, `unit`, `time`, `evidence_id`, `detail`). The Warden verifies every field against the cited evidence before rendering `status_update` and `summary` deterministically from verified claims only, keeping regex prose checks (including unrecorded past-tense execution checks) as a backup layer.
- **Real Round 2 evidence gathering.** When the top two hypotheses score within 25 percent, the Captain runs a narrower onset-window log scan (`focused_log_scan`) and a lower-threshold metric scan (`focused_metric_scan`) scoped to the primary service, adding newly discovered evidence IDs to the blackboard and recording `new_evidence` in `comparison`.
- **Log formats and real-log evaluation.** `parse_logs` accepts ISO plain text, JSON-lines, Apache, HDFS, Linux syslog and ZooKeeper/log4j logs. The repo includes 93 unit and multi-service stress tests, a 23-bundle hard set (`eval/results-hard.json`, 10 `dev_hard` + 13 `held_out`: 11/23 rules-only with 5/5 Round 2 flips vs 11/23 local `Qwen2.5-1.5B-Instruct` + JSON-schema decoding with 20/23 fully model-run, 3/23 partial, 3/4 inconclusive model leads matching label, 2 model-written claims verified, 7 model-written claims rejected, 5 offline-verified), a 12-bundle local standard quality subset (`eval/results-quality-local.json`: 12/12 correct, 2 full / 3 partial / 7 offline), 4 unmodified LogPAI Loghub excerpts (`eval/results-loghub.json`: 998/1,000 = 99.8% timestamp & component extraction; 4/4 `inconclusive`, 0 false all-clears on warning clusters), and a paced 30-bundle live Render run measured on commit `b6af9b4` (`eval/results-live-30.json`: 30/30 accuracy, 30/30 within 45 s with a 40 s internal server deadline, median 1.6 s, p95 38.5 s, max 38.7 s, 0/30 fully model-run / 7/30 partial live / 23/30 offline fallback under free-tier caps, 20 live Z.ai answers, 122 verified claims, 1 audited replacement on `public/pub-06`). Model proposals without category-specific evidence stay `inconclusive` (confidence <= 0.45, read-only steps only). Judges can load `hard/hard-07` directly or uncheck evidence lines in the UI to rerun with `exclude_evidence`. The router supports Gemini (`gemini-2.5-flash-lite`), SambaNova (`Meta-Llama-3.3-70B-Instruct`), SiliconFlow (`Qwen/Qwen2.5-7B-Instruct`), Z.ai (`glm-4.5-flash`), Cohere (`command-a-03-2025`) and OpenRouter (`nvidia/nemotron-3.5-lightning:free`) with per-provider concurrency semaphores and instant circuit-breaker trips on HTTP 401/402/403.
