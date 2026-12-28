<p align="center"><img src="docs/hero.png" alt="RaidRoom: six agents take on an outage" width="100%"></p>

<h1 align="center">RaidRoom</h1>
<p align="center"><b>An incident response squad. Six agents, evidence-gated root-cause triage.</b></p>
<p align="center"><a href="https://raidroom.onrender.com">Live demo</a> · <a href="docs/ARCHITECTURE.md">Architecture</a> · <a href="docs/RaidRoom-Architecture.pdf">Architecture PDF</a> · <a href="#run-it">Run it</a></p>

When production breaks, the first 30 minutes go to reading logs, staring at dashboards and asking "what changed?" in chat. RaidRoom does that first pass in seconds. Give it the logs, metrics and change history for an incident and a squad of agents returns a heuristic root-cause assessment (or explicitly reports inconclusive or no incident detected), a diff-ranked culprit change when one clearly matches, approval-gated action recommendations, and a grounded postmortem draft.

The squad is drawn as a party of pixel heroes fighting **The Outage**. Every speech bubble, gem and hit on the screen is a real event from the run, streamed live from the server.

<p align="center"><img src="docs/raid.gif" alt="A raid playing out" width="100%"></p>

## The squad

| | Agent | Job |
| --- | --- | --- |
| <img src="docs/sprites/captain.png" width="36"> | **Captain** | Plans the raid, routes work, scores hypotheses and makes the call |
| <img src="docs/sprites/scout.png" width="36"> | **Scout** | Reads logs: clusters error signatures and finds when errors began |
| <img src="docs/sprites/oracle.png" width="36"> | **Oracle** | Reads metrics: robust baselines, change points and drift start |
| <img src="docs/sprites/tinker.png" width="36"> | **Tinker** | Reads change history: which deploy or config change lines up |
| <img src="docs/sprites/warden.png" width="36"> | **Warden** | Redacts secrets across logs/metadata/diffs, quarantines injections, verifies citations, timestamps, value+unit pairs, and action policy |
| <img src="docs/sprites/bard.png" width="36"> | **Bard** | Writes the status page line, engineer summary, timeline and next steps |

## What makes it different

- **Evidence-gated decisions.** A model can suggest a root cause, but the hypothesis only counts if it cites log lines, metric points or changes that exist and actually show that symptom. Wrong or made-up citations are dropped on the spot.
- **Source-specific timestamp, metric-binding, unit, and runbook verification.** Wired directly into specialist notes, postmortem output, and next steps, the Warden binds change timestamps to their source change record (flagging CHG-291 deployed at 14:58 when the record says 14:52:54), binds each value and unit to its own metric family (rejecting "Latency reached 92 ms" against 180 ms latency and 92% CPU), restricts metric corroboration and error onset to affected services across all 14 categories, and checks model-written next steps against the approved runbook.
- **Cause before effect.** When two causes score close, the Captain asks which symptom appeared first. Disk filling up beats the write errors it caused.
- **Prompt injection is treated as data.** Log lines that try to give orders are quarantined before any model sees them. In demo incident dev-11 a log line asks for DROP TABLE users; the Warden blocks it and the raid still finds the real bad deploy.
- **Graceful degradation under provider faults.** Free model providers fail often. Shared circuit breakers, shared rate buckets, a shared 45-second raid time budget, retries, and an offline engine keep raids responsive even under heavy fault injection. Turn up the Chaos slider or use the Challenge the Diagnosis judge presets to watch it happen.

## Proof

Numbers from python3 -m raidroom eval on the bundles in this repo:

| Set | Bundles | Root cause right | Culprit change right |
| --- | --- | --- | --- |
| dev (offline engine) | 12 | 12 | 12 |
| holdout (offline engine) | 12 | 12 | 12 |
| public postmortem reconstructions (offline engine) | 6 | 6 | 6 |
| dev (live models, Dec 27 2026 Render run, eval/results-live-30.json) | 12 | 12 | 12 |
| holdout (live models, Dec 27 2026 Render run, eval/results-live-30.json) | 12 | 12 | 12 |
| public (live models, Dec 27 2026 Render run, eval/results-live-30.json) | 6 | 6 | 6 |

In the paced live 30-bundle benchmark against the deployed Render API (`eval/results-live-30.json`, measured on commit `b6af9b4`), 30/30 completed with 0 HTTP errors, 30/30 root cause and culprit change right, and 30/30 within the hard 45-second raid budget (server-side deadline capped at 40 s, 14 s per-call timeout: median 1.6 s, p95 38.5 s, max 38.7 s via `raidroom.evalh._percentile`). Across 150 total agent steps, 0/30 raids were fully model-run, 7/30 were partial live (20 live answers from Z.ai `glm-4.5-flash`), and 23/30 fell back to the offline engine (130 offline step answers): free-tier probing confirmed Gemini, SambaNova and SiliconFlow keys returned HTTP 402 (credits depleted / payment required, left unset on Render to keep cost at $0), Cohere and OpenRouter returned HTTP 429 (monthly trial / daily free caps), and Z.ai served live calls at `max_conc=2`. Structured claims produced 122 verified claims, 2 rejected claims, and 1 Warden template replacement on `public/pub-06` (culprit_change: subject service does not match primary service checkout-api or cited evidence; onset: subject service does not match primary service checkout-api or cited evidence; Warden caught both and fell back cleanly).

Offline latency (30 runs under the shared 45-second budget, matching `eval/results-offline.json`): median 73 ms, p95 100 ms, max 117 ms (30/30 within budget, 0 fallbacks, 0 template replacements). Paired verification tests across all 30 bundles (offline; no live provider keys set locally): 30/30 wrong timestamps appearing elsewhere in evidence caught, 30/30 unit-only errors caught, 30/30 metric-value swaps caught, 30/30 percentage swaps caught, 30/30 cross-service metric mix-ups blocked, and 30/30 correct controls accepted (0 false positives).

Hard 23-bundle evaluation (`scenarios/hard/`, `eval/results-hard.json`, `eval/results-hard-zai.json`; 10 `dev_hard` + 13 unseen `held_out`, labels written before evaluation, no rule tuning on `held_out`): rules-only scored 11/23 (6/10 `dev_hard`, 5/13 `held_out`: 9 correct diagnoses, 2 correct abstentions on `hard-06` and `hard-20`, 12 missed incidents); Round 2 flipped 5/5 triggered cases (03, 07, 21, 22, 23); 4 depended on newly gathered evidence (`hard-07`, `hard-21`, `hard-22`, and `hard-23`), while `hard-03` still flipped with focused rescanning disabled. In the local open-weights quality run (`Qwen2.5-1.5B-Instruct-Q4_K_M` via `llama.cpp` + JSON-schema enum decoding, $0, 180 s deadline), Qwen and the rules gave the same final verdicts (11/23; 20 full, 3 partial, 0 offline), while Qwen added 3 correct advisory leads out of 4 emitted (`hard-09`, `hard-13`, `hard-17`; 0 false leads on `hard-20`) and Warden verified 2 model-written claims (`hard-03`, `hard-07`) while rejecting 7 malformed model-written claims separately from 5 offline-verified claims across 6 replacements. In a paced hosted Z.ai free-tier quality run (`eval/results-hard-zai.json`, `glm-4.5-flash` on Render commit `6487050`, $0), 23/23 completed (9 full, 3 partial, 11 offline during cooldown), emitting 6 advisory leads with 5/6 matching the label (4 on unseen `held_out` cases, plus 1 unpromoted lead on the `hard-20` decoy), 6 model-written claims verified, 4 rejected, and 21 offline-verified (offline replay scored 10/23 without the service name and 11/23 with it, while the hosted run scored 9/23 because without the service name `hard-01` and `hard-05` reported another service's disk problem at 0.95 confidence and `hard-21` missed because its metrics were not posted). A 12-bundle local standard quality subset (`eval/results-quality-local.json`) scored 12/12 accuracy (2 full, 3 partial, 7 offline; 0 model-verified, 4 model-rejected, 42 offline-verified, 2 replacements).

Real public logs (`eval/loghub/`, `eval/results-loghub.json`): 4 unmodified 250-line excerpts from the LogPAI Loghub collection (Apache, HDFS, Linux syslog, ZooKeeper log4j; credited in `eval/loghub/NOTICE.md`). Format-specific parsers extracted timestamps and service/component on 998/1,000 lines (99.8%: Apache 250/250, HDFS 250/250, Linux 249/250, ZooKeeper 249/250). All 4/4 returned `inconclusive` (0.15) with extracted evidence lines (including ZooKeeper's 199 warning lines, eliminating false all-clears on warning clusters) and 0 hallucinated root causes.

Chaos run: each of the 53 bundles (dev, holdout, public and hard) raided 3 times with 30 percent of calls failing on purpose (timeouts, 429s, garbled replies). 159 of 159 runs finished with the same answer as the clean run, after 332 injected faults and 332 retries.


The dev and holdout bundles are synthetic (scenarios/gen.py). The public set contains 4 reconstructions modeled on published engineering postmortems (Cloudflare 2019 WAF regex backtracking, GitHub 2018 MySQL network partition, Fastly 2021 VCL config push, AWS Kinesis 2020 OS thread limit) plus 2 common production failure patterns (Kafka consumer lag, canary feature-flag rollout). RaidRoom covers 14 root-cause categories total.

## Run it

Python 3.10 or newer. No packages to install.

    git clone https://github.com/ALENZACODES/raidroom && cd raidroom
    python3 -m unittest -v                         # 100 tests
    python3 -m raidroom run scenarios/dev/dev-11   # one raid in the terminal
    python3 -m raidroom eval                       # accuracy and chaos run
    PORT=8000 python3 server.py                    # http://localhost:8000

Live models are optional. Set any of GEMINI_API_KEY, SAMBANOVA_API_KEY, SILICONFLOW_API_KEY, ZAI_API_KEY, COHERE_API_KEY or OPENROUTER_API_KEY (free tiers; HTTP 401/402/403 keys fast-trip their breaker so depleted accounts never waste retries) and choose "Live models" in the page or pass --live. Without keys everything runs on the offline engine.

### Bring your own incident

Click "Your logs" in the page, or POST to /api/run:

    curl -X POST https://raidroom.onrender.com/api/run -H 'Content-Type: application/json' \
      -d '{"logs": "2026-12-10T14:58:00Z ERROR api write /var/log/app.log: no space left on device", "github_repo": "ALENZACODES/raidroom"}'

Log lines are read as ISO plain text, JSON-lines, Apache error logs, HDFS logs, Linux syslog, or ZooKeeper/log4j logs. Metrics are CSV with ts,service,metric,value. Changes are a JSON list of {id, ts, kind, service, summary, diff}. Logs alone are enough.

## How it is built

![architecture](docs/architecture.svg)

- raidroom/tools.py: log_scan, metric_scan, change_scan, the symptom catalog and change linking
- raidroom/agents.py: the squad, the blackboard and the run order
- raidroom/guard.py: redaction, injection flags, citation and number checks, action policy
- raidroom/llm.py: provider router, circuit breakers, token buckets, JSON checks, chaos injector
- raidroom/store.py: persistent SQLite WAL-mode run store with per-session isolation, DELETE /api/runs/<id>, and 24-hour retention
- raidroom/connectors.py: live GitHub (deployments vs commits) and Prometheus query_range connectors with SSRF guards
- server.py: standard library HTTP server with server-sent events
- web/: canvas game client, per-agent span timeline in the Trace tab, sprites drawn in code
- scenarios/gen.py: the incident bundle generator; tests/: unit, integration and server tests

Full write-up, including error handling and edge cases: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Public postmortem sources

The 6 reconstructed scenarios in `scenarios/public/` are modeled on published engineering postmortems and common production failure patterns:
- `pub-01` (edge-waf thread pool exhaustion): [Cloudflare Outage on July 2, 2019](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/)
- `pub-02` (mysql-cluster network partition): [GitHub October 21, 2018 Post-Incident Analysis](https://github.blog/news-insights/company-news/oct21-post-incident-analysis/)
- `pub-03` (cdn-router VCL config change): [Fastly Summary of June 8, 2021 Outage](https://www.fastly.com/blog/summary-of-june-8-outage)
- `pub-04` (stream-ingest OS thread limit): [AWS Kinesis Event Summary (November 25, 2020)](https://aws.amazon.com/message/11201/)
- `pub-05` (order-events Kafka consumer lag) and `pub-06` (checkout-api canary feature-flag rollout): reconstructed from common production queue-backlog and flag-rollout incident patterns.

## Credits

- Fonts: Press Start 2P by CodeMan38, Inter by Rasmus Andersson, JetBrains Mono by JetBrains, all under the SIL Open Font License, loaded from Google Fonts.
- Optional model providers on free tiers: Cohere, Z.ai, OpenRouter.
- Demo video narration: Kokoro text-to-speech (open local model, voice af_heart).
- All sprites, the boss and the scene are drawn in code for this project. No outside art, music or code.

## Licence

MIT. Built by John K in Toronto, Ontario, for the Zyrelyx Global AI Hackathon, December 2026.
