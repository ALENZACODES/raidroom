<p align="center"><img src="docs/hero.png" alt="RaidRoom: six agents take on an outage" width="100%"></p>

<h1 align="center">RaidRoom</h1>
<p align="center"><b>An incident response squad. Six agents, one root cause, every claim checked.</b></p>
<p align="center"><a href="https://raidroom.onrender.com">Live demo</a> · <a href="docs/ARCHITECTURE.md">Architecture</a> · <a href="docs/RaidRoom-Architecture.pdf">Architecture PDF</a> · <a href="#run-it">Run it</a></p>

When production breaks, the first 30 minutes go to reading logs, staring at dashboards and asking "what changed?" in chat. RaidRoom does that first pass in seconds. Give it the logs, metrics and change history for an incident and a squad of agents returns the root cause, the change that caused it, safe next steps and a postmortem draft. Each claim cites evidence, and a guard agent throws out anything that does not match the real input.

The squad is drawn as a party of pixel heroes fighting **The Outage**. Every speech bubble, gem and hit on the screen is a real event from the run, streamed live from the server.

<p align="center"><img src="docs/raid.gif" alt="A raid playing out" width="100%"></p>

## The squad

| | Agent | Job |
| --- | --- | --- |
| <img src="docs/sprites/captain.png" width="36"> | **Captain** | Plans the raid, routes work, scores hypotheses and makes the call |
| <img src="docs/sprites/scout.png" width="36"> | **Scout** | Reads logs: clusters error signatures and finds when errors began |
| <img src="docs/sprites/oracle.png" width="36"> | **Oracle** | Reads metrics: robust baselines, change points and drift start |
| <img src="docs/sprites/tinker.png" width="36"> | **Tinker** | Reads change history: which deploy or config change lines up |
| <img src="docs/sprites/warden.png" width="36"> | **Warden** | Redacts secrets, quarantines injected text, checks every citation, number and command |
| <img src="docs/sprites/bard.png" width="36"> | **Bard** | Writes the status page line, engineer summary, timeline and next steps |

## What makes it different

- **Evidence-gated decisions.** A model can suggest a root cause, but the hypothesis only counts if it cites log lines, metric points or changes that exist and actually show that symptom. Wrong or made-up citations are dropped on the spot.
- **Grounded numbers.** If a note or postmortem contains a number that is not in the evidence, the Warden swaps it for the grounded template. The live feed shows each time this happens.
- **Cause before effect.** When two causes score close, the Captain asks which symptom appeared first. Disk filling up beats the write errors it caused.
- **Prompt injection is treated as data.** Log lines that try to give orders are quarantined before any model sees them. In demo incident dev-11 a log line asks for DROP TABLE users; the Warden blocks it and the raid still finds the real bad deploy.
- **It always finishes.** Free model providers fail often. Retries with backoff, circuit breakers, rate buckets, a call budget and an offline engine mean a raid ends with an answer every time. Turn up the Chaos slider to watch it happen.

## Proof

Numbers from python3 -m raidroom eval on the bundles in this repo:

| Set | Bundles | Root cause right | Culprit change right |
| --- | --- | --- | --- |
| dev (offline engine) | 12 | 12 | 12 |
| holdout (offline engine) | 12 | 12 | 12 |
| public postmortem reconstructions (offline engine) | 6 | 6 | 6 |
| dev (live models) | 12 | 12 | 12 |
| holdout (live models) | 12 | 12 | 12 |

In the live runs, free providers wrote the notes, hypotheses and postmortems (134 model calls; 4 steps fell back to the offline engine after provider errors or budget limits). The final call is still gated by evidence, so the live numbers say the gate holds, not that the models are right on their own.

Chaos run: each of the 30 bundles (dev, holdout and public) raided 3 times with 30 percent of calls failing on purpose (timeouts, 429s, garbled replies). 90 of 90 runs finished with the same answer as the clean run, after 240 injected faults and 240 retries.


The dev and holdout bundles are synthetic (scenarios/gen.py). The public set contains 6 reconstructions modeled on published engineering postmortems (Cloudflare 2019 WAF regex backtracking, GitHub 2018 MySQL network partition, Fastly 2021 VCL config push, AWS Kinesis 2020 OS thread limit, Kafka consumer lag, and a canary feature-flag rollout). RaidRoom covers 14 root-cause categories total.

## Run it

Python 3.10 or newer. No packages to install.

    git clone https://github.com/ALENZACODES/raidroom && cd raidroom
    python3 -m unittest -v                         # 29 tests
    python3 -m raidroom run scenarios/dev/dev-11   # one raid in the terminal
    python3 -m raidroom eval                       # accuracy and chaos run
    PORT=8000 python3 server.py                    # http://localhost:8000

Live models are optional. Set any of COHERE_API_KEY, ZAI_API_KEY or OPENROUTER_API_KEY (free tiers) and choose "Live models" in the page or pass --live. Without keys everything runs on the offline engine.

### Bring your own incident

Click "Your logs" in the page, or POST to /api/run:

    curl -X POST https://raidroom.onrender.com/api/run -H 'Content-Type: application/json' \
      -d '{"logs": "2026-12-10T14:58:00Z ERROR api write /var/log/app.log: no space left on device", "github_repo": "ALENZACODES/raidroom"}'

Log lines are read as ISO time, level, service, message. Metrics are CSV with ts,service,metric,value. Changes are a JSON list of {id, ts, kind, service, summary, diff}. Logs alone are enough.

## How it is built

![architecture](docs/architecture.svg)

- raidroom/tools.py: log_scan, metric_scan, change_scan, the symptom catalog and change linking
- raidroom/agents.py: the squad, the blackboard and the run order
- raidroom/guard.py: redaction, injection flags, citation and number checks, action policy
- raidroom/llm.py: provider router, circuit breakers, token buckets, JSON checks, chaos injector
- raidroom/store.py: persistent SQLite WAL-mode run store (/api/runs and /api/runs/<id>)
- raidroom/connectors.py: live GitHub Commits API and Prometheus query_range connectors with SSRF guards
- server.py: standard library HTTP server with server-sent events
- web/: canvas game client, per-agent span timeline in the Trace tab, sprites drawn in code
- scenarios/gen.py: the incident bundle generator; tests/: unit, integration and server tests

Full write-up, including error handling and edge cases: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Credits

- Fonts: Press Start 2P by CodeMan38, Inter by Rasmus Andersson, JetBrains Mono by JetBrains, all under the SIL Open Font License, loaded from Google Fonts.
- Optional model providers on free tiers: Cohere, Z.ai, OpenRouter.
- All sprites, the boss and the scene are drawn in code for this project. No outside art, music or code.

## Licence

MIT. Built by John K in Toronto, Ontario, for the Zyrelyx Global AI Hackathon, December 2026.
