<img src="app/static/rhino.jpg" alt="Rhino, a rhinoceros with glasses" width="140">

# Rhino

A self-hosted cybersecurity battle buddy. Rhino works an incident with you: triage, hunting, investigation, post mortem, and every document the case needs. He runs in Docker with a local model.

**Rhino advises, you act.** He has no tool that changes anything outside the case.

## Install
You need a Linux server with Docker and Compose, about 15 GB of disk and 16 GB of memory. A GPU makes him much faster.

```bash
curl -fsSL https://raw.githubusercontent.com/rhinopctec/Rhino/main/install.sh | bash
```

This installs Rhino in `~/docker/rhino`, downloads the model (3.4 or 6.6 GB, depending on your memory) and prints the address and password. **Run the same command again to update.** It keeps your cases and settings.

To choose the address or port, end the command with `| RHINO_HOST=rhino.example.com RHINO_PORT=8449 bash`. All options are at the top of [install.sh](install.sh).

The password is also on the `RHINO_PASSWORD` line in `.env`. Your browser warns about the certificate until you run `./rhino.sh cert` and trust that file on your PC.

## Ask Rhino
For anyone, with no technical knowledge needed. The sign-in page opens on the question box. Describe a problem in your own words, and Rhino says what is probably going on, what to do step by step, and when to stop and call someone. Technical checks and fixes are in a separate section for an IT person.

- **Give non-technical people the Ask-only password**, on the `RHINO_ASK_PASSWORD` line in `.env`. It cannot open cases, evidence or settings, and each person sees only the questions from their own sign-in. Analysts see all questions and can open a case from one or add it to an open case. The conversation is saved as a statement and suspected causes become questions to prove. Neither can become a finding without evidence.
- Emergencies such as a ransom note, a shared password or a wrong payment get fixed advice at once, without waiting for the model.
- Common problems, such as a slow computer, a locked account, email, internet, sound, microphone, camera, printers, shared folders and suspicious messages, get a written answer at once from `app/everyday.py`. If it is the wrong one, the person can ask Rhino to think again.
- Rhino has not looked at the computer and can be wrong.

## Work a case
1. **Organizations:** add each client, and your employer. Data and connections never cross between them.
2. **New case**, then drop files on **Evidence**. To practice, use the files in `samples/`.
3. **Work the full case**, or run one step at a time.
4. Read the findings. Mark each one Confirmed or False positive, then set the verdict. A case needs one before it can be closed.
5. Mark response steps as you finish them. Reports use those times.
6. **Documents:** update, review, then Approve. Everything is marked DRAFT until you do.

| Step | What Rhino does |
|---|---|
| Triage | Runs the detections, sets type and severity, adds the standard response steps |
| Hunt | Runs 14 hunts over the evidence and connected systems, checks flagged indicators |
| Investigate | Follows accounts, devices and addresses through the events, builds the timeline |
| Post mortem | Root cause, impact, what to improve |

**Field guide:** each case shows what to check first, the signs it is real and the first move for its type. A red box tells you when to call the incident lead. These rules are in `app/knowledge.py`.

**Evidence he reads:** `triage.json` or the zip from IR Command Suite, `.eml`, CSV, JSON, EVTX, `.log`, `.txt`. Anything else is stored and hashed. Log times without a time zone are read as UTC.

**Documents:** incident report, executive brief, response runbook with commands, hunt report, post mortem, chain of custody, communication drafts, notification worksheet, shift handover, ticket note, case workbook (Excel) and indicator list (CSV).

## Connections
Set these per organization. Use accounts that can only read.

| System | What it needs |
|---|---|
| Microsoft Defender | Entra app with the `ThreatHunting.Read.All` application permission |
| Microsoft Sentinel | Entra app with the Log Analytics Reader role on the workspace |
| Wazuh | Read-only indexer account, and port 9200 reachable from this server |
| Elasticsearch | Read-only API key |
| VirusTotal, AbuseIPDB | API key. Flagged addresses, domains, links and hashes are sent to them |

## Threat news
The dashboard shows recent security headlines from [BleepingComputer](https://www.bleepingcomputer.com/), with their short summaries and links to the articles. Rhino reads their public news feed once an hour and does not copy the articles.

- Inside a case, you can ask Rhino about the news, such as "Is there recent news about this product?" News is never evidence and cannot back a finding.
- The server sends no case data to the site. To turn it off, set `RHINO_NEWS=off` in `.env` and run `./rhino.sh up`.
- The Ask-only sign-in does not see it.

## How far to trust him
- Detections, hunts, hashes and records are plain code and work even when the model is down.
- The model writes the summary, narrative and post mortem. A small local model makes mistakes, so check its claims.
- Ids and addresses that are not in the case are marked `[reference not found]` or `[not in evidence]`. That catches invented references, not every wrong conclusion.
- Evidence can hold text meant to trick an AI. The model cannot lower the severity set by the detections, and it can only send out indicators already on the case list. It does write its own searches for connected systems.

## Privacy
The model container has no internet access. Evidence leaves your server only through connections you add. Everyone with the main password sees every organization. The Ask-only password sees none. Get your employer's approval before you load its data.

## Settings and upkeep
- Settings are in `.env`. For an NVIDIA GPU or Ollama on another machine, see the notes in `.env.example` and `docker-compose.gpu.yml`.
- `./rhino.sh backup` stops Rhino briefly and saves all cases. Backups hold evidence, so encrypt them. Keep a separate copy of `.env`.
- `app/hunts.py` holds attack patterns to search for, so antivirus may flag it.

Tests: `python -m unittest discover -s tests`. To try only the interface, with scripted answers: `python tests/demo.py`.
