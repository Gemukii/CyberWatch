# CyberWatch

[![tests](https://github.com/Gemukii/CyberWatch/actions/workflows/tests.yml/badge.svg)](https://github.com/Gemukii/CyberWatch/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A cybersecurity watch that posts 2 to 4 articles a day to Discord, instead of everything its sources publish. It reads 13 feeds and NVD on each run, ranks what it finds by confirmed exploitation, and alerts you without waiting for the daily digest when something you run is under attack. Runs are meant to be hourly, but GitHub's scheduler alone lets far fewer through: see [Reliable hourly runs](#reliable-hourly-runs).

It runs on GitHub Actions, with no server and no database.

## Why it exists

Security news has a volume problem: most of it doesn't apply to you, and the part that does is easy to miss. CyberWatch ranks articles on facts rather than headlines:

* **CISA KEV:** is this vulnerability confirmed as exploited?
* **EPSS:** how likely is it to be exploited in the next 30 days?
* **Your watchlist:** does it touch a product you run?

As an example, one run on 5 November 2026 read 40 recent articles, kept the 15 best for analysis, and raised 2 immediate alerts.

## Features

* **Daily digest:** the best articles of the day, capped by a daily quota
* **Immediate alerts:** when a flaw can't wait for tomorrow's digest, see below
* **Late escalation:** when a CVE already covered enters KEV, a new alert links back to the article
* **AI summaries:** threat, impact, target and action, with Gemini, a local Ollama model, or no AI
* **Learning from votes:** 👍 and 👎 reactions adjust the ranking, within limits
* **Prompt-injection defenses:** article text is treated as hostile, see [`docs/SECURITY.md`](docs/SECURITY.md)

### How an article becomes an alert

<p align="center">
  <img src="docs/assets/alert-flow.svg" width="100%" alt="Each article goes through five checks in order: listed in CISA KEV, exploitation reported, critical flaw in widely deployed software, critical flaw reported by several sources, EPSS of 70% or more. The first match sends it at once as an immediate alert; an article that matches none waits for the 08:00 digest.">
</p>

At most 3 alerts a day (`URGENT_DAILY_MAX`), the most severe first. Critical flaws in one product that nobody exploits yet share a single alert a day, so a batch of fixes such as Patch Tuesday takes one slot. Only the CVEs an article is about count.

## Architecture

```mermaid
flowchart LR
    CRON["GitHub Actions<br/>schedule"] --> RUN["run_once.py"]
    DISCORD[("Discord<br/>history = state")] -->|"rebuild state"| RUN
    RSS["13 RSS feeds<br/>+ NVD"] --> FILTER["Filter and score"]
    RUN --> FILTER
    FILTER --> ENRICH["KEV, EPSS,<br/>watchlist"]
    ENRICH --> SELECT["Urgent or digest?"]
    SELECT --> AI["AI summary,<br/>output validated"]
    AI -->|"publish"| DISCORD
    DISCORD -->|"👍 👎"| FILTER
```

Each run starts from nothing. It rebuilds its state from the Discord channel's history, runs one cycle over REST, then exits.

Three decisions shape the project:

* **Discord is the only storage.** There is no database to host, and the published messages are the record of what was published.
* **It fails closed.** If the history can't be read, the run publishes nothing rather than posting everything again.
* **The model has no power.** It only returns text, and that text is validated before it reaches Discord.

Read more in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [ADR-001](docs/adr/001-serverless-hosting.md) and [ADR-002](docs/adr/002-project-architecture.md).

## Quick start

### Local

```bash
git clone https://github.com/Gemukii/CyberWatch.git
cd CyberWatch

python -m venv .venv
.venv\Scripts\activate

pip install -r requirements.txt
```

To try it with no Discord account and no AI key:

```bash
AI_PROVIDER=none python run_once.py --offline
```

To run the resident bot, copy `.env.example` to `.env`, fill it in, then:

```bash
python bot.py
```

| Command | What it does |
| --- | --- |
| `python run_once.py` | One real cycle |
| `python run_once.py --dry-run` | Reads Discord and posts nothing. Fails if the token is missing |
| `python run_once.py --offline` | Skips Discord entirely |
| `python run_once.py --force-digest` | Sends the digest now |

### Docker

```bash
docker compose up --build
```

## Deployment without a server

GitHub Actions runs one cycle an hour, and the bot only exists for the length of that run.

1. In the repository settings, under **Secrets and variables > Actions**, add the secrets `DISCORD_TOKEN`, `DISCORD_CHANNEL_ID` and `GEMINI_API_KEY`.
2. Merge to `main`. Scheduled workflows only run from the default branch.
3. Under **Actions > watch > Run workflow**, keep `dry_run` ticked and start a run. It checks the token and history access without posting.
4. Start another run with `dry_run` unticked to publish for real. From then on, the schedule takes over.

Each run's page shows what it did: articles fetched, published, deferred or published without AI, failed feeds, and how long published articles took to get from their source to Discord. An urgent alert more than 3 hours behind its source raises a warning.

If the AI stays unavailable, the digest goes out anyway with extracts from the source, and the run shows a warning. Urgent alerts wait for the next run instead. A digest that was due but couldn't be sent turns the run red.

In this mode the bot appears offline and slash commands aren't available. They need `bot.py` running on a server.

GitHub disables scheduled workflows after 60 days without repository activity. If the digest stops arriving, re-enable `watch` from the **Actions** tab.

### Watch your own products

Add a secret named `WATCHLIST`, with your products and vendors separated by commas:

```text
fortinet,wordpress,microsoft exchange
```

Matching articles rank higher and show a 🎯 field. An immediate alert goes out when one of them is reported exploited, or has a critical flaw reachable remotely (remote code execution or authentication bypass, rated critical or reachable without authentication), before any exploitation. Critical CVEs that NVD has just published also come in when they name a product on the list, often hours before the first article. It's a secret because this repository is public, and the list says what you run.

Vendor names work best for commercial products (`fortinet`, `ivanti`). For open source, name the project as articles do (`linux`, `openssh`, `nginx`).

### Widely deployed software

Without any watchlist, [`products.yaml`](products.yaml) lists software nearly everyone runs: the Linux kernel, OpenSSH, Windows, Exchange, Fortinet, Cisco, VMware... A critical flaw in one of them, named in the title or opening of an article, becomes an immediate alert, and NVD's new critical CVEs that name one come in too.

Unlike a watchlist, the list never changes an article's score, so the digest stays global. Edit the file to change it, or set the variable `CORE_PRODUCTS` (comma-separated, `none` to turn it off).

### Get notified

Alerts mention `@here` so your phone rings. To ping a role instead, set the repository variable `URGENT_MENTION` to its ID. Set it to `none` for silent alerts.

### Reliable hourly runs

GitHub skips scheduled runs under load: this project's first day got 2 runs out of about 17, in November 2026 only 3 or 4 a day got through, and in December 2026 about 2 a day, which delayed the digest by hours and left a critical flaw unreported for a day. The workflow asks for two runs an hour to soften this, but only an external scheduler fixes it. GitHub's schedule then stays as a fallback.

1. Create a [fine-grained token](https://github.com/settings/personal-access-tokens/new) limited to this repository, with **Actions: Read and write** only and an expiry date. It can start workflows, but can't change the code or read secrets.
2. In a scheduler such as [cron-job.org](https://cron-job.org), add an hourly job. The digest goes out on the first run after `DIGEST_HOUR`, so a job a few minutes past each hour sends it on time:

```text
POST https://api.github.com/repos/Gemukii/CyberWatch/actions/workflows/watch.yml/dispatches
Authorization: Bearer <token>
Accept: application/vnd.github+json
Content-Type: application/json

{"ref": "main", "inputs": {"dry_run": "false"}}
```

Keep `dry_run` set to `false`, because its default is `true`. Two overlapping triggers are safe: runs are queued, and each one reads what the last one published.

### Alert when runs stop

A run can report its own problems, but not the fact that it never started. A heartbeat covers that:

1. In [healthchecks.io](https://healthchecks.io), create a check with a period of 1 hour and a grace time of 3 hours, then copy its ping URL.
2. Add it as the secret `HEARTBEAT_URL`.

Each live run pings it, and a failed run pings its `/fail` address. The service alerts you when a run fails, or when the pings stop.

Each run also warns about feeds that don't respond, or that have published nothing for `FEED_STALE_DAYS`.

## Project structure

```text
CyberWatch/
├── bot.py          # resident bot with slash commands
├── run_once.py     # one cycle, for a scheduler
├── pipeline.py     # the cycle both of them run
├── config.py
├── sources.py
├── filters.py
├── categories.py
├── enrichment.py
├── cve_service.py
├── selection.py
├── summarizer.py
├── publisher.py
├── feedback.py
├── state.py
│
├── feeds.yaml
├── tests/
├── docs/
│   ├── ARCHITECTURE.md
│   ├── SECURITY.md
│   └── adr/
│
├── Dockerfile
├── docker-compose.yml
```

## Commands

When running `bot.py`, the bot exposes Discord slash commands for interacting with the running application.

See the source code for the currently available commands.

## Documentation

| Document                               | Purpose                                          |
| -------------------------------------- | ------------------------------------------------ |
| [`Architecture`](docs/ARCHITECTURE.md) | Components, responsibilities and execution flows |
| [`Security`](docs/SECURITY.md)         | Threat model, controls and known limits          |
| [`ADR-001`](docs/adr/001-serverless-hosting.md) | Why it runs without a server            |
| [`ADR-002`](docs/adr/002-project-architecture.md) | Why the project is built the way it is  |

## Tests

Run the test suite with:

```bash
pytest
```

The tests cover article processing, publication state across runs, summary validation and injection defenses, and `run_once.py` against a local stand-in for the Discord API.

## Project status

Current development version: **v1.1**

CyberWatch is an evolving portfolio project. Its architecture and filtering pipeline may change as new features are added.
