# CyberWatch Architecture

CyberWatch is organized as a processing pipeline. Articles move through several specialized modules before being selected, summarized and published to Discord.

## Overview

```mermaid
flowchart LR
    CONFIG["config.py"]
    SOURCES["sources.py"]
    FILTERS["filters.py"]
    CATEGORIES["categories.py"]
    ENRICHMENT["enrichment.py"]
    CVE["cve_service.py"]
    SELECTION["selection.py"]
    SUMMARIZER["summarizer.py"]
    PUBLISHER["publisher.py"]
    STATE["state.py"]
    FEEDBACK["feedback.py"]
    BOT["bot.py"]
    DISCORD["Discord"]

    CONFIG --> BOT
    BOT --> PIPELINE["pipeline.py"]
    PIPELINE --> SOURCES
    SOURCES --> FILTERS
    FILTERS --> CATEGORIES
    CATEGORIES --> ENRICHMENT
    ENRICHMENT --> CVE
    CVE --> SELECTION
    SELECTION --> SUMMARIZER
    SUMMARIZER --> PUBLISHER
    PUBLISHER --> DISCORD
    PUBLISHER --> STATE
    DISCORD --> FEEDBACK
```

## Components

CyberWatch separates the main processing pipeline from supporting services.

### Core pipeline

| Component       | Role                                                  |
| --------------- | ----------------------------------------------------- |
| `bot.py`        | Resident Discord bot: scheduling and slash commands   |
| `run_once.py`   | One cycle over Discord REST, for a scheduler          |
| `pipeline.py`   | The watch cycle, shared by both entry points          |
| `sources.py`    | Fetches feeds and extracts article text               |
| `filters.py`    | Removes irrelevant or invalid articles                |
| `categories.py` | Assigns article categories                            |
| `enrichment.py` | Adds additional information to articles               |
| `selection.py`  | Selects articles for publication                      |
| `summarizer.py` | Generates publication summaries                       |
| `publisher.py`  | Creates and sends Discord messages                    |

### Supporting services

| Component        | Role                                                |
| ---------------- | --------------------------------------------------- |
| `config.py`      | Loads application configuration                     |
| `cve_service.py` | Handles CVE-related information                     |
| `state.py`       | Maintains publication state and prevents duplicates |
| `feedback.py`    | Handles user feedback                               |

## Article processing

The main processing flow is:

```mermaid
sequenceDiagram
    participant B as Bot
    participant C as Sources
    participant F as Filters
    participant CA as Categories
    participant E as Enrichment
    participant S as Selection
    participant SU as Summarizer
    participant P as Publisher

    B->>C: Fetch configured feeds
    C-->>B: Normalized articles

    loop Each article
        B->>F: Validate and filter
        F-->>B: Accepted / rejected

        alt Article accepted
            B->>CA: Categorize
            CA-->>B: Category

            B->>E: Enrich
            E-->>B: Enriched article

            B->>S: Evaluate article
            S-->>B: Selected / rejected

            alt Article selected
                B->>SU: Generate summary
                SU-->>B: Summary
                B->>P: Publish
            end
        end
    end
```

## Publication state

Publication state is handled separately from the article processing pipeline.

Its purpose is to prevent an article from being repeatedly published while keeping publication state consistent with the actual Discord result.

```mermaid
sequenceDiagram
    participant P as Publisher
    participant D as Discord
    participant S as State

    P->>D: Send article

    alt Publication succeeds
        D-->>P: Success
        P->>S: Record publication
    else Publication fails
        D-->>P: Error
        P-->>P: Do not record publication
    end
```

This means a failed Discord publication does not permanently mark the article as published.

A one-shot run starts with nothing in memory, so `run_once.py` rebuilds this state from Discord history before each cycle. If that history can't be read, the run stops without publishing: an empty index would publish everything again.

## Watchlist

`WATCHLIST` lists the products you run. A match adds to the score, once however many terms match, and shows in the embed. Two cases become an urgent alert, still bounded by `URGENT_DAILY_MAX`: reported exploitation of a listed product, and a critical flaw in one, with nothing exploited yet. A critical flaw means remote code execution or an authentication bypass that is also rated critical, reachable without authentication, or scored CVSS 9 or more. NFS2ROOT (CVE-2026-99362), a pre-auth flaw in the Linux NFS server, reached oss-security a day before any alert in November 2026: waiting for exploitation to be reported is waiting too long to patch first.

[`products.yaml`](../products.yaml) applies the critical-flaw rule to software nearly everyone runs, for a watch that stays global. Its terms count in the title or opening only, and never in the score: they decide alerts, not ranking. File and component names are kept out of it, since NVD records on cheap routers name `/goform/x.php` and `component httpd`.

With a watchlist or that list, each run also asks NVD for the critical CVEs it published within the collection window, and keeps those that name a product on either list. A CVE record often comes out before any article. With both lists empty this source stays off: dozens of critical CVEs come out each day, mostly in products nobody here runs.

The KEV catalog is checked before the shortlist cut, so a dull headline on an exploited flaw keeps its place. That check only sees the title and RSS summary.

An alert needs the signal to belong to the story. News roundups are never urgent, and in an article with several CVEs only those in the title or the opening count. EPSS also ignores CVEs older than two years, because it stays high on them for years.

The `watchlist` signal is factual, so votes never adjust it.

## Corroboration

KEV and EPSS lag days behind a fresh disclosure. A critical, pre-authentication flaw in a product everyone runs can make every outlet's front page while neither catalog knows it yet. Java4Shell (CVE-2026-114938) did exactly that in November 2026: nine articles from six sources in a day, and no alert.

Each run counts how many distinct sources cover the same story. A story is identified by its CVEs, found in an article's title or opening, and by a flaw's nickname (Java4Shell, Heartbleed...) found in its title. An article listing more than three CVEs is a roundup, and corroborates none of them.

Three sources add 4 points, five add 6. The `corroborated` signal is factual: votes never adjust it.

With `URGENT_MIN_SOURCES` sources (3 by default), or `URGENT_MIN_SOURCES_OFFICIAL` (2) when one of them is an official advisory, an article becomes urgent when it reports exploitation, or when it describes remote code execution or an authentication bypass that is also critical: rated critical, reachable without authentication, or scored CVSS 9 or more. The alert still counts towards `URGENT_DAILY_MAX`, and an article that names an already-published flaw by its nickname doesn't trigger a second one.

## Alert order

Each alert has a tier, from KEV with ransomware down to the exceptional score. When the run finds more alerts than `URGENT_DAILY_MAX` leaves room for, the lowest tiers wait for the digest. The order: KEV with ransomware, KEV, exploitation of a watched product, exploitation reported by several sources, a critical flaw in a watched product, a critical flaw in widely deployed software, high EPSS, a critical flaw reported by several sources, exceptional score. The cap still counts alerts sent earlier in the day, so a serious alert late in the day can find no slot left. It is 3 by default.

From the critical flaw in a watched product down, nothing is exploited yet, and alerts are grouped by product: a product gets one a day, for its most severe flaw, which says how many others wait for the digest. Vendors fix in batches (Patch Tuesday, Cisco and Oracle bundles), and without this a single batch would take every slot. The alert's footer records the product (`#product:windows`), so the next run rebuilds the day's grouped products from Discord like everything else. Exploited flaws are never grouped: each one gets its own alert.

## Delay

Each published article records how long it took from its source's publication date to Discord, and the run's GitHub page sums it up. When an alert arrives late, this tells whether the runs were too sparse (the delay is long) or the rules missed the story (it reached the digest instead).

## Digest window

A one-shot run has no memory of the candidates earlier runs saw: the digest only knows what the feeds still list. When the last digest is further back than `MAX_AGE_HOURS`, the digest run reaches back to it, up to `DIGEST_MAX_AGE_HOURS`, so stories published just after it still compete. A feed only lists its latest entries, though: hourly runs remain what keeps them in reach.

## Security

Article text is treated as hostile from collection to publication. See [SECURITY.md](SECURITY.md).

## Feedback

User feedback is handled after publication.

```mermaid
flowchart LR
    DISCORD["Published article"]
    --> USER["Discord user"]
    --> FEEDBACK["feedback.py"]
```

Feedback is kept separate from the article processing stages so that user interaction does not directly alter the collection pipeline.

## Configuration

Runtime configuration is handled by `config.py`.

RSS sources are maintained separately in:

```text
feeds.yaml
```

This keeps source configuration out of the application logic and allows feeds to be modified without changing the processing modules.

## Tests

Tests are located in:

```text
tests/
├── test_categories.py
├── test_discord_rest.py
├── test_filters.py
├── test_pipeline.py
├── test_run_once.py
├── test_sources.py
├── test_state.py
└── test_summarizer.py
```

They focus on core processing and state across runs. `test_discord_rest.py` runs the real discord.py client against a local stand-in for the API.

## Deployment

The default deployment needs no server: `.github/workflows/watch.yml` schedules `run_once.py` twice an hour, though GitHub lets far fewer runs through (see the README's "Reliable hourly runs"). See [ADR-001](adr/001-serverless-hosting.md).

To keep the slash commands, `bot.py` can run on a server instead, through:

```text
Dockerfile
docker-compose.yml
```

The repository also contains a systemd service definition:

```text
cyberwatch.service
```

Automated tests are defined in:

```text
.github/workflows/tests.yml
```

The reasons behind this design are in [ADR-002](adr/002-project-architecture.md).

The architecture intentionally keeps each processing step isolated so that individual parts can be tested and modified without having to change the entire pipeline.
