"""
Candidate queue, daily quotas, urgent/digest arbitration.

Articles aren't published on arrival: they compete against each other and
only the best of the day make it out. See docs/ARCHITECTURE.md.
"""

from __future__ import annotations

import logging
import math
import re
import time
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from enrichment import extract_cves
from filters import find_watchlist_matches, named_flaws
from sources import NVD_SOURCE

log = logging.getLogger(__name__)

# News digests: they mention many stories, so they collect signals none of
# which is what the article is about.
ROUNDUP_RE = re.compile(
    r"\bthreatsday\b|\bweekly recap\b|\bweek in (review|security)\b|\bin other news\b"
    r"|\bround-?up\b|\+\s*\d+ more stories|\bbulletin d.actualit",
    re.IGNORECASE,
)
# How far into the text a CVE still counts as what the article is about.
LEAD_CHARS = 800
# EPSS stays high for years on old CVEs: on its own it says nothing new about
# them. KEV is different, a listing is news whatever the CVE's age.
EPSS_RECENT_YEARS = 2
# Signal names from filters.KEYWORD_SIGNALS, for the corroborated alert.
EXPLOITATION_SIGNALS = frozenset({"actively-exploited", "zero-day", "mass-exploitation"})
SEVERE_IMPACT_SIGNALS = frozenset({"remote-code-execution", "authentication-bypass"})
CRITICAL_SIGNALS = frozenset({"critical-severity", "unauthenticated"})


class CandidateQueue:
    """Queue of articles awaiting arbitration, deduplicated by URL."""

    def __init__(self, ttl_hours: int = 36):
        self.ttl_seconds = ttl_hours * 3600
        self._items: dict[str, tuple[object, float]] = {}  # url_hash -> (article, ts)

    def __len__(self) -> int:
        return len(self._items)

    def add(self, article, key: str) -> bool:
        """
        Adds or updates a candidate. Returns True if it's new.

        An article already in the queue has its score refreshed: the
        content may have been enriched in the meantime (added to KEV, EPSS
        score going up), and it's the most recent score that should decide.
        """
        is_new = key not in self._items
        if not is_new:
            previous, first_seen = self._items[key]
            if getattr(article, "score", 0) >= getattr(previous, "score", 0):
                self._items[key] = (article, first_seen)  # keep the original entry time
            return False
        self._items[key] = (article, time.time())
        return True

    def purge(self, max_age_hours: int | None = None) -> int:
        """Removes candidates too old to still be newsworthy."""
        ttl = (max_age_hours * 3600) if max_age_hours else self.ttl_seconds
        cutoff = time.time() - ttl
        expired = [k for k, (_, ts) in self._items.items() if ts < cutoff]
        for key in expired:
            del self._items[key]
        return len(expired)

    def remove(self, keys: list[str]) -> None:
        for key in keys:
            self._items.pop(key, None)

    def ranked(self) -> list[tuple[str, object]]:
        """Candidates sorted by descending score, best first."""
        return [
            (key, article)
            for key, (article, _) in sorted(
                self._items.items(),
                key=lambda item: getattr(item[1][0], "score", 0),
                reverse=True,
            )
        ]

    def top_scores(self, count: int = 5) -> list[int]:
        return [getattr(a, "score", 0) for _, a in self.ranked()[:count]]


class DailyBudget:
    """
    Tracks what's been published today and decides when the digest is due.

    The day is computed in the user's timezone, not UTC: a digest "at 8am"
    must land at 8am local time, including during daylight saving shifts.
    """

    def __init__(self, timezone_name: str = "Europe/Paris", digest_hour: int = 8):
        try:
            self.tz = ZoneInfo(timezone_name)
        except Exception:
            log.warning("Unknown timezone %r, falling back to UTC", timezone_name)
            self.tz = timezone.utc
        self.digest_hour = digest_hour
        self._last_digest_date: str | None = None
        self._last_digest_ts: float | None = None
        # Keyed by (kind, date): shared trimming logic for every daily
        # counter (urgent alerts, KEV escalations, and whatever comes next)
        # instead of one hand-duplicated dict per kind.
        self._daily_counts: dict[tuple[str, str], int] = {}
        self._urgent_products: dict[str, set[str]] = {}

    # ------------------------------------------------------------------ #
    def now(self) -> datetime:
        return datetime.now(tz=self.tz)

    def today_key(self, moment: datetime | None = None) -> str:
        return (moment or self.now()).strftime("%Y-%m-%d")

    def _count_today(self, kind: str, moment: datetime | None = None) -> int:
        return self._daily_counts.get((kind, self.today_key(moment)), 0)

    def _note(self, kind: str, count: int = 1, moment: datetime | None = None) -> None:
        key = (kind, self.today_key(moment))
        self._daily_counts[key] = self._daily_counts.get(key, 0) + count
        # Keep only a few days of history per kind.
        dates = sorted({d for k, d in self._daily_counts if k == kind})
        for old in dates[:-7]:
            del self._daily_counts[(kind, old)]

    # --- Digest ---
    @property
    def last_digest_date(self) -> str | None:
        return self._last_digest_date

    @property
    def last_digest_ts(self) -> float | None:
        return self._last_digest_ts

    def note_digest(self, moment: datetime | None = None) -> None:
        moment = moment or self.now()
        self._last_digest_date = self.today_key(moment)
        self._last_digest_ts = moment.timestamp()

    def note_digest_from_timestamp(self, ts: float) -> None:
        """Used during startup priming, by re-reading Discord history."""
        date_key = self.today_key(datetime.fromtimestamp(ts, tz=self.tz))
        if self._last_digest_date is None or date_key > self._last_digest_date:
            self._last_digest_date = date_key
        if self._last_digest_ts is None or ts > self._last_digest_ts:
            self._last_digest_ts = ts

    def digest_due(self, moment: datetime | None = None) -> bool:
        """
        True if today's digest should go out now.

        Publishes as soon as the target hour is reached or passed: if the
        VPS was down at 8am, the digest goes out on the first cycle after
        restart instead of being skipped for the day.
        """
        moment = moment or self.now()
        if moment.hour < self.digest_hour:
            return False
        return self._last_digest_date != self.today_key(moment)

    def digest_window_hours(self, default: int, cap: int, moment: datetime | None = None) -> int:
        """
        How far back the digest's collection reaches.

        Normally `default`. When the last digest is further back, the window
        stretches to it, up to `cap`, so the stories published just after
        that digest still get their chance.
        """
        if self._last_digest_ts is None:
            return default
        moment = moment or self.now()
        since = (moment.timestamp() - self._last_digest_ts) / 3600
        return max(default, min(cap, math.ceil(since)))

    def next_digest_at(self, moment: datetime | None = None) -> datetime:
        moment = moment or self.now()
        target = moment.replace(
            hour=self.digest_hour, minute=0, second=0, microsecond=0
        )
        if moment >= target and self._last_digest_date == self.today_key(moment):
            target += timedelta(days=1)
        elif moment >= target:
            return moment  # overdue: due immediately
        return target

    # --- Urgent alerts ---
    def urgent_count_today(self, moment: datetime | None = None) -> int:
        return self._count_today("urgent", moment)

    def note_urgent(self, count: int = 1, moment: datetime | None = None) -> None:
        self._note("urgent", count, moment)

    def note_urgent_from_timestamp(self, ts: float) -> None:
        self._note("urgent", 1, datetime.fromtimestamp(ts, tz=self.tz))

    def urgent_slots_left(self, daily_max: int) -> int:
        return max(0, daily_max - self.urgent_count_today())

    # --- Products already alerted today (grouped alerts) ---
    def note_urgent_product(self, product: str, moment: datetime | None = None) -> None:
        day = self.today_key(moment)
        self._urgent_products.setdefault(day, set()).add(product.lower())
        for old in sorted(self._urgent_products)[:-7]:
            del self._urgent_products[old]

    def note_urgent_product_from_timestamp(self, ts: float, product: str) -> None:
        """Used during startup priming, by re-reading Discord history."""
        self.note_urgent_product(product, datetime.fromtimestamp(ts, tz=self.tz))

    def urgent_products_today(self, moment: datetime | None = None) -> frozenset[str]:
        return frozenset(self._urgent_products.get(self.today_key(moment), ()))

    # --- KEV retrospective escalations ---
    def kev_escalation_count_today(self, moment: datetime | None = None) -> int:
        return self._count_today("kev_escalation", moment)

    def note_kev_escalation(self, count: int = 1, moment: datetime | None = None) -> None:
        self._note("kev_escalation", count, moment)

    def note_kev_escalation_from_timestamp(self, ts: float) -> None:
        """Used during startup priming, by re-reading Discord history."""
        self._note("kev_escalation", 1, datetime.fromtimestamp(ts, tz=self.tz))

    def kev_escalation_slots_left(self, daily_max: int) -> int:
        return max(0, daily_max - self.kev_escalation_count_today())


def distinct_stories(articles: list, covered_cves=(), covered_titles=()) -> list:
    """
    Keeps one article per story, given articles sorted best first.

    Outlets word their headlines differently, so title similarity misses
    them, but the CVE gives the story away. An article only drops out if it
    brings no new CVE: `covered_cves` are the ones already published.

    An article without any CVE drops out when its title names a flaw
    (Java4Shell...) already in a published title, `covered_titles`, or in a
    better article of this batch. Other articles without a CVE always stay.
    """
    covered = {cve.upper() for cve in covered_cves}
    covered_names = set().union(*(named_flaws(title) for title in covered_titles))
    kept = []
    for article in articles:
        cves = {cve.upper() for cve in getattr(article, "cves", None) or []}
        names = named_flaws(article.title)
        if cves and cves <= covered:
            continue
        if not cves and names and names <= covered_names:
            continue
        covered |= cves
        covered_names |= names
        kept.append(article)
    return kept


def shortlist(candidates: list, limit: int, in_kev) -> list:
    """
    Keeps the best `limit` candidates, KEV-listed ones first.

    Only sees the title and RSS summary, so it can't catch a CVE named further
    down the article.
    """
    listed = [a for a in candidates if in_kev(extract_cves(a.title, a.content))]
    others = [a for a in candidates if a not in listed]
    return (listed + others)[:limit]


def lead_cves(article) -> list[str]:
    """The CVEs the article is about, rather than ones it mentions in passing."""
    cves = getattr(article, "cves", None) or []
    head = f"{article.title} {article.content[:LEAD_CHARS]}".upper()
    return [cve for cve in cves if cve.upper() in head]


def _lead_epss(article, lead: list[str]) -> float | None:
    """Highest EPSS among the article's own, recent CVEs."""
    oldest = datetime.now(tz=timezone.utc).year - EPSS_RECENT_YEARS
    scores = getattr(article, "epss_scores", None) or {}
    return max(
        (scores[cve] for cve in lead if cve in scores and int(cve.split("-")[1]) >= oldest),
        default=None,
    )


# Urgency tiers, most severe first. When there are more alerts than the daily
# cap allows, the lowest tier waits for the digest.
TIER_KEV_RANSOMWARE = 0
TIER_KEV = 1
TIER_WATCHED_EXPLOITED = 2
TIER_CORROBORATED_EXPLOITED = 3
TIER_WATCHED_CRITICAL = 4
TIER_CORE_CRITICAL = 5
TIER_EPSS = 6
TIER_CORROBORATED_CRITICAL = 7
TIER_SCORE = 8


def _critical_flaw(article, signals: set[str]) -> bool:
    """Remote takeover with no login, or rated critical: the flaws that can't wait."""
    cvss = getattr(article, "cvss_max", None)
    critical = bool(CRITICAL_SIGNALS & signals) or (cvss is not None and cvss >= 9.0)
    return bool(SEVERE_IMPACT_SIGNALS & signals) and critical


def subject_text(article) -> str:
    """
    Where an article names what it is about.

    An NVD record names its product in its first sentence, the title here,
    and further down the components it touches: "nginx", "Active Directory".
    """
    if article.source == NVD_SOURCE:
        return article.title
    return f"{article.title} {article.content[:LEAD_CHARS]}"


def core_products(article, settings) -> list[str]:
    """
    Widely deployed software the article is about: named in its title or
    opening, not in passing further down.
    """
    terms = getattr(settings, "core_products", None) or []
    if not terms:
        return []
    return find_watchlist_matches(subject_text(article), terms)


def urgency(article, settings) -> tuple[int, str] | None:
    """
    Decides whether an article warrants immediate publication, outside the quota.

    Criteria rely on authoritative sources rather than journalistic
    language: an alert that fires too often stops being an alert.

    Returns (tier, human-readable reason), lowest tier most severe, or None.
    """
    # A roundup's signals belong to a dozen different stories. It can still
    # reach the digest, on its score.
    if ROUNDUP_RE.search(article.title):
        return None

    lead = lead_cves(article)
    signals = set(getattr(article, "signals", None) or [])
    watched = getattr(article, "watch_matches", None)

    # 1. Listed in the CISA KEV catalog = confirmed exploitation in the
    #    wild. The strongest signal available for free. An article's only
    #    CVE counts wherever it sits: better a spare alert than a missed one.
    kev_cves = getattr(article, "kev_cves", None) or []
    if len(getattr(article, "cves", None) or []) > 1:
        kev_cves = [cve for cve in kev_cves if cve in lead]
    if kev_cves:
        cve = kev_cves[0]
        if getattr(article, "kev_ransomware", False):
            return TIER_KEV_RANSOMWARE, f"{cve} in the CISA KEV catalog — known ransomware campaign"
        return TIER_KEV, f"{cve} in the CISA KEV catalog — confirmed exploitation"

    # 2. Exploitation reported on a product you run. Press wording alone
    #    isn't enough elsewhere, but here it can't wait for a catalog.
    if watched and ("actively-exploited" in signals or "zero-day" in signals):
        return TIER_WATCHED_EXPLOITED, f"{watched[0]} is on your watchlist — exploitation reported"

    # 3. A severe flaw several sources report at once. KEV and EPSS lag days
    #    behind a disclosure like this, and waiting for them means hearing
    #    about it last. Several outlets on one story is what makes press
    #    wording trustworthy here. An official advisory among them vouches
    #    for the story, so fewer outlets are needed.
    sources = getattr(article, "corroboration", 1)
    official = getattr(article, "corroboration_official", False)
    needed = settings.urgent_min_sources_official if official else settings.urgent_min_sources
    corroborated = sources >= needed
    by_sources = f"{sources} sources" + (", one of them official" if official else "")
    if corroborated and EXPLOITATION_SIGNALS & signals:
        return TIER_CORROBORATED_EXPLOITED, f"exploitation reported by {by_sources}"

    # 4. A critical, remotely reachable flaw in a product you run. Nothing is
    #    exploited yet, but by the time a catalog says so it's too late to
    #    patch first.
    critical = _critical_flaw(article, signals)
    if watched and critical:
        return TIER_WATCHED_CRITICAL, f"{watched[0]} is on your watchlist — critical flaw, patch before it is exploited"

    # 5. The same in software nearly everyone runs (products.yaml), for a
    #    watch that stays global: it's everyone's problem.
    core = core_products(article, settings) if critical else []
    if core:
        return TIER_CORE_CRITICAL, f"{core[0]} is widely deployed — critical flaw, patch before it is exploited"

    # 6. Very high EPSS: exploitation judged highly likely within 30 days.
    epss = _lead_epss(article, lead)
    if epss is not None and epss >= settings.urgent_epss_threshold:
        return TIER_EPSS, f"EPSS {epss:.0%} — exploitation highly likely within 30 days"

    if corroborated and critical:
        return TIER_CORROBORATED_CRITICAL, f"critical flaw reported by {by_sources}, before any exploitation catalog"

    # 7. Safety net: exceptional score, well above the usual threshold.
    #    Covers CVE-less stories (major compromise, supply-chain incident)
    #    that no catalog would otherwise catch.
    if getattr(article, "score", 0) >= settings.urgent_score_threshold:
        return TIER_SCORE, f"exceptional relevance score ({article.score})"

    return None


def is_urgent(article, settings) -> tuple[bool, str]:
    """(urgent, reason): urgency() without the tier."""
    found = urgency(article, settings)
    return (True, found[1]) if found else (False, "")


# From this tier down, nothing is exploited yet: alerts on one product are
# grouped, so a vendor's batch of fixes (Patch Tuesday...) takes one slot.
FIRST_GROUPED_TIER = TIER_WATCHED_CRITICAL


def alert_product(article, settings) -> str | None:
    """The product an alert is about, for grouping: watchlist first."""
    watched = getattr(article, "watch_matches", None) or []
    found = watched or core_products(article, settings)
    return found[0].lower() if found else None


def most_urgent(
    articles: list,
    settings,
    slots: int,
    grouped_today=frozenset(),
    covered_cves=(),
    covered_titles=(),
) -> list[tuple[object, str]]:
    """
    The `slots` most severe alerts among `articles`, as (article, reason).

    Ranked by tier before the cap applies: a flaw on a product you run must
    not lose its slot to an article that only scored high. Within a tier,
    the given order (best score first) decides.

    Below the exploitation tiers, a product gets one alert a day: the most
    severe of its flaws, which names how many others wait for the digest.
    `grouped_today` holds the products that already had theirs. A chosen
    article carries its product in `alert_product`, for the Discord record.

    One article per story, as in distinct_stories(), but picked by tier
    rather than score: the outlet with the best score may word the story
    too vaguely for an alert ("gain root privileges") while another names
    the pre-auth remote takeover.
    """
    if slots <= 0:
        return []
    flagged = []
    for position, article in enumerate(articles):
        found = urgency(article, settings)
        if found:
            flagged.append((found[0], position, article, found[1]))
    flagged.sort(key=lambda item: (item[0], item[1]))
    kept = {
        id(article)
        for article in distinct_stories([item[2] for item in flagged], covered_cves, covered_titles)
    }
    flagged = [item for item in flagged if id(item[2]) in kept]

    chosen: list[dict] = []
    by_product: dict[str, dict] = {}
    for tier, _, article, reason in flagged:
        product = alert_product(article, settings) if tier >= FIRST_GROUPED_TIER else None
        if product in grouped_today:
            continue
        if product in by_product:
            by_product[product]["others"] += 1
            continue
        if len(chosen) >= slots:
            continue
        entry = {"article": article, "reason": reason, "product": product, "others": 0}
        chosen.append(entry)
        if product:
            by_product[product] = entry

    result = []
    for entry in chosen:
        article, reason, product = entry["article"], entry["reason"], entry["product"]
        if entry["others"]:
            reason += (
                f" · {entry['others']} other critical flaw(s) in {product} today,"
                " grouped into this alert: see the digest"
            )
        article.alert_product = product
        result.append((article, reason))
    return result
