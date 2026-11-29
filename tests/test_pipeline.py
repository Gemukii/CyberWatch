import asyncio
import time

import pytest

import publisher
import sources
from pipeline import Pipeline
from filters import score_article
from selection import distinct_stories, is_urgent, most_urgent, shortlist
from sources import Article, FeedResult
from state import url_hash
from summarizer import QuotaExceeded, Summary

from helpers import FakeChannel, make_settings, message

CVE = "CVE-2026-1111"


def article(title="Vendor patches flaw in product", url="https://example.com/a", score=20):
    return Article(
        title=title,
        url=url,
        source="Test",
        source_weight=10,
        summary="A long enough description of the vulnerability. " * 8,
        published_ts=time.time(),
        score=score,
    )


@pytest.fixture
def no_feeds(monkeypatch):
    """A quiet cycle: the feeds answer, but carry nothing new."""
    async def fetch(*args, **kwargs):
        return [], [FeedResult(name="feed", articles=[])]

    monkeypatch.setattr(sources, "fetch_all_feeds", fetch)


def serving(monkeypatch, articles):
    async def fetch(*args, **kwargs):
        return list(articles), [FeedResult(name="feed", articles=list(articles))]

    monkeypatch.setattr(sources, "fetch_all_feeds", fetch)


def primed(channel, settings=None) -> Pipeline:
    pipe = Pipeline(settings or make_settings())
    asyncio.run(pipe.state.prime_from_channel(channel, budget=pipe.budget))
    return pipe


def load_kev(pipe, *cves):
    """Stands in for the catalog download."""
    async def ensure():
        pipe.enricher._kev = {cve: False for cve in cves}

    pipe.enricher.ensure_kev = ensure


def test_kev_escalation_is_not_sent_again_by_the_next_run(no_feeds):
    """Each run starts from Discord history alone."""
    published = publisher.build_embed(
        Article(title="t", url="https://example.com/a", source="s", cves=[CVE]),
        Summary(title="t", bullets=["b"], severity="High", cves=[CVE]),
    )
    channel = FakeChannel([message(published)])

    first = primed(channel)
    load_kev(first, CVE)
    report = asyncio.run(first.run_cycle(channel))
    assert report["kev_escalations"] == 1

    second = primed(channel)
    load_kev(second, CVE)
    report = asyncio.run(second.run_cycle(channel))
    assert report["kev_escalations"] == 0


def test_kev_daily_cap_holds_across_runs(no_feeds):
    settings = make_settings(kev_retro_max_per_day=1)
    cves = ["CVE-2026-0001", "CVE-2026-0002"]
    published = publisher.build_embed(
        Article(title="t", url="https://example.com/a", source="s", cves=cves),
        Summary(title="t", bullets=["b"], severity="High", cves=cves),
    )
    channel = FakeChannel([message(published)])

    first = primed(channel, settings)
    load_kev(first, *cves)
    assert asyncio.run(first.run_cycle(channel))["kev_escalations"] == 1

    second = primed(channel, settings)
    load_kev(second, *cves)
    assert asyncio.run(second.run_cycle(channel))["kev_escalations"] == 0


def test_kev_catalog_is_loaded_on_a_quiet_cycle(no_feeds):
    channel = FakeChannel()
    pipe = primed(channel)
    pipe.state.mark_published("https://example.com/a", "t", cves=[CVE])
    calls = []

    async def ensure():
        calls.append(True)

    pipe.enricher.ensure_kev = ensure
    asyncio.run(pipe.run_cycle(channel))

    assert calls


def test_failed_digest_stays_due(monkeypatch):
    serving(monkeypatch, [article()])
    settings = make_settings(digest_hour=0)
    pipe = primed(FakeChannel(), settings)
    channel = FakeChannel(fail_send=True)

    report = asyncio.run(pipe.run_cycle(channel))

    assert report["digest"] == 0
    assert pipe.budget.digest_due()


def test_empty_digest_is_not_retried_later_the_same_day(no_feeds):
    settings = make_settings(digest_hour=0)
    channel = FakeChannel()
    pipe = primed(channel, settings)

    asyncio.run(pipe.run_cycle(channel))

    assert not pipe.budget.digest_due()


def test_published_article_leaves_the_queue(monkeypatch):
    item = article()
    serving(monkeypatch, [item])
    settings = make_settings(digest_hour=0)
    channel = FakeChannel()
    pipe = primed(channel, settings)

    report = asyncio.run(pipe.run_cycle(channel))

    assert report["digest"] == 1
    assert pipe.state.is_known(item.url)
    assert url_hash(item.url) not in dict(pipe.queue.ranked())


def kev_article(url, score=30, cve=CVE):
    item = article(title=f"Story at {url}", url=url, score=score)
    item.cves = [cve]
    item.kev_cves = [cve]
    return item


def queued(pipe, *articles):
    for item in articles:
        pipe.queue.add(item, url_hash(item.url))


def test_one_cve_covered_by_two_outlets_is_one_alert(no_feeds):
    channel = FakeChannel()
    pipe = primed(channel, make_settings(digest_hour=23))
    queued(pipe, kev_article("https://a.example/1", 40), kev_article("https://b.example/2", 20))
    load_kev(pipe, CVE)

    report = asyncio.run(pipe.run_cycle(channel))

    assert report["urgent"] == 1
    assert [e.url for e in channel.sent if e.url] == ["https://a.example/1"]


def test_second_outlet_is_not_alerted_on_the_next_run(no_feeds):
    settings = make_settings(digest_hour=23)
    channel = FakeChannel()
    first = primed(channel, settings)
    queued(first, kev_article("https://a.example/1"))
    load_kev(first, CVE)
    asyncio.run(first.run_cycle(channel))

    second = primed(channel, settings)
    queued(second, kev_article("https://b.example/2"))
    load_kev(second, CVE)
    report = asyncio.run(second.run_cycle(channel))

    assert report["urgent"] == 0


def test_cve_published_as_kev_is_never_escalated(no_feeds):
    """It was reported as exploited from the start."""
    settings = make_settings(digest_hour=23)
    channel = FakeChannel()
    same_run = primed(channel, settings)
    queued(same_run, kev_article("https://a.example/1"))
    load_kev(same_run, CVE)
    asyncio.run(same_run.run_cycle(channel))
    assert same_run.state.pending_kev_escalations([CVE]) == []

    next_run = primed(channel, settings)
    load_kev(next_run, CVE)
    report = asyncio.run(next_run.run_cycle(channel))

    assert report["kev_escalations"] == 0


def test_articles_without_cve_are_never_merged():
    first, second = article(url="https://a.example/1"), article(url="https://b.example/2")

    assert distinct_stories([first, second], ["CVE-2026-0001"]) == [first, second]


def test_article_with_a_new_cve_stays():
    item = article()
    item.cves = [CVE, "CVE-2026-2222"]

    assert distinct_stories([item], [CVE]) == [item]


def test_reported_exploitation_on_a_watched_product_is_urgent():
    item = Article(title="Fortinet zero-day", url="https://example.com/z", source="Test")
    score_article(item, watchlist=["fortinet"])

    urgent, reason = is_urgent(item, make_settings())

    assert urgent
    assert "fortinet" in reason


def test_reported_exploitation_elsewhere_waits_for_the_digest():
    item = Article(title="Fortinet zero-day", url="https://example.com/z", source="Test")
    score_article(item, watchlist=["cisco"])

    assert is_urgent(item, make_settings()) == (False, "")


def refusing_ai(monkeypatch, pipe):
    """Gemini gives up on every article, as it does when out of quota."""
    async def refuse(session, item):
        raise QuotaExceeded("Gemini unreachable", status="HTTP 429")

    monkeypatch.setattr(pipe.summarizer, "_summarize_one", refuse)


def test_digest_goes_out_without_ai_when_gemini_refuses(monkeypatch):
    serving(monkeypatch, [article()])
    settings = make_settings(ai_provider="gemini", digest_hour=0, enable_urgent=False)
    channel = FakeChannel()
    pipe = primed(channel, settings)
    refusing_ai(monkeypatch, pipe)

    report = asyncio.run(pipe.run_cycle(channel))

    assert report["digest"] == 1
    assert report["degraded"] == 1
    assert report["deferred"] == 0
    assert "without AI" in channel.sent[0].description
    assert not pipe.budget.digest_due()
    assert pipe.summarizer.last_failure == "gemini: HTTP 429"


def test_digest_can_still_wait_for_the_ai(monkeypatch):
    serving(monkeypatch, [article()])
    settings = make_settings(
        ai_provider="gemini", digest_hour=0, digest_degrade_on_quota=False
    )
    channel = FakeChannel()
    pipe = primed(channel, settings)
    refusing_ai(monkeypatch, pipe)

    report = asyncio.run(pipe.run_cycle(channel))

    assert report["digest"] == 0
    assert report["deferred"] == 1
    assert pipe.budget.digest_due()


def test_urgent_alert_waits_for_the_ai(monkeypatch):
    serving(monkeypatch, [article()])
    settings = make_settings(
        ai_provider="gemini", digest_hour=23, urgent_score_threshold=1
    )
    channel = FakeChannel()
    pipe = primed(channel, settings)
    pipe.budget.note_digest()
    refusing_ai(monkeypatch, pipe)

    report = asyncio.run(pipe.run_cycle(channel))

    assert report["urgent"] == 0
    assert report["deferred"] == 1
    assert channel.sent == []


def summary(severity="High", generated_by="gemini"):
    return Summary(title="A title", bullets=["A point"], severity=severity, generated_by=generated_by)


def test_urgent_reason_comes_first_and_footer_stays_short():
    item = article()
    item.category = "Vulnerability"
    item.category_tags = ["RCE"]
    item.signals = ["zero-day"]

    embed = publisher.build_embed(item, summary(), urgent_reason="in the KEV catalog")

    assert embed.fields[0].value == "in the KEV catalog"
    assert [f.name for f in embed.fields[1:3]] == ["Severity", "Category"]
    assert embed.footer.text == "Score 20 · sig:zero-day · #urgent"


def test_header_lists_what_follows():
    embed = publisher.build_header_embed(
        [(article(), summary("Critical"))], "gemini", candidates=9
    )

    assert "out of 9 candidates" in embed.description
    assert "🔴 A title" in embed.description
    assert "without AI" not in embed.description
    assert embed.footer.text.endswith("#digest")


def in_catalog(*cves):
    return lambda found: [cve for cve in found if cve in cves]


def test_kev_listed_article_survives_the_shortlist_cut():
    dull = article(title=f"Vendor notes {CVE}", url="https://a.example/1", score=3)
    loud = [article(url=f"https://b.example/{i}", score=30) for i in range(3)]

    kept = shortlist(loud + [dull], 2, in_catalog(CVE))

    assert kept[0] is dull
    assert len(kept) == 2


def test_roundup_is_never_urgent():
    item = article(title="ThreatsDay: RCE, Breaches + 17 More Stories", score=99)
    item.cves = item.kev_cves = [CVE]

    assert is_urgent(item, make_settings()) == (False, "")


def test_kev_cve_mentioned_in_passing_is_not_urgent():
    item = article(score=10)
    item.summary = f"Patch for {CVE}. " + "Long explanation. " * 60 + "Unlike CVE-2026-2222."
    item.cves = [CVE, "CVE-2026-2222"]
    item.kev_cves = ["CVE-2026-2222"]

    assert is_urgent(item, make_settings()) == (False, "")


def test_article_about_a_kev_cve_is_urgent():
    item = article(score=10)
    item.summary = "Unrelated. " * 5 + f"Attackers exploit {CVE} and CVE-2026-2222."
    item.cves = [CVE, "CVE-2026-2222"]
    item.kev_cves = [CVE]

    assert is_urgent(item, make_settings())[0]


def test_high_epss_needs_a_recent_cve():
    year = time.gmtime().tm_year
    old, recent = "CVE-2016-6210", f"CVE-{year}-1234"
    item = article(score=10)
    item.summary = f"{old} is back."
    item.cves = [old]
    item.epss_scores = {old: 0.9}

    assert is_urgent(item, make_settings()) == (False, "")

    item.summary = f"{recent} is exploited."
    item.cves = [recent]
    item.epss_scores = {recent: 0.9}

    assert is_urgent(item, make_settings())[0]


def test_feed_without_recent_entries_is_reported(monkeypatch):
    quiet = article(url="https://a.example/old")
    quiet.published_ts = time.time() - 90 * 86400

    async def fetch(*args, **kwargs):
        return [], [
            FeedResult(name="dead", articles=[quiet]),
            FeedResult(name="empty"),
            FeedResult(name="alive", articles=[article()]),
            FeedResult(name="broken", error="HTTP 500"),
        ]

    monkeypatch.setattr(sources, "fetch_all_feeds", fetch)
    pipe = primed(FakeChannel(), make_settings(digest_hour=23))

    asyncio.run(pipe.collect({}))

    assert pipe.stale_feeds == ["dead", "empty"]
    assert pipe.failed_feeds == ["broken"]


# --- Corroborated alerts ---

def critical_article(sources=3, url="https://example.com/j"):
    item = Article(
        title="Critical Java4Shell flaw allows remote code execution",
        url=url,
        source="Test",
        summary="A long enough description of the vulnerability. " * 8,
    )
    item.corroboration = sources
    score_article(item)
    return item


def test_critical_flaw_reported_widely_is_urgent_before_kev():
    urgent, reason = is_urgent(critical_article(sources=3), make_settings())

    assert urgent
    assert "3 sources" in reason


def test_critical_flaw_from_one_source_waits_for_the_digest():
    assert is_urgent(critical_article(sources=2), make_settings()) == (False, "")


def test_reported_exploitation_from_several_sources_is_urgent():
    item = Article(title="Vendor zero-day hits appliances", url="https://example.com/z", source="Test")
    item.corroboration = 4
    score_article(item)

    assert is_urgent(item, make_settings())[0]


def test_nickname_already_published_is_not_alerted_again():
    first = critical_article(url="https://a.example/1")
    again = critical_article(url="https://b.example/2")

    assert distinct_stories([again], covered_titles=["critical java4shell flaw"]) == []
    assert distinct_stories([first, again]) == [first]


# --- Digest window ---

def test_late_digest_reaches_back_to_the_previous_one():
    from datetime import datetime, timedelta, timezone
    from selection import DailyBudget

    budget = DailyBudget("UTC", digest_hour=8)
    now = datetime(2026, 11, 18, 9, 30, tzinfo=timezone.utc)

    assert budget.digest_window_hours(24, 48, now) == 24  # nothing known yet

    budget.note_digest(now - timedelta(hours=25, minutes=30))
    assert budget.digest_window_hours(24, 48, now) == 26

    budget.note_digest_from_timestamp((now - timedelta(days=4)).timestamp())
    assert budget.digest_window_hours(24, 48, now) == 26  # the latest digest counts

    stale = DailyBudget("UTC", digest_hour=8)
    stale.note_digest(now - timedelta(days=4))
    assert stale.digest_window_hours(24, 48, now) == 48


def test_digest_run_collects_since_the_previous_digest(monkeypatch):
    from datetime import timedelta

    asked = []

    async def fetch(feeds, max_age_hours, *args, **kwargs):
        asked.append(max_age_hours)
        return [], [FeedResult(name="feed", articles=[])]

    monkeypatch.setattr(sources, "fetch_all_feeds", fetch)
    pipe = primed(FakeChannel(), make_settings(digest_hour=0, max_age_hours=24))
    pipe.budget.note_digest(pipe.budget.now() - timedelta(hours=29, minutes=30))

    asyncio.run(pipe.run_cycle(FakeChannel()))

    assert asked == [30]


# --- Critical flaws on watched products ---

NFS_TITLE = 'CVE-2026-99362: Pre-auth heap overflow in the Linux NFS server "NFS2ROOT"'
NFS_BODY = (
    "Any Linux host serving NFSv4.1 or 4.2 on a reachable tcp/2049. One TCP "
    "connection writes past a kernel heap object; chained, that gives a root shell. "
) * 3


def watched_flaw(title=NFS_TITLE, body=NFS_BODY, watchlist=("linux",)):
    item = Article(title=title, url="https://seclists.org/oss-sec/2026/q4/915", source="oss_security", summary=body)
    score_article(item, watchlist=list(watchlist))
    return item


def test_critical_flaw_on_a_watched_product_is_urgent_before_any_exploitation():
    urgent, reason = is_urgent(watched_flaw(), make_settings())

    assert urgent
    assert "linux" in reason


def test_critical_flaw_on_an_unwatched_product_waits():
    assert is_urgent(watched_flaw(watchlist=["fortinet"]), make_settings()) == (False, "")


def test_minor_flaw_on_a_watched_product_waits():
    item = watched_flaw(title="Linux kernel fixes local information leak", body="A local user can read memory. " * 10)

    assert is_urgent(item, make_settings()) == (False, "")


def test_an_official_source_lowers_the_corroboration_bar():
    item = critical_article(sources=2)
    item.corroboration_official = True

    urgent, reason = is_urgent(item, make_settings())

    assert urgent
    assert "official" in reason


def test_the_most_severe_alert_takes_the_last_slot():
    high_score = article(title="Major breach at a retailer", url="https://example.com/b", score=40)
    high_score.signals = []
    watched = watched_flaw()
    watched.score = 25

    chosen = most_urgent([high_score, watched], make_settings(), slots=1)

    assert [a for a, _ in chosen] == [watched]


# --- NVD and delays ---

def nvd_entry(title, url):
    return Article(
        title=title, url=url, source=sources.NVD_SOURCE, source_weight=6, source_type="official",
        summary="A remote unauthenticated attacker can execute arbitrary code. CVSS 3.1 9.8. " * 4,
        published_ts=time.time(),
    )


def test_nvd_entries_are_kept_only_for_watched_products(monkeypatch):
    serving(monkeypatch, [])
    watched = nvd_entry("CVE-2026-0001: Fortinet FortiOS heap overflow", "https://nvd.example/1")
    other = nvd_entry("CVE-2026-0002: Tenda router overflow", "https://nvd.example/2")

    async def nvd(*args, **kwargs):
        return FeedResult(name=sources.NVD_SOURCE, articles=[watched, other])

    monkeypatch.setattr(sources, "fetch_nvd_critical", nvd)
    pipe = Pipeline(make_settings(enable_nvd_feed=True, watchlist=["fortinet"]))
    report = {"fetched": 0, "queued": 0, "queue_size": 0}

    retained = asyncio.run(pipe.collect(report))

    assert [a.url for a in retained] == [watched.url]


def test_published_articles_report_their_delay(monkeypatch):
    item = article()
    item.published_ts = time.time() - 5 * 3600
    serving(monkeypatch, [item])
    pipe = primed(FakeChannel(), make_settings(digest_hour=0))

    report = asyncio.run(pipe.run_cycle(FakeChannel()))

    assert report["delays"][0]["hours"] == pytest.approx(5, abs=0.1)
    assert report["delays"][0]["urgent"] is False


# --- Widely deployed software (products.yaml) ---

def test_critical_flaw_in_widely_deployed_software_is_urgent_without_a_watchlist():
    item = watched_flaw(watchlist=[])

    urgent, reason = is_urgent(item, make_settings(core_products=["linux", "openssh"]))

    assert urgent
    assert "linux is widely deployed" in reason


def test_widely_deployed_software_named_in_passing_does_not_count():
    body = "A heap overflow gives a root shell to any unauthenticated user. " * 14 + "It also runs on Linux."
    item = watched_flaw(title="Pre-auth flaw in an obscure router", body=body, watchlist=[])

    assert is_urgent(item, make_settings(core_products=["linux"])) == (False, "")


def test_widely_deployed_software_never_changes_the_score():
    scored = watched_flaw(watchlist=[])

    assert "watchlist" not in scored.signals


def test_a_minor_flaw_in_widely_deployed_software_waits():
    item = watched_flaw(title="Linux kernel fixes local information leak", body="A local user can read memory. " * 10, watchlist=[])

    assert is_urgent(item, make_settings(core_products=["linux"])) == (False, "")


def test_nvd_entries_get_through_for_widely_deployed_software(monkeypatch):
    serving(monkeypatch, [])
    core = nvd_entry("CVE-2026-0003: Cisco IOS XE web UI flaw", "https://nvd.example/3")
    other = nvd_entry("CVE-2026-0004: Tenda router overflow", "https://nvd.example/4")

    async def nvd(*args, **kwargs):
        return FeedResult(name=sources.NVD_SOURCE, articles=[core, other])

    monkeypatch.setattr(sources, "fetch_nvd_critical", nvd)
    pipe = Pipeline(make_settings(enable_nvd_feed=True, watchlist=[], core_products=["cisco"]))

    retained = asyncio.run(pipe.collect({"fetched": 0, "queued": 0, "queue_size": 0}))

    assert [a.url for a in retained] == [core.url]


# --- Grouped alerts ---

def windows_flaw(n):
    item = Article(
        title=f"CVE-2026-50{n:02d}: Windows component remote code execution flaw",
        url=f"https://nvd.example/w{n}",
        source=sources.NVD_SOURCE,
        source_type="official",
        summary="Allows an unauthenticated remote attacker to execute arbitrary code. CVSS 3.1 9.8. " * 4,
    )
    score_article(item)
    return item


CORE = make_settings(core_products=["windows", "cisco", "microsoft exchange"])


def test_flaws_in_one_product_share_one_alert():
    flaws = [windows_flaw(n) for n in range(4)]
    cisco = windows_flaw(9)
    cisco.title = "CVE-2026-5099: Cisco IOS XE remote code execution flaw"

    chosen = most_urgent([*flaws, cisco], CORE, slots=3)

    assert [a for a, _ in chosen] == [flaws[0], cisco]
    assert "3 other critical flaw(s) in windows" in chosen[0][1]
    assert flaws[0].alert_product == "windows"


def test_a_product_alerted_earlier_today_waits_for_the_digest():
    assert most_urgent([windows_flaw(1)], CORE, slots=3, grouped_today={"windows"}) == []


def test_exploited_flaws_are_never_grouped():
    flaws = [windows_flaw(n) for n in range(2)]
    for n, item in enumerate(flaws):
        item.cves = [f"CVE-2026-50{n:02d}"]
        item.kev_cves = list(item.cves)

    chosen = most_urgent(flaws, CORE, slots=3, grouped_today={"windows"})

    assert [a for a, _ in chosen] == flaws


def test_grouped_products_are_rebuilt_from_discord_history():
    item = windows_flaw(1)
    item.alert_product = "microsoft exchange"
    embed = publisher.build_embed(
        item, Summary(title="t", bullets=["b"], severity="Critical"), urgent_reason="r"
    )
    pipe = primed(FakeChannel([message(embed)]))

    assert pipe.budget.urgent_products_today() == {"microsoft exchange"}
    assert pipe.budget.urgent_count_today() == 1


def test_a_component_named_further_down_an_nvd_record_does_not_count():
    item = windows_flaw(1)
    item.title = "CVE-2026-5001: The Contact Form plugin for WordPress is vulnerable"
    item.summary = "On sites served by nginx, an unauthenticated remote attacker can execute arbitrary code. CVSS 9.8. " * 3
    score_article(item)

    assert most_urgent([item], make_settings(core_products=["nginx"]), slots=3) == []


def test_the_article_that_warrants_the_alert_represents_the_story():
    press = watched_flaw(
        title="New NFS2ROOT Linux flaw can let attackers gain root privileges",
        body="CVE-2026-99362 lets attackers gain root privileges on NFS servers. " * 8,
        watchlist=[],
    )
    press.cves = ["CVE-2026-99362"]
    press.score = 40
    primary = watched_flaw(watchlist=[])
    primary.cves = ["CVE-2026-99362"]
    settings = make_settings(core_products=["linux"], urgent_score_threshold=100)

    chosen = most_urgent([press, primary], settings, slots=3)

    assert [a for a, _ in chosen] == [primary]
