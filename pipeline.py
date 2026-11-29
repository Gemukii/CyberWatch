"""
The watch cycle, independent of how it is launched.

bot.py runs it from a resident Discord client, run_once.py from a one-shot
job. Both hand it a channel: this module never owns a connection.
"""

from __future__ import annotations

import asyncio
import logging
import time

import discord

import feedback as feedback_mod
import filters
import publisher
import selection as selection_mod
import sources
import state as state_mod
from enrichment import Enricher
from selection import CandidateQueue, DailyBudget
from state import State
from summarizer import Summarizer

log = logging.getLogger("cyberwatch")


class Pipeline:
    def __init__(self, settings):
        self.settings = settings
        self.state = State(
            retention_days=settings.retention_days,
            kev_retro_days=settings.kev_retro_days,
        )
        self.summarizer = Summarizer(settings)
        self.enricher = Enricher(settings)
        self.queue = CandidateQueue(ttl_hours=settings.candidate_ttl_hours)
        self.budget = DailyBudget(
            timezone_name=settings.timezone_name,
            digest_hour=settings.digest_hour,
        )
        # Weights learned from 👍/👎 reactions. Recomputed periodically from
        # Discord history, never stored: see feedback.py.
        self.learned = feedback_mod.LearnedWeights(
            min_votes=settings.feedback_min_votes,
            max_adjustment=settings.feedback_max_adjustment,
        )
        self._feedback_refreshed_at = 0.0
        self.failed_feeds: list[str] = []
        self.stale_feeds: list[str] = []
        # Prevents two simultaneous cycles (auto loop + manual command).
        self.cycle_lock = asyncio.Lock()

    async def refresh_feedback(self, channel, force: bool = False) -> bool:
        """
        Recomputes learned weights if the cache has expired.

        Re-reading history costs Discord API calls: this only runs once per
        `FEEDBACK_TTL_HOURS`, not every cycle.
        """
        s = self.settings
        if not s.enable_feedback or channel is None:
            return False
        if not force and (time.time() - self._feedback_refreshed_at) < s.feedback_ttl_hours * 3600:
            return False
        self.learned = await feedback_mod.collect_feedback(
            channel,
            lookback_days=s.feedback_lookback_days,
            min_votes=s.feedback_min_votes,
            max_adjustment=s.feedback_max_adjustment,
            message_limit=s.feedback_message_limit,
        )
        self._feedback_refreshed_at = time.time()
        return True

    async def collect(self, report: dict, max_age_hours: int | None = None) -> list:
        """
        Free step: collects, filters, enriches, and feeds the candidate queue.
        No AI call happens here, so it can run every hour at no cost.

        `max_age_hours` widens the window for a digest run, see
        DailyBudget.digest_window_hours().
        """
        s = self.settings
        hours = max_age_hours or s.max_age_hours
        articles, feed_results = await sources.fetch_all_feeds(
            s.feeds, hours, s.user_agent, s.http_timeout
        )
        # NVD publishes dozens of critical CVEs a day: only those naming a
        # product you run or one nearly everyone runs get through.
        nvd_terms = [*s.watchlist, *s.core_products]
        if s.enable_nvd_feed and nvd_terms:
            nvd = await sources.fetch_nvd_critical(
                s.nvd_url, hours, s.nvd_api_key, s.user_agent, s.http_timeout
            )
            feed_results.append(nvd)
            watched = [
                a for a in nvd.articles
                if filters.find_watchlist_matches(selection_mod.subject_text(a), nvd_terms)
            ]
            if nvd.error:
                log.warning("Feed %s errored: %s", nvd.name, nvd.error)
            else:
                log.info("%-22s -> %d entries (%d on a product list)", nvd.name, len(nvd.articles), len(watched))
            articles.extend(watched)
        self.state.record_feed_results(feed_results)
        self.failed_feeds = [r.name for r in feed_results if r.error]
        stale_before = time.time() - s.feed_stale_days * 86400
        self.stale_feeds = [
            r.name for r in feed_results
            # A quiet day on NVD returns nothing at all, which isn't a dead feed.
            if not r.error and r.name != sources.NVD_SOURCE and r.newest_ts < stale_before
        ]
        report["fetched"] = len(articles)

        unhealthy = self.state.unhealthy_feeds(s.feed_failure_threshold)
        if unhealthy:
            log.warning("Feeds down: %s", ", ".join(f.name for f in unhealthy))

        if not articles:
            return []

        # Counted over everything fetched, before the cut: the number of
        # outlets on a story is what lifts it past routine news.
        filters.corroborate(articles, articles)

        # Pre-filter on title + RSS summary, lowered threshold: keeps margin
        # before the network-costly steps.
        candidates = filters.select_articles(
            articles,
            self.state,
            min_score=max(1, s.min_score - 3),
            similarity=s.dedup_similarity,
            watchlist=s.watchlist,
            watchlist_weight=s.watchlist_weight,
        )
        if not candidates:
            return []

        # The catalog is one download whatever the number of articles, so it
        # can run before the cut: a dull headline on an exploited flaw would
        # otherwise lose its place before anyone checks it.
        await self.enricher.ensure_kev()
        shortlist = selection_mod.shortlist(candidates, s.shortlist_limit, self.enricher.in_kev)

        if s.fetch_fulltext:
            await sources.enrich_with_fulltext(
                shortlist, s.user_agent, s.http_timeout, s.fulltext_max_chars
            )

        # KEV / EPSS enrichment, then re-scoring on the full data. The full
        # text can name a CVE the summary left out, so corroboration is
        # counted again.
        await self.enricher.enrich(shortlist)
        filters.corroborate(shortlist, articles)
        for article in shortlist:
            article.score, article.reasons = filters.score_article(
                article,
                feedback=self.learned if s.enable_feedback else None,
                watchlist=s.watchlist,
                watchlist_weight=s.watchlist_weight,
            )

        retained = [a for a in shortlist if a.score >= s.min_score]

        # A candidate already in the queue has its score refreshed: a CVE can
        # enter KEV between two cycles.
        added = 0
        for article in retained:
            if self.queue.add(article, state_mod.url_hash(article.url)):
                added += 1
        self.queue.purge(s.candidate_ttl_hours)

        report["queued"] = added
        report["queue_size"] = len(self.queue)
        log.info(
            "Collection: %d articles -> %d queued (%d new, queue = %d)",
            len(articles), len(retained), added, len(self.queue),
        )
        return retained

    async def publish_selection(
        self,
        channel: discord.abc.Messageable,
        chosen: list,
        report: dict,
        urgent_reasons: dict[str, str] | None = None,
        candidates: int | None = None,
        degrade: bool | None = None,
    ) -> int:
        """
        Summarizes then publishes an already-arbitrated selection, and removes
        the actually-published articles from the queue.
        """
        if not chosen:
            return 0

        s = self.settings
        log.info("Summarizing %d article(s) via %s...", len(chosen), s.ai_provider)
        summarized, deferred = await self.summarizer.summarize_many(chosen, degrade=degrade)
        report["deferred"] = report.get("deferred", 0) + len(deferred)

        posted = await publisher.publish(
            channel,
            summarized,
            s.ai_provider,
            deferred=len(deferred),
            urgent_reasons=urgent_reasons,
            mention=s.urgent_mention if urgent_reasons else "none",
            candidates=candidates,
        )

        # Only articles that actually went out are recorded and removed from
        # the queue. A failed send stays a candidate for the next arbitration.
        for article, summary in posted:
            self.state.mark_published(
                article.url,
                article.title,
                article.source,
                summary.severity,
                cves=article.cves,
                kev_cves=article.kev_cves,
            )
        self.queue.remove([state_mod.url_hash(a.url) for a, _ in posted])
        if urgent_reasons:
            for article, _ in posted:
                if getattr(article, "alert_product", None):
                    self.budget.note_urgent_product(article.alert_product)

        # Time from the source's own publication to Discord: tells a late
        # alert caused by sparse runs from one caused by the rules.
        now = time.time()
        for article, _ in posted:
            if article.published_ts:
                hours = max(0.0, (now - article.published_ts) / 3600)
                report.setdefault("delays", []).append(
                    {"title": article.title, "hours": round(hours, 1), "urgent": bool(urgent_reasons)}
                )
                log.info("Published %.1f h after its source: %s", hours, article.title[:80])

        report["posted"] = report.get("posted", 0) + len(posted)
        if s.ai_provider != "none":
            report["degraded"] += sum(1 for _, x in posted if x.generated_by == "heuristic")
        return len(posted)

    async def _escalate_kev(self, channel, report: dict) -> None:
        """
        Path 0: KEV retrospective escalation.

        A CVE can enter the KEV catalog days or weeks after its article was
        already published as a routine Medium/High.
        """
        s = self.settings
        tracked = self.state.tracked_cves()
        if not tracked:
            return

        # collect() skips enrichment on a quiet cycle, and a one-shot run
        # starts with an empty catalog: without this the check would find
        # nothing, without any error.
        await self.enricher.ensure_kev()

        newly_kev = self.enricher.in_kev(tracked)
        pending = self.state.pending_kev_escalations(newly_kev)
        slots = self.budget.kev_escalation_slots_left(s.kev_retro_max_per_day)
        if not pending or slots <= 0:
            return

        batch = pending[:slots]
        ransomware_cves = {
            e["cve"] for e in batch if self.enricher.kev_ransomware([e["cve"]])
        }
        sent = await publisher.publish_kev_escalations(
            channel, batch, ransomware_cves=ransomware_cves, mention=s.urgent_mention,
        )
        for cve in sent:
            self.state.record_kev_escalation(cve)
        self.budget.note_kev_escalation(len(sent))
        report["kev_escalations"] = len(sent)
        if sent:
            log.warning("KEV retrospective escalation: %s", ", ".join(sent))

    async def _publish_urgent(self, channel, report: dict) -> None:
        """Path 1: urgent alerts, published immediately and outside the quota."""
        s = self.settings
        slots = self.budget.urgent_slots_left(s.urgent_daily_max)
        urgent, reasons = [], {}
        if slots > 0:
            ranked = [article for _, article in self.queue.ranked()]
            grouped = self.budget.urgent_products_today()
            chosen = selection_mod.most_urgent(
                ranked, s, slots, grouped,
                self.state.tracked_cves(), self.state.recent_titles(),
            )
            for article, reason in chosen:
                urgent.append(article)
                reasons[state_mod.url_hash(article.url)] = reason
        if urgent:
            log.warning("Urgent publication of %d article(s)", len(urgent))
            sent = await self.publish_selection(channel, urgent, report, reasons)
            self.budget.note_urgent(sent)
            report["urgent"] = sent

    async def _publish_digest(self, channel, report: dict) -> None:
        """Path 2: daily digest."""
        s = self.settings
        # Relative selection: the top N of the day, not whatever clears a
        # fixed bar (impossible to calibrate).
        ranked = selection_mod.distinct_stories(
            [article for _, article in self.queue.ranked()],
            self.state.tracked_cves(),
            self.state.recent_titles(),
        )

        # Low floor: it only screens out obviously off-topic articles.
        relevant = [a for a in ranked if a.score >= s.digest_floor_score]
        chosen = relevant[: s.daily_quota]

        # Anti-silence: a quiet day means a short watch, not no watch. The
        # cap always wins (min() against an inconsistent setting).
        target = min(s.digest_min_articles, s.daily_quota)
        if len(chosen) < target and ranked:
            remainder = [a for a in ranked if a not in chosen]
            missing = target - len(chosen)
            chosen += remainder[:missing]
            if remainder[:missing]:
                log.info(
                    "Quiet day: %d article(s) added below the floor to keep up the pace",
                    len(remainder[:missing]),
                )

        if not chosen:
            # The only remaining possible case of silence: an empty queue.
            log.info("Daily digest: queue is empty, nothing to publish.")
            self.budget.note_digest()
            return

        log.info(
            "Daily digest: %d article(s) selected out of %d queued (scores: %s)",
            len(chosen), len(self.queue), [a.score for a in chosen],
        )
        report["digest"] = await self.publish_selection(
            channel, chosen, report, candidates=len(ranked),
            # Runs can be hours apart: holding the digest back for the AI can
            # lose it for the day, and a plainer digest beats none.
            degrade=True if s.digest_degrade_on_quota else None,
        )
        # Nothing went out (AI quota, Discord error): the digest stays due
        # and the next cycle tries again.
        if report["digest"]:
            self.budget.note_digest()

    async def run_cycle(self, channel: discord.abc.Messageable, force_digest: bool = False) -> dict:
        """
        A full cycle.

        Always collects; only publishes in two cases: a confirmed urgent alert,
        or daily digest time. This split is what makes it possible to hold to
        2-4 articles a day while still watching feeds every hour.
        """
        s = self.settings
        async with self.cycle_lock:
            self.state.note_cycle_started()
            report = {
                "fetched": 0, "queued": 0, "queue_size": 0,
                "urgent": 0, "digest": 0, "posted": 0, "deferred": 0, "degraded": 0,
                "kev_escalations": 0, "delays": [], "error": None,
            }
            try:
                # Learned weights refreshed BEFORE collection: scoring new
                # articles must reflect the most recent votes.
                await self.refresh_feedback(channel)

                digest_now = force_digest or self.budget.digest_due()
                window = (
                    self.budget.digest_window_hours(s.max_age_hours, s.digest_max_age_hours)
                    if digest_now
                    else None
                )
                await self.collect(report, max_age_hours=window)

                if s.enable_kev_retro_check:
                    await self._escalate_kev(channel, report)
                if s.enable_urgent:
                    await self._publish_urgent(channel, report)
                if digest_now:
                    await self._publish_digest(channel, report)

                report["queue_size"] = len(self.queue)
                self.state.log_run(**report)
                return report

            except Exception as exc:
                log.exception("Cycle failed")
                report["error"] = f"{type(exc).__name__}: {exc}"
                self.state.log_run(**report)
                return report
