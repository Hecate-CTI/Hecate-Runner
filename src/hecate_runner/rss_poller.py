"""RSS -> CTI queue poller.

Runs as a dedicated polling task, independent of the main orchestrator cycle. Pulls at most one high-signal RSS/Atom entry (oldest
unrouted, across all configured feeds) per invocation and routes it into
the file-queue CTI intake (``cti_queue/next.txt``) so the existing
orchestrator picks it up on its normal cadence — this decouples RSS polling
frequency from hypothesis-generation frequency and the daily draft quota.
The queue only has one slot, so if it's already occupied (the orchestrator
hasn't consumed the last item yet) this is a no-op; the same candidate
entry is retried on the next scheduled poll.

Mirrors otx_poller.py structurally; kept as a separate module rather than a
generic "cti_poll" because each provider has different failure modes worth
surfacing distinctly (OTX_API_KEY missing vs. zero reachable feeds).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from hecate_runner.config import Settings
from hecate_runner.cti.poller import is_queue_occupied, poll_one_to_queue
from hecate_runner.cti.rss import RssError, RssProvider

log = logging.getLogger(__name__)


@dataclass
class RssPollResult:
    """Structured outcome of one poll cycle."""

    routed: int = 0
    skipped_queue_occupied: bool = False
    error: str | None = None
    routed_entry_ids: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.error is None


def run_rss_poll(settings: Settings) -> RssPollResult:
    """Fetch the next high-signal RSS/Atom entry and route it into the file CTI queue."""
    if not settings.rss_feed_urls:
        return RssPollResult(error="HECATE_RUNNER_RSS_FEED_URLS has no feed URLs configured")

    queue_dir = settings.cti_queue_dir_resolved
    if is_queue_occupied(queue_dir, log):
        return RssPollResult(skipped_queue_occupied=True)

    rss = RssProvider(
        feed_urls=settings.rss_feed_urls,
        cursor_file=settings.rss_cursor_file,
        max_entry_age_days=settings.rss_max_entry_age_days,
        request_timeout_sec=settings.rss_request_timeout_sec,
    )
    identifier, error = poll_one_to_queue(
        queue_dir=queue_dir,
        provider=rss,
        error_type=RssError,
        empty_log=lambda: log.info(
            "No new entries across %d configured RSS feeds.", len(settings.rss_feed_urls)
        ),
        routed_log=lambda item, path: log.info(
            "Routed RSS entry %s (%s) into CTI queue at %s",
            item.identifier,
            item.metadata.get("entry_title", ""),
            path,
        ),
        fail_label="RSS",
        log=log,
    )
    if error is not None:
        return RssPollResult(error=error)
    if identifier is None:
        return RssPollResult()
    return RssPollResult(routed=1, routed_entry_ids=[identifier])
