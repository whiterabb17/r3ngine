"""Search-engine dorking via the custom dork engine.

Replaces the deprecated GooFuzz shell-out. Free cascade (SearXNG + xnldorker)
runs without paid keys; Serper/SerpApi/Brave are optional upgrades.
"""
import logging

from reNgine.common_func import *  # noqa: F401,F403
from reNgine.definitions import *  # noqa: F401,F403
from startScan.models import *  # noqa: F401,F403

logger = logging.getLogger(__name__)


def dorking(
    config, host, scan_history_id, results_dir, activity_id=None, raw_dorks=None
):
    """Run search-engine dorks through the adaptive dork engine.

    Args:
            config (dict): yaml_configuration osint section
            host (str): target name
            scan_history_id: Scan History ID
            results_dir (str): Path to store scan results
            raw_dorks (str): Raw custom dorks list (one per line)

    Returns:
            list: Saved result URLs
    """
    scan_history = ScanHistory.objects.get(pk=scan_history_id)
    from reNgine.osint.dork_engine import run_dork_engine

    return run_dork_engine(
        config=config or {},
        host=host,
        scan_history=scan_history,
        results_dir=results_dir,
        raw_dorks=raw_dorks,
        activity_id=activity_id,
    )


def get_and_save_dork_results(
    lookup_target,
    results_dir,
    type,
    lookup_keywords=None,
    lookup_extensions=None,
    delay=3,
    page_count=2,
    scan_history=None,
    activity_id=None,
):
    """Backward-compatible single-query entry (no GooFuzz).

    Older call sites passed GooFuzz-style site/keywords/extensions; we map those
    into one custom_dork and run the engine.
    """
    host = lookup_target or "target.local"
    if lookup_extensions:
        custom = [
            {
                "lookup_site": lookup_target,
                "lookup_extensions": str(lookup_extensions),
            }
        ]
    elif lookup_keywords:
        custom = [
            {
                "lookup_site": lookup_target,
                "lookup_keywords": str(lookup_keywords),
            }
        ]
    else:
        custom = [f"site:{lookup_target}"]

    config = {
        "dorks": [],
        "custom_dorks": custom,
        "dork_engine": {
            "enabled": True,
            "free_cascade": True,
            "scrape_fallback": True,
            "max_pages_per_query": page_count or 2,
            "base_delay_ms": max(100, int(delay or 3) * 1000),
            "providers": [
                "serper",
                "serpapi",
                "brave",
                "google_cse",
                "searxng",
                "xnldorker",
            ],
        },
    }
    from reNgine.osint.dork_engine import run_dork_engine

    urls = run_dork_engine(
        config=config,
        host=host,
        scan_history=scan_history,
        results_dir=results_dir,
        activity_id=activity_id,
    )
    if type and scan_history and urls:
        # Scope retag to this scan's M2M rows only (never global URL rewrite).
        Dork.objects.filter(dorks=scan_history, url__in=urls).update(
            type=type, category=type
        )
    return urls
