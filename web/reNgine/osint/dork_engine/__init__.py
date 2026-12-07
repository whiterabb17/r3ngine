"""r3ngine custom dorking engine (replaces GooFuzz).

Free-default cascade: SearXNG (if up) → xnldorker multi-engine.
Paid Serper / SerpApi / Brave jump the queue when vault keys exist.
"""
from __future__ import annotations

import logging
from typing import Optional

from reNgine.definitions import DORK_ENGINES
from reNgine.osint.dork_engine.compiler import compile_queries
from reNgine.osint.dork_engine.normalize import normalize_hits
from reNgine.osint.dork_engine.persistence import save_hits
from reNgine.osint.dork_engine.scheduler import AdaptiveScheduler
from reNgine.osint.dork_engine.types import EngineConfig, RunMetrics

logger = logging.getLogger(__name__)

DORK_ENGINE_KEY = "dork_engine"


def run_dork_engine(
    config: dict,
    host: str,
    scan_history,
    results_dir: str,
    raw_dorks: Optional[str] = None,
    activity_id=None,
) -> list[str]:
    """Compile queries, run adaptive cascade, persist enriched Dork rows.

    Returns list of saved URLs.
    """
    engine_raw = config.get(DORK_ENGINE_KEY) if isinstance(config, dict) else None
    engine = EngineConfig.from_dict(engine_raw if isinstance(engine_raw, dict) else None)

    queries = compile_queries(config, host, engine, raw_dorks=raw_dorks)
    if not engine.enabled:
        logger.warning(
            "Dork engine disabled in YAML; skipping %d planned quer%s for %s "
            "(turn osint.dork_engine.enabled back on or clear dork categories)",
            len(queries),
            "y" if len(queries) == 1 else "ies",
            host,
        )
        return []

    legacy = config.get(DORK_ENGINES, []) or []

    # Legacy-only configs that listed xnldorker without named/custom dorks still
    # get a baseline site: query through the free cascade.
    if not queries and ("xnldorker" in legacy or engine.free_cascade or engine.scrape_fallback):
        from reNgine.osint.dork_engine.types import DorkQuery

        queries = [
            DorkQuery(
                query=f"site:{host}",
                category="xnldorker",
                source="legacy",
                priority=40,
                page_count=engine.max_pages_per_query,
            )
        ]

    logger.info(
        "Dork engine: %d queries planned for %s (budget=%d)",
        len(queries),
        host,
        engine.max_queries_per_scan,
    )

    scheduler = AdaptiveScheduler(engine, host=host, results_dir=results_dir)
    hits = scheduler.run(queries) if queries else []

    # Legacy dork_engines: dorks_hunter additive pack (xnldorker absorbed above)
    if "dorks_hunter" in legacy:
        try:
            from reNgine.osint.dork_engine.providers.xnldorker import XnldorkerProvider

            xnl = XnldorkerProvider(
                sources=engine.xnldorker_sources,
                use_proxy=engine.use_proxy_for_scrape,
                results_dir=results_dir,
            )
            hunter_hits = xnl.run_dorks_hunter(host, results_dir)
            hits.extend(normalize_hits(hunter_hits, host, host))
        except Exception as e:
            logger.warning("dorks_hunter pack failed: %s", e)

    metrics: RunMetrics = scheduler.metrics
    saved = save_hits(hits, scan_history, results_dir=results_dir)
    metrics.urls_saved = len(saved)

    logger.info(
        "Dork engine done: planned=%d executed=%d cache_hits=%d urls=%d "
        "providers=%s blocked=%s soft_fail=%s",
        metrics.queries_planned,
        metrics.queries_executed,
        metrics.cache_hits,
        metrics.urls_saved,
        metrics.providers_used,
        metrics.providers_blocked,
        metrics.soft_failed,
    )
    if metrics.soft_failed and not saved:
        logger.warning(
            "Dork engine soft-failed with no results (no providers / all circuit-open)"
        )
    return saved
