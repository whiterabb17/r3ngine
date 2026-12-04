"""Persist enriched Dork rows and optional crawl seeds."""
from __future__ import annotations

import logging
import os
from typing import Optional

from django.utils import timezone

from reNgine.osint.dork_engine.categories import HIGH_VALUE_CATEGORIES
from reNgine.osint.dork_engine.types import SearchHit

logger = logging.getLogger(__name__)


def _existing_endpoint_urls(scan_history) -> set[str]:
    try:
        from startScan.models import EndPoint

        urls = EndPoint.objects.filter(scan_history=scan_history).values_list(
            "http_url", flat=True
        )
        return {u.rstrip("/").lower() for u in urls if u}
    except Exception:
        return set()


def save_hits(
    hits: list[SearchHit],
    scan_history,
    results_dir: Optional[str] = None,
) -> list[str]:
    """Save SearchHit list to Dork M2M; return saved URLs."""
    from startScan.models import Dork

    if not hits:
        return []

    existing = _existing_endpoint_urls(scan_history) if scan_history else set()
    saved: list[str] = []
    seed_urls: list[str] = []

    for hit in hits:
        url = hit.url
        key = url.rstrip("/").lower()
        defaults = {
            "query": (hit.query or "")[:2000],
            "provider": (hit.provider or "")[:100],
            "title": (hit.title or "")[:500],
            "snippet": (hit.snippet or "")[:2000],
            "category": (hit.category or hit.provider or "")[:200],
            "found_at": timezone.now(),
        }
        dork_type = hit.category or hit.provider or "dork"
        dork, created = Dork.objects.get_or_create(type=dork_type, url=url)
        if created:
            for field, value in defaults.items():
                if hasattr(dork, field):
                    setattr(dork, field, value)
            try:
                dork.save()
            except Exception as e:
                logger.debug("Dork enrich save skipped: %s", e)
        else:
            # Backfill enrichment on existing bare rows
            dirty = False
            for field, value in defaults.items():
                if hasattr(dork, field) and not getattr(dork, field):
                    setattr(dork, field, value)
                    dirty = True
            if dirty:
                try:
                    dork.save()
                except Exception as e:
                    logger.debug("Dork enrich backfill save skipped: %s", e)

        if scan_history:
            scan_history.dorks.add(dork)
        saved.append(url)

        if hit.category in HIGH_VALUE_CATEGORIES and key not in existing:
            seed_urls.append(url)
            logger.info("[DORK] high-value hit (%s): %s", hit.category, url)

    if results_dir and seed_urls:
        try:
            seed_path = os.path.join(results_dir, "dork_crawl_seeds.txt")
            with open(seed_path, "a", encoding="utf-8") as f:
                for u in seed_urls:
                    f.write(u + "\n")
        except OSError as e:
            logger.debug("Could not write dork crawl seeds: %s", e)

    return saved
