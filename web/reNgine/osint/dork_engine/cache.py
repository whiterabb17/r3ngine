"""Query-result cache keyed by domain + query hash.

Uses Django cache (Redis when configured) so rescans skip duplicate free-engine load.
"""
from __future__ import annotations

import hashlib
import json
import logging
from typing import Optional

from django.core.cache import cache

from reNgine.osint.dork_engine.types import SearchHit

logger = logging.getLogger(__name__)

_PREFIX = "dork_engine:v1:"


def _key(domain: str, query: str) -> str:
    digest = hashlib.sha256(f"{domain.lower()}|{query.strip().lower()}".encode()).hexdigest()
    return f"{_PREFIX}{digest}"


def get_cached_hits(domain: str, query: str) -> Optional[list[SearchHit]]:
    raw = cache.get(_key(domain, query))
    if not raw:
        return None
    try:
        rows = json.loads(raw)
        return [
            SearchHit(
                url=r.get("url", ""),
                title=r.get("title", ""),
                snippet=r.get("snippet", ""),
                provider=r.get("provider", "cache"),
                query=query,
                category=r.get("category", ""),
                rank=int(r.get("rank", 0)),
            )
            for r in rows
            if r.get("url")
        ]
    except Exception as e:
        logger.debug("dork cache decode failed: %s", e)
        return None


def set_cached_hits(
    domain: str,
    query: str,
    hits: list[SearchHit],
    ttl_hours: int,
) -> None:
    if ttl_hours <= 0:
        return
    payload = [
        {
            "url": h.url,
            "title": h.title,
            "snippet": h.snippet,
            "provider": h.provider,
            "category": h.category,
            "rank": h.rank,
        }
        for h in hits
    ]
    try:
        cache.set(_key(domain, query), json.dumps(payload), timeout=int(ttl_hours * 3600))
    except Exception as e:
        logger.debug("dork cache write failed: %s", e)
