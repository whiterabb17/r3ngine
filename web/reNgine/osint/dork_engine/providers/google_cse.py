"""Legacy Google Custom Search JSON API adapter (existing customers only)."""
from __future__ import annotations

import logging
from typing import Optional

from reNgine.osint.dork_engine.providers.base import http_get, parse_retry_after
from reNgine.osint.dork_engine.types import DorkQuery, ProviderResult, SearchHit

logger = logging.getLogger(__name__)

_URL = "https://www.googleapis.com/customsearch/v1"


class GoogleCseProvider:
    name = "google_cse"

    def __init__(self, credentials: Optional[list[tuple[str, str]]] = None):
        # list of (api_key, cx)
        self._creds = [
            (k.strip(), cx.strip())
            for k, cx in (credentials or [])
            if k and cx and k.strip() and cx.strip()
        ]
        self._idx = 0
        self._dead: set[str] = set()

    def available(self) -> bool:
        return bool(self._live())

    def _live(self) -> list[tuple[str, str]]:
        return [(k, cx) for k, cx in self._creds if k not in self._dead]

    def _next(self) -> Optional[tuple[str, str]]:
        live = self._live()
        if not live:
            return None
        pair = live[self._idx % len(live)]
        self._idx += 1
        return pair

    def search(self, query: DorkQuery, page: int = 1) -> ProviderResult:
        pair = self._next()
        if not pair:
            return ProviderResult(ok=False, error="no_cse_creds", circuit_open=True)
        key, cx = pair
        start = max(1, (page - 1) * 10 + 1)
        try:
            resp = http_get(
                _URL,
                params={"key": key, "cx": cx, "q": query.query, "start": start, "num": 10},
            )
        except Exception as e:
            logger.warning("Google CSE request failed: %s", e)
            return ProviderResult(ok=False, error=str(e))

        if resp.status_code in (401, 403):
            self._dead.add(key)
            return ProviderResult(
                ok=False, status_code=resp.status_code, error="auth_failed"
            )
        if resp.status_code == 429:
            return ProviderResult(
                ok=False,
                status_code=429,
                error="rate_limited",
                retry_after=parse_retry_after(resp.headers),
            )
        if resp.status_code >= 500:
            return ProviderResult(ok=False, status_code=resp.status_code, error="server_error")
        if resp.status_code != 200:
            return ProviderResult(ok=False, status_code=resp.status_code, error=resp.text[:200])

        data = resp.json() if resp.content else {}
        items = data.get("items") or []
        hits = []
        for i, row in enumerate(items):
            link = row.get("link") or ""
            if not link:
                continue
            hits.append(
                SearchHit(
                    url=link,
                    title=row.get("title") or "",
                    snippet=row.get("snippet") or "",
                    provider=self.name,
                    query=query.query,
                    category=query.category,
                    rank=i + start,
                )
            )
        return ProviderResult(hits=hits, ok=True, status_code=200, empty=not hits)
