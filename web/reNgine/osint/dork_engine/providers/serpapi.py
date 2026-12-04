"""SerpApi Google engine adapter."""
from __future__ import annotations

import logging
from typing import Optional

from reNgine.osint.dork_engine.providers.base import http_get, parse_retry_after
from reNgine.osint.dork_engine.types import DorkQuery, ProviderResult, SearchHit

logger = logging.getLogger(__name__)

_URL = "https://serpapi.com/search.json"


class SerpApiProvider:
    name = "serpapi"

    def __init__(self, api_keys: Optional[list[str]] = None):
        self._keys = [k.strip() for k in (api_keys or []) if k and k.strip()]
        self._idx = 0
        self._dead: set[str] = set()

    def available(self) -> bool:
        return bool(self._live_keys())

    def _live_keys(self) -> list[str]:
        return [k for k in self._keys if k not in self._dead]

    def _next_key(self) -> Optional[str]:
        live = self._live_keys()
        if not live:
            return None
        key = live[self._idx % len(live)]
        self._idx += 1
        return key

    def search(self, query: DorkQuery, page: int = 1) -> ProviderResult:
        key = self._next_key()
        if not key:
            return ProviderResult(ok=False, error="no_serpapi_keys", circuit_open=True)

        start = max(0, (page - 1) * 10)
        try:
            resp = http_get(
                _URL,
                params={
                    "engine": "google",
                    "q": query.query,
                    "api_key": key,
                    "start": start,
                    "num": 10,
                },
            )
        except Exception as e:
            logger.warning("SerpApi request failed: %s", e)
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
        organic = data.get("organic_results") or []
        hits = []
        for i, row in enumerate(organic):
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
                    rank=i + 1 + start,
                )
            )
        return ProviderResult(hits=hits, ok=True, status_code=200, empty=not hits)
