"""Self-hosted SearXNG JSON search adapter (free API-shaped layer)."""
from __future__ import annotations

import logging
import os
from typing import Optional
from urllib.parse import urljoin

from reNgine.osint.dork_engine.providers.base import http_get
from reNgine.osint.dork_engine.types import DorkQuery, ProviderResult, SearchHit

logger = logging.getLogger(__name__)

_DEFAULT_URL = "http://searxng:8080"


class SearxngProvider:
    name = "searxng"

    def __init__(self, base_url: Optional[str] = None):
        raw = (base_url or os.environ.get("SEARXNG_URL") or _DEFAULT_URL).rstrip("/")
        self.base_url = raw
        self._reachable: Optional[bool] = None

    def available(self) -> bool:
        if self._reachable is False:
            return False
        # Lazy probe once; treat unknown as available so first search can decide
        return True

    def _mark_down(self) -> None:
        self._reachable = False

    def search(self, query: DorkQuery, page: int = 1) -> ProviderResult:
        if self._reachable is False:
            return ProviderResult(ok=False, error="searxng_down", circuit_open=True)

        url = urljoin(self.base_url + "/", "search")
        try:
            # Internal Docker calls have no reverse-proxy XFF; set headers so
            # SearXNG botdetection does not ERROR-log missing client IP.
            resp = http_get(
                url,
                params={
                    "q": query.query,
                    "format": "json",
                    "pageno": page,
                },
                headers={
                    "Accept": "application/json",
                    "X-Real-IP": "127.0.0.1",
                    "X-Forwarded-For": "127.0.0.1",
                },
                timeout=25,
            )
        except Exception as e:
            logger.info("SearXNG unreachable at %s: %s", self.base_url, e)
            self._mark_down()
            return ProviderResult(ok=False, error=str(e), circuit_open=True)

        if resp.status_code == 403:
            # JSON format often disabled
            logger.warning("SearXNG JSON format forbidden (403) at %s", self.base_url)
            self._mark_down()
            return ProviderResult(
                ok=False, status_code=403, error="json_disabled", circuit_open=True
            )
        if resp.status_code >= 500:
            return ProviderResult(ok=False, status_code=resp.status_code, error="server_error")
        if resp.status_code != 200:
            if resp.status_code in (404, 502, 503):
                self._mark_down()
            return ProviderResult(
                ok=False,
                status_code=resp.status_code,
                error=resp.text[:200],
                circuit_open=resp.status_code in (404, 502, 503),
            )

        try:
            data = resp.json() if resp.content else {}
        except Exception:
            self._mark_down()
            return ProviderResult(ok=False, error="invalid_json", circuit_open=True)

        self._reachable = True
        results = data.get("results") or []
        hits = []
        for i, row in enumerate(results):
            link = row.get("url") or row.get("link") or ""
            if not link:
                continue
            hits.append(
                SearchHit(
                    url=link,
                    title=row.get("title") or "",
                    snippet=row.get("content") or row.get("snippet") or "",
                    provider=self.name,
                    query=query.query,
                    category=query.category,
                    rank=i + 1 + (page - 1) * 10,
                    raw_meta={"engine": row.get("engine")},
                )
            )
        return ProviderResult(hits=hits, ok=True, status_code=200, empty=not hits)
