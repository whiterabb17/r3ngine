"""Adaptive cascade scheduler for the dork engine."""
from __future__ import annotations

import logging
import random
import time
from typing import Optional

from reNgine.osint.dork_engine.cache import get_cached_hits, set_cached_hits
from reNgine.osint.dork_engine.normalize import normalize_hits
from reNgine.osint.dork_engine.providers.base import CircuitBreaker, backoff_sleep
from reNgine.osint.dork_engine.providers.brave import BraveProvider
from reNgine.osint.dork_engine.providers.google_cse import GoogleCseProvider
from reNgine.osint.dork_engine.providers.searxng import SearxngProvider
from reNgine.osint.dork_engine.providers.serpapi import SerpApiProvider
from reNgine.osint.dork_engine.providers.serper import SerperProvider
from reNgine.osint.dork_engine.providers.xnldorker import XnldorkerProvider
from reNgine.osint.dork_engine.types import (
    DorkQuery,
    EngineConfig,
    ProviderResult,
    RunMetrics,
    SearchHit,
)

logger = logging.getLogger(__name__)

_PAID = frozenset({"serper", "serpapi", "brave", "google_cse"})
_FREE = frozenset({"searxng", "xnldorker"})
_DEFAULT_PROVIDER_ORDER = [
    "serper",
    "serpapi",
    "brave",
    "google_cse",
    "searxng",
    "xnldorker",
]


def _load_vault_keys() -> dict:
    """Read optional paid SERP credentials from dashboard models."""
    out: dict = {
        "serper": [],
        "serpapi": [],
        "brave": [],
        "google_cse": [],  # list of (key, cx)
    }
    try:
        from dashboard.models import (
            BraveSearchAPIKey,
            GoogleCustomSearchCredential,
            SerpApiAPIKey,
            SerperAPIKey,
        )

        out["serper"] = [
            o.key for o in SerperAPIKey.objects.all() if o.key and o.key.strip()
        ]
        out["serpapi"] = [
            o.key for o in SerpApiAPIKey.objects.all() if o.key and o.key.strip()
        ]
        out["brave"] = [
            o.key for o in BraveSearchAPIKey.objects.all() if o.key and o.key.strip()
        ]
        out["google_cse"] = [
            (o.key, o.cx)
            for o in GoogleCustomSearchCredential.objects.all()
            if o.key and o.cx
        ]
    except Exception as e:
        logger.debug("Dork vault load skipped: %s", e)
    return out


class AdaptiveScheduler:
    def __init__(
        self,
        engine: EngineConfig,
        host: str,
        results_dir: Optional[str] = None,
    ):
        self.engine = engine
        self.host = host
        self.results_dir = results_dir
        self.metrics = RunMetrics()
        self._circuits = CircuitBreaker(threshold=3, cool_down_s=180.0)
        self._providers = self._build_providers()
        self._delay_ms = float(engine.base_delay_ms)

    def _build_providers(self) -> list:
        vault = _load_vault_keys()
        registry = {
            "serper": SerperProvider(vault["serper"]),
            "serpapi": SerpApiProvider(vault["serpapi"]),
            "brave": BraveProvider(vault["brave"]),
            "google_cse": GoogleCseProvider(vault["google_cse"]),
            "searxng": SearxngProvider(self.engine.searxng_url),
            "xnldorker": XnldorkerProvider(
                sources=self.engine.xnldorker_sources,
                use_proxy=self.engine.use_proxy_for_scrape,
                results_dir=self.results_dir,
            ),
        }
        # Prefer configured order; fall back to canonical cascade order.
        configured = list(self.engine.providers or []) or list(_DEFAULT_PROVIDER_ORDER)
        # Legacy CSE vault keys should participate even if YAML omitted google_cse.
        if registry["google_cse"].available() and "google_cse" not in configured:
            # Insert after other paid providers, before free cascade.
            insert_at = 0
            for i, name in enumerate(configured):
                if name in _FREE:
                    insert_at = i
                    break
                insert_at = i + 1
            configured.insert(insert_at, "google_cse")

        ordered = []
        for name in configured:
            prov = registry.get(name)
            if not prov:
                continue
            if name in _PAID and not prov.available():
                continue
            if name == "xnldorker" and not self.engine.scrape_fallback and not self.engine.free_cascade:
                continue
            ordered.append(prov)

        # Ensure free cascade always has xnldorker when enabled
        if self.engine.free_cascade or self.engine.scrape_fallback:
            names = {p.name for p in ordered}
            if "xnldorker" not in names:
                ordered.append(registry["xnldorker"])
            if "searxng" not in names and self.engine.free_cascade:
                ordered.append(registry["searxng"])

        # Stable order: paid first (as listed), then free
        paid = [p for p in ordered if p.name in _PAID]
        free = [p for p in ordered if p.name in _FREE]
        # Deduplicate while preserving order
        seen = set()
        final = []
        for p in paid + free:
            if p.name in seen:
                continue
            seen.add(p.name)
            final.append(p)
        logger.info(
            "Dork engine providers: %s",
            [p.name for p in final],
        )
        return final

    def _throttle(self) -> None:
        jitter = random.uniform(0, self._delay_ms * 0.25)
        time.sleep((self._delay_ms + jitter) / 1000.0)

    def _raise_delay(self) -> None:
        self._delay_ms = min(self._delay_ms * 1.75, float(self.engine.max_delay_ms))

    def _try_provider(
        self, provider, query: DorkQuery, page: int
    ) -> ProviderResult:
        if self._circuits.is_open(provider.name):
            return ProviderResult(ok=False, circuit_open=True, error="circuit_open")
        if not provider.available():
            return ProviderResult(ok=False, circuit_open=True, error="unavailable")

        max_attempts = 3
        last = ProviderResult(ok=False, error="no_attempt")
        for attempt in range(max_attempts):
            last = provider.search(query, page=page)
            if last.ok:
                self._circuits.record_success(provider.name)
                return last
            if last.status_code in (401, 403):
                self._circuits.record_failure(provider.name)
                return last
            if last.circuit_open:
                self._circuits.record_failure(provider.name)
                return last
            if last.status_code == 429 or last.error == "rate_limited":
                self._raise_delay()
                backoff_sleep(attempt, last.retry_after, self.engine.max_delay_ms)
                continue
            if last.status_code and last.status_code >= 500:
                backoff_sleep(attempt, None, self.engine.max_delay_ms)
                continue
            if last.error in ("blocked_or_captcha",):
                self._raise_delay()
                self._circuits.record_failure(provider.name)
                return last
            # Other errors: one more retry then give up this provider
            if attempt < max_attempts - 1:
                backoff_sleep(attempt, None, self.engine.max_delay_ms)
                continue
            self._circuits.record_failure(provider.name)
        return last

    def run_query(self, query: DorkQuery) -> list[SearchHit]:
        cached = get_cached_hits(self.host, query.query)
        if cached is not None:
            self.metrics.cache_hits += 1
            for h in cached:
                h.query = query.query
                h.category = h.category or query.category
            return normalize_hits(cached, self.host, query.site_scope)

        all_hits: list[SearchHit] = []
        pages = max(1, min(query.page_count, self.engine.max_pages_per_query))

        for page in range(1, pages + 1):
            page_hits: list[SearchHit] = []
            used = None
            for provider in self._providers:
                self._throttle()
                result = self._try_provider(provider, query, page)
                if result.circuit_open and provider.name not in self.metrics.providers_blocked:
                    self.metrics.providers_blocked.append(provider.name)
                if not result.ok:
                    continue
                if result.empty and page > 1:
                    # Stop paging this query
                    used = provider.name
                    page_hits = []
                    pages = page  # break outer
                    break
                if result.hits:
                    page_hits = result.hits
                    used = provider.name
                    break
                # empty page 1 — try next provider
            if used and used not in self.metrics.providers_used:
                self.metrics.providers_used.append(used)
            if not page_hits:
                break
            all_hits.extend(page_hits)

        normalized = normalize_hits(all_hits, self.host, query.site_scope)
        if normalized:
            set_cached_hits(
                self.host, query.query, normalized, self.engine.cache_ttl_hours
            )
        self.metrics.queries_executed += 1
        return normalized

    def run(self, queries: list[DorkQuery]) -> list[SearchHit]:
        self.metrics.queries_planned = len(queries)
        if not self._providers:
            logger.warning("Dork engine: no providers available; soft-fail")
            self.metrics.soft_failed = True
            return []

        collected: list[SearchHit] = []
        seen: set[str] = set()
        for q in queries:
            try:
                hits = self.run_query(q)
            except Exception as e:
                logger.exception("Dork query failed (%s): %s", q.query, e)
                continue
            for h in hits:
                key = h.url.rstrip("/").lower()
                if key in seen:
                    continue
                seen.add(key)
                collected.append(h)

        if not collected and self.metrics.queries_executed == 0:
            self.metrics.soft_failed = True
        return collected
