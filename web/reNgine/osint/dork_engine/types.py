"""Shared types for the r3ngine dork engine."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class DorkQuery:
    """Normalized search query ready for provider execution."""

    query: str
    category: str = "custom"
    source: str = "named"  # named | yaml | ui | autogen
    priority: int = 50
    site_scope: Optional[str] = None
    page_count: int = 2


@dataclass
class SearchHit:
    """Normalized organic search result."""

    url: str
    title: str = ""
    snippet: str = ""
    provider: str = ""
    query: str = ""
    category: str = ""
    rank: int = 0
    raw_meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class ProviderResult:
    """Outcome of one provider attempt for a query."""

    hits: list[SearchHit] = field(default_factory=list)
    ok: bool = True
    status_code: Optional[int] = None
    error: Optional[str] = None
    retry_after: Optional[float] = None
    circuit_open: bool = False
    empty: bool = False


@dataclass
class EngineConfig:
    """Parsed osint.dork_engine YAML section."""

    enabled: bool = True
    providers: list[str] = field(
        default_factory=lambda: [
            "serper",
            "serpapi",
            "brave",
            "google_cse",
            "searxng",
            "xnldorker",
        ]
    )
    max_queries_per_scan: int = 120
    max_pages_per_query: int = 2
    concurrency: int = 2
    base_delay_ms: int = 800
    max_delay_ms: int = 60000
    consolidate: bool = True
    cache_ttl_hours: int = 72
    free_cascade: bool = True
    scrape_fallback: bool = True
    use_proxy_for_scrape: bool = True
    searxng_url: Optional[str] = None
    xnldorker_sources: list[str] = field(
        # Must match xnldorker --sources allowlist (brave is not a scrape source).
        default_factory=lambda: [
            "duckduckgo",
            "bing",
            "startpage",
            "yahoo",
        ]
    )

    @classmethod
    def from_dict(cls, raw: Optional[dict]) -> "EngineConfig":
        if not isinstance(raw, dict):
            return cls()
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        kwargs: dict[str, Any] = {}
        for key, value in raw.items():
            if key in known:
                kwargs[key] = value
        return cls(**kwargs)


@dataclass
class RunMetrics:
    queries_planned: int = 0
    queries_executed: int = 0
    cache_hits: int = 0
    providers_used: list[str] = field(default_factory=list)
    providers_blocked: list[str] = field(default_factory=list)
    urls_saved: int = 0
    soft_failed: bool = False
