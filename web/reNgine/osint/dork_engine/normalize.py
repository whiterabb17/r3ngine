"""Normalize and filter search hits."""
from __future__ import annotations

from urllib.parse import urlparse, unquote

from reNgine.osint.dork_engine.categories import HIGH_VALUE_CATEGORIES
from reNgine.osint.dork_engine.types import SearchHit


def clean_url(url: str) -> str:
    if not url:
        return ""
    url = unquote(url.strip())
    # Strip common SERP tracking wrappers left as plain URLs
    if url.startswith("//"):
        url = "https:" + url
    return url.rstrip()


def host_from_url(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def in_scope(url: str, host: str, site_scope: str | None) -> bool:
    """Loose in-scope check: prefer target host when site_scope is the target."""
    if not site_scope or site_scope != host:
        return True
    h = host_from_url(url)
    if not h:
        return False
    host_l = host.lower().lstrip(".")
    return h == host_l or h.endswith("." + host_l)


def confidence_for(category: str) -> float:
    if category in HIGH_VALUE_CATEGORIES:
        return 0.9
    if category in ("login_pages", "admin_panels", "dashboard_pages", "jenkins"):
        return 0.75
    return 0.5


def normalize_hits(
    hits: list[SearchHit],
    host: str,
    site_scope: str | None = None,
) -> list[SearchHit]:
    seen: set[str] = set()
    out: list[SearchHit] = []
    for hit in hits:
        url = clean_url(hit.url)
        if not url.startswith("http"):
            continue
        if not in_scope(url, host, site_scope):
            continue
        key = url.lower().rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        hit.url = url
        hit.title = (hit.title or "").strip()
        hit.snippet = (hit.snippet or "").strip()
        out.append(hit)
    return out
