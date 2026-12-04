"""Compile YAML / UI / named categories into a budgeted DorkQuery list."""
from __future__ import annotations

import logging
import re
from typing import Iterable, Optional

from reNgine.definitions import OSINT_CUSTOM_DORK, OSINT_DORK
from reNgine.osint.dork_engine.categories import NAMED_CATEGORIES
from reNgine.osint.dork_engine.types import DorkQuery, EngineConfig

logger = logging.getLogger(__name__)

_SITE_PREFIX_RE = re.compile(r"^site:([^\s]+)\s*", re.IGNORECASE)


def _resolve_site(site: str, host: str) -> str:
    if site in ("_target_", "{domain}"):
        return host
    return site.replace("_target_", host).replace("{domain}", host)


def _keywords_to_query(site: str, keywords: list[str], host: str) -> str:
    resolved = []
    for kw in keywords:
        if kw == "_host_":
            resolved.append(host)
        else:
            resolved.append(kw.replace("_target_", host).replace("{domain}", host))
    # OR-pack related keywords into one query when possible
    if len(resolved) == 1:
        body = resolved[0]
        if " " in body and not body.startswith('"'):
            body = f'"{body}"'
        return f"site:{site} {body}".strip()
    parts = []
    for kw in resolved:
        if " " in kw and not kw.startswith('"'):
            parts.append(f'"{kw}"')
        else:
            parts.append(kw)
    joined = " OR ".join(parts)
    return f"site:{site} ({joined})"


def _extensions_to_query(site: str, extensions: list[str]) -> str:
    if not extensions:
        return f"site:{site}"
    if len(extensions) == 1:
        return f"site:{site} ext:{extensions[0]}"
    # Consolidate: site:x (ext:a OR ext:b OR ...)
    ors = " OR ".join(f"ext:{e.strip()}" for e in extensions if e.strip())
    return f"site:{site} ({ors})"


def expand_named_category(name: str, host: str, max_pages: int) -> list[DorkQuery]:
    spec = NAMED_CATEGORIES.get(name)
    if not spec:
        logger.warning("Unknown named dork category: %s", name)
        return []
    priority = int(spec.get("priority", 50))
    page_count = min(int(spec.get("page_count", 2)), max_pages)
    mode = spec.get("mode")
    out: list[DorkQuery] = []

    if mode == "keywords":
        site = _resolve_site(spec.get("site", "_target_"), host)
        keywords = list(spec.get("keywords") or [])
        out.append(
            DorkQuery(
                query=_keywords_to_query(site, keywords, host),
                category=name,
                source="named",
                priority=priority,
                site_scope=site if site == host else None,
                page_count=page_count,
            )
        )
    elif mode == "extensions":
        site = _resolve_site(spec.get("site", "_target_"), host)
        exts = list(spec.get("extensions") or [])
        out.append(
            DorkQuery(
                query=_extensions_to_query(site, exts),
                category=name,
                source="named",
                priority=priority,
                site_scope=site if site == host else None,
                page_count=page_count,
            )
        )
    elif mode == "multi_site_keywords":
        keywords = list(spec.get("keywords") or [])
        for site in spec.get("sites") or []:
            out.append(
                DorkQuery(
                    query=_keywords_to_query(site, keywords, host),
                    category=name,
                    source="named",
                    priority=priority,
                    site_scope=None,
                    page_count=page_count,
                )
            )
    return out


def _from_yaml_custom(item, host: str, max_pages: int) -> list[DorkQuery]:
    if isinstance(item, str):
        q = item.replace("_target_", host).replace("{domain}", host).strip()
        if not q:
            return []
        return [
            DorkQuery(
                query=q,
                category="custom_dork_yaml",
                source="yaml",
                priority=15,
                page_count=max_pages,
            )
        ]
    if isinstance(item, dict):
        lookup_target = item.get("lookup_site", "_target_")
        lookup_target = host if lookup_target == "_target_" else lookup_target
        if "lookup_extensions" in item:
            raw = item.get("lookup_extensions") or ""
            exts = [e.strip() for e in str(raw).split(",") if e.strip()]
            return [
                DorkQuery(
                    query=_extensions_to_query(lookup_target, exts),
                    category="custom_dork",
                    source="yaml",
                    priority=15,
                    site_scope=lookup_target if lookup_target == host else None,
                    page_count=max_pages,
                )
            ]
        if "lookup_keywords" in item:
            raw = item.get("lookup_keywords") or ""
            kws = [k.strip() for k in str(raw).split(",") if k.strip()]
            return [
                DorkQuery(
                    query=_keywords_to_query(lookup_target, kws, host),
                    category="custom_dork",
                    source="yaml",
                    priority=15,
                    site_scope=lookup_target if lookup_target == host else None,
                    page_count=max_pages,
                )
            ]
    return []


def _from_raw_ui(raw_dorks: Optional[str], host: str, max_pages: int) -> list[DorkQuery]:
    if not raw_dorks:
        return []
    out: list[DorkQuery] = []
    for line in raw_dorks.splitlines():
        q = line.strip()
        if not q:
            continue
        # Keep full query including site: — do not strip (fixes old GooFuzz path)
        q = q.replace("_target_", host).replace("{domain}", host)
        out.append(
            DorkQuery(
                query=q,
                category="custom_dork_ui",
                source="ui",
                priority=12,
                page_count=max_pages,
            )
        )
    return out


def _dedupe_queries(queries: Iterable[DorkQuery]) -> list[DorkQuery]:
    seen: set[str] = set()
    out: list[DorkQuery] = []
    for q in queries:
        key = q.query.strip().lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(q)
    return out


def consolidate_extension_queries(
    queries: list[DorkQuery], enabled: bool
) -> list[DorkQuery]:
    """Merge same-site ext: single queries into one OR query when consolidate=True."""
    if not enabled:
        return queries
    singles: dict[str, list[str]] = {}
    rest: list[DorkQuery] = []
    ext_re = re.compile(r"^site:(\S+)\s+ext:(\S+)$", re.IGNORECASE)
    for q in queries:
        m = ext_re.match(q.query.strip())
        if m and q.source == "named":
            site, ext = m.group(1), m.group(2)
            singles.setdefault(f"{q.category}|{site}|{q.priority}", []).append(ext)
        else:
            rest.append(q)
    # Named categories already consolidate extensions; this is a safety pass for
    # any stray single-ext queries from YAML.
    for key, exts in singles.items():
        category, site, priority_s = key.split("|", 2)
        rest.append(
            DorkQuery(
                query=_extensions_to_query(site, exts),
                category=category,
                source="named",
                priority=int(priority_s),
                site_scope=site,
                page_count=2,
            )
        )
    return rest


def compile_queries(
    config: dict,
    host: str,
    engine: EngineConfig,
    raw_dorks: Optional[str] = None,
) -> list[DorkQuery]:
    """Build prioritized, budget-trimmed query list for one host."""
    max_pages = max(1, int(engine.max_pages_per_query))
    queries: list[DorkQuery] = []

    # Custom YAML first (higher priority band)
    for item in config.get(OSINT_CUSTOM_DORK, []) or []:
        queries.extend(_from_yaml_custom(item, host, max_pages))

    # UI raw dorks
    queries.extend(_from_raw_ui(raw_dorks, host, max_pages))

    # Named categories
    for name in config.get(OSINT_DORK, []) or []:
        if isinstance(name, str):
            queries.extend(expand_named_category(name, host, max_pages))

    if engine.consolidate:
        queries = consolidate_extension_queries(queries, True)

    queries = _dedupe_queries(queries)
    queries.sort(key=lambda q: (q.priority, q.category, q.query))

    budget = max(0, int(engine.max_queries_per_scan))
    if budget and len(queries) > budget:
        logger.info(
            "Dork engine: trimming %d queries to budget %d",
            len(queries),
            budget,
        )
        queries = queries[:budget]
    return queries
