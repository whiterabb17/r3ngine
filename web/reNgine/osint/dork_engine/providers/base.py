"""Provider protocol and shared HTTP helpers."""
from __future__ import annotations

import logging
import random
import time
from typing import Optional, Protocol

import requests

from reNgine.osint.dork_engine.types import DorkQuery, ProviderResult

logger = logging.getLogger(__name__)


class SearchProvider(Protocol):
    name: str

    def available(self) -> bool:
        """True when credentials / dependency allow use."""
        ...

    def search(self, query: DorkQuery, page: int = 1) -> ProviderResult:
        ...


def parse_retry_after(headers) -> Optional[float]:
    raw = None
    try:
        raw = headers.get("Retry-After")
    except (AttributeError, TypeError, KeyError):
        return None
    if not raw:
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


def backoff_sleep(attempt: int, retry_after: Optional[float], max_delay_ms: int) -> None:
    if retry_after is not None:
        delay = min(float(retry_after), max_delay_ms / 1000.0)
    else:
        delay = min((2 ** attempt) + random.uniform(0, 0.5), max_delay_ms / 1000.0)
    if delay > 0:
        time.sleep(delay)


def http_get(
    url: str,
    *,
    params: Optional[dict] = None,
    headers: Optional[dict] = None,
    proxies: Optional[dict] = None,
    timeout: int = 30,
) -> requests.Response:
    return requests.get(
        url,
        params=params,
        headers=headers or {},
        proxies=proxies,
        timeout=timeout,
    )


def http_post_json(
    url: str,
    *,
    json_body: Optional[dict] = None,
    headers: Optional[dict] = None,
    proxies: Optional[dict] = None,
    timeout: int = 30,
) -> requests.Response:
    return requests.post(
        url,
        json=json_body,
        headers=headers or {},
        proxies=proxies,
        timeout=timeout,
    )


class CircuitBreaker:
    """Simple per-name circuit with failure threshold and cool-down."""

    def __init__(self, threshold: int = 3, cool_down_s: float = 120.0):
        self.threshold = threshold
        self.cool_down_s = cool_down_s
        self._failures: dict[str, int] = {}
        self._opened_at: dict[str, float] = {}

    def is_open(self, name: str) -> bool:
        opened = self._opened_at.get(name)
        if opened is None:
            return False
        if time.time() - opened >= self.cool_down_s:
            self.reset(name)
            return False
        return True

    def record_success(self, name: str) -> None:
        self._failures[name] = 0
        self._opened_at.pop(name, None)

    def record_failure(self, name: str) -> bool:
        """Record failure; return True if circuit just opened."""
        self._failures[name] = self._failures.get(name, 0) + 1
        if self._failures[name] >= self.threshold:
            self._opened_at[name] = time.time()
            logger.warning("Dork provider circuit open: %s", name)
            return True
        return False

    def reset(self, name: str) -> None:
        self._failures[name] = 0
        self._opened_at.pop(name, None)
