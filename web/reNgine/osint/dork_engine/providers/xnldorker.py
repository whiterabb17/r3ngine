"""xnldorker multi-engine free baseline provider."""
from __future__ import annotations

import logging
import shutil
from typing import Optional

from reNgine.osint.dork_engine.providers.base import CircuitBreaker
from reNgine.osint.dork_engine.types import DorkQuery, ProviderResult, SearchHit

logger = logging.getLogger(__name__)

# Keep in sync with `xnldorker -s` allowlist (see xnldorker --help).
_ALLOWED_SOURCES = frozenset(
    {
        "duckduckgo",
        "duckgolite",
        "bing",
        "startpage",
        "yahoo",
        "google",
        "yandex",
        "ecosia",
        "baidu",
        "seznam",
        "kagi",
        "googlecs",
    }
)
_DEFAULT_SOURCES = ["duckduckgo", "bing", "startpage", "yahoo"]


class XnldorkerProvider:
    name = "xnldorker"

    def __init__(
        self,
        sources: Optional[list[str]] = None,
        use_proxy: bool = True,
        results_dir: Optional[str] = None,
    ):
        raw = [s.strip() for s in (sources or _DEFAULT_SOURCES) if s and s.strip()]
        self.sources = [s for s in raw if s.lower() in _ALLOWED_SOURCES]
        dropped = [s for s in raw if s.lower() not in _ALLOWED_SOURCES]
        if dropped:
            logger.warning(
                "Ignoring unsupported xnldorker sources %s (allowed: %s)",
                dropped,
                sorted(_ALLOWED_SOURCES),
            )
        if not self.sources:
            self.sources = list(_DEFAULT_SOURCES)
        self.use_proxy = use_proxy
        self.results_dir = results_dir
        self._engine_circuit = CircuitBreaker(threshold=2, cool_down_s=180.0)

    def available(self) -> bool:
        # Attempt even when PATH is empty (CI/mocks); search() fails closed via run_command.
        # Prefer a real binary when present so operators see a clear readiness signal in logs.
        if shutil.which("xnldorker") is None:
            logger.debug("xnldorker binary not on PATH; search will rely on run_command")
        return True

    def _resolve_request_proxy(self) -> Optional[str]:
        """Return a proxy URL for xnldorker ``-rp`` (browser request proxy).

        Playwright-based xnldorker often ignores proxychains; pass the pool
        proxy through the tool's native flag instead.
        """
        if not self.use_proxy:
            return None
        try:
            from reNgine.common_func import get_random_proxy
            from scanEngine.models import Proxy

            proxy_obj = Proxy.objects.first()
            if not proxy_obj or not proxy_obj.use_proxy:
                return None
            proxy = (get_random_proxy() or "").strip()
            return proxy or None
        except Exception as e:
            logger.debug("xnldorker proxy resolve failed: %s", e)
            return None

    def _proxychains_prefix(self) -> list[str]:
        """Optional proxychains wrapper for non-xnldorker helpers (dorks_hunter)."""
        if not self.use_proxy:
            return []
        try:
            from scanEngine.models import Proxy

            proxy_obj = Proxy.objects.first()
            if (
                proxy_obj
                and proxy_obj.use_proxy
                and getattr(proxy_obj, "use_proxychains", False)
            ):
                return ["proxychains4", "-q"]
        except Exception as e:
            logger.debug("xnldorker proxychains resolve failed: %s", e)
        return []

    def search(self, query: DorkQuery, page: int = 1) -> ProviderResult:
        # xnldorker has no page API — only run once per query to avoid
        # redundant subprocesses when the scheduler pages paid/SearXNG providers.
        if page > 1:
            return ProviderResult(hits=[], ok=True, empty=True)

        from reNgine.utils.task import run_command

        live_sources = [
            s for s in self.sources if not self._engine_circuit.is_open(s)
        ]
        if not live_sources:
            return ProviderResult(
                ok=False, error="all_xnldorker_engines_open", circuit_open=True
            )

        sources_arg = ",".join(live_sources)
        # Keep -i for logs/TTY; also pipe the dork on stdin because xnldorker
        # ignores -i whenever stdin is not a TTY (subprocess / Temporal workers).
        cmd = ["xnldorker", "-i", query.query, "-nb", "-s", sources_arg]
        proxy = self._resolve_request_proxy()
        if proxy:
            cmd.extend(["-rp", proxy])
            logger.info("xnldorker using request proxy via -rp")

        try:
            return_code, output = run_command(
                cmd, cwd=self.results_dir, stdin_data=query.query
            )
        except Exception as e:
            logger.warning("xnldorker failed: %s", e)
            opened = self._engine_circuit.record_failure("xnldorker")
            return ProviderResult(
                ok=False, error=str(e), circuit_open=opened
            )

        text = output or ""
        # Prefer tool error lines over full-blob substring matches so in-scope
        # URLs containing "blocked" do not false-positive as captcha.
        error_blob = "\n".join(
            ln
            for ln in text.splitlines()
            if "error" in ln.lower()
            or "captcha" in ln.lower()
            or "unusual traffic" in ln.lower()
        ).lower()
        if (
            "captcha" in error_blob
            or "unusual traffic" in error_blob
            or "recaptcha" in error_blob
        ):
            for s in live_sources:
                self._engine_circuit.record_failure(s)
            return ProviderResult(ok=False, error="blocked_or_captcha")

        hits: list[SearchHit] = []
        for i, line in enumerate(text.splitlines()):
            url = line.strip()
            # xnldorker -os may prefix "[ Bing ] url"
            if "http" in url:
                if not url.startswith("http"):
                    idx = url.find("http")
                    url = url[idx:]
            if not url.startswith("http"):
                continue
            hits.append(
                SearchHit(
                    url=url,
                    title="",
                    snippet="",
                    provider=self.name,
                    query=query.query,
                    category=query.category,
                    rank=i + 1,
                )
            )

        if hits:
            for s in live_sources:
                self._engine_circuit.record_success(s)
            return ProviderResult(hits=hits, ok=True, empty=False)

        if return_code not in (0, None):
            for s in live_sources:
                self._engine_circuit.record_failure(s)
            return ProviderResult(
                ok=False, error=f"exit_{return_code}", empty=True
            )

        # Healthy empty — do not circuit-open
        return ProviderResult(hits=[], ok=True, empty=True)

    def run_dorks_hunter(self, host: str, results_dir: str) -> list[SearchHit]:
        """Optional categorized pack via dorks_hunter (wraps xnldorker)."""
        from reNgine.utils.task import run_command

        python = "/usr/src/github/dorks_hunter/.venv/bin/python3"
        script = "/usr/src/github/dorks_hunter/dorks_hunter.py"
        out_file = f"{results_dir}/dorks_hunter_{host}.txt"
        cmd = [python, script, "-d", host, "-o", out_file]
        # dorks_hunter has no -rp flag; keep optional proxychains only.
        prefix = self._proxychains_prefix()
        if prefix:
            cmd = prefix + cmd
        try:
            run_command(cmd, cwd=results_dir)
        except Exception as e:
            logger.warning("dorks_hunter failed: %s", e)
            return []
        hits: list[SearchHit] = []
        try:
            with open(out_file, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except OSError:
            return []
        for i, line in enumerate(content.splitlines()):
            url = line.strip()
            if url.startswith("http"):
                hits.append(
                    SearchHit(
                        url=url,
                        provider="dorks_hunter",
                        query=f"site:{host}",
                        category="dorks_hunter",
                        rank=i + 1,
                    )
                )
        return hits
