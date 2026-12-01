#!/usr/bin/env python3
"""Non-interactive loxs adapter for r3ngine (SCAN & REMEDIATE).

Upstream coffinxp/loxs is menu-driven. This CLI reuses its payload files and
detection approaches, emits JSONL findings, and optionally writes HTML reports.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import random
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse, urlsplit, urlunsplit

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

VERSION = "r3ngine-loxs-cli-1.0.0"
DEFAULT_LOXS_ROOT = Path(os.environ.get("LOXS_ROOT", "/usr/src/github/loxs"))

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/114.0.5735.198 Safari/537.36",
]

HARDENING: dict[str, list[str]] = {
    "lfi": [
        "Use path allowlists for file access",
        "Disable remote/local file includes where unused",
        "Run the app with a chroot or confined filesystem view",
        "Reject path traversal sequences in user input",
    ],
    "or": [
        "Allowlist redirect targets",
        "Prefer relative redirects over absolute user-controlled URLs",
        "Validate redirect destinations server-side before issuing Location",
    ],
    "sqli": [
        "Use parameterized queries / prepared statements",
        "Bind parameters via the ORM; never concatenate SQL",
        "Restrict database account privileges (least privilege)",
        "Disable stacked queries where unused",
        "Monitor anomalous query latency",
    ],
    "xss": [
        "Apply context-aware output encoding",
        "Enforce a strict Content-Security-Policy",
        "Sanitize untrusted HTML sinks",
        "Avoid reflecting untrusted input into script contexts",
    ],
    "crlf": [
        "Strip CR/LF from values written into HTTP headers",
        "Validate Location and Set-Cookie construction",
        "Reject control characters in user-controlled header inputs",
    ],
}

CRLF_PAYLOADS_TEMPLATE = [
    "/%%0a0aSet-Cookie:loxs=injected",
    "/%0aSet-Cookie:loxs=injected;",
    "/%0aSet-Cookie:loxs=injected",
    "/%0d%0aLocation: http://loxs.pages.dev",
    "/%0d%0aSet-Cookie:loxs=injected;",
    "/%0d%0aLocation: loxs.pages.dev",
    "/%E5%98%8A%E5%98%8DLocation:loxs.pages.dev",
    "/%E5%98%8D%E5%98%8ASet-Cookie:loxs=injected",
]

CRLF_REGEX_PATTERNS = [
    r"(?m)^(?:Location\s*?:\s*(?:https?:\/\/|\/\/|\/\\\\|\/\\)(?:[a-zA-Z0-9\-_\.@]*)loxs\.pages\.dev\/?(\/|[^.].*)?$|(?:Set-Cookie\s*?:\s*(?:\s*?|.*?;\s*)?loxs=injected(?:\s*?)(?:$|;)))",
    r"(?m)^(?:Location\s*?:\s*(?:https?:\/\/|\/\/|\/\\\\|\/\\)(?:[a-zA-Z0-9\-_\.@]*)loxs\.pages\.dev\/?(\/|[^.].*)?$|(?:Set-Cookie\s*?:\s*(?:\s*?|.*?;\s*)?loxs=injected(?:\s*?)(?:$|;)|loxs-x))",
]


def _session() -> requests.Session:
    s = requests.Session()
    retry = Retry(total=2, backoff_factor=0.2, status_forcelist=(500, 502, 504))
    adapter = HTTPAdapter(max_retries=retry)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    return s


def _ua() -> str:
    return random.choice(USER_AGENTS)


def _load_lines(path: Path) -> list[str]:
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        return [ln.strip() for ln in fh if ln.strip()]


def _clean_base_url(url: str) -> str:
    """Strip common weaponized query values; keep structure for param identity."""
    parts = urlsplit(url)
    if not parts.query:
        return urlunsplit((parts.scheme, parts.netloc, parts.path, "", parts.fragment))
    params = parse_qs(parts.query, keep_blank_values=True)
    cleaned = {k: [""] for k in params}
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(cleaned, doseq=True), "")
    )


def _normalize_injection_urls(urls: list[str]) -> list[str]:
    """Empty query values like upstream filter.sh so probes replace, not append to, values."""
    return list(dict.fromkeys(_clean_base_url(u) for u in urls if u))


def _targets_with_payload(url: str, payload: str) -> list[str]:
    """Build one target per query param with payload as that param's value."""
    scheme, netloc, path, query_string, fragment = urlsplit(url)
    if not scheme:
        scheme = "http"
    params = parse_qs(query_string, keep_blank_values=True)
    if not params:
        return [
            urlunsplit(
                (scheme, netloc, path, urlencode({"test": payload}), fragment)
            )
        ]
    out: list[str] = []
    for key in params:
        modified = {k: ([payload] if k == key else [""]) for k in params}
        out.append(
            urlunsplit(
                (scheme, netloc, path, urlencode(modified, doseq=True), fragment)
            )
        )
    return out


def _request_headers(cookie: str | None = None) -> dict[str, str]:
    headers = {"User-Agent": _ua()}
    if cookie:
        headers["Cookie"] = cookie
    return headers


def _emit(finding: dict[str, Any], sink) -> None:
    sink.write(json.dumps(finding, ensure_ascii=False) + "\n")
    sink.flush()


def _write_html_report(
    report_path: Path,
    mode: str,
    total_found: int,
    total_scanned: int,
    elapsed: int,
    urls: Iterable[str],
) -> None:
    title = {
        "lfi": "Local File Inclusion (LFI)",
        "or": "Open Redirect (OR)",
        "sqli": "Structured Query Language Injection (SQLi)",
        "xss": "Cross-Site Scripting (XSS)",
        "crlf": "Carriage Return Line Feed Injection (CRLF)",
    }.get(mode, mode.upper())
    rows = "".join(f"<li>{html.escape(u)}</li>" for u in urls)
    body = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Loxs {html.escape(title)} Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#0f1419;color:#e7ecf3}}
h1{{color:#7dd3fc}} .meta{{opacity:.8}} a{{color:#93c5fd}}
</style></head><body>
<h1>Loxs — {html.escape(title)}</h1>
<p class="meta">Found: {total_found} · Scanned: {total_scanned} · Time: {elapsed}s</p>
<p class="meta">SCAN &amp; REMEDIATE — review findings and harden affected endpoints.</p>
<ul>{rows or "<li>No vulnerable URLs recorded</li>"}</ul>
</body></html>
"""
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(body, encoding="utf-8")


def scan_lfi(
    urls: list[str],
    payloads: list[str],
    success_criteria: list[str],
    threads: int,
) -> tuple[list[dict], list[str], int]:
    findings: list[dict] = []
    vulnerable_urls: list[str] = []
    scanned = 0
    sess = _session()
    urls = _normalize_injection_urls(urls)

    def check(url: str, payload: str, param: str | None) -> tuple[bool, str, str | None]:
        payload = payload.strip()
        if param:
            scheme, netloc, path, query_string, fragment = urlsplit(url)
            params = parse_qs(query_string, keep_blank_values=True)
            modified = {k: ([payload] if k == param else [""]) for k in params}
            targets = [
                urlunsplit(
                    (scheme or "http", netloc, path, urlencode(modified, doseq=True), fragment)
                )
            ]
        else:
            targets = _targets_with_payload(url, payload)
        for target in targets:
            try:
                resp = sess.get(
                    target,
                    headers=_request_headers(),
                    timeout=15,
                    verify=False,
                )
                matched = resp.status_code == 200 and any(
                    re.search(pat, resp.text) for pat in success_criteria
                )
                if matched:
                    hit_param = param
                    if not hit_param:
                        qs = parse_qs(urlsplit(url).query, keep_blank_values=True)
                        hit_param = next(iter(qs), None)
                    return True, _clean_base_url(url), hit_param
            except requests.RequestException:
                continue
        return False, _clean_base_url(url), param

    jobs: list[tuple[str, str, str | None]] = []
    for url in urls:
        qs = parse_qs(urlsplit(url).query, keep_blank_values=True)
        keys = list(qs) or [None]
        for key in keys:
            for payload in payloads:
                jobs.append((url, payload, key))

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        futs = {
            pool.submit(check, url, payload, param): (url, payload, param)
            for url, payload, param in jobs
        }
        for fut in as_completed(futs):
            scanned += 1
            ok, base, param = fut.result()
            if not ok:
                continue
            vulnerable_urls.append(base)
            findings.append(
                {
                    "type": "lfi",
                    "url": base,
                    "param": param,
                    "vulnerable": True,
                    "evidence": "file content pattern matched",
                    "severity": "high",
                    "hardening": HARDENING["lfi"],
                }
            )
    return findings, vulnerable_urls, scanned


def scan_sqli(
    urls: list[str],
    payloads: list[str],
    cookie: str | None,
    threads: int,
    threshold: float,
) -> tuple[list[dict], list[str], int]:
    findings: list[dict] = []
    vulnerable_urls: list[str] = []
    scanned = 0
    sess = _session()
    urls = _normalize_injection_urls(urls)
    headers = _request_headers(cookie)
    req_timeout = max(threshold + 5, 20)

    def _timed_get(target: str) -> float:
        start = time.time()
        try:
            sess.get(
                target,
                headers=headers,
                timeout=req_timeout,
                verify=False,
            )
        except requests.RequestException:
            pass
        return time.time() - start

    # Baseline RTT per URL (no delay payload) to avoid slow-host false positives
    baselines: dict[str, float] = {}
    for url in urls:
        baselines[url] = _timed_get(url)

    def check(
        url: str, payload: str, param: str | None
    ) -> tuple[bool, str, str | None, float]:
        if param:
            scheme, netloc, path, query_string, fragment = urlsplit(url)
            params = parse_qs(query_string, keep_blank_values=True)
            modified = {k: ([payload] if k == param else [""]) for k in params}
            targets = [
                urlunsplit(
                    (scheme or "http", netloc, path, urlencode(modified, doseq=True), fragment)
                )
            ]
        else:
            targets = _targets_with_payload(url, payload)
        baseline = baselines.get(url, 0.0)
        for target in targets:
            elapsed = _timed_get(target)
            # Require absolute delay and delay above baseline (time-based SQLi)
            if elapsed >= threshold and elapsed >= baseline + (threshold * 0.8):
                hit_param = param
                if not hit_param:
                    qs = parse_qs(urlsplit(url).query, keep_blank_values=True)
                    hit_param = next(iter(qs), None)
                return True, _clean_base_url(url), hit_param, elapsed
        return False, _clean_base_url(url), param, 0.0

    jobs: list[tuple[str, str, str | None]] = []
    for url in urls:
        qs = parse_qs(urlsplit(url).query, keep_blank_values=True)
        keys = list(qs) or [None]
        for key in keys:
            for payload in payloads:
                jobs.append((url, payload, key))

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        futs = {
            pool.submit(check, url, payload, param): (url, payload, param)
            for url, payload, param in jobs
        }
        for fut in as_completed(futs):
            scanned += 1
            ok, base, param, elapsed = fut.result()
            if not ok:
                continue
            vulnerable_urls.append(base)
            findings.append(
                {
                    "type": "sqli",
                    "url": base,
                    "param": param,
                    "vulnerable": True,
                    "evidence": f"response delay ≥ {threshold}s ({elapsed:.2f}s observed)",
                    "severity": "high",
                    "hardening": HARDENING["sqli"],
                }
            )
    return findings, vulnerable_urls, scanned


def scan_crlf(urls: list[str], threads: int) -> tuple[list[dict], list[str], int]:
    findings: list[dict] = []
    vulnerable_urls: list[str] = []
    scanned = 0
    sess = _session()
    patterns = [re.compile(p, re.IGNORECASE) for p in CRLF_REGEX_PATTERNS]
    # Path-append probes; still empty query values so path is the injection surface
    urls = _normalize_injection_urls(urls)

    def payloads_for(url: str) -> list[str]:
        host = urlparse(url).netloc
        return [p.replace("{{Hostname}}", host) for p in CRLF_PAYLOADS_TEMPLATE]

    def check(url: str, payload: str) -> tuple[bool, str]:
        # Strip query for path-style CRLF append (matches upstream path injection)
        parts = urlsplit(url)
        base_no_qs = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        target = f"{base_no_qs}{payload}"
        try:
            resp = sess.get(
                target,
                headers={**_request_headers(), "Connection": "close"},
                allow_redirects=False,
                timeout=10,
                verify=False,
            )
            header_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
            hit = any(p.search(header_blob) or p.search(resp.text or "") for p in patterns)
            return hit, _clean_base_url(url)
        except requests.RequestException:
            return False, _clean_base_url(url)

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        futs = {
            pool.submit(check, url, payload): (url, payload)
            for url in urls
            for payload in payloads_for(url)
        }
        for fut in as_completed(futs):
            scanned += 1
            ok, base = fut.result()
            if not ok:
                continue
            vulnerable_urls.append(base)
            findings.append(
                {
                    "type": "crlf",
                    "url": base,
                    "param": None,
                    "vulnerable": True,
                    "evidence": "header injection indicator matched",
                    "severity": "medium",
                    "hardening": HARDENING["crlf"],
                }
            )
    return findings, vulnerable_urls, scanned


def _chrome_options(chrome_binary: str | None):
    from selenium.webdriver.chrome.options import Options

    opts = Options()
    opts.add_argument("--headless")
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--disable-extensions")
    opts.add_argument("--window-size=1920,1080")
    if chrome_binary:
        opts.binary_location = chrome_binary
    return opts


def _make_driver(chrome_binary: str | None):
    from selenium import webdriver
    from selenium.webdriver.chrome.service import Service as ChromeService

    opts = _chrome_options(chrome_binary)
    try:
        return webdriver.Chrome(options=opts)
    except Exception:
        # Fall back to system chromedriver if present
        return webdriver.Chrome(service=ChromeService(), options=opts)


def scan_xss(
    urls: list[str],
    payloads: list[str],
    timeout: float,
    chrome_binary: str | None,
) -> tuple[list[dict], list[str], int]:
    from selenium.common.exceptions import TimeoutException, UnexpectedAlertPresentException
    from selenium.webdriver.common.by import By  # noqa: F401
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait

    findings: list[dict] = []
    vulnerable_urls: list[str] = []
    scanned = 0

    def payload_urls(url: str, payload: str) -> list[str]:
        scheme, netloc, path, query_string, fragment = urlsplit(url)
        if not scheme:
            scheme = "http"
        out: list[str] = []
        params = parse_qs(query_string, keep_blank_values=True)
        if params:
            for key in params:
                modified = params.copy()
                modified[key] = [payload]
                out.append(
                    urlunsplit(
                        (scheme, netloc, path, urlencode(modified, doseq=True), fragment)
                    )
                )
        else:
            out.append(
                urlunsplit((scheme, netloc, path, urlencode({"test": payload}), fragment))
            )
        return out

    driver = _make_driver(chrome_binary)
    try:
        driver.set_page_load_timeout(15)
        for url in urls:
            qs = parse_qs(urlsplit(url).query, keep_blank_values=True)
            param = next(iter(qs), None)
            hit = False
            for payload in payloads:
                for target in payload_urls(url, payload):
                    scanned += 1
                    try:
                        driver.get(target)
                        WebDriverWait(driver, timeout).until(EC.alert_is_present())
                        alert = driver.switch_to.alert
                        alert.accept()
                        hit = True
                        break
                    except UnexpectedAlertPresentException:
                        # Dismiss stuck dialogs so the shared driver stays usable
                        try:
                            driver.switch_to.alert.accept()
                        except Exception as alert_exc:
                            try:
                                driver.switch_to.alert.dismiss()
                            except Exception as dismiss_exc:
                                print(
                                    f"[loxs] XSS alert cleanup failed: {alert_exc!r} / {dismiss_exc!r}",
                                    file=sys.stderr,
                                )
                        hit = True
                        break
                    except TimeoutException:
                        continue
                    except Exception as browse_exc:
                        print(f"[loxs] XSS probe error: {browse_exc!r}", file=sys.stderr)
                        continue
                if hit:
                    break
            if hit:
                base = _clean_base_url(url)
                vulnerable_urls.append(base)
                findings.append(
                    {
                        "type": "xss",
                        "url": base,
                        "param": param,
                        "vulnerable": True,
                        "evidence": "alert dialog observed",
                        "severity": "high",
                        "hardening": HARDENING["xss"],
                    }
                )
    finally:
        try:
            driver.quit()
        except Exception as quit_exc:
            print(f"[loxs] XSS driver quit failed: {quit_exc!r}", file=sys.stderr)
    return findings, vulnerable_urls, scanned


def scan_or(
    urls: list[str],
    payloads: list[str],
    threads: int,
    chrome_binary: str | None,
) -> tuple[list[dict], list[str], int]:
    """Open-redirect check via Selenium final URL host drift."""
    findings: list[dict] = []
    vulnerable_urls: list[str] = []
    scanned = 0

    def is_external(orig: str, final: str) -> bool:
        o = urlparse(orig).netloc.lower()
        f = urlparse(final).netloc.lower()
        if not f:
            return False
        return f != o and not f.endswith("." + o)

    def check_one(url: str, payload: str) -> tuple[bool, str, str | None]:
        driver = _make_driver(chrome_binary)
        try:
            driver.set_page_load_timeout(15)
            parsed = urlparse(url)
            params = parse_qs(parsed.query, keep_blank_values=True)
            param = None
            if params:
                param = next(iter(params))
                modified = params.copy()
                modified[param] = [payload]
                test = urlunparse(
                    parsed._replace(query=urlencode(modified, doseq=True))
                )
            else:
                test = urlunparse(parsed._replace(path=parsed.path + payload))
            driver.get(test)
            final = driver.current_url
            return is_external(url, final), _clean_base_url(url), param
        except Exception as browse_exc:
            print(f"[loxs] OR probe error: {browse_exc!r}", file=sys.stderr)
            return False, _clean_base_url(url), None
        finally:
            try:
                driver.quit()
            except Exception as quit_exc:
                print(f"[loxs] OR driver quit failed: {quit_exc!r}", file=sys.stderr)

    # Cap concurrency for browser processes
    workers = min(max(1, threads), 2)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(check_one, url, payload): (url, payload)
            for url in urls
            for payload in payloads
        }
        for fut in as_completed(futs):
            scanned += 1
            ok, base, param = fut.result()
            if not ok:
                continue
            vulnerable_urls.append(base)
            findings.append(
                {
                    "type": "or",
                    "url": base,
                    "param": param,
                    "vulnerable": True,
                    "evidence": "external redirect observed",
                    "severity": "medium",
                    "hardening": HARDENING["or"],
                }
            )
    return findings, vulnerable_urls, scanned


def default_payload_path(loxs_root: Path, mode: str) -> Path | None:
    mapping = {
        "lfi": loxs_root / "payloads" / "lfi.txt",
        "or": loxs_root / "payloads" / "or.txt",
        "sqli": loxs_root / "payloads" / "sqli" / "generic.txt",
        "xss": loxs_root / "payloads" / "xss.txt",
        "crlf": None,
    }
    return mapping.get(mode)


def resolve_chrome(explicit: str | None) -> str | None:
    if explicit and Path(explicit).exists():
        return explicit
    for cand in (
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        os.environ.get("CHROME_BIN") or "",
    ):
        if cand and Path(cand).exists():
            return cand
    return explicit


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="loxs",
        description="r3ngine non-interactive loxs adapter (SCAN & REMEDIATE)",
    )
    parser.add_argument("--mode", required=True, choices=["lfi", "or", "sqli", "xss", "crlf"])
    parser.add_argument("-l", "--list", required=True, help="URL list file")
    parser.add_argument("-p", "--payloads", default="", help="Payload file (not required for crlf)")
    parser.add_argument("--threads", type=int, default=5)
    parser.add_argument("--timeout", type=float, default=0.5, help="XSS alert wait seconds")
    parser.add_argument("--cookie", default="", help="Optional cookie for SQLi")
    parser.add_argument(
        "--success-criteria",
        default="root:x:0:",
        help="Comma-separated LFI success patterns",
    )
    parser.add_argument("--sqli-threshold", type=float, default=10.0)
    parser.add_argument("--chrome-binary", default="")
    parser.add_argument("--loxs-root", default=str(DEFAULT_LOXS_ROOT))
    parser.add_argument("--json", action="store_true", help="JSONL findings on stdout")
    parser.add_argument("-o", "--output", default="", help="Optional JSONL output file")
    parser.add_argument(
        "--report-dir",
        default="",
        help="Directory for {mode}_report.html",
    )
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)

    urls_path = Path(args.list)
    if not urls_path.is_file():
        print(f"[!] URL list not found: {urls_path}", file=sys.stderr)
        return 2
    urls = _load_lines(urls_path)
    if not urls:
        print("[!] No URLs to scan", file=sys.stderr)
        return 2

    loxs_root = Path(args.loxs_root)
    payloads: list[str] = []
    if args.mode != "crlf":
        payload_path = Path(args.payloads) if args.payloads else default_payload_path(loxs_root, args.mode)
        if not payload_path or not payload_path.is_file():
            print(f"[!] Payload file missing for mode={args.mode}: {payload_path}", file=sys.stderr)
            return 2
        payloads = _load_lines(payload_path)
        if not payloads:
            print(f"[!] Empty payload file: {payload_path}", file=sys.stderr)
            return 2

    chrome = resolve_chrome(args.chrome_binary or None)
    start = time.time()
    findings: list[dict] = []
    vuln_urls: list[str] = []
    scanned = 0

    if args.mode == "lfi":
        criteria = [c.strip() for c in args.success_criteria.split(",") if c.strip()]
        findings, vuln_urls, scanned = scan_lfi(urls, payloads, criteria, args.threads)
    elif args.mode == "sqli":
        findings, vuln_urls, scanned = scan_sqli(
            urls,
            payloads,
            args.cookie or None,
            args.threads,
            args.sqli_threshold,
        )
    elif args.mode == "crlf":
        findings, vuln_urls, scanned = scan_crlf(urls, args.threads)
    elif args.mode == "xss":
        findings, vuln_urls, scanned = scan_xss(urls, payloads, args.timeout, chrome)
    elif args.mode == "or":
        findings, vuln_urls, scanned = scan_or(urls, payloads, args.threads, chrome)

    # Deduplicate findings by (type, url, param)
    seen: set[tuple] = set()
    unique: list[dict] = []
    for f in findings:
        key = (f.get("type"), f.get("url"), f.get("param"))
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    findings = unique
    vuln_urls = list(dict.fromkeys(vuln_urls))

    out_fh = open(args.output, "w", encoding="utf-8") if args.output else None
    try:
        sink = out_fh or (sys.stdout if args.json or not args.output else sys.stdout)
        for f in findings:
            _emit(f, sink)
        if out_fh and args.json:
            for f in findings:
                _emit(f, sys.stdout)
    finally:
        if out_fh:
            out_fh.close()

    if args.report_dir:
        report = Path(args.report_dir) / f"{args.mode}_report.html"
        _write_html_report(
            report,
            args.mode,
            len(findings),
            scanned,
            int(time.time() - start),
            vuln_urls,
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
