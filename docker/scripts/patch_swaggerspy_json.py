#!/usr/bin/env python3
"""Harden SwaggerSpy against empty/non-JSON SwaggerHub API responses.

Upstream get_urls()/make_request() call response.json() with no guard, so an
empty body (rate-limit, block, outage) aborts the whole OSINT tool.
"""
from __future__ import annotations

import pathlib
import sys

PATH = pathlib.Path("/usr/src/github/SwaggerSpy/swaggerspy.py")
MARKER = "safe_json_response"


def _patch(path: pathlib.Path) -> bool:
    code = path.read_text(encoding="utf-8")
    if MARKER in code:
        print(f"SwaggerSpy JSON patch already applied: {path}")
        return False

    old_make = '''def make_request(url, search_term, page):
    headers = {"accept": "application/json"}
    response = requests.get(url.format(search_term, page + 1), headers=headers)
    json_data = response.json()
    return json_data'''

    new_make = '''def safe_json_response(response):
    """Return parsed JSON or {} when SwaggerHub returns an empty/non-JSON body."""
    try:
        if not (response.text or "").strip():
            return {}
        return response.json()
    except ValueError as exc:
        print(f"SwaggerHub returned non-JSON (status={response.status_code}): {exc}")
        return {}

def make_request(url, search_term, page):
    headers = {"accept": "application/json"}
    response = requests.get(url.format(search_term, page + 1), headers=headers)
    return safe_json_response(response)'''

    old_get = '''    response = session.get(base_url.format(search_term, 0), headers={"accept": "application/json"})
    json_response = response.json()
    total_apis = int(json_response.get("totalCount", 0))'''

    new_get = '''    response = session.get(base_url.format(search_term, 0), headers={"accept": "application/json"})
    json_response = safe_json_response(response)
    total_apis = int(json_response.get("totalCount", 0))'''

    if old_make not in code:
        raise SystemExit(f"SwaggerSpy make_request target not found in {path}")
    if old_get not in code:
        raise SystemExit(f"SwaggerSpy get_urls target not found in {path}")

    code = code.replace(old_make, new_make, 1).replace(old_get, new_get, 1)
    path.write_text(code, encoding="utf-8")
    print(f"SwaggerSpy JSON soft-fail patch applied: {path}")
    return True


def main() -> int:
    if not PATH.is_file():
        print(f"SwaggerSpy not installed at {PATH}; skipping patch")
        return 0
    _patch(PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
