"""Load recorded dork-engine provider fixtures for tests."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional, Union
from unittest.mock import MagicMock

FIXTURE_DIR = Path(__file__).resolve().parent / "data" / "dork_engine"

IN_SCOPE_HOST = "example-dork.local"


def fixture_path(name: str) -> Path:
    path = FIXTURE_DIR / name
    if not path.is_file():
        raise FileNotFoundError(f"Missing dork fixture: {path}")
    return path


def load_json(name: str) -> Any:
    with fixture_path(name).open(encoding="utf-8") as f:
        return json.load(f)


def load_text(name: str) -> str:
    return fixture_path(name).read_text(encoding="utf-8")


def mock_response(
    status: int = 200,
    payload: Optional[Union[dict, list, str]] = None,
    *,
    headers: Optional[dict] = None,
    text: str = "",
) -> MagicMock:
    """Build a requests-like response mock for provider HTTP helpers."""
    resp = MagicMock()
    resp.status_code = status
    resp.headers = headers or {}
    if isinstance(payload, (dict, list)):
        resp.content = b"{}"  # truthy so providers call .json()
        resp.json.return_value = payload
        resp.text = text or json.dumps(payload)
    elif isinstance(payload, str):
        resp.content = payload.encode("utf-8")
        resp.text = payload
        resp.json.side_effect = ValueError("not json")
    elif payload is None:
        resp.content = b""
        resp.text = text
        resp.json.return_value = {}
    else:
        resp.content = b"{}"
        resp.json.return_value = payload
        resp.text = text
    return resp
