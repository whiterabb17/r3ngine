#!/usr/bin/env python3
"""Harden porch-pirate against empty/non-JSON Postman workspace responses.

Upstream --dump/--urls loops only catch KeyboardInterrupt, so a single empty
collections() body (JSONDecodeError) aborts the whole run mid-dump.
"""
from __future__ import annotations

import pathlib
import re
import sys

MARKER = "Skipping workspace"
CLI_CANDIDATES = (
    pathlib.Path("/root/.local/share/uv/tools/porch-pirate/bin/porch-pirate"),
    pathlib.Path("/root/.local/bin/porch-pirate"),
)

EXCEPT_OLD = re.compile(
    r"(?:[ \t]*# skip to next workspace on ctrl-c\n)?"
    r"([ \t]*)except KeyboardInterrupt:[ \t]*\n"
    r"[ \t]*continue",
    re.M,
)

EXCEPT_NEW = (
    r"\1except KeyboardInterrupt:\n"
    r"\1    continue\n"
    r"\1except (json.JSONDecodeError, TypeError, KeyError, ValueError) as exc:\n"
    r"\1    # Postman often returns empty/non-JSON for deleted or rate-limited\n"
    r"\1    # workspaces; skip and keep dumping the rest.\n"
    r'\1    print(f"{YELLOW}[*]{END} Skipping workspace {CYAN}{w}{END}: {exc}")\n'
    r"\1    continue"
)

# Unique request lines → empty-body safe returns (library helpers).
LIB_RETURNS = (
    (
        "response = requests.get(f'https://www.postman.com/_api/workspace/{id}', proxies=self.proxies, verify=False)\n"
        "        return response.text",
        "response = requests.get(f'https://www.postman.com/_api/workspace/{id}', proxies=self.proxies, verify=False)\n"
        "        return response.text if (response.text or '').strip() else '{}'",
    ),
    (
        "response = requests.get(f'https://www.postman.com/_api/workspace/{id}/globals', proxies=self.proxies, verify=False)\n"
        "        return response.text",
        "response = requests.get(f'https://www.postman.com/_api/workspace/{id}/globals', proxies=self.proxies, verify=False)\n"
        "        return response.text if (response.text or '').strip() else '{}'",
    ),
    (
        "response = requests.get(f'https://www.postman.com/_api/collection/{id}', proxies=self.proxies, verify=False)\n"
        "        return response.text",
        "response = requests.get(f'https://www.postman.com/_api/collection/{id}', proxies=self.proxies, verify=False)\n"
        "        return response.text if (response.text or '').strip() else '{}'",
    ),
    (
        "response = requests.post(f'https://www.postman.com/_api/list/collection?workspace={id}', proxies=self.proxies, verify=False)\n"
        "        return response.text",
        "response = requests.post(f'https://www.postman.com/_api/list/collection?workspace={id}', proxies=self.proxies, verify=False)\n"
        "        return response.text if (response.text or '').strip() else '{}'",
    ),
    (
        "response = requests.get(f'https://www.postman.com/_api/request/{id}', proxies=self.proxies, verify=False)\n"
        "        return response.text",
        "response = requests.get(f'https://www.postman.com/_api/request/{id}', proxies=self.proxies, verify=False)\n"
        "        return response.text if (response.text or '').strip() else '{}'",
    ),
    (
        "response = requests.get(f'https://www.postman.com/_api/environment/{id}', proxies=self.proxies, verify=False)\n"
        "        return response.text",
        "response = requests.get(f'https://www.postman.com/_api/environment/{id}', proxies=self.proxies, verify=False)\n"
        "        return response.text if (response.text or '').strip() else '{}'",
    ),
)


def _find_cli() -> pathlib.Path | None:
    for path in CLI_CANDIDATES:
        if path.is_file() and not path.is_symlink():
            return path
        if path.is_symlink():
            resolved = path.resolve()
            if resolved.is_file():
                return resolved
    which = pathlib.Path("/root/.local/bin/porch-pirate")
    if which.exists():
        return which.resolve()
    return None


def _find_library() -> pathlib.Path | None:
    try:
        import porchpirate  # type: ignore

        return pathlib.Path(porchpirate.__file__).resolve()
    except Exception:
        pass
    for root in pathlib.Path("/root/.local/share/uv/tools/porch-pirate").glob(
        "lib/python*/site-packages/porchpirate/porchpirate.py"
    ):
        return root
    return None


def _patch_cli(path: pathlib.Path) -> bool:
    code = path.read_text(encoding="utf-8")
    if MARKER in code:
        print(f"porch-pirate CLI already patched: {path}")
        return False
    code2, n = EXCEPT_OLD.subn(EXCEPT_NEW, code)
    if n < 1:
        raise SystemExit(f"porch-pirate CLI patch target not found in {path}")
    path.write_text(code2, encoding="utf-8")
    print(f"porch-pirate CLI patched ({n} except blocks): {path}")
    return True


def _patch_library(path: pathlib.Path) -> bool:
    code = path.read_text(encoding="utf-8")
    marker = "return response.text if (response.text or '').strip() else '{}'"
    if marker in code:
        print(f"porch-pirate library already patched: {path}")
        return False

    changed = 0
    for old, new in LIB_RETURNS:
        if old in code:
            code = code.replace(old, new, 1)
            changed += 1

    if changed < 1:
        raise SystemExit(f"porch-pirate library patch target not found in {path}")
    path.write_text(code, encoding="utf-8")
    print(f"porch-pirate library patched ({changed} methods): {path}")
    return True


def main() -> int:
    cli = _find_cli()
    lib = _find_library()
    if cli is None and lib is None:
        print("porch-pirate not installed; skipping patch")
        return 0
    if cli is not None:
        _patch_cli(cli)
    if lib is not None:
        _patch_library(lib)
    return 0


if __name__ == "__main__":
    sys.exit(main())
