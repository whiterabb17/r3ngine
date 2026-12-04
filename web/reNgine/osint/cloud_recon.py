import json
import logging
import shlex

from reNgine.utils.task import run_command, save_subdomain, save_employee
from scanEngine.models import Proxy
from reNgine.common_func import get_random_proxy

logger = logging.getLogger(__name__)

_PYTHON = '/usr/src/github/msftrecon/.venv/bin/python3'
_SCRIPT = '/usr/src/github/msftrecon/msftrecon/msftrecon.py'


def run_msftrecon(self, host: str, scan_history, results_dir: str) -> None:
    """Map Microsoft 365 and Azure tenant presence for host.

    Runs msftrecon with JSON output and persists discovered domains as
    subdomains and any employee-style strings via save_employee.
    """
    proxy_obj = Proxy.objects.first()
    proxy = get_random_proxy() if proxy_obj and proxy_obj.use_proxy else None
    if not proxy:
        proxy = None

    # Keep as a shell string so run_command's ProxychainsWrapper can prepend
    # `proxychains4 -f <temp.conf>` correctly when use_proxychains/use_tor is on.
    # Never use bare `proxychains4 -q` — that hits the image default socks4
    # 127.0.0.1:9050 and raises Connection refused.
    cmd = ' '.join(
        shlex.quote(part) for part in [_PYTHON, _SCRIPT, '-d', host, '-j']
    )

    logger.info("msftrecon starting for %s", host)
    return_code, output = run_command(cmd, cwd=results_dir, proxy=proxy)

    if not output or not output.strip():
        logger.info("msftrecon produced no output for %s (exit_code=%s)", host, return_code)
        return

    try:
        data = json.loads(output)
    except (json.JSONDecodeError, ValueError):
        logger.warning(
            "msftrecon: non-JSON output for %s — %d chars, exit_code=%s",
            host,
            len(output),
            return_code,
        )
        return

    if data.get('error'):
        logger.info("msftrecon reported error for %s: %s", host, data['error'])
        return

    ctx = {'scan_history_id': scan_history.id, 'source': 'msftrecon'}

    # Persist domains discovered by msftrecon as subdomains
    for domain_name in data.get('domains', []):
        domain_name = (domain_name or '').strip().lower()
        if domain_name:
            save_subdomain(domain_name, ctx=ctx)

    # Persist tenant name as an employee-style record if present
    tenant = (data.get('tenant') or '').strip()
    if tenant:
        save_employee(tenant, designation='msftrecon-tenant', scan_history=scan_history)

    logger.info(
        "msftrecon finished for %s — exit_code=%s, domains=%d",
        host,
        return_code,
        len(data.get('domains', [])),
    )
