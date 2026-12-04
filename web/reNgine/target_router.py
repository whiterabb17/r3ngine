"""
Routes a target (value + type) to the appropriate Temporal workflow name
and builds the initial context dict for that workflow.

This is the central dispatch table for all 11 target types.
``initiate_scan_temporal()`` resolves the effective type, calls
``route_target_to_workflow()``, and starts either ``MasterScanWorkflow``
(for domains) or ``RoutedScanWorkflow`` (typed child + scan finalize).
"""
import ipaddress
import re
from typing import Tuple, Dict, Any, Optional

from reNgine.definitions import (
    TARGET_TYPE_DOMAIN,
    TARGET_TYPE_HOST,
    TARGET_TYPE_SUBDOMAIN,
    TARGET_TYPE_URL,
    TARGET_TYPE_IP,
    TARGET_TYPE_CIDR,
    TARGET_TYPE_EMAIL,
    TARGET_TYPE_USERNAME,
    TARGET_TYPE_PHONE,
    TARGET_TYPE_CRYPTO_ADDRESS,
    TARGET_TYPE_CODE_PATH,
)

# Maps target_type → (workflow_name, context_key_for_target)
_ROUTING_TABLE: Dict[str, Tuple[str, str]] = {
    TARGET_TYPE_DOMAIN:         ('MasterScanWorkflow',      'domain'),
    TARGET_TYPE_HOST:           ('HostReconWorkflow',        'target'),
    TARGET_TYPE_SUBDOMAIN:      ('SubdomainReconWorkflow',   'domain'),
    TARGET_TYPE_URL:            ('URLCrawlWorkflow',         'urls'),
    TARGET_TYPE_IP:             ('HostReconWorkflow',        'target'),
    TARGET_TYPE_CIDR:           ('CIDRReconWorkflow',        'cidr'),
    TARGET_TYPE_EMAIL:          ('UserHuntWorkflow',         'target'),
    TARGET_TYPE_USERNAME:       ('UserHuntWorkflow',         'target'),
    TARGET_TYPE_PHONE:          ('UserHuntWorkflow',         'target'),
    TARGET_TYPE_CRYPTO_ADDRESS: ('UserHuntWorkflow',         'target'),
    TARGET_TYPE_CODE_PATH:      ('CodeScanWorkflow',         'target'),
}

# Types that should get root subdomain / HTTP endpoint bootstrap on Start Scan.
HOST_LIKE_TARGET_TYPES = frozenset({
    TARGET_TYPE_DOMAIN,
    TARGET_TYPE_HOST,
    TARGET_TYPE_SUBDOMAIN,
    TARGET_TYPE_IP,
    TARGET_TYPE_URL,
})


def infer_target_type(value: str) -> str:
    """Auto-detect target type from value string.

    Used when target_type is not explicitly provided.
    Preference order: cidr → ip → url → email → domain (fallback).
    """
    value = value.strip()
    if not value:
        return TARGET_TYPE_DOMAIN

    # CIDR range (before IP check)
    if '/' in value:
        try:
            ipaddress.ip_network(value, strict=False)
            return TARGET_TYPE_CIDR
        except ValueError:
            pass

    # Single IP address
    try:
        ipaddress.ip_address(value)
        return TARGET_TYPE_IP
    except ValueError:
        pass

    # Code path / git URL — checked before generic URL so repo.git takes priority
    if value.endswith('.git') or value.startswith('/') or value.startswith('git@'):
        return TARGET_TYPE_CODE_PATH

    # URL
    if value.startswith(('http://', 'https://')):
        return TARGET_TYPE_URL

    # Email address
    if re.match(r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$', value):
        return TARGET_TYPE_EMAIL

    # Crypto address heuristics (long hex/base58, no dots)
    if len(value) >= 26 and '.' not in value and re.match(r'^[a-zA-Z0-9]+$', value):
        return TARGET_TYPE_CRYPTO_ADDRESS

    # Default: domain name
    return TARGET_TYPE_DOMAIN


def resolve_effective_target_type(
    target_value: str,
    stored_type: Optional[str] = None,
    ip_address_cidr: Optional[str] = None,
) -> str:
    """Resolve the type used for routing, with legacy-row fallbacks.

    Prefer an explicit non-default stored type. When the stored type is missing
    or still the default ``domain``, re-infer from the name / cidr field so
    legacy IP/CIDR Domain rows route correctly.
    """
    stored = (stored_type or '').strip() or TARGET_TYPE_DOMAIN
    value = (target_value or '').strip()
    cidr_field = (ip_address_cidr or '').strip()

    if stored != TARGET_TYPE_DOMAIN:
        return stored if stored in _ROUTING_TABLE else TARGET_TYPE_DOMAIN

    # Stored as domain (or empty) — recover IP/CIDR from value or cidr field.
    if cidr_field and cidr_field == value:
        inferred = infer_target_type(value)
        if inferred in (TARGET_TYPE_IP, TARGET_TYPE_CIDR):
            return inferred

    inferred = infer_target_type(value)
    if inferred != TARGET_TYPE_DOMAIN:
        return inferred

    # Do not reclassify a domain-named target solely from a stale ip_address_cidr
    # field — only trust the cidr field when it matches the name (handled above).
    return TARGET_TYPE_DOMAIN


def adapt_router_ctx(
    ctx: Dict[str, Any],
    target_value: str,
    target_type: str,
) -> Dict[str, Any]:
    """Ensure activity-facing keys exist for the routed type."""
    adapted = dict(ctx)
    adapted['target_type'] = target_type

    if target_type in (TARGET_TYPE_IP, TARGET_TYPE_HOST):
        adapted.setdefault('target', target_value)
        adapted['host'] = target_value
        adapted['hosts'] = [target_value]
    elif target_type == TARGET_TYPE_CIDR:
        adapted.setdefault('cidr', target_value)
    elif target_type == TARGET_TYPE_URL:
        adapted.setdefault('urls', [target_value])
    elif target_type in (TARGET_TYPE_DOMAIN, TARGET_TYPE_SUBDOMAIN):
        adapted.setdefault('domain', target_value)
    else:
        adapted.setdefault('target', target_value)

    return adapted


def enrich_host_recon_subscan_ctx(ctx_task: Dict[str, Any]) -> Dict[str, Any]:
    """Fill target/host/hosts for a host_recon SubScan child workflow."""
    host_target = (
        (ctx_task.get('subdomain_name') or '').strip()
        or (ctx_task.get('domain_name') or '').strip()
    )
    existing_type = (ctx_task.get('target_type') or '').strip()
    if existing_type in (TARGET_TYPE_IP, TARGET_TYPE_HOST):
        target_type = existing_type
    elif host_target:
        inferred = infer_target_type(host_target)
        target_type = inferred if inferred in (TARGET_TYPE_IP, TARGET_TYPE_HOST) else TARGET_TYPE_HOST
    else:
        target_type = TARGET_TYPE_HOST
    return {
        **ctx_task,
        'target': host_target,
        'host': host_target,
        'hosts': [host_target] if host_target else [],
        'target_type': target_type,
    }


def enrich_cidr_recon_subscan_ctx(ctx_task: Dict[str, Any]) -> Dict[str, Any]:
    """Fill cidr for a cidr_recon SubScan child workflow."""
    cidr_value = (
        (ctx_task.get('ip_address_cidr') or '').strip()
        or (ctx_task.get('domain_name') or '').strip()
        or (ctx_task.get('subdomain_name') or '').strip()
        or (ctx_task.get('cidr') or '').strip()
    )
    return {
        **ctx_task,
        'cidr': cidr_value,
        'target_type': ctx_task.get('target_type') or TARGET_TYPE_CIDR,
    }


def route_target_to_workflow(
    target_value: str,
    target_type: Optional[str] = None,
    scan_history_id: Optional[int] = None,
    yaml_configuration: Optional[dict] = None,
    ip_address_cidr: Optional[str] = None,
) -> Tuple[str, Dict[str, Any]]:
    """Determine which Temporal workflow handles this target type.

    Args:
        target_value: The raw target string (domain name, CIDR, email, etc.)
        target_type: One of the TARGET_TYPE_* constants. Auto-inferred if None.
        scan_history_id: Optional ScanHistory PK to embed in context.
        yaml_configuration: Optional YAML scan config dict.
        ip_address_cidr: Optional Domain.ip_address_cidr for legacy fallback.

    Returns:
        (workflow_name, ctx) tuple. workflow_name is the @workflow.defn name.
        ctx is a ready-to-pass dict for workflow.run(ctx).
    """
    effective_type = resolve_effective_target_type(
        target_value,
        stored_type=target_type,
        ip_address_cidr=ip_address_cidr,
    )

    if effective_type not in _ROUTING_TABLE:
        effective_type = TARGET_TYPE_DOMAIN

    workflow_name, ctx_key = _ROUTING_TABLE[effective_type]

    # For CIDR prefer the stored cidr field when the Domain name is not a CIDR.
    routed_value = target_value
    if effective_type == TARGET_TYPE_CIDR and ip_address_cidr:
        try:
            ipaddress.ip_network(ip_address_cidr, strict=False)
            routed_value = ip_address_cidr
        except ValueError:
            pass

    ctx: Dict[str, Any] = {
        'scan_history_id': scan_history_id,
        'target_type': effective_type,
        'yaml_configuration': yaml_configuration or {},
    }

    if ctx_key == 'urls':
        ctx['urls'] = [routed_value]
    else:
        ctx[ctx_key] = routed_value

    ctx = adapt_router_ctx(ctx, routed_value, effective_type)
    return workflow_name, ctx
