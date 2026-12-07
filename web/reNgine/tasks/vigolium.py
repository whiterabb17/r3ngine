import json
import logging
import os
import shlex
import subprocess
import tempfile

from django.conf import settings

from reNgine.definitions import (
    ANTHROPIC,
    NUCLEI_SEVERITY_MAP,
    OPENAI,
    RUN_VIGOLIUM,
    RUN_VIGOLIUM_ANALYSIS,
    RUN_VIGOLIUM_AUDIT,
    RUN_VIGOLIUM_DISCOVERY,
    RUN_VIGOLIUM_HARVEST,
    VIGOLIUM,
    VIGOLIUM_AUDIT,
    VIGOLIUM_AUDIT_INTENSITY,
    VIGOLIUM_AUDIT_TIMEOUT,
    VIGOLIUM_AUDIT_USE_AI,
    VIGOLIUM_CONCURRENCY,
    VIGOLIUM_DISCOVERY,
    VIGOLIUM_HARVEST,
    VIGOLIUM_MODULES,
    VIGOLIUM_RATE_LIMIT,
    VIGOLIUM_RUN_PHASE_A,
    VIGOLIUM_RUN_PHASE_B,
    VIGOLIUM_SCOPE_ORIGIN,
    VIGOLIUM_SEVERITY_FILTER,
    VIGOLIUM_SKIP_SPIDERING,
    VIGOLIUM_SPIDER_MAX_TIME,
    VIGOLIUM_STRATEGY,
    VIGOLIUM_TIMEOUT,
    VULNERABILITY_SCAN,
)
from reNgine.common_func import get_random_proxy, resolve_target_http_url, save_vulnerability
from reNgine.utils.task import save_endpoint
from startScan.models import Subdomain

logger = logging.getLogger(__name__)


def _ensure_duration(value) -> str:
    """Return *value* as a Go duration string (e.g. '30s').

    Vigolium requires a unit suffix; bare integers from YAML configs are
    treated as seconds.
    """
    s = str(value).strip()
    if s and s[-1].isdigit():
        return s + 's'
    return s


def _iter_jsonl(output_file):
    """Yield parsed JSON objects from a vigolium JSONL output file."""
    if not os.path.exists(output_file) or os.path.getsize(output_file) == 0:
        return
    with open(output_file, 'r') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                logger.warning("vigolium: skipping non-JSON line: %s", line[:80])


def _has_records(output_file) -> bool:
    """Return True if the output file contains any finding, http_record, or scan entries.

    Used to distinguish between a genuine proxy block (zero output) and a tool that
    completed partially — e.g. KnownIssueScan where Nuclei hit its internal timeout
    and was curtailed before flushing the scan-summary record, but still wrote
    hundreds of findings to disk.  In that case the proxy is innocent and retrying
    the entire command would discard all valid work already done.
    """
    if not os.path.exists(output_file) or os.path.getsize(output_file) == 0:
        return False
    for record in _iter_jsonl(output_file):
        if record.get('type') in ('finding', 'http_record', 'scan'):
            return True
    return False


def parse_vigolium_finding(task_instance, finding_data, subdomain):
    """Save a single vigolium finding record to the Vulnerability model.

    The JSONL finding schema (confirmed from live output):
      module_id   → template_id
      module_name → name
      severity    → string "critical"/"high"/"medium"/"low"/"info"
      matched_at  → list of URLs (use first; fall back to data.url)
      tags        → list or null
      request     → raw HTTP request string

    Args:
        task_instance: Temporal task proxy with scan context.
        finding_data (dict): Finding payload from Vigolium JSONL.
        subdomain (Subdomain): Associated Subdomain database object.
    """
    name = finding_data.get('module_name')
    if not name:
        return

    severity_str = (finding_data.get('severity') or 'info').lower()
    severity_num = NUCLEI_SEVERITY_MAP.get(severity_str, 0)

    # matched_at is a list; use first entry, fall back to url field, then host.
    # Resolve lazily so we do not hit the DB when matched_at/url already exist.
    matched_at = finding_data.get('matched_at') or []
    if matched_at:
        http_url = matched_at[0]
    else:
        http_url = finding_data.get('url')
        if not http_url:
            http_url = (
                resolve_target_http_url(subdomain.name, subdomain=subdomain)
                or f"https://{subdomain.name}"
            )

    tags = finding_data.get('tags') or []
    if isinstance(tags, str):
        tags = [tags]

    extracted = finding_data.get('extracted_results') or []
    if isinstance(extracted, str):
        extracted = [extracted]

    raw_cvss = finding_data.get('cvss_score')
    cvss_score = float(raw_cvss) if raw_cvss else None

    # Deduplicate on (name, scan_history, subdomain, http_url, template_id) so
    # findings emitted by multiple phases (ExternalHarvest, Spidering, Discovery,
    # KnownIssueScan, DynamicAssessment) within a single vigolium run, or by
    # vigolium_scan and vigolium_analysis running at different tiers, never
    # create separate database rows for the same underlying issue.
    save_vulnerability(
        target_domain=task_instance.domain,
        http_url=http_url,
        scan_history=task_instance.scan,
        subdomain=subdomain,
        name=name,
        severity=severity_num,
        description=finding_data.get('description', ''),
        type='Vigolium',
        template_id=finding_data.get('module_id', ''),
        curl_command='',
        request=finding_data.get('request', ''),
        response=finding_data.get('response', ''),
        extracted_results=extracted or None,
        cvss_score=cvss_score,
        tags=tags,
        cve_ids=[],
        references=[],
        source='Vigolium',
        dedup_fields=['name', 'scan_history', 'subdomain', 'http_url', 'template_id'],
    )


def parse_vigolium_http_record(task_instance, record_data):
    """Save a single vigolium http_record to the EndPoint model.

    Called for type='http_record' lines — vigolium discovered URLs
    that should populate the endpoint DB for downstream pipeline tiers.
    """
    url = record_data.get('url')
    if not url:
        return

    ctx = {
        'scan_history_id': task_instance.scan_id,
        'domain_id': getattr(task_instance, 'domain_id', None),
    }
    save_endpoint(
        http_url=url,
        ctx=ctx,
        crawl=False,
        is_default=False,
        http_status=record_data.get('status_code') or 0,
    )


def _discovery_output_file(scan_results_dir: str) -> str:
    """Return the JSONL path the earlier vigolium discovery pass writes for a scan."""
    return f"{scan_results_dir}/vigolium/discovery/discovery.jsonl"


def _discovery_produced_results(scan_results_dir: str) -> bool:
    """Return True when the earlier vigolium discovery pass left usable output.

    This is the evidence that the pass actually ran against this scan's targets —
    not merely that it was enabled in the engine config. It is False when the pass
    was disabled, crashed before writing, returned early because the scan had no
    targets, or was blocked and wrote nothing, and in every one of those cases the
    Tier 5 analysis has to run `discovery` itself or the scan loses that coverage.

    `_has_records` is reused so the two places that judge a vigolium output file
    agree: a file counts once it holds a finding, http_record or scan record.
    A scan record with no http_record means discovery probed the same subdomain
    roots and found nothing to add — repeating it in Tier 5 would find nothing
    either, so that still counts as "it ran".

    Args:
        scan_results_dir: `ScanHistory.results_dir` for the current scan.

    Returns:
        bool: True if the discovery output file holds at least one record.
    """
    return _has_records(_discovery_output_file(scan_results_dir))


def _analysis_phases(skip_spidering: bool, discovery_already_ran: bool) -> str:
    """Build the --only phase list for the Tier 5 analysis pass.

    Two phases are deliberately absent from it:

    - `external-harvest` is skipped by vigolium itself in `--stateless` mode, which
      every r3ngine invocation uses, because it needs a database session to ingest
      passive sources. Asking for it only lengthened the flag.
    - `discovery` is the same phase, over the same subdomain roots, that
      `vigolium_discovery` ran earlier in the scan, and whose endpoints are already
      in the database. It is dropped only when that earlier pass demonstrably
      produced output for this scan (see `_discovery_produced_results`); a pass that
      was disabled, failed or found no targets leaves it in the list, so no scan
      loses that coverage.

    Args:
        skip_spidering: Engine config — run without the browser crawl.
        discovery_already_ran: Whether the earlier vigolium discovery pass actually
            ran and produced results for this scan.

    Returns:
        str: Comma-separated phase list for `--only`.
    """
    phases = []
    if not skip_spidering:
        phases.append('spidering')
    if not discovery_already_ran:
        phases.append('discovery')
    phases += ['known-issue-scan', 'dynamic-assessment']
    return ','.join(phases)


def _run_vigolium_phase(task_instance, cmd, output_file, phase_label, save_http_records=False, proxy=None):
    """Execute a vigolium command, then parse and persist findings from the JSONL output.

    Args:
        task_instance: Temporal task proxy with scan context.
        cmd: Full vigolium command string (without proxy).
        output_file: Path where vigolium writes its JSONL output.
        phase_label: Human-readable label for logging.
        save_http_records: If True, also save http_record entries as EndPoints.
        proxy: The proxy string to use, if any.
    """
    from reNgine.tasks import stream_command
    import json
    import os

    def run_cmd_and_check(current_cmd):
        logger.info("Running Vigolium %s", phase_label)
        logger.warning("Command: %s", current_cmd)
        for _ in stream_command(current_cmd, scan_id=task_instance.scan_id, activity_id=task_instance.activity_id, timeout=43200):
            pass

        # No output file means vigolium crashed or produced nothing — treat as proxy failure.
        if not os.path.exists(output_file):
            logger.warning("Vigolium %s produced no output file.", phase_label)
            return False

        # Look for the scan-summary record; if total_requests > 0 the proxy was fine.
        with open(output_file, 'r') as f:
            for line in f:
                try:
                    record = json.loads(line)
                    if record.get('type') == 'scan':
                        total_req = record.get('data', {}).get('total_requests', 0)
                        if total_req > 0:
                            return True
                        # total_requests == 0 in the summary — fall through to record check
                        # before concluding proxy failure (Nuclei deadline may have prevented
                        # the summary from being flushed correctly).
                        break
                except (ValueError, AttributeError, TypeError):
                    pass  # not a well-formed JSONL record

        # No valid scan-summary (or total_requests == 0).  Before blaming the proxy,
        # check whether the file already contains real findings from phases that ran
        # successfully.  KnownIssueScan's Nuclei sub-runner can be curtailed at its
        # internal deadline and still emit findings — the proxy was not the cause.
        if _has_records(output_file):
            logger.info(
                "Vigolium %s: scan-summary absent or shows 0 requests but %s contains records — treating as partial success, proxy retry suppressed.", phase_label, output_file
            )
            return True

        return False

    success = False
    if proxy:
        proxy_cmd = f"{cmd} --proxy {proxy}"
        success = run_cmd_and_check(proxy_cmd)
        if not success:
            logger.warning(
                "Vigolium %s failed or made 0 requests using proxy %s. Retrying without proxy...", phase_label, proxy
            )
            # Only erase the output file before the no-proxy retry if it is genuinely
            # empty.  If records exist from phases that completed before the proxy
            # started blocking, preserve them — the retry will overwrite the file
            # anyway (vigolium appends), so deleting here risks losing valid data.
            if os.path.exists(output_file) and not _has_records(output_file):
                os.remove(output_file)

    if not success:
        run_cmd_and_check(cmd)

    findings_saved = 0
    duplicates_skipped = 0
    endpoints_saved = 0

    # In-file deduplication: track (module_id, hostname, http_url) tuples seen
    # within this JSONL output.  This is especially important now that all 5
    # vigolium phases (ExternalHarvest, Spidering, Discovery, KnownIssueScan,
    # DynamicAssessment) run inside a single vigolium invocation — the same
    # module may fire across multiple phases against the same URL.
    seen_findings: set = set()

    for record in _iter_jsonl(output_file):
        record_type = record.get('type')
        data = record.get('data', {})

        if record_type == 'finding':
            hostname = data.get('hostname', '')

            # Build a fingerprint for in-file dedup
            matched_at = data.get('matched_at') or []
            http_url = matched_at[0] if matched_at else data.get('url', '')
            fingerprint = (
                data.get('module_id', '') or data.get('module_name', ''),
                hostname,
                http_url,
            )
            if fingerprint in seen_findings:
                duplicates_skipped += 1
                continue
            seen_findings.add(fingerprint)

            subdomain = Subdomain.objects.filter(
                scan_history=task_instance.scan, name=hostname
            ).first()
            if subdomain:
                parse_vigolium_finding(task_instance, data, subdomain)
                findings_saved += 1
            else:
                logger.warning("Vigolium %s: no subdomain found for '%s', skipping finding.", phase_label, hostname)

        elif record_type == 'http_record' and save_http_records:
            parse_vigolium_http_record(task_instance, data)
            endpoints_saved += 1

    logger.info(
        "Vigolium %s complete — %s findings saved, %s in-file duplicates skipped, %s endpoints saved", phase_label, findings_saved, duplicates_skipped, endpoints_saved
    )


def vigolium_scan(self, urls=None, ctx={}, description=None):
    """Run vigolium known-issue + dynamic-assessment scan against discovered endpoints.

    Runs inside NucleiPlannerWorkflow at Tier 6 alongside nuclei. Reads from
    the passed URL list or falls back to get_http_urls() from the endpoint DB.
    """
    if urls is None:
        urls = []
    logger.info("Starting Vigolium Vulnerability Scan")

    vuln_config = self.yaml_configuration.get(VULNERABILITY_SCAN, {})
    if not vuln_config.get(RUN_VIGOLIUM, True):
        logger.info("Vigolium scan disabled in configuration. Skipping.")
        return

    vig_config = vuln_config.get(VIGOLIUM, {})
    strategy = vig_config.get(VIGOLIUM_STRATEGY, 'balanced')
    concurrency = vig_config.get(VIGOLIUM_CONCURRENCY, 50)
    rate_limit = vig_config.get(VIGOLIUM_RATE_LIMIT, 100)
    timeout = _ensure_duration(vig_config.get(VIGOLIUM_TIMEOUT, '300s'))
    spider_max_time = _ensure_duration(vig_config.get(VIGOLIUM_SPIDER_MAX_TIME, '20m'))
    modules = vig_config.get(VIGOLIUM_MODULES, [])
    severity_filter = vig_config.get(VIGOLIUM_SEVERITY_FILTER, [])
    # Phase toggles — both default True so existing behaviour is unchanged
    run_phase_a = vig_config.get(VIGOLIUM_RUN_PHASE_A, True)
    run_phase_b = vig_config.get(VIGOLIUM_RUN_PHASE_B, True)
    scope_origin = vig_config.get(VIGOLIUM_SCOPE_ORIGIN, 'balanced')
    skip_spidering = vig_config.get(VIGOLIUM_SKIP_SPIDERING, False)

    if not run_phase_a and not run_phase_b:
        logger.info("Vigolium scan: both Phase A and Phase B are disabled. Skipping.")
        return "Vigolium scan skipped (all phases disabled)"

    # Prefer the task results_dir (subscan-local) so concurrent subscans do not
    # overwrite a shared targets file under the parent scan results dir.
    _raw_results = getattr(self, 'results_dir', None)
    if isinstance(_raw_results, str) and _raw_results:
        base_results = _raw_results
    else:
        _scan_dir = getattr(getattr(self, 'scan', None), 'results_dir', None)
        base_results = _scan_dir if isinstance(_scan_dir, str) and _scan_dir else (
            os.path.join(settings.RENGINE_RESULTS, str(self.scan_id))
        )

    if urls:
        target_urls = urls
    else:
        from reNgine.common_func import collect_all_scan_urls
        scope_ctx = dict(ctx or {})
        scope_ctx.setdefault('scan_history_id', self.scan_id)
        if getattr(self, 'domain_id', None) is not None:
            scope_ctx.setdefault('domain_id', self.domain_id)
        subdomain = getattr(self, 'subdomain', None)
        if subdomain is not None:
            scope_ctx.setdefault('subdomain_id', subdomain.id)
            scope_ctx.setdefault('subdomain_name', subdomain.name)
        elif getattr(self, 'subdomain_id', None):
            scope_ctx.setdefault('subdomain_id', self.subdomain_id)
        target_urls = collect_all_scan_urls(
            ctx=scope_ctx,
            results_dir=base_results,
            ignore_files=True,
        )

    if not target_urls:
        subdomain = getattr(self, 'subdomain', None)
        name = (
            (getattr(subdomain, 'name', None) or '').strip()
            or ((ctx or {}).get('subdomain_name') or '').strip()
        )
        scan_id = getattr(self.scan, 'id', None)
        resolved = resolve_target_http_url(
            name or None,
            preferred_url=((ctx or {}).get('subdomain_http_url') or '').strip() or None,
            subdomain=subdomain,
            ctx=ctx or {},
            scan_id=scan_id,
        )
        if resolved:
            target_urls = [resolved]
        elif self.scan and self.scan.domain:
            target_urls = [
                resolve_target_http_url(
                    self.scan.domain.name, ctx=ctx or {}, scan_id=scan_id,
                )
                or f"https://{self.scan.domain.name}"
            ]
        else:
            logger.warning("Vigolium scan: no targets found. Skipping.")
            return

    results_dir = f"{base_results}/vigolium/vuln"
    os.makedirs(results_dir, exist_ok=True)

    targets_file = f"{results_dir}/targets.txt"
    with open(targets_file, 'w') as f:
        for url in target_urls:
            f.write(f"{url}\n")

    # Shared base command — no --only and no -o yet; added per phase below.
    base_cmd = (
        f"cat {targets_file} | vigolium scan"
        f" --stateless"
        f" --format jsonl"
        f" --verbose"
        f" -c {concurrency}"
        f" -r {rate_limit}"
        f" --timeout {timeout}"
        f" --spider-max-time {spider_max_time}"
        f" --strategy {strategy}"
        f" --scope-origin {scope_origin}"
        f" --skip-dependency-check"
        f" --omit-response"
    )

    if modules:
        base_cmd += f" -m {','.join(modules)}"

    proxy = get_random_proxy()

    # --- Phase A: Spidering only ---
    # Browser crawl of all targets so spidering-discovered endpoints feed Phase B.
    # Discovery is intentionally omitted here — the dedicated vigolium_discovery
    # task (Tier 2) and vigolium_analysis (Tier 5) already cover that phase.
    # ExternalHarvest is excluded — vigolium skips it in --stateless mode anyway
    # (it requires an active database session to ingest passive sources).
    # When skip_spidering is True, Phase A has nothing left to run and is skipped.
    if run_phase_a and not skip_spidering:
        output_file_spidering = f"{results_dir}/findings_spidering.jsonl"
        cmd_a = base_cmd + f" --only spidering -o {output_file_spidering}"
        _run_vigolium_phase(
            self, cmd_a, output_file_spidering,
            "Scan/Spidering (spidering)",
            save_http_records=False,
            proxy=proxy,
        )
    elif run_phase_a and skip_spidering:
        logger.info(
            "Vigolium Phase A (spidering) skipped — skip_spidering is enabled "
            "(discovery is not part of the Tier 6 vulnerability scan)."
        )
    else:
        logger.info("Vigolium Phase A (spidering) skipped by configuration.")

    # --- Phase B: KnownIssueScan + DynamicAssessment ---
    # Runs the Nuclei-based template scanner and the dynamic interaction engine
    # against the full target list.  Kept as a separate _run_vigolium_phase call
    # so that a KnownIssueScan Nuclei timeout (which clears total_requests in the
    # scan-summary) only triggers a Phase B proxy-retry, never a Phase A restart.
    if run_phase_b:
        output_file_vuln = f"{results_dir}/findings_vuln.jsonl"
        cmd_b = base_cmd + f" --only known-issue-scan,dynamic-assessment -o {output_file_vuln}"
        _run_vigolium_phase(
            self, cmd_b, output_file_vuln,
            "Scan/Vulnerability (known-issue-scan+dynamic-assessment)",
            save_http_records=False,
            proxy=proxy,
        )
    else:
        logger.info("Vigolium Phase B (known-issue-scan+dynamic-assessment) skipped by configuration.")

    return "Vigolium scan completed"


def vigolium_harvest(self, ctx={}, description=None):
    """Run vigolium passive ingestion harvest at Tier 1.

    Collects data from external passive sources (wayback, CT logs, passive DNS, etc.)
    using vigolium's ingestion phase only. Runs early in Tier 1 so that passively
    harvested endpoints seed the DB before active crawling begins.

    Works with just the root domain — does not require prior subdomain enumeration.
    Falls back to the root domain when no subdomains are present in the DB yet.
    """
    logger.info("Starting Vigolium Passive Harvest")

    harvest_config = self.yaml_configuration.get(VIGOLIUM_HARVEST, {})
    if not harvest_config.get(RUN_VIGOLIUM_HARVEST, True):
        logger.info("Vigolium harvest disabled in configuration. Skipping.")
        return

    strategy = harvest_config.get(VIGOLIUM_STRATEGY, 'balanced')
    concurrency = harvest_config.get(VIGOLIUM_CONCURRENCY, 30)
    rate_limit = harvest_config.get(VIGOLIUM_RATE_LIMIT, 100)
    timeout = _ensure_duration(harvest_config.get(VIGOLIUM_TIMEOUT, '60s'))

    # Prefer subdomain from ctx even when SubScan FK was not stamped on the activity.
    scan_id = getattr(self.scan, 'id', None)
    if getattr(self, 'subdomain', None):
        target_hosts = [
            resolve_target_http_url(
                self.subdomain.name, subdomain=self.subdomain, scan_id=scan_id,
            )
            or f"https://{self.subdomain.name}"
        ]
    else:
        subdomains = list(Subdomain.objects.filter(scan_history=self.scan))
        if subdomains:
            target_hosts = [
                resolve_target_http_url(s.name, subdomain=s, scan_id=scan_id)
                or f"https://{s.name}"
                for s in subdomains
            ]
        elif self.scan and self.scan.domain:
            target_hosts = [
                resolve_target_http_url(self.scan.domain.name, scan_id=scan_id)
                or f"https://{self.scan.domain.name}"
            ]
        else:
            logger.warning("Vigolium harvest: no targets available. Skipping.")
            return

    results_dir = f"{self.scan.results_dir}/vigolium/harvest"
    os.makedirs(results_dir, exist_ok=True)

    targets_file = f"{results_dir}/targets.txt"
    with open(targets_file, 'w') as f:
        for host in target_hosts:
            f.write(f"{host}\n")

    output_file = f"{results_dir}/harvest.jsonl"

    cmd = (
        f"cat {targets_file} | vigolium scan"
        f" --stateless"
        f" --format jsonl"
        f" -o {output_file}"
        f" --only ingestion"
        f" -c {concurrency}"
        f" -r {rate_limit}"
        f" --timeout {timeout}"
        f" --strategy {strategy}"
        f" --skip-dependency-check"
    )

    proxy = get_random_proxy()

    _run_vigolium_phase(self, cmd, output_file, f"Harvest ({len(target_hosts)} targets)", save_http_records=True, proxy=proxy)
    return "Vigolium harvest completed"


def vigolium_discovery(self, ctx={}, description=None):
    """Run vigolium active discovery against all known targets.

    Executes vigolium's discovery phase (active probing / crawling). The workflow
    schedules it in Tier 2 — after subdomain enumeration has finished, so it sees
    every enumerated subdomain — concurrently with http_crawl and port_scan, and
    `task_plan._TASK_TIER` labels it tier 2 to match.

    Falls back to the root domain if no subdomains have been enumerated yet,
    ensuring the task is never a no-op early in a full scan.
    Saves http_records as EndPoint entries for downstream pipeline stages.
    """
    logger.info("Starting Vigolium Discovery")

    discovery_config = self.yaml_configuration.get(VIGOLIUM_DISCOVERY, {})
    vuln_vig = self.yaml_configuration.get(VULNERABILITY_SCAN, {}).get(VIGOLIUM, {})
    if not discovery_config.get(RUN_VIGOLIUM_DISCOVERY, True):
        logger.info("Vigolium discovery disabled in configuration. Skipping.")
        return

    strategy = discovery_config.get(VIGOLIUM_STRATEGY, 'balanced')
    concurrency = discovery_config.get(VIGOLIUM_CONCURRENCY, 40)
    rate_limit = discovery_config.get(VIGOLIUM_RATE_LIMIT, 100)
    timeout = _ensure_duration(discovery_config.get(VIGOLIUM_TIMEOUT, '30s'))
    scope_origin = discovery_config.get(VIGOLIUM_SCOPE_ORIGIN, vuln_vig.get(VIGOLIUM_SCOPE_ORIGIN, 'balanced'))
    skip_spidering = discovery_config.get(VIGOLIUM_SKIP_SPIDERING, vuln_vig.get(VIGOLIUM_SKIP_SPIDERING, False))

    scan_id = getattr(self.scan, 'id', None)
    if getattr(self, 'subdomain', None):
        target_hosts = [
            resolve_target_http_url(
                self.subdomain.name, subdomain=self.subdomain, scan_id=scan_id,
            )
            or f"https://{self.subdomain.name}"
        ]
    else:
        subdomains = list(Subdomain.objects.filter(scan_history=self.scan))
        if subdomains:
            target_hosts = [
                resolve_target_http_url(s.name, subdomain=s, scan_id=scan_id)
                or f"https://{s.name}"
                for s in subdomains
            ]
        elif self.scan and self.scan.domain:
            target_hosts = [
                resolve_target_http_url(self.scan.domain.name, scan_id=scan_id)
                or f"https://{self.scan.domain.name}"
            ]
        else:
            logger.warning("Vigolium discovery: no targets available. Skipping.")
            return

    results_dir = f"{self.scan.results_dir}/vigolium/discovery"
    os.makedirs(results_dir, exist_ok=True)

    targets_file = f"{results_dir}/targets.txt"
    with open(targets_file, 'w') as f:
        for host in target_hosts:
            f.write(f"{host}\n")

    output_file = _discovery_output_file(self.scan.results_dir)

    cmd = (
        f"cat {targets_file} | vigolium scan"
        f" --stateless"
        f" --format jsonl"
        f" -o {output_file}"
        f" --only discovery"
        f" -c {concurrency}"
        f" -r {rate_limit}"
        f" --timeout {timeout}"
        f" --strategy {strategy}"
        f" --scope-origin {scope_origin}"
        f" --skip-dependency-check"
    )
    proxy = get_random_proxy()

    _run_vigolium_phase(self, cmd, output_file, f"Discovery ({len(target_hosts)} targets)", save_http_records=True, proxy=proxy)

    return "Vigolium discovery completed"


def vigolium_analysis(self, ctx={}, description=None):
    """Run vigolium dynamic assessment for all subdomains in a single tool call.

    Passes all subdomain targets via -T (targets file) so vigolium handles
    concurrency internally rather than spawning one process per subdomain.
    Saves findings as Vulnerability records and discovered URLs as EndPoints.
    """
    logger.info("Starting Vigolium Dynamic Analysis")

    analysis_config = self.yaml_configuration.get('vigolium_analysis', {})
    vuln_vig = self.yaml_configuration.get(VULNERABILITY_SCAN, {}).get(VIGOLIUM, {})
    if not analysis_config.get(RUN_VIGOLIUM_ANALYSIS, True):
        logger.info("Vigolium analysis disabled in configuration. Skipping.")
        return

    strategy = analysis_config.get(VIGOLIUM_STRATEGY, 'balanced')
    concurrency = analysis_config.get(VIGOLIUM_CONCURRENCY, 20)
    rate_limit = analysis_config.get(VIGOLIUM_RATE_LIMIT, 50)
    timeout = _ensure_duration(analysis_config.get(VIGOLIUM_TIMEOUT, '10s'))
    spider_max_time = _ensure_duration(analysis_config.get(VIGOLIUM_SPIDER_MAX_TIME, '20m'))
    scope_origin = analysis_config.get(VIGOLIUM_SCOPE_ORIGIN, vuln_vig.get(VIGOLIUM_SCOPE_ORIGIN, 'balanced'))
    skip_spidering = analysis_config.get(VIGOLIUM_SKIP_SPIDERING, vuln_vig.get(VIGOLIUM_SKIP_SPIDERING, False))

    if getattr(self, 'subdomain', None):
        subdomains = list(Subdomain.objects.filter(pk=self.subdomain.id))
    else:
        subdomains = list(Subdomain.objects.filter(scan_history=self.scan))

    if not subdomains:
        logger.info("No subdomains found for Vigolium analysis.")
        return

    results_dir = f"{self.scan.results_dir}/vigolium/analysis"
    os.makedirs(results_dir, exist_ok=True)

    targets_file = f"{results_dir}/targets.txt"
    scan_id = getattr(self.scan, 'id', None)
    with open(targets_file, 'w') as f:
        for subdomain in subdomains:
            url = (
                resolve_target_http_url(
                    subdomain.name, subdomain=subdomain, scan_id=scan_id,
                )
                or f"https://{subdomain.name}"
            )
            f.write(f"{url}\n")

    output_file = f"{results_dir}/analysis.jsonl"

    discovery_already_ran = _discovery_produced_results(self.scan.results_dir)
    if not discovery_already_ran:
        logger.info(
            "Vigolium analysis: no usable output from the earlier discovery pass at %s — "
            "running the discovery phase here.",
            _discovery_output_file(self.scan.results_dir),
        )

    only_phases = _analysis_phases(
        skip_spidering=skip_spidering,
        discovery_already_ran=discovery_already_ran,
    )

    cmd = (
        f"cat {targets_file} | vigolium scan"
        f" --stateless"
        f" --format jsonl"
        f" -o {output_file}"
        f" --only {only_phases}"
        f" -c {concurrency}"
        f" -r {rate_limit}"
        f" --timeout {timeout}"
        f" --spider-max-time {spider_max_time}"
        f" --strategy {strategy}"
        f" --scope-origin {scope_origin}"
        f" --skip-dependency-check"
        f" --omit-response"
    )

    proxy = get_random_proxy()

    _run_vigolium_phase(self, cmd, output_file, f"Analysis ({len(subdomains)} targets)", save_http_records=True, proxy=proxy)

    return "Vigolium analysis completed"


def _parse_vigolium_audit_finding(task_instance, data: dict) -> None:
    """Save a single vigolium audit finding to the Vulnerability model.

    Used for findings from `vigolium export --only findings` JSONL output,
    which may lack a hostname (code-scan context, no live HTTP target).
    Falls back to `parse_vigolium_finding` when a matching subdomain exists.
    """
    name = data.get('module_name') or data.get('name')
    if not name:
        return

    hostname = data.get('hostname', '')
    subdomain = None
    if hostname and task_instance.scan:
        subdomain = Subdomain.objects.filter(
            scan_history=task_instance.scan, name=hostname
        ).first()

    if subdomain:
        parse_vigolium_finding(task_instance, data, subdomain)
        return

    severity_str = (data.get('severity') or 'info').lower()
    severity_num = NUCLEI_SEVERITY_MAP.get(severity_str, 0)

    matched_at = data.get('matched_at') or []
    file_path = data.get('file') or data.get('source') or ''
    line_no = data.get('line') or data.get('start_line') or 0
    # Prefer a file reference when no URL is present
    http_url = (matched_at[0] if matched_at else None) or (
        'file://%s#L%s' % (file_path, line_no) if file_path else ''
    )

    tags = data.get('tags') or []
    if isinstance(tags, str):
        tags = [tags]

    extracted = data.get('extracted_results') or []
    if isinstance(extracted, str):
        extracted = [extracted]

    raw_cvss = data.get('cvss_score')
    cvss_score = float(raw_cvss) if raw_cvss else None

    snippet = data.get('snippet') or data.get('request') or ''

    # Deduplicate on (name, scan_history, http_url, template_id) — subdomain may
    # be absent for code-scan findings, so we use the tightest key available.
    dedup = ['name', 'scan_history', 'http_url', 'template_id']
    if subdomain:
        dedup.append('subdomain')

    save_vulnerability(
        target_domain=task_instance.domain,
        http_url=http_url,
        scan_history=task_instance.scan,
        subdomain=subdomain,
        name=name,
        severity=severity_num,
        description=data.get('description', ''),
        type='VigoliumAudit',
        template_id=data.get('module_id', ''),
        curl_command='',
        request=snippet,
        response=data.get('response', ''),
        extracted_results=extracted or None,
        cvss_score=cvss_score,
        tags=tags,
        cve_ids=[],
        references=[],
        source='VigoliumAudit',
        dedup_fields=dedup,
    )


def vigolium_audit_scan(self, code_path=None, ctx={}, description=None):
    """Run vigolium audit (source code security audit) against a code path or git URL.

    Dispatched by CodeScanWorkflow. Uses piolium (built-in, no AI) by default.
    When vigolium_audit.use_ai is true, looks up the active LLMConfig and passes
    credentials to vigolium audit via --agent/--api-key; unsupported providers
    fall back to piolium silently.

    Findings are exported from a temporary vigolium SQLite database after the
    audit completes and saved as Vulnerability records (type='VigoliumAudit').
    """
    audit_config = self.yaml_configuration.get(VIGOLIUM_AUDIT, {})
    if not audit_config.get(RUN_VIGOLIUM_AUDIT, True):
        logger.info("Vigolium audit disabled in configuration. Skipping.")
        return "Vigolium audit skipped (disabled)"

    source = (
        code_path
        or getattr(self, 'starting_point_path', None)
        or (ctx.get('target') if ctx else None)
    )
    if not source:
        logger.error("Vigolium audit: no source path available, skipping.")
        return None

    _VALID_INTENSITIES = ('quick', 'balanced', 'deep')
    intensity = audit_config.get(VIGOLIUM_AUDIT_INTENSITY, 'balanced')
    if intensity not in _VALID_INTENSITIES:
        logger.warning("vigolium audit: unknown intensity '%s', defaulting to 'balanced'", intensity)
        intensity = 'balanced'
    use_ai = audit_config.get(VIGOLIUM_AUDIT_USE_AI, False)
    timeout_seconds = int(audit_config.get(VIGOLIUM_AUDIT_TIMEOUT, 3600))

    scan_id = getattr(self, 'scan_id', 'unknown')
    results_dir = f"{self.scan.results_dir}/vigolium/audit" if self.scan else '/tmp'
    os.makedirs(results_dir, exist_ok=True)

    temp_db = os.path.join(results_dir, 'vigolium-audit.sqlite')
    findings_file = os.path.join(results_dir, 'audit-findings.jsonl')

    cmd = [
        'vigolium', 'audit',
        '--source', source,
        '--db', temp_db,
        '--intensity', intensity,
        '--skip-dependency-check',
        '--no-preflight',
        '--no-stream',
        '--soft-fail',
    ]

    audit_env = dict(os.environ)

    if use_ai:
        from dashboard.models import LLMConfig
        llm_config = LLMConfig.objects.filter(is_active=True).first()
        if llm_config and llm_config.api_key:
            if llm_config.provider == ANTHROPIC:
                cmd += ['--driver', 'audit', '--agent', 'claude']
                audit_env['VIGOLIUM_API_KEY'] = llm_config.api_key
                logger.info("Vigolium audit: using Anthropic (Claude) as AI agent")
            elif llm_config.provider == OPENAI:
                cmd += ['--driver', 'audit', '--agent', 'codex']
                audit_env['VIGOLIUM_API_KEY'] = llm_config.api_key
                logger.info("Vigolium audit: using OpenAI (Codex) as AI agent")
            else:
                logger.warning("Vigolium audit: LLM provider '%s' not supported, falling back to piolium", llm_config.provider)
                cmd += ['--driver', 'piolium']
        else:
            logger.info("Vigolium audit: no active LLM config, falling back to piolium")
            cmd += ['--driver', 'piolium']
    else:
        cmd += ['--driver', 'piolium']

    logger.info("Starting Vigolium Audit: source=%s intensity=%s use_ai=%s scan_id=%s", source, intensity, use_ai, scan_id)
    _prev = ''
    safe_cmd = []
    for _tok in cmd:
        safe_cmd.append('***' if _prev == '--api-key' else _tok)
        _prev = _tok
    logger.warning("Command: %s", ' '.join(shlex.quote(c) for c in safe_cmd))

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds, env=audit_env)
        if proc.returncode != 0:
            logger.warning("Vigolium audit exited %s: %s", proc.returncode, proc.stderr[:500])
    except subprocess.TimeoutExpired:
        logger.warning("Vigolium audit timed out after %d seconds for scan_id=%s", timeout_seconds, scan_id)
        return "Vigolium audit timed out"
    except Exception as exc:
        logger.error("Vigolium audit failed to run: %s", exc)
        raise

    # Export findings from the temp database
    export_cmd = [
        'vigolium', 'export',
        '--db', temp_db,
        '--only', 'findings',
        '--format', 'jsonl',
        '--omit-response',
        '-o', findings_file,
    ]
    try:
        subprocess.run(export_cmd, capture_output=True, text=True, timeout=120)
    except Exception as exc:
        logger.warning("Vigolium audit: export failed: %s", exc)

    findings_saved = 0
    for record in _iter_jsonl(findings_file):
        # vigolium export uses the same {type, data} envelope as vigolium scan
        record_type = record.get('type')
        data = record.get('data', record)  # flat if no envelope
        if record_type and record_type != 'finding':
            continue
        _parse_vigolium_audit_finding(self, data)
        findings_saved += 1

    logger.info("Vigolium audit complete — %d findings saved for scan_id=%s", findings_saved, scan_id)

    try:
        if os.path.exists(temp_db):
            os.unlink(temp_db)
    except OSError:
        logger.warning("Could not remove vigolium temp db %s", temp_db, exc_info=True)

    return "Vigolium audit completed"
