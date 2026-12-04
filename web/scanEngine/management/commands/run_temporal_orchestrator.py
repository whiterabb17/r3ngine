"""
Django management command for the Temporal Python Orchestrator Worker.

This command starts the Python-side Temporal worker which:
  - Hosts the MasterScanWorkflow and NucleiPlannerWorkflow workflow definitions.
  - Registers all Python-based activities (Django DB reads/writes, Neo4j sync).
  - Listens on the 'python-orchestrator-queue' task queue.

The worker runs with UnsandboxedWorkflowRunner to allow transitive Django and
Celery imports that use custom threading.local proxied objects, which would
otherwise trigger sandbox validation failures.

Usage (inside the container):
    python manage.py run_temporal_orchestrator
"""

import asyncio
import datetime
import logging
import os
import signal
import sys
from concurrent.futures import ThreadPoolExecutor
from django.core.management.base import BaseCommand
from django.db import connections
from temporalio.client import (
    Client,
    Schedule,
    ScheduleActionStartWorkflow,
    ScheduleIntervalSpec,
    ScheduleOverlapPolicy,
    SchedulePolicy,
    ScheduleSpec,
    ScheduleState,
)
from temporalio.worker import Worker, UnsandboxedWorkflowRunner, PollerBehaviorAutoscaling

logger = logging.getLogger(__name__)


class DjangoAwareThreadPoolExecutor(ThreadPoolExecutor):
    """Thread pool executor that manages Django DB connections per activity thread."""

    def submit(self, fn, *args, **kwargs):
        def wrapped_fn():
            from django.db import close_old_connections
            close_old_connections()
            try:
                return fn(*args, **kwargs)
            finally:
                connections.close_all()
        return super().submit(wrapped_fn)

from reNgine.temporal_schedule_utils import delete_schedule_if_exists

# Workflows
from reNgine.temporal_workflows import (
    MasterScanWorkflow,
    NucleiPlannerWorkflow,
    SubScanWorkflow,
    StressTestWorkflow,
    StartupSyncWorkflow,
    ScheduledScanWorkflow,
    MonitoringWorkflow,
    GoExecutorTaskWorkflow,
    ApmeTaskWorkflow,
    RecalculateApmeWorkflow,
    CertificateResyncWorkflow,
    IdentityEnrichmentWorkflow,
    GeoLocalizeWorkflow,
    HackerOneImportWorkflow,
    HackerOneSyncBookmarkedWorkflow,
    ProxyFetchWorkflow,
    ToolProbeWorkflow,
    SingleTaskRetryWorkflow,
    FollowupPlanWorkflow,
    SafePocWorkflow,
    CopilotIndexWorkflow,
    MsfAuxWorkflow,
    # Phase 2 — rengine-ng standalone workflows
    UserHuntWorkflow,
    URLBypassWorkflow,
    WordPressWorkflow,
    HostReconWorkflow,
    CIDRReconWorkflow,
    CodeScanWorkflow,
    DomainReconWorkflow,
    SubdomainReconWorkflow,
    URLCrawlWorkflow,
    URLDirSearchWorkflow,
    URLFuzzWorkflow,
    URLParamsFuzzWorkflow,
    URLVulnWorkflow,
    URLAuthExtractWorkflow,
    RoutedScanWorkflow,
)

from reNgine.temporal.workflows.assessment_workflow import (
    AssessmentWorkflow,
    DiscoveryWorkflow,
    EnumerationWorkflow,
    AnalysisWorkflow,
    ValidationWorkflow,
    ReportingWorkflow,
)
from reNgine.temporal.activities.assessment_activities import (
    update_assessment_state_activity,
    scan_orchestrator_activity,
    prepare_assessment_context_activity,
    auto_validate_findings_activity,
)
from reNgine.temporal.activities.asset_correlation_activities import (
    run_asset_correlation_activity,
)
from reNgine.temporal.activities.graph_activities import (
    sync_assessment_graph_activity,
)
from reNgine.temporal.activities.evidence_activities import (
    collect_screenshot_evidence_activity,
    collect_http_evidence_activity,
    collect_command_output_evidence_activity,
    enforce_evidence_retention_activity,
    verify_evidence_integrity_activity,
)
from reNgine.temporal.activities.followups import (
    followup_load_plan_activity,
    followup_update_step_activity,
    followup_finalize_plan_activity,
    followup_check_abort_activity,
    followup_dispatch_step_activity,
    followup_wait_workflow_activity,
)
from reNgine.temporal.activities.safe_poc import (
    safe_poc_check_abort_activity,
    safe_poc_execute_activity,
)
from reNgine.temporal.activities.copilot_index import (
    index_scan_for_copilot_activity,
)
from reNgine.temporal.activities.msf_aux import (
    msf_aux_check_abort_activity,
    msf_aux_execute_activity,
    msf_aux_mark_failed_activity,
)

# Activities (all Python-side activities are registered here)
from reNgine.temporal_activities import (
    run_generic_task_activity,
    finalize_subscan_activity,
    finalize_failed_scan_activity,
    update_scan_status_activity,
    get_scan_final_status_activity,
    # Step 0: Task initialization & Target Profiling
    initialize_scan_tasks_activity,
    load_checkpoint_activity,
    save_checkpoint_activity,
    target_profiling_activity,
    check_scan_alive_activity,
    check_scan_queue_status_activity,
    get_enabled_plugins_for_tier_activity,

    # Tier 1: Discovery
    run_subdomain_discovery_activity,
    run_amass_intel_discovery_activity,
    run_firewall_vpn_scan_activity,
    run_dns_security_activity,
    parse_discovery_results_activity,
    seed_endpoints_for_crawl_activity,

    # TOR
    run_tor_new_circuit_activity,

    # Tier 2: Enumeration
    run_http_crawl_activity,
    parse_http_crawl_results_activity,
    run_port_scan_activity,
    run_screenshot_activity,
    run_performance_benchmark_activity,
    run_fetch_url_activity,
    parse_enumeration_results_activity,

    # Tier 3/4: Fuzzing
    run_dir_file_fuzz_activity,
    parse_fuzz_results_activity,
    plan_chunked_task_activity,
    run_chunked_task_batch_activity,
    finalize_chunked_task_activity,
    run_chunked_task_follow_up_activity,
    run_target_dedup_activity,
    run_gf_on_all_endpoints_activity,

    # Tier 5: Analysis
    run_web_api_discovery_activity,
    run_waf_detection_activity,
    run_secret_scanning_activity,
    parse_analysis_results_activity,

    # Tier 6: Assessment
    run_nuclei_activity,
    gather_nuclei_tags_activity,
    run_crlfuzz_activity,
    run_dalfox_activity,
    run_loxs_activity,
    run_s3scanner_activity,
    run_acunetix_activity,
    submit_live_subdomains_to_acunetix_activity,
    run_cpanel_scan_activity,
    run_react2shell_activity,
    run_php2shell_activity,
    run_node2shell_activity,
    run_django4shell_activity,
    run_log4shell_activity,
    run_spring4shell_activity,
    run_text4shell_activity,
    run_java4shell_activity,
    run_shellshock_activity,
    run_wpscan_activity,
    run_semgrep_activity,
    run_vigolium_harvest_activity,
    run_vigolium_scan_activity,
    run_vigolium_discovery_activity,
    run_vigolium_analysis_activity,
    post_scan_processing_activity,
    mark_vulnerability_scan_complete_activity,
    run_waf_bypass_activity,

    parse_assessment_results_activity,

    # Tier 7: Post-Processing & Intel
    correlate_vulnerabilities_activity,
    correlate_exposures_activity,
    enrich_scan_cves_activity,
    calculate_risk_scores_activity,
    generate_impact_assessment_activity,
    sync_graph_activity,
    send_scan_notification_activity,

    # Stress Testing
    init_stress_test_activity,
    run_stress_tool_activity,
    finalize_stress_test_activity,

    # Startup sync
    run_startup_sync_activity,
    # Tool inventory probes requested by the web container
    tool_probe_activity,

    # Scheduled scan setup
    setup_scheduled_scan_activity,
    run_monitoring_check_activity,
    run_llm_apme_activity,
    run_certificate_intel_activity,
    run_identity_infra_activity,
    run_api_intel_activity,
    recalculate_apme_activity,
    resync_certificate_activity,
    enrich_identities_activity,
    geo_localize_activity,
    import_hackerone_programs_activity,
    sync_bookmarked_programs_activity,
    fetch_proxies_activity,
    create_proxy_list_activity,
    cleanup_proxy_list_activity,
    check_target_blocking_activity,
    get_proxy_policy_activity,

    # Phase 1 — rengine-ng workflow tool activities
    get_discovered_services_activity,
    get_discovered_ips_activity,
    run_getasn_activity,
    run_netdetect_activity,
    run_jswhois_activity,
    run_whoisdomain_activity,
    run_bbot_activity,
    run_dnsx_activity,
    run_wafw00f_activity,
    run_fping_activity,
    run_arpscan_activity,
    run_mapcidr_activity,
    run_sshaudit_activity,
    run_wpprobe_activity,
    run_search_vulns_activity,
    run_xurlfind3r_activity,
    run_urlfinder_activity,
    run_cariddi_activity,
    run_bup_activity,
    run_arjun_activity,
    run_feroxbuster_activity,
    run_gf_activity,
    run_grype_scan_activity,
    run_trivy_secret_scan_activity,
    run_vigolium_audit_activity,
    run_urlparser_activity,
    run_wptaint_scan_activity,
    run_param_discovery_activity,
    run_http_crawl_bridge_activity,
    extract_auth_for_url_activity,
    
    # Plugin lifecycle
    log_plugin_start_activity,
    log_plugin_end_activity,

    # Email security (internal module — Tier 2 post-scan)
    run_email_security_activity,

    # Tier 6: Additional vuln scan activities
    run_smugglex_activity,
    run_second_order_activity,
    run_nuclei_dast_activity,

    # Port scan split activities
    prepare_port_scan_activity,
    parse_port_scan_results_activity,
)


# (task_name, first_fire_delay_seconds, always_run_per_restart)
# sync_cve_data fires after 5 minutes to allow sync_all_scans_to_graph to complete first.
# always_run_per_restart=True: workflow ID uses a timestamp so Temporal never skips it on
# multiple restarts within the same calendar day (date-based deduplication is intentional
# for the other tasks but must NOT apply to recover_stuck_scans).
_STARTUP_SYNC_TASKS = [
    ("sync_all_scans_to_graph", 30, False),
    ("sync_cisa_kev_catalog", 30, False),
    ("sync_semgrep_rules", 30, False),
    ("recover_stuck_scans", 30, True),
    ("sync_cve_data", 300, False),
    # EPSS full-catalog sync is daily at 08:00 only — avoid stacking a
    # ~200k-row upsert with recover/CVE work on every orchestrator restart.
]


async def _register_startup_schedule(
    client: Client, task_name: str, today: str, interval_seconds: int = 30, always_run: bool = False
) -> None:
    """Create (or recreate) a one-shot Temporal Schedule for a startup sync task.

    The schedule is deleted first so each orchestrator restart gets a fresh one-shot
    trigger. By default the workflow ID embeds today's date so successful runs are not
    repeated within the same calendar day.

    always_run=True: uses a per-restart timestamp so Temporal never deduplicates the
    workflow away when the container restarts multiple times on the same calendar day.
    Use this for tasks that MUST execute on every restart (e.g. recover_stuck_scans).

    interval_seconds controls how soon after registration the task fires (approximately).
    """
    schedule_id = f"startup-sync-{task_name.replace('_', '-')}"
    # always_run tasks get a unique timestamp so Temporal never skips a second restart
    # on the same day. Other tasks keep the date suffix for once-per-day deduplication.
    run_key = datetime.datetime.utcnow().strftime("%Y%m%d-%H%M%S") if always_run else today
    workflow_id = f"{schedule_id}-{run_key}"

    # Remove stale schedule from the previous run
    await delete_schedule_if_exists(client, schedule_id)

    await client.create_schedule(
        schedule_id,
        Schedule(
            action=ScheduleActionStartWorkflow(
                StartupSyncWorkflow.run,
                args=[task_name],
                id=workflow_id,
                task_queue="python-orchestrator-queue",
            ),
            spec=ScheduleSpec(
                intervals=[ScheduleIntervalSpec(every=datetime.timedelta(seconds=interval_seconds))],
            ),
            policy=SchedulePolicy(overlap=ScheduleOverlapPolicy.SKIP),
            state=ScheduleState(
                limited_actions=True,
                remaining_actions=1,
                note=f"One-shot startup sync: {task_name}",
            ),
        ),
    )
    logger.info("[Startup] Registered one-shot schedule '%s' → workflow '%s' (fires in ~%ss)", schedule_id, workflow_id, interval_seconds)


async def _register_daily_cron_schedule(
    client: Client, task_name: str, hour: int = 8, minute: int = 0
) -> None:
    """Create a daily cron schedule for a startup sync task."""
    from temporalio.client import ScheduleCalendarSpec, ScheduleRange
    schedule_id = f"daily-cron-{task_name.replace('_', '-')}"
    
    # Delete the existing one so a changed hour or minute takes effect
    await delete_schedule_if_exists(client, schedule_id)

    await client.create_schedule(
        schedule_id,
        Schedule(
            action=ScheduleActionStartWorkflow(
                StartupSyncWorkflow.run,
                args=[task_name],
                id=f"{schedule_id}-workflow",
                task_queue="python-orchestrator-queue",
            ),
            spec=ScheduleSpec(
                calendars=[ScheduleCalendarSpec(
                    hour=[ScheduleRange(hour)],
                    minute=[ScheduleRange(minute)],
                )],
            ),
            policy=SchedulePolicy(overlap=ScheduleOverlapPolicy.SKIP),
            state=ScheduleState(note=f"Daily cron sync: {task_name}"),
        ),
    )
    logger.info("[Startup] Registered daily cron schedule '%s' for %02d:%02d", schedule_id, hour, minute)


def master_tls_verify():
    """``requests`` verify= value for calls from a remote worker to the master.

    The heartbeat carries the worker's bearer token, so the master's certificate
    is verified by default. For the self-signed certificate that install.sh
    generates, point MASTER_CA_BUNDLE at its CA file; MASTER_TLS_VERIFY=0 turns
    verification off at your own risk.
    """
    ca_bundle = os.environ.get('MASTER_CA_BUNDLE')
    if ca_bundle:
        return ca_bundle
    return os.environ.get('MASTER_TLS_VERIFY', '1').strip().lower() not in ('0', 'false', 'no')


class Command(BaseCommand):
    help = 'Runs the Python Temporal Orchestrator Worker on python-orchestrator-queue.'

    def add_arguments(self, parser):
        parser.add_argument('--worker-name', type=str, help='Name of the remote worker')
        parser.add_argument('--worker-token', type=str, help='Authentication token for the remote worker')
        parser.add_argument('--r3ngine-url', type=str, help='URL of the central r3ngine instance')

    def handle(self, *args, **options):
        from django.core.management.base import CommandError
        from reNgine.utils.task_queues import configure_worker_name, go_executor_queue, python_orchestrator_queue

        # --worker-name wins over WORKER_NAME and is exported to it, so the
        # tool-routing helpers (reNgine.utils.task_queues) used by activities in
        # this process target this host's Go executor, not the master's.
        try:
            worker_name = configure_worker_name(options.get('worker_name'))
        except ValueError as name_err:
            raise CommandError(str(name_err))
        worker_token = options.get('worker_token')
        r3ngine_url = options.get('r3ngine_url')
        task_queue = python_orchestrator_queue(worker_name)
        logger.info(
            "Worker name %r: Python queue %s, routed tools go to %s",
            worker_name, task_queue, go_executor_queue(worker_name),
        )
        # This container hosts the scan tools: inventory probes (reNgine.tool_workers)
        # run locally here instead of being sent to the orchestrator queue.
        from reNgine.tool_workers import WORKER_ROLE_ENV
        os.environ.setdefault(WORKER_ROLE_ENV, 'python')
        # Install plugin tools in THIS container before starting the worker.
        # Tools must be present in the orchestrator — not the web container — because
        # activities (swaks, smtp-user-enum, etc.) run here. This is the only place
        # tool installation should be triggered; AppConfig.ready() must not do it.
        try:
            from plugins.tasks import verify_all_plugin_tools
            import threading
            t = threading.Thread(target=verify_all_plugin_tools, daemon=True)
            t.start()
            t.join(timeout=120)  # wait up to 2 min for apt installs before starting worker
        except Exception as tool_err:
            logger.error("Plugin tool installation failed at startup: %s", tool_err)

        # Reconcile InstalledExternalTool presence/version for singular-tool arg cache.
        try:
            from reNgine.tool_inventory import sync_installed_tools
            sync_result = sync_installed_tools(probe_versions=True)
            self.stdout.write(self.style.SUCCESS(
                f"Installed tools sync: present={sync_result.get('present')} "
                f"missing={sync_result.get('missing')}"
            ))
        except Exception as sync_err:
            logger.error("Installed tools sync failed at startup: %s", sync_err)

        # Clear needs_restart flags synchronously before entering the async event loop.
        try:
            from django.core.cache import cache
            from plugins.models import Plugin
            for plugin in Plugin.objects.all():
                cache.set(f"plugin_{plugin.slug}_needs_restart", False, timeout=None)
            self.stdout.write(self.style.SUCCESS("Cleared needs_restart flags for all plugins."))
        except Exception as cache_err:
            logger.error("Failed to clear needs_restart flags: %s", cache_err)

        async def heartbeat_loop():
            if not worker_name or not worker_token or not r3ngine_url:
                return
            import requests

            tls_verify = master_tls_verify()
            if tls_verify is False:
                logger.warning("MASTER_TLS_VERIFY is off: the worker token is sent without verifying the master's certificate.")

            def send_heartbeat():
                return requests.post(
                    f"{r3ngine_url.rstrip('/')}/api/settings/workers/heartbeat/",
                    json={"worker_name": worker_name, "token": worker_token},
                    verify=tls_verify,
                    timeout=10
                )
            
            while True:
                try:
                    resp = await asyncio.to_thread(send_heartbeat)
                    if resp.status_code == 403:
                        logger.error("Worker authentication failed. Shutting down...")
                        os.kill(os.getpid(), signal.SIGTERM)
                        break
                except Exception as e:
                    logger.error("Failed to send heartbeat: %s", e)
                await asyncio.sleep(60)

        async def main():
            if worker_name and worker_token and r3ngine_url:
                asyncio.create_task(heartbeat_loop())

            temporal_host = os.environ.get("TEMPORAL_HOST", "temporal:7233")
            namespace = os.environ.get("TEMPORAL_NAMESPACE", "default")

            self.stdout.write(self.style.MIGRATE_LABEL(
                f"Connecting to Temporal Server at {temporal_host} (namespace: {namespace})..."
            ))

            # -------------------------------------------------------------------
            # Connect with exponential-style retry backoff
            # -------------------------------------------------------------------
            client = None
            max_retries = 30
            retry_interval = 2
            for attempt in range(1, max_retries + 1):
                try:
                    client = await Client.connect(temporal_host, namespace=namespace)
                    break
                except Exception as conn_err:
                    if attempt == max_retries:
                        raise conn_err
                    self.stdout.write(self.style.WARNING(
                        f"Failed to connect to Temporal (attempt {attempt}/{max_retries}): "
                        f"{conn_err}. Retrying in {retry_interval}s..."
                    ))
                    await asyncio.sleep(retry_interval)

            # -------------------------------------------------------------------
            # Register the 'default' namespace (idempotent — ignores if already exists)
            # -------------------------------------------------------------------
            from temporalio.api.workflowservice.v1 import RegisterNamespaceRequest
            from google.protobuf.duration_pb2 import Duration
            try:
                await client.workflow_service.register_namespace(
                    RegisterNamespaceRequest(
                        namespace=namespace,
                        workflow_execution_retention_period=Duration(
                            seconds=7 * 24 * 60 * 60  # 7-day retention
                        )
                    )
                )
                self.stdout.write(self.style.SUCCESS(
                    f"Successfully registered Temporal namespace: '{namespace}'"
                ))
            except Exception as ns_err:
                # NamespaceAlreadyExistsError is expected on subsequent starts
                self.stdout.write(self.style.WARNING(
                    f"Namespace '{namespace}' registration check (might already exist): {ns_err}"
                ))

            # -------------------------------------------------------------------
            # Register one-shot startup sync schedules (Phase 4B)
            # -------------------------------------------------------------------
            today = datetime.date.today().isoformat()
            for task_name, interval_secs, always_run in _STARTUP_SYNC_TASKS:
                try:
                    await _register_startup_schedule(client, task_name, today, interval_secs, always_run)
                except Exception as sched_err:
                    # Non-fatal: log and continue — don't block worker startup
                    logger.error("[Startup] Failed to register schedule for '%s': %s", task_name, sched_err)
                    
            try:
                await _register_daily_cron_schedule(client, "sync_epss_data", hour=8, minute=0)
            except Exception as sched_err:
                logger.error("[Startup] Failed to register daily cron schedule for 'sync_epss_data': %s", sched_err)

            # -------------------------------------------------------------------
            # Collect all registered activities
            # -------------------------------------------------------------------
            # NOTE: Adding a new activity here requires restarting the Temporal worker
            # container (docker compose restart temporal-python-orchestrator) — bind-mounted
            # code changes do NOT auto-register new activity handlers.
            all_activities = [
                # Generic & Dynamic
                run_generic_task_activity,
                finalize_subscan_activity,
                finalize_failed_scan_activity,
                update_scan_status_activity,
                get_scan_final_status_activity,

                # Step 0
                initialize_scan_tasks_activity,
                load_checkpoint_activity,
                save_checkpoint_activity,
                target_profiling_activity,
                check_scan_alive_activity,
                check_scan_queue_status_activity,
                get_enabled_plugins_for_tier_activity,

                # Tier 1
                run_subdomain_discovery_activity,
                run_amass_intel_discovery_activity,
                run_firewall_vpn_scan_activity,
                run_dns_security_activity,
                parse_discovery_results_activity,
                seed_endpoints_for_crawl_activity,

                # TOR
                run_tor_new_circuit_activity,

                # Tier 2
                run_http_crawl_activity,
                run_http_crawl_bridge_activity,
                parse_http_crawl_results_activity,
                run_port_scan_activity,
                prepare_port_scan_activity,
                parse_port_scan_results_activity,
                run_screenshot_activity,
                run_performance_benchmark_activity,
                run_fetch_url_activity,
                parse_enumeration_results_activity,

                # Tier 3/4
                run_param_discovery_activity,
                run_dir_file_fuzz_activity,
                parse_fuzz_results_activity,
                plan_chunked_task_activity,
                run_chunked_task_batch_activity,
                finalize_chunked_task_activity,
                run_chunked_task_follow_up_activity,
                run_target_dedup_activity,
                run_gf_on_all_endpoints_activity,

                # Tier 5
                run_web_api_discovery_activity,
                run_waf_detection_activity,
                run_secret_scanning_activity,
                parse_analysis_results_activity,

                # Tier 6
                run_nuclei_activity,
                gather_nuclei_tags_activity,
                run_crlfuzz_activity,
                run_dalfox_activity,
                run_loxs_activity,
                run_s3scanner_activity,
                run_acunetix_activity,
                submit_live_subdomains_to_acunetix_activity,
                run_cpanel_scan_activity,
                run_react2shell_activity,
                run_php2shell_activity,
                run_node2shell_activity,
                run_django4shell_activity,
                run_log4shell_activity,
                run_spring4shell_activity,
                run_text4shell_activity,
                run_java4shell_activity,
                run_shellshock_activity,
                run_wpscan_activity,
                run_semgrep_activity,
                run_wptaint_scan_activity,
                run_smugglex_activity,
                run_second_order_activity,
                run_nuclei_dast_activity,
                run_vigolium_harvest_activity,
                run_vigolium_scan_activity,
                run_vigolium_discovery_activity,
                run_vigolium_analysis_activity,
                post_scan_processing_activity,
                mark_vulnerability_scan_complete_activity,
                run_waf_bypass_activity,

                parse_assessment_results_activity,

                # Tier 7
                correlate_vulnerabilities_activity,
                correlate_exposures_activity,
                enrich_scan_cves_activity,
                calculate_risk_scores_activity,
                generate_impact_assessment_activity,
                sync_graph_activity,
                send_scan_notification_activity,

                # Stress Testing
                init_stress_test_activity,
                run_stress_tool_activity,
                finalize_stress_test_activity,

                # Startup sync
                run_startup_sync_activity,
                tool_probe_activity,

                # Scheduled scan setup (Phase 4C)
                setup_scheduled_scan_activity,

                # Domain monitoring (Phase 4D)
                run_monitoring_check_activity,
                
                # New utility / integration activities
                run_llm_apme_activity,
                run_certificate_intel_activity,
                run_identity_infra_activity,
                run_api_intel_activity,
                recalculate_apme_activity,
                resync_certificate_activity,
                enrich_identities_activity,
                geo_localize_activity,
                import_hackerone_programs_activity,
                sync_bookmarked_programs_activity,
                fetch_proxies_activity,
                create_proxy_list_activity,
                cleanup_proxy_list_activity,
                check_target_blocking_activity,
                get_proxy_policy_activity,

                # Phase 1 — rengine-ng workflow tool activities
                get_discovered_services_activity,
                get_discovered_ips_activity,
                run_getasn_activity,
                run_netdetect_activity,
                run_jswhois_activity,
                run_whoisdomain_activity,
                run_bbot_activity,
                run_dnsx_activity,
                run_wafw00f_activity,
                run_fping_activity,
                run_arpscan_activity,
                run_mapcidr_activity,
                run_sshaudit_activity,
                run_wpprobe_activity,
                run_search_vulns_activity,
                run_xurlfind3r_activity,
                run_urlfinder_activity,
                run_cariddi_activity,
                run_bup_activity,
                run_arjun_activity,
                run_feroxbuster_activity,
                run_gf_activity,
                run_grype_scan_activity,
                run_trivy_secret_scan_activity,
                run_vigolium_audit_activity,
                run_urlparser_activity,
                extract_auth_for_url_activity,
                
                # Assessment Orchestration
                update_assessment_state_activity,
                scan_orchestrator_activity,
                prepare_assessment_context_activity,
                auto_validate_findings_activity,

                # Evidence Platform
                collect_screenshot_evidence_activity,
                collect_http_evidence_activity,
                collect_command_output_evidence_activity,
                enforce_evidence_retention_activity,
                followup_load_plan_activity,
                followup_update_step_activity,
                followup_finalize_plan_activity,
                followup_check_abort_activity,
                followup_dispatch_step_activity,
                followup_wait_workflow_activity,
                safe_poc_check_abort_activity,
                safe_poc_execute_activity,
                index_scan_for_copilot_activity,
                msf_aux_check_abort_activity,
                msf_aux_execute_activity,
                msf_aux_mark_failed_activity,
                verify_evidence_integrity_activity,
                
                # Plugin lifecycle
                log_plugin_start_activity,
                log_plugin_end_activity,

                # Email security (internal module — Tier 2 post-scan)
                run_email_security_activity,

                # Phase 6 - Asset correlation
                run_asset_correlation_activity,

                # Phase 5 - Assessment graph sync
                sync_assessment_graph_activity,
            ]

            # -------------------------------------------------------------------
            # -------------------------------------------------------------------
            # Load dynamic plugins from the Temporal Registry
            # -------------------------------------------------------------------
            # Same connection-aware wrapper as async activities: plugin registry
            # hits Plugin.objects, and plain sync_to_async can cache a dead conn.
            from channels.db import database_sync_to_async
            from plugins.temporal_registry import PluginTemporalRegistry
            try:
                plugin_workflows = await database_sync_to_async(PluginTemporalRegistry.get_all_plugin_workflows)()
                plugin_activities = await database_sync_to_async(PluginTemporalRegistry.get_all_plugin_activities)()
                
                # Append to existing
                _p2_workflows = [UserHuntWorkflow, URLBypassWorkflow, WordPressWorkflow,
                                 HostReconWorkflow, CIDRReconWorkflow, CodeScanWorkflow,
                                 DomainReconWorkflow, SubdomainReconWorkflow, URLCrawlWorkflow,
                                 URLDirSearchWorkflow, URLFuzzWorkflow, URLParamsFuzzWorkflow,
                                 URLVulnWorkflow, URLAuthExtractWorkflow, RoutedScanWorkflow,
                                 AssessmentWorkflow,
                                 DiscoveryWorkflow, EnumerationWorkflow, AnalysisWorkflow,
                                 ValidationWorkflow, ReportingWorkflow]
                all_workflows = [MasterScanWorkflow, NucleiPlannerWorkflow, SubScanWorkflow, StressTestWorkflow, StartupSyncWorkflow, ScheduledScanWorkflow, MonitoringWorkflow, GoExecutorTaskWorkflow, ApmeTaskWorkflow, RecalculateApmeWorkflow, CertificateResyncWorkflow, IdentityEnrichmentWorkflow, GeoLocalizeWorkflow, HackerOneImportWorkflow, HackerOneSyncBookmarkedWorkflow, ProxyFetchWorkflow, ToolProbeWorkflow, SingleTaskRetryWorkflow, FollowupPlanWorkflow, SafePocWorkflow, CopilotIndexWorkflow, MsfAuxWorkflow] + _p2_workflows + plugin_workflows
                all_activities.extend(plugin_activities)
            except Exception as e:
                logger.error("Failed to load dynamic plugin temporal exports: %s", e)
                _p2_workflows = [UserHuntWorkflow, URLBypassWorkflow, WordPressWorkflow,
                                 HostReconWorkflow, CIDRReconWorkflow, CodeScanWorkflow,
                                 DomainReconWorkflow, SubdomainReconWorkflow, URLCrawlWorkflow,
                                 URLDirSearchWorkflow, URLFuzzWorkflow, URLParamsFuzzWorkflow,
                                 URLVulnWorkflow, URLAuthExtractWorkflow, RoutedScanWorkflow,
                                 AssessmentWorkflow,
                                 DiscoveryWorkflow, EnumerationWorkflow, AnalysisWorkflow,
                                 ValidationWorkflow, ReportingWorkflow]
                all_workflows = [MasterScanWorkflow, NucleiPlannerWorkflow, SubScanWorkflow, StressTestWorkflow, StartupSyncWorkflow, ScheduledScanWorkflow, MonitoringWorkflow, GoExecutorTaskWorkflow, ApmeTaskWorkflow, RecalculateApmeWorkflow, CertificateResyncWorkflow, IdentityEnrichmentWorkflow, GeoLocalizeWorkflow, HackerOneImportWorkflow, HackerOneSyncBookmarkedWorkflow, ProxyFetchWorkflow, ToolProbeWorkflow, SingleTaskRetryWorkflow, FollowupPlanWorkflow, SafePocWorkflow, CopilotIndexWorkflow, MsfAuxWorkflow] + _p2_workflows

            # -------------------------------------------------------------------
            # Start the Temporal Worker
            # -------------------------------------------------------------------
            with DjangoAwareThreadPoolExecutor(max_workers=10) as executor:
                worker = Worker(
                    client,
                    task_queue=task_queue,
                    workflows=all_workflows,
                    activities=all_activities,
                    activity_executor=executor,
                    workflow_runner=UnsandboxedWorkflowRunner(),
                    max_concurrent_activities=10,
                    activity_task_poller_behavior=PollerBehaviorAutoscaling(
                        minimum=2, initial=5, maximum=20
                    ),
                    workflow_task_poller_behavior=PollerBehaviorAutoscaling(
                        minimum=1, initial=2, maximum=10
                    ),
                    graceful_shutdown_timeout=datetime.timedelta(seconds=30),
                )

                self.stdout.write(self.style.SUCCESS(
                    f"Temporal Python Worker started. "
                    f"Listening on {task_queue} "
                    f"with {len(all_activities)} registered activities..."
                ))

                loop = asyncio.get_event_loop()

                def handle_shutdown():
                    self.stdout.write(self.style.WARNING("\nShutdown signal received, stopping worker..."))
                    logger.info("Temporal worker shutdown initiated")

                for sig in (signal.SIGTERM, signal.SIGINT):
                    try:
                        loop.add_signal_handler(sig, handle_shutdown)
                    except (NotImplementedError, RuntimeError):
                        pass  # Windows doesn't support add_signal_handler

                try:
                    await worker.run()
                except KeyboardInterrupt:
                    pass
                finally:
                    self.stdout.write(self.style.SUCCESS("Temporal worker stopped."))

        def start_redis_listener():
            import redis
            import time
            import signal
            import os
            from django.conf import settings

            def listen():
                while True:
                    try:
                        rdb = redis.StrictRedis(
                            host=settings.REDIS_HOST,
                            port=settings.REDIS_PORT,
                            password=settings.REDIS_PASSWORD,
                            db=0
                        )
                        pubsub = rdb.pubsub()
                        pubsub.subscribe('orchestrator_control')
                        logger.info("[Control] Subscribed to orchestrator_control Redis channel.")
                        for message in pubsub.listen():
                            if message['type'] == 'message':
                                data = message['data'].decode('utf-8')
                                if data == 'restart':
                                    logger.warning("[Control] Received restart command. Terminating process...")
                                    os.kill(os.getpid(), signal.SIGTERM)
                                    time.sleep(2)
                                    os._exit(0)
                    except Exception as e:
                        logger.error("[Control] Redis listener error: %s. Retrying in 5 seconds...", e)
                        time.sleep(5)

            import threading
            t = threading.Thread(target=listen, daemon=True)
            t.start()

        start_redis_listener()

        def _make_exception_handler(stdout):
            """Return an asyncio loop exception handler that suppresses expected
            Temporal SDK cleanup noise ('Task exception was never retrieved' /
            'Task was destroyed but it is pending!' for RPCError: operation was
            canceled). These fire on every worker shutdown as the gRPC channel
            tears down while SDK polling tasks are still pending — they are not
            actionable and obscure real errors in the logs."""
            def handler(loop, context):
                exc = context.get('exception')
                msg = context.get('message', '')
                if isinstance(exc, Exception) and 'operation was canceled' in str(exc):
                    return
                if 'operation was canceled' in msg:
                    return
                loop.default_exception_handler(context)
            return handler

        try:
            loop = asyncio.new_event_loop()
            loop.set_exception_handler(_make_exception_handler(self.stdout))
            asyncio.set_event_loop(loop)
            loop.run_until_complete(main())
        except KeyboardInterrupt:
            self.stdout.write(self.style.WARNING("\nWorker stopped by user request."))
            sys.exit(0)
        except Exception as e:
            self.stdout.write(self.style.ERROR(f"Error running worker: {e}"))
            sys.exit(1)
