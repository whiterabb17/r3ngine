"""Build performance-benchmarking context for scan PDF reports."""

from __future__ import annotations

from typing import Any

from django.db import connection
from django.db.models import Avg, Count, F, Q

from startScan.models import EndPoint, PerformanceBenchmark, Subdomain


def _probe_latency_context(scan) -> dict[str, Any]:
	"""Aggregate httpx probe latency without loading every EndPoint into memory."""
	endpoint_qs = (
		EndPoint.objects
		.filter(scan_history=scan, response_time__isnull=False, response_time__gte=0)
		.exclude(http_status=0)
	)
	agg = endpoint_qs.aggregate(count=Count('id'), avg=Avg('response_time'))
	count = int(agg.get('count') or 0)
	avg = agg.get('avg')

	median_s = None
	p95_s = None
	if count:
		# Postgres percentile aggregates stay O(n) in the DB, not in Python RAM.
		# Quote the mixed-case Django table name so Postgres does not fold it.
		table = connection.ops.quote_name(EndPoint._meta.db_table)
		with connection.cursor() as cursor:
			cursor.execute(
				f"""
				SELECT
					percentile_cont(0.5) WITHIN GROUP (ORDER BY response_time),
					percentile_cont(0.95) WITHIN GROUP (ORDER BY response_time)
				FROM {table}
				WHERE scan_history_id = %s
					AND response_time IS NOT NULL
					AND response_time >= 0
					AND (http_status IS NULL OR http_status <> 0)
				""",
				[scan.id],
			)
			row = cursor.fetchone()
			if row:
				median_s, p95_s = row[0], row[1]

	slowest_endpoints = list(
		endpoint_qs
		.order_by('-response_time')[:10]
		.values('http_url', 'response_time', 'http_status')
	)

	subdomain_avg = (
		Subdomain.objects
		.filter(scan_history=scan, response_time__isnull=False, response_time__gte=0)
		.aggregate(avg=Avg('response_time'))
		.get('avg')
	)

	return {
		'count': count,
		'avg_ms': (float(avg) * 1000) if avg is not None else None,
		'median_ms': (float(median_s) * 1000) if median_s is not None else None,
		'p95_ms': (float(p95_s) * 1000) if p95_s is not None else None,
		'subdomain_avg_ms': (float(subdomain_avg) * 1000) if subdomain_avg is not None else None,
		'slowest': [
			{
				'http_url': row['http_url'],
				'response_time_ms': float(row['response_time']) * 1000,
				'http_status': row['http_status'],
			}
			for row in slowest_endpoints
		],
	}


def build_performance_context(scan, table_limit: int = 40) -> dict[str, Any]:
	"""Aggregate Lighthouse rows and httpx probe latency for a scan report.

	Args:
		scan: ScanHistory instance.
		table_limit: Max URL rows for the PDF/API table (0 skips row materialization).

	Returns:
		dict: Template context under ``performance_context``.
	"""
	bench_qs = (
		PerformanceBenchmark.objects
		.filter(scan_history=scan)
		.order_by(F('performance_score').desc(nulls_last=True), 'http_url')
	)
	bench_stats = bench_qs.aggregate(
		benchmark_count=Count('id'),
		success_count=Count('id', filter=Q(performance_score__isnull=False)),
		avg_performance_score=Avg('performance_score'),
		avg_lcp_ms=Avg('lcp_ms', filter=Q(performance_score__isnull=False)),
		avg_fcp_ms=Avg('fcp_ms', filter=Q(performance_score__isnull=False)),
		avg_cls=Avg('cls', filter=Q(performance_score__isnull=False)),
		avg_ttfb_ms=Avg('ttfb_ms', filter=Q(performance_score__isnull=False)),
	)
	benchmark_count = int(bench_stats.get('benchmark_count') or 0)
	success_count = int(bench_stats.get('success_count') or 0)

	# Report/API summary tables only include successful Lighthouse runs.
	ok_qs = bench_qs.filter(performance_score__isnull=False)
	table_rows = []
	if table_limit > 0 and success_count:
		for b in ok_qs[:table_limit]:
			table_rows.append({
				'http_url': b.http_url,
				'performance_score': b.performance_score,
				'accessibility_score': b.accessibility_score,
				'best_practices_score': b.best_practices_score,
				'seo_score': b.seo_score,
				'lcp_ms': b.lcp_ms,
				'fcp_ms': b.fcp_ms,
				'cls': b.cls,
				'ttfb_ms': b.ttfb_ms,
				'error': b.error,
			})

	def _f(value):
		return float(value) if value is not None else None

	return {
		'has_benchmarks': success_count > 0,
		'benchmark_count': benchmark_count,
		'success_count': success_count,
		'error_count': benchmark_count - success_count,
		'avg_performance_score': _f(bench_stats.get('avg_performance_score')),
		'avg_lcp_ms': _f(bench_stats.get('avg_lcp_ms')),
		'avg_fcp_ms': _f(bench_stats.get('avg_fcp_ms')),
		'avg_cls': _f(bench_stats.get('avg_cls')),
		'avg_ttfb_ms': _f(bench_stats.get('avg_ttfb_ms')),
		'probe_latency': _probe_latency_context(scan),
		'rows': table_rows,
		'rows_truncated': success_count > table_limit if table_limit > 0 else success_count > 0,
		'total_rows': success_count,
	}
