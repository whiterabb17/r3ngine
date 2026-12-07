import { useQuery } from '@tanstack/react-query';
import axios from '../../../api/axiosConfig';

export interface PerformanceBenchmarkRow {
  id: number;
  http_url: string;
  performance_score: number | null;
  accessibility_score: number | null;
  best_practices_score: number | null;
  seo_score: number | null;
  fcp_ms: number | null;
  lcp_ms: number | null;
  tbt_ms: number | null;
  cls: number | null;
  speed_index_ms: number | null;
  tti_ms: number | null;
  ttfb_ms: number | null;
  error: string | null;
  captured_at: string;
  scan_history_id: number;
  subdomain_name: string | null;
}

export interface PerformanceAvailableScan {
  id: number;
  engine_name: string | null;
  start_scan_date: string | null;
  scan_status: number;
}

export interface PerformanceProbeLatency {
  count: number;
  avg_ms: number | null;
  median_ms: number | null;
  p95_ms: number | null;
  subdomain_avg_ms?: number | null;
  slowest?: Array<{
    http_url: string;
    response_time_ms: number;
    http_status: number | null;
  }>;
}

export interface PerformanceSummary {
  has_benchmarks: boolean;
  benchmark_count: number;
  success_count: number;
  error_count?: number;
  avg_performance_score: number | null;
  avg_lcp_ms: number | null;
  avg_fcp_ms: number | null;
  avg_cls?: number | null;
  avg_ttfb_ms?: number | null;
  probe_latency: PerformanceProbeLatency;
  rows: Array<{
    http_url: string;
    performance_score: number | null;
    accessibility_score: number | null;
    best_practices_score: number | null;
    seo_score: number | null;
    lcp_ms: number | null;
    fcp_ms: number | null;
    cls: number | null;
    ttfb_ms: number | null;
    error: string | null;
  }>;
  scan_id: number | null;
  available_scans: PerformanceAvailableScan[];
}

export interface PerformanceQueryParams {
  projectSlug?: string;
  scanId?: number;
  targetId?: number;
}

function buildParams({ projectSlug, scanId, targetId }: PerformanceQueryParams): URLSearchParams {
  const params = new URLSearchParams({ format: 'json' });
  if (projectSlug) params.set('project', projectSlug);
  if (scanId) params.set('scan_id', String(scanId));
  if (targetId) params.set('target_id', String(targetId));
  return params;
}

function unwrapList(data: unknown): PerformanceBenchmarkRow[] {
  if (Array.isArray(data)) return data as PerformanceBenchmarkRow[];
  const results = (data as { results?: unknown } | null)?.results;
  if (Array.isArray(results)) return results as PerformanceBenchmarkRow[];
  return [];
}

export async function fetchPerformanceBenchmarks(
  params: PerformanceQueryParams,
): Promise<PerformanceBenchmarkRow[]> {
  const qs = buildParams(params);
  qs.set('no_page', '1');
  const { data } = await axios.get(`/api/performanceBenchmarks/?${qs.toString()}`);
  return unwrapList(data);
}

export async function fetchPerformanceSummary(
  params: PerformanceQueryParams,
): Promise<PerformanceSummary> {
  const qs = buildParams(params);
  const { data } = await axios.get<PerformanceSummary>(
    `/api/performanceBenchmarks/summary/?${qs.toString()}`,
  );
  return data;
}

export function usePerformanceBenchmarks(params: PerformanceQueryParams) {
  // List is always scan-scoped to avoid dumping every scan for a target on open.
  const enabled = !!params.scanId;
  return useQuery({
    queryKey: ['performance-benchmarks', params.projectSlug, params.scanId],
    queryFn: () => fetchPerformanceBenchmarks(params),
    enabled,
  });
}

export function usePerformanceSummary(params: PerformanceQueryParams) {
  const enabled = !!(params.scanId || params.targetId);
  return useQuery({
    queryKey: ['performance-summary', params.projectSlug, params.scanId, params.targetId],
    queryFn: () => fetchPerformanceSummary(params),
    enabled,
  });
}
