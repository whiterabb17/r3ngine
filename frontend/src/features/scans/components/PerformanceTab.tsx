import React, { useMemo, useState } from 'react';
import {
  Box,
  Typography,
  CircularProgress,
  Grid,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TablePagination,
  Chip,
  Stack,
  FormControl,
  InputLabel,
  Select,
  MenuItem,
  Tooltip,
} from '@mui/material';
import type { ApexOptions } from 'apexcharts';
import Chart from 'react-apexcharts';
import { Gauge, ExternalLink } from 'lucide-react';
import { TacticalPanel } from '../../../components/TacticalPanel';
import { useThemeTokens } from '../../../theme/useThemeTokens';
import { getChartSeriesColors } from '../../../theme/semanticColors';
import { getSafeUrl } from '../../../utils/securityUtils';
import {
  usePerformanceBenchmarks,
  usePerformanceSummary,
  type PerformanceBenchmarkRow,
} from '../api/performance';

interface PerformanceTabProps {
  projectSlug: string;
  scanId?: number;
  targetId?: number;
}

function scoreColor(
  score: number | null | undefined,
  tokens: ReturnType<typeof useThemeTokens>['tokens'],
): string {
  if (score == null) return tokens.text.disabled;
  if (score >= 90) return tokens.accent.success;
  if (score >= 50) return tokens.accent.warning;
  return tokens.accent.error;
}

function formatMs(value: number | null | undefined): string {
  if (value == null || Number.isNaN(value)) return '—';
  return `${Math.round(value)}ms`;
}

function formatScore(value: number | null | undefined): string {
  if (value == null || Number.isNaN(value)) return '—';
  return String(Math.round(value));
}

function shortUrl(url: string, max = 42): string {
  try {
    const u = new URL(url);
    const path = `${u.host}${u.pathname}`.replace(/\/$/, '');
    return path.length > max ? `${path.slice(0, max - 1)}…` : path;
  } catch {
    return url.length > max ? `${url.slice(0, max - 1)}…` : url;
  }
}

const ScoreChip: React.FC<{ label: string; score: number | null | undefined }> = ({ label, score }) => {
  const { tokens } = useThemeTokens();
  const color = scoreColor(score, tokens);
  return (
    <Chip
      size="small"
      label={`${label} ${formatScore(score)}`}
      sx={{
        height: 22,
        fontSize: '0.65rem',
        fontWeight: 800,
        bgcolor: `${color}18`,
        color,
        border: `1px solid ${color}55`,
      }}
    />
  );
};

const KpiCell: React.FC<{ label: string; value: string; color?: string }> = ({ label, value, color }) => {
  const { tokens } = useThemeTokens();
  return (
    <Box sx={{ flex: 1, minWidth: 110, px: 1.5, py: 1 }}>
      <Typography sx={{ fontSize: '0.6rem', color: 'text.secondary', fontWeight: 700, letterSpacing: 1, textTransform: 'uppercase' }}>
        {label}
      </Typography>
      <Typography sx={{ fontSize: '1.15rem', fontWeight: 900, fontFamily: 'Orbitron', color: color || tokens.text.primary }}>
        {value}
      </Typography>
    </Box>
  );
};

export const PerformanceTab: React.FC<PerformanceTabProps> = ({ projectSlug, scanId, targetId }) => {
  const { tokens, isLight } = useThemeTokens();
  const chartColors = getChartSeriesColors(tokens);

  const [selectedScanId, setSelectedScanId] = useState<number | undefined>(scanId);
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(10);

  // Target page: summary first so we can pick latest scan; scan page uses fixed scanId.
  const {
    data: summary,
    isLoading: summaryLoading,
    isError: summaryError,
  } = usePerformanceSummary({
    projectSlug,
    scanId: scanId ?? undefined,
    targetId: scanId ? undefined : targetId,
  });

  // Once summary returns available_scans for target scope, lock onto selected/latest.
  React.useEffect(() => {
    if (scanId) {
      setSelectedScanId(scanId);
      return;
    }
    if (selectedScanId) return;
    const first = summary?.available_scans?.[0]?.id ?? summary?.scan_id ?? undefined;
    if (first) setSelectedScanId(first);
  }, [scanId, summary, selectedScanId]);

  const activeScanId = scanId ?? selectedScanId ?? summary?.scan_id ?? undefined;

  const {
    data: rows = [],
    isLoading: rowsLoading,
    isError: rowsError,
  } = usePerformanceBenchmarks({
    projectSlug,
    scanId: activeScanId,
  });

  // Prefer summary for the active scan when target filter may have switched.
  const {
    data: activeSummary,
    isLoading: activeSummaryLoading,
    isError: activeSummaryError,
  } = usePerformanceSummary({
    projectSlug,
    scanId: activeScanId,
  });

  const kpi = activeSummary || summary;
  const isLoading =
    summaryLoading
    || (!!activeScanId && (rowsLoading || activeSummaryLoading));
  const isError = summaryError || (!!activeScanId && (rowsError || activeSummaryError));

  const chartRows = useMemo(() => {
    const scored = rows.filter((r) => r.performance_score != null);
    const sorted = [...scored].sort((a, b) => (b.performance_score ?? 0) - (a.performance_score ?? 0));
    return sorted.slice(0, 12);
  }, [rows]);

  const scoreChart = useMemo(() => {
    const categories = chartRows.map((r) => shortUrl(r.http_url));
    const series = [{ name: 'Performance', data: chartRows.map((r) => Math.round(r.performance_score ?? 0)) }];
    const options: ApexOptions = {
      chart: { type: 'bar', background: 'transparent', toolbar: { show: false } },
      theme: { mode: isLight ? 'light' : 'dark' },
      plotOptions: { bar: { horizontal: true, borderRadius: 2, barHeight: '70%' } },
      colors: [tokens.accent.primary],
      dataLabels: { enabled: true, style: { fontSize: '10px', colors: [tokens.text.primary] } },
      xaxis: {
        categories,
        max: 100,
        labels: { style: { colors: tokens.text.secondary, fontSize: '10px' } },
        axisBorder: { color: tokens.border.subtle },
      },
      yaxis: {
        labels: { style: { colors: tokens.text.secondary, fontSize: '10px' } },
      },
      grid: { borderColor: tokens.border.subtle, strokeDashArray: 3 },
      tooltip: { theme: isLight ? 'light' : 'dark' },
    };
    return { options, series };
  }, [chartRows, isLight, tokens]);

  const vitalsChart = useMemo(() => {
    const categories = chartRows.map((r) => shortUrl(r.http_url, 28));
    const series = [
      { name: 'LCP', data: chartRows.map((r) => Math.round(r.lcp_ms ?? 0)) },
      { name: 'FCP', data: chartRows.map((r) => Math.round(r.fcp_ms ?? 0)) },
    ];
    const options: ApexOptions = {
      chart: { type: 'bar', background: 'transparent', toolbar: { show: false } },
      theme: { mode: isLight ? 'light' : 'dark' },
      plotOptions: { bar: { horizontal: false, columnWidth: '55%', borderRadius: 2 } },
      colors: [chartColors[0] || tokens.accent.primary, chartColors[1] || tokens.accent.info],
      dataLabels: { enabled: false },
      legend: {
        position: 'top',
        labels: { colors: tokens.text.secondary },
      },
      xaxis: {
        categories,
        labels: { rotate: -35, style: { colors: tokens.text.secondary, fontSize: '9px' } },
        axisBorder: { color: tokens.border.subtle },
      },
      yaxis: {
        title: { text: 'ms', style: { color: tokens.text.secondary } },
        labels: { style: { colors: tokens.text.secondary, fontSize: '10px' } },
      },
      grid: { borderColor: tokens.border.subtle, strokeDashArray: 3 },
      tooltip: { theme: isLight ? 'light' : 'dark' },
    };
    return { options, series };
  }, [chartRows, chartColors, isLight, tokens]);

  const pagedRows = rows.slice(page * rowsPerPage, page * rowsPerPage + rowsPerPage);
  const availableScans = summary?.available_scans || activeSummary?.available_scans || [];

  return (
    <Box sx={{ width: '100%' }}>
      <Box sx={{ display: 'flex', flexDirection: { xs: 'column', sm: 'row' }, alignItems: { xs: 'flex-start', sm: 'center' }, gap: 1.5, mb: 4, mt: 2, justifyContent: 'space-between' }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
          <Gauge size={20} color={tokens.accent.primary} />
          <Box>
            <Typography variant="h5" sx={{
              fontWeight: 900,
              fontFamily: 'Orbitron',
              letterSpacing: { xs: 1, sm: 3 },
              color: 'text.primary',
              textTransform: 'uppercase',
              fontSize: { xs: '1.2rem', sm: '1.5rem' },
            }}>
              Performance Intelligence
            </Typography>
            <Typography sx={{ fontSize: '12px', color: 'text.secondary', mt: 0.5, letterSpacing: 1 }}>
              LIGHTHOUSE BENCHMARK RESULTS
            </Typography>
          </Box>
        </Box>

        {!scanId && availableScans.length > 1 && (
          <FormControl size="small" sx={{ minWidth: 220 }}>
            <InputLabel id="perf-scan-select-label">Scan</InputLabel>
            <Select
              labelId="perf-scan-select-label"
              label="Scan"
              value={activeScanId ?? ''}
              onChange={(e) => {
                setSelectedScanId(Number(e.target.value));
                setPage(0);
              }}
            >
              {availableScans.map((s) => (
                <MenuItem key={s.id} value={s.id}>
                  #{s.id} {s.engine_name || 'Scan'} {s.start_scan_date ? `· ${new Date(s.start_scan_date).toLocaleDateString()}` : ''}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
        )}
      </Box>

      {isLoading && (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}>
          <CircularProgress sx={{ color: tokens.accent.primary }} />
        </Box>
      )}

      {isError && !isLoading && (
        <TacticalPanel>
          <Box sx={{ p: 4, textAlign: 'center' }}>
            <Typography sx={{ color: tokens.accent.error, fontFamily: 'Orbitron', fontSize: '0.8rem' }}>
              FAILED TO LOAD PERFORMANCE DATA
            </Typography>
          </Box>
        </TacticalPanel>
      )}

      {!isLoading && !isError && !(kpi?.has_benchmarks || rows.length > 0) && (
        <TacticalPanel>
          <Box sx={{ p: 6, textAlign: 'center' }}>
            <Gauge size={36} color={tokens.text.disabled} />
            <Typography sx={{ mt: 2, color: 'text.secondary', fontFamily: 'Orbitron', fontSize: '0.75rem', letterSpacing: 1 }}>
              NO LIGHTHOUSE RESULTS
            </Typography>
            <Typography sx={{ mt: 1, color: 'text.disabled', fontSize: '0.75rem' }}>
              Enable Performance Benchmark on the scan engine and re-run asset analysis.
            </Typography>
          </Box>
        </TacticalPanel>
      )}

      {!isLoading && !isError && (kpi?.has_benchmarks || rows.length > 0) && (
        <Stack spacing={3}>
          <TacticalPanel title="Key Metrics" icon={<Gauge size={14} color={tokens.accent.primary} />}>
            <Box sx={{
              display: 'flex',
              flexWrap: 'wrap',
              borderTop: `1px solid ${tokens.border.subtle}`,
            }}>
              <KpiCell label="Measured" value={String(kpi?.success_count ?? rows.filter((r) => r.performance_score != null).length)} />
              <KpiCell
                label="Avg Perf Score"
                value={formatScore(kpi?.avg_performance_score)}
                color={scoreColor(kpi?.avg_performance_score, tokens)}
              />
              <KpiCell label="Avg LCP" value={formatMs(kpi?.avg_lcp_ms)} />
              <KpiCell label="Avg FCP" value={formatMs(kpi?.avg_fcp_ms)} />
              <KpiCell label="Probe Avg" value={formatMs(kpi?.probe_latency?.avg_ms)} />
              <KpiCell label="Probe P95" value={formatMs(kpi?.probe_latency?.p95_ms)} />
            </Box>
          </TacticalPanel>

          {chartRows.length > 0 && (
            <Grid container spacing={2}>
              <Grid size={{ xs: 12, md: 6 }}>
                <TacticalPanel title="Performance Scores" icon={<Gauge size={14} />}>
                  <Box sx={{ p: 1, minHeight: 280 }}>
                    <Chart type="bar" height={280} options={scoreChart.options} series={scoreChart.series} />
                  </Box>
                </TacticalPanel>
              </Grid>
              <Grid size={{ xs: 12, md: 6 }}>
                <TacticalPanel title="LCP vs FCP" icon={<Gauge size={14} />}>
                  <Box sx={{ p: 1, minHeight: 280 }}>
                    <Chart type="bar" height={280} options={vitalsChart.options} series={vitalsChart.series} />
                  </Box>
                </TacticalPanel>
              </Grid>
            </Grid>
          )}

          <TacticalPanel title="Benchmark Results" icon={<Gauge size={14} />}>
            <TableContainer sx={{ maxHeight: 520 }}>
              <Table size="small" stickyHeader>
                <TableHead>
                  <TableRow sx={{
                    '& th': {
                      borderBottom: `2px solid ${tokens.accent.primary}`,
                      bgcolor: 'background.paper',
                      color: tokens.accent.primary,
                      fontSize: '0.65rem',
                      fontWeight: 900,
                      letterSpacing: 1,
                      py: 1.5,
                    },
                  }}>
                    <TableCell>URL</TableCell>
                    <TableCell>SCORES</TableCell>
                    <TableCell>LCP</TableCell>
                    <TableCell>FCP</TableCell>
                    <TableCell>CLS</TableCell>
                    <TableCell>TTFB</TableCell>
                    <TableCell>STATUS</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {pagedRows.map((row: PerformanceBenchmarkRow) => {
                    const safe = getSafeUrl(row.http_url);
                    return (
                      <TableRow
                        key={row.id}
                        hover
                        sx={{ '& td': { borderBottom: `1px solid ${tokens.border.subtle}`, fontSize: '0.75rem' } }}
                      >
                        <TableCell sx={{ maxWidth: 280 }}>
                          <Stack direction="row" spacing={0.75} sx={{ alignItems: 'center' }}>
                            <Typography sx={{ color: 'text.primary', fontSize: '0.75rem', wordBreak: 'break-all' }}>
                              {row.http_url}
                            </Typography>
                            {safe && (
                              <Tooltip title="Open URL">
                                <Box
                                  component="a"
                                  href={safe}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  sx={{ display: 'inline-flex', color: tokens.accent.primary }}
                                >
                                  <ExternalLink size={12} />
                                </Box>
                              </Tooltip>
                            )}
                          </Stack>
                        </TableCell>
                        <TableCell>
                          <Stack direction="row" spacing={0.5} sx={{ flexWrap: 'wrap', gap: 0.5 }}>
                            <ScoreChip label="P" score={row.performance_score} />
                            <ScoreChip label="A" score={row.accessibility_score} />
                            <ScoreChip label="BP" score={row.best_practices_score} />
                            <ScoreChip label="SEO" score={row.seo_score} />
                          </Stack>
                        </TableCell>
                        <TableCell>{formatMs(row.lcp_ms)}</TableCell>
                        <TableCell>{formatMs(row.fcp_ms)}</TableCell>
                        <TableCell>{row.cls != null ? row.cls.toFixed(3) : '—'}</TableCell>
                        <TableCell>{formatMs(row.ttfb_ms)}</TableCell>
                        <TableCell>
                          {row.error ? (
                            <Tooltip title={row.error}>
                              <Chip
                                size="small"
                                label="ERROR"
                                sx={{
                                  height: 20,
                                  fontSize: '0.6rem',
                                  fontWeight: 800,
                                  bgcolor: `${tokens.accent.error}18`,
                                  color: tokens.accent.error,
                                }}
                              />
                            </Tooltip>
                          ) : (
                            <Chip
                              size="small"
                              label="OK"
                              sx={{
                                height: 20,
                                fontSize: '0.6rem',
                                fontWeight: 800,
                                bgcolor: `${tokens.accent.success}18`,
                                color: tokens.accent.success,
                              }}
                            />
                          )}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                  {pagedRows.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={7} align="center" sx={{ py: 4, color: 'text.disabled' }}>
                        NO ROWS
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </TableContainer>
            <TablePagination
              component="div"
              count={rows.length}
              page={page}
              onPageChange={(_, p) => setPage(p)}
              rowsPerPage={rowsPerPage}
              onRowsPerPageChange={(e) => {
                setRowsPerPage(parseInt(e.target.value, 10));
                setPage(0);
              }}
              rowsPerPageOptions={[10, 25, 50]}
              sx={{ color: 'text.secondary', borderTop: `1px solid ${tokens.border.subtle}` }}
            />
          </TacticalPanel>
        </Stack>
      )}
    </Box>
  );
};
