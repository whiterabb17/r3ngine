/** Response of `/scan/create_report/<scan_id>`. */
export interface CreateScanReportResponse {
  status?: boolean;
  report_id?: number;
}

/** Response of `/scan/report/status/<report_id>`; `status` is 0 = failed, 2 = success, anything else = pending. */
export interface ScanReportStatusResponse {
  status: number;
  report_url: string | null;
  error_message: string | null;
}

/** Options for initiating a scan report (sent as JSON POST body). */
export type CreateScanReportParams = Record<string, string>;

function csrfToken(): string {
  return document.cookie.split('; ').find((row) => row.startsWith('csrftoken='))?.split('=')[1] || '';
}

/** Starts report generation via POST JSON body (comments + flags). */
export const createScanReport = async (
  scanId: number,
  params: CreateScanReportParams | URLSearchParams,
): Promise<CreateScanReportResponse> => {
  const body: CreateScanReportParams =
    params instanceof URLSearchParams
      ? Object.fromEntries(params.entries())
      : params;

  const response = await fetch(`/scan/create_report/${scanId}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRFToken': csrfToken(),
    },
    credentials: 'include',
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error('Failed to initiate report');
  return response.json();
};

export const fetchScanReportStatus = async (reportId: number): Promise<ScanReportStatusResponse> => {
  const response = await fetch(`/scan/report/status/${reportId}`, {
    credentials: 'include',
  });
  if (!response.ok) throw new Error('Failed to check status');
  return response.json();
};
