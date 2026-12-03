#!/bin/bash
# =============================================================================
# ensure_dork_engine_runtime.sh
#
# Called from web + temporal-python-orchestrator entrypoints so the free-cascade
# dork engine (SearXNG optional, xnldorker scrape) is usable after every start.
#
# xnldorker is a uv tool with its *own* Playwright pin. System `playwright
# install chromium` (Aquatone / screenshots) does NOT satisfy that pin — we must
# install browsers via the xnldorker tool env.
#
# Does not restart services. Never fails the entrypoint hard: logs WARN and
# returns non-zero so callers can decide, but workers still start.
# =============================================================================

# Do not `set -u` here — this file is sourced from entrypoints.
log() { echo "[ensure_dork_engine] $*"; }

# Prefer image copy; fall back gracefully when sourced from a bind-mount only.
XNL_BIN="${XNL_BIN:-$(command -v xnldorker 2>/dev/null || true)}"
XNL_TOOL_ROOT="${XNL_TOOL_ROOT:-/root/.local/share/uv/tools/xnldorker}"
XNL_PY="${XNL_PY:-${XNL_TOOL_ROOT}/bin/python}"
XNL_PW="${XNL_PW:-${XNL_TOOL_ROOT}/bin/playwright}"
DEFAULT_SEARXNG_URL="${DEFAULT_SEARXNG_URL:-http://searxng:8080}"

ensure_searxng_url() {
  # Host .env often sets SEARXNG_URL= (empty), which defeats compose ${VAR:-default}.
  if [ -z "${SEARXNG_URL:-}" ]; then
    export SEARXNG_URL="$DEFAULT_SEARXNG_URL"
    log "SEARXNG_URL was empty — defaulting to ${SEARXNG_URL}"
  else
    log "SEARXNG_URL=${SEARXNG_URL}"
  fi

  local base="${SEARXNG_URL%/}"
  local probe="${base}/search?q=r3ngine-health&format=json"
  if command -v curl >/dev/null 2>&1; then
    # Match provider/healthcheck headers so botdetection does not false-fail the probe.
    if curl -fsS --max-time 5 \
      -H "Accept: application/json" \
      -H "X-Real-IP: 127.0.0.1" \
      -H "X-Forwarded-For: 127.0.0.1" \
      "$probe" >/dev/null 2>&1; then
      log "SearXNG reachable at ${SEARXNG_URL}"
    else
      log "WARN: SearXNG not reachable at ${SEARXNG_URL} (optional; xnldorker is the scrape fallback). Enable compose profile 'searxng' if you want metasearch."
    fi
  fi
}

_xnldorker_chromium_ok() {
  [ -x "$XNL_PY" ] || return 1
  "$XNL_PY" - <<'PY' >/dev/null 2>&1
from playwright.sync_api import sync_playwright
p = sync_playwright().start()
try:
    b = p.chromium.launch(headless=True)
    b.close()
finally:
    p.stop()
PY
}

ensure_xnldorker_playwright() {
  if [ -z "$XNL_BIN" ] || [ ! -x "$XNL_BIN" ]; then
    log "WARN: xnldorker binary not on PATH — free-cascade scrape provider unavailable"
    return 1
  fi
  log "xnldorker: $XNL_BIN"

  if [ ! -x "$XNL_PW" ]; then
    log "WARN: xnldorker Playwright CLI missing at $XNL_PW"
    return 1
  fi

  if _xnldorker_chromium_ok; then
    log "xnldorker Playwright Chromium OK"
    return 0
  fi

  log "xnldorker Playwright Chromium missing/broken — installing via tool env..."
  if ! "$XNL_PW" install chromium; then
    log "WARN: playwright install chromium failed for xnldorker tool env"
    return 1
  fi

  if _xnldorker_chromium_ok; then
    log "xnldorker Playwright Chromium installed and verified"
    return 0
  fi

  log "WARN: xnldorker Chromium still fails to launch after install"
  return 1
}

ensure_dork_engine_runtime() {
  local rc=0
  log "───── dork engine runtime check ─────"
  ensure_searxng_url || true
  if ! ensure_xnldorker_playwright; then
    rc=1
  fi
  if [ "$rc" -eq 0 ]; then
    log "dork engine runtime ready"
  else
    log "WARN: dork engine runtime incomplete — scans will soft-fail scrape until fixed"
  fi
  return "$rc"
}

# Allow `bash ensure_dork_engine_runtime.sh` or `source ... && ensure_dork_engine_runtime`
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  ensure_dork_engine_runtime
  exit $?
fi
