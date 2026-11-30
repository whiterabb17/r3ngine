#!/bin/bash
# =============================================================================
# ensure_loxs_runtime.sh
#
# Called from web + temporal-python-orchestrator + temporal-go-executor
# entrypoints so the non-interactive loxs adapter is usable after every start.
#
# Soft-fail: logs WARN and returns non-zero; never hard-fails worker start.
# =============================================================================

# Do not `set -u` here — this file is sourced from entrypoints.
log() { echo "[ensure_loxs] $*"; }

LOXS_ROOT="${LOXS_ROOT:-/usr/src/github/loxs}"
LOXS_REPO_URL="${LOXS_REPO_URL:-https://github.com/coffinxp/loxs}"
LOXS_CLI_SRC_CANDIDATES=(
  /usr/src/app/tools/loxs/loxs_cli.py
  /usr/src/scripts/loxs_cli.py
  /usr/src/app/loxs_cli.py
)
LOXS_BIN="${LOXS_BIN:-/usr/local/bin/loxs}"

_find_adapter_src() {
  local cand
  for cand in "${LOXS_CLI_SRC_CANDIDATES[@]}"; do
    if [ -f "$cand" ]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

_ensure_clone() {
  if [ -f "${LOXS_ROOT}/loxs.py" ]; then
    return 0
  fi
  log "Cloning loxs into ${LOXS_ROOT}..."
  rm -rf "${LOXS_ROOT}"
  mkdir -p /usr/src/github
  if ! git clone --depth 1 "$LOXS_REPO_URL" "$LOXS_ROOT"; then
    log "WARN: could not clone loxs; will retry next start"
    rm -rf "${LOXS_ROOT}"
    return 1
  fi
  rm -rf "${LOXS_ROOT}/.git" || true
  return 0
}

_ensure_deps() {
  if [ ! -d "${LOXS_ROOT}" ]; then
    return 1
  fi
  if [ -f "${LOXS_ROOT}/requirements.txt" ]; then
    if command -v uv >/dev/null 2>&1; then
      if [ ! -x "${LOXS_ROOT}/.venv/bin/python" ]; then
        (cd "$LOXS_ROOT" && uv venv) || true
      fi
      if [ -x "${LOXS_ROOT}/.venv/bin/python" ]; then
        (cd "$LOXS_ROOT" && uv pip install -r requirements.txt) || \
          log "WARN: uv pip install for loxs failed"
      else
        pip3 install -q -r "${LOXS_ROOT}/requirements.txt" || \
          log "WARN: pip install for loxs failed"
      fi
    else
      pip3 install -q -r "${LOXS_ROOT}/requirements.txt" || \
        log "WARN: pip install for loxs failed"
    fi
  fi
  # Adapter needs requests (already common) + selenium for xss/or
  pip3 install -q 'requests>=2.28' 'selenium>=4.0' 2>/dev/null || true
  return 0
}

_ensure_adapter() {
  local src dest="${LOXS_ROOT}/loxs_cli.py"
  src="$(_find_adapter_src)" || {
    if [ -f "$dest" ]; then
      log "Adapter present at ${dest}"
    else
      log "WARN: loxs_cli.py not found in image paths or ${dest}"
      return 1
    fi
    src=""
  }
  if [ -n "$src" ]; then
    cp -f "$src" "$dest" || {
      log "WARN: failed to copy adapter from ${src}"
      return 1
    }
    chmod +x "$dest" || true
  fi
  ln -sf "$dest" "$LOXS_BIN" 2>/dev/null || true
  if [ ! -e "$LOXS_BIN" ] && [ -f "$dest" ]; then
    # Fallback wrapper if symlink not allowed
    printf '#!/bin/sh\nexec python3 %s "$@"\n' "$dest" > "$LOXS_BIN"
    chmod +x "$LOXS_BIN" || true
  fi
  return 0
}

_check_payloads() {
  local missing=0
  for rel in payloads/xss.txt payloads/or.txt payloads/lfi.txt payloads/sqli/generic.txt; do
    if [ ! -f "${LOXS_ROOT}/${rel}" ]; then
      log "WARN: missing ${rel} — modes needing it will skip"
      missing=1
    fi
  done
  return $missing
}

_check_chrome() {
  for cand in /usr/bin/chromium /usr/bin/chromium-browser /usr/bin/google-chrome; do
    if [ -x "$cand" ]; then
      log "Chromium for XSS/OR: ${cand}"
      return 0
    fi
  done
  log "WARN: Chromium not found — scan_xss / scan_or will fail until Chromium is available"
  return 1
}

_smoke() {
  if [ -x "$LOXS_BIN" ] || [ -f "$LOXS_BIN" ]; then
    if "$LOXS_BIN" --help >/dev/null 2>&1 || python3 "${LOXS_ROOT}/loxs_cli.py" --help >/dev/null 2>&1; then
      log "loxs adapter OK"
      return 0
    fi
  fi
  if [ -f "${LOXS_ROOT}/loxs_cli.py" ] && python3 "${LOXS_ROOT}/loxs_cli.py" --help >/dev/null 2>&1; then
    log "loxs adapter OK (python3 path)"
    return 0
  fi
  log "WARN: loxs --help smoke check failed"
  return 1
}

ensure_loxs_runtime() {
  local rc=0
  mkdir -p /usr/src/github
  _ensure_clone || rc=1
  if [ -d "$LOXS_ROOT" ]; then
    _ensure_deps || rc=1
    _ensure_adapter || rc=1
    _check_payloads || true
    _check_chrome || true
    _smoke || rc=1
  else
    rc=1
  fi
  if [ "$rc" -eq 0 ]; then
    log "ready (root=${LOXS_ROOT})"
  else
    log "WARN: loxs runtime incomplete — workers still start; scans will skip until fixed"
  fi
  return "$rc"
}
