"""Built-in denylist for recurring non-actionable vulnerability noise.

Matched findings are still persisted (audit trail) but marked
``false_positive`` + ``is_suppressed`` at save time so reports and triage
stay clean. This is global product noise — not per-domain FalsePositiveRule.
"""
from __future__ import annotations

AUTO_FILTER_REASON = 'auto-filtered: recurring non-actionable noise'

# Exact Semgrep finding titles that never improve scan actionability.
_SEMGREP_NOISE_NAMES = frozenset({
	'Semgrep: Missing Integrity',
	'Semgrep: Plaintext Http Link',
})

_TESTSSL_EXACT_IDS = frozenset({'BREACH', 'HSTS', 'LUCKY13'})
_TESTSSL_ID_PREFIXES = ('cipher-', 'cipherlist_', 'fs_', 'cert_trust_')


def match_noise_finding(name: str | None, source: str | None = None) -> str | None:
	"""Return a suppression reason when *name*/*source* are known noise, else None."""
	vuln_name = (name or '').strip()
	if not vuln_name:
		return None

	if vuln_name in _SEMGREP_NOISE_NAMES:
		return AUTO_FILTER_REASON

	if (source or '').strip().lower() != 'testssl.sh':
		return None

	# run_tls_deep_audit persists as f'TLS: {finding_id}'
	if not vuln_name.upper().startswith('TLS:'):
		return None
	finding_id = vuln_name.split(':', 1)[1].strip()
	if finding_id.upper() in _TESTSSL_EXACT_IDS:
		return AUTO_FILTER_REASON
	lower_id = finding_id.lower()
	if lower_id.startswith(_TESTSSL_ID_PREFIXES):
		return AUTO_FILTER_REASON
	return None
