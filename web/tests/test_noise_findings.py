"""Built-in noise denylist: Semgrep SRI/HTTP and testssl TLS laundry."""
from django.test import TestCase
from django.utils import timezone

from reNgine.noise_findings import AUTO_FILTER_REASON, match_noise_finding
from reNgine.common_func import save_vulnerability
from startScan.models import ScanHistory, Vulnerability
from scanEngine.models import EngineType
from targetApp.models import Domain


class TestMatchNoiseFinding(TestCase):
	def test_semgrep_sri_and_http(self):
		self.assertEqual(
			match_noise_finding('Semgrep: Missing Integrity', 'Semgrep'),
			AUTO_FILTER_REASON,
		)
		self.assertEqual(
			match_noise_finding('Semgrep: Plaintext Http Link', 'Semgrep'),
			AUTO_FILTER_REASON,
		)

	def test_semgrep_other_rules_pass(self):
		self.assertIsNone(
			match_noise_finding('Semgrep: React Unsanitized Method', 'Semgrep'),
		)

	def test_testssl_noise_ids(self):
		for name in (
			'TLS: BREACH',
			'TLS: HSTS',
			'TLS: LUCKY13',
			'TLS: cipher-tls1_2_x41',
			'TLS: cipherlist_OBSOLETED',
			'TLS: FS_TLS12_sig_algs',
			'TLS: cert_trust_wildcard',
		):
			self.assertEqual(
				match_noise_finding(name, 'testssl.sh'),
				AUTO_FILTER_REASON,
				msg=name,
			)

	def test_testssl_non_noise_passes(self):
		self.assertIsNone(match_noise_finding('TLS: BEAST', 'testssl.sh'))
		self.assertIsNone(match_noise_finding('TLS: BREACH', 'nuclei'))


class TestSaveVulnerabilityNoiseFilter(TestCase):
	def setUp(self):
		self.domain = Domain.objects.create(
			name='noise-filter.test.local',
			insert_date=timezone.now(),
		)
		self.engine = EngineType.objects.create(
			engine_name='noise-filter-engine',
			yaml_configuration='',
		)
		self.scan = ScanHistory.objects.create(
			domain=self.domain,
			scan_type=self.engine,
			scan_status=2,
			start_scan_date=timezone.now(),
		)

	def tearDown(self):
		Vulnerability.objects.filter(scan_history=self.scan).delete()
		self.scan.delete()
		self.engine.delete()
		self.domain.delete()

	def test_semgrep_sri_saved_as_false_positive_suppressed(self):
		vuln, created = save_vulnerability(
			target_domain=self.domain,
			scan_history=self.scan,
			name='Semgrep: Missing Integrity',
			severity=2,
			description='missing integrity attr',
			http_url='/usr/src/scan_results/noise/aquatone/html/page.html',
			type='SAST',
			source='Semgrep',
			dedup_fields=['name', 'http_url', 'scan_history'],
		)
		self.assertTrue(created)
		vuln.refresh_from_db()
		self.assertEqual(vuln.validation_status, 'false_positive')
		self.assertTrue(vuln.is_suppressed)
		self.assertEqual(vuln.validation_reason, AUTO_FILTER_REASON)

	def test_tls_breach_saved_as_false_positive_suppressed(self):
		vuln, created = save_vulnerability(
			target_domain=self.domain,
			scan_history=self.scan,
			name='TLS: BREACH',
			severity=2,
			description='BREACH',
			http_url='https://noise-filter.test.local:443',
			type='SSL/TLS',
			source='testssl.sh',
			dedup_fields=['name', 'http_url', 'scan_history'],
		)
		self.assertTrue(created)
		vuln.refresh_from_db()
		self.assertEqual(vuln.validation_status, 'false_positive')
		self.assertTrue(vuln.is_suppressed)
		self.assertEqual(vuln.validation_reason, AUTO_FILTER_REASON)

	def test_non_noise_stays_new(self):
		vuln, created = save_vulnerability(
			target_domain=self.domain,
			scan_history=self.scan,
			name='WordPress REST API User Enumeration',
			severity=1,
			description='users enum',
			http_url='https://noise-filter.test.local/wp-json/wp/v2/users',
			type='vuln',
			source='nuclei',
			dedup_fields=['name', 'http_url', 'scan_history'],
		)
		self.assertTrue(created)
		vuln.refresh_from_db()
		self.assertEqual(vuln.validation_status, 'new')
		self.assertFalse(vuln.is_suppressed)
