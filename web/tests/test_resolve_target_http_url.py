"""Tests for resolve_target_http_url HTTP-only scheme fallbacks."""
from django.test import TestCase
from django.utils import timezone

from reNgine.common_func import resolve_target_http_url
from scanEngine.models import EngineType
from startScan.models import EndPoint, ScanHistory, Subdomain
from targetApp.models import Domain


class ResolveTargetHttpUrlTests(TestCase):
	def setUp(self):
		self.domain = Domain.objects.create(name='scheme-test.example.com')
		self.engine = EngineType.objects.create(engine_name='Scheme Test Engine')
		self.scan = ScanHistory.objects.create(
			domain=self.domain,
			scan_type=self.engine,
			scan_status=0,
			start_scan_date=timezone.now(),
		)
		self.subdomain = Subdomain.objects.create(
			name='app.scheme-test.example.com',
			scan_history=self.scan,
			target_domain=self.domain,
		)

	def _endpoint(self, http_url, http_status=200, subdomain=None):
		return EndPoint.objects.create(
			http_url=http_url,
			http_status=http_status,
			scan_history=self.scan,
			target_domain=self.domain,
			subdomain=subdomain or self.subdomain,
			is_default=True,
		)

	def test_prefers_preferred_url_when_no_alive_evidence(self):
		result = resolve_target_http_url(
			'app.scheme-test.example.com',
			preferred_url='https://app.scheme-test.example.com/login',
			subdomain=self.subdomain,
		)
		self.assertEqual(result, 'https://app.scheme-test.example.com/login')

	def test_alive_http_wins_over_stale_https_preferred_url(self):
		self._endpoint('http://app.scheme-test.example.com/', http_status=200)
		result = resolve_target_http_url(
			'app.scheme-test.example.com',
			preferred_url='https://app.scheme-test.example.com/login',
			subdomain=self.subdomain,
			scan_id=self.scan.id,
		)
		self.assertEqual(result, 'http://app.scheme-test.example.com')

	def test_prefers_subdomain_http_url_when_no_alive_evidence(self):
		self.subdomain.http_url = 'http://app.scheme-test.example.com'
		self.subdomain.save(update_fields=['http_url'])
		result = resolve_target_http_url(
			'app.scheme-test.example.com',
			subdomain=self.subdomain,
		)
		self.assertEqual(result, 'http://app.scheme-test.example.com')

	def test_ignores_mismatched_stored_http_url(self):
		"""Apex/wrong-host http_url on a subdomain row must not win over the hostname."""
		self.subdomain.http_url = 'https://scheme-test.example.com'
		self.subdomain.save(update_fields=['http_url'])
		result = resolve_target_http_url(
			'app.scheme-test.example.com',
			preferred_url='https://scheme-test.example.com',
			subdomain=self.subdomain,
			scan_id=self.scan.id,
		)
		self.assertEqual(result, 'https://app.scheme-test.example.com')

	def test_http_only_alive_endpoints_use_http(self):
		self._endpoint('http://app.scheme-test.example.com/', http_status=200)
		self._endpoint('http://app.scheme-test.example.com/admin', http_status=200)
		# Dead HTTPS should not win.
		self._endpoint('https://app.scheme-test.example.com/', http_status=0)

		result = resolve_target_http_url(
			'app.scheme-test.example.com',
			subdomain=self.subdomain,
			scan_id=self.scan.id,
		)
		self.assertEqual(result, 'http://app.scheme-test.example.com')

	def test_alive_https_preferred_over_http(self):
		self._endpoint('http://app.scheme-test.example.com/', http_status=200)
		self._endpoint('https://app.scheme-test.example.com/', http_status=200)

		result = resolve_target_http_url(
			'app.scheme-test.example.com',
			subdomain=self.subdomain,
			scan_id=self.scan.id,
		)
		self.assertEqual(result, 'https://app.scheme-test.example.com')

	def test_unknown_host_defaults_to_https(self):
		result = resolve_target_http_url('unknown.scheme-test.example.com')
		self.assertEqual(result, 'https://unknown.scheme-test.example.com')

	def test_host_only_ignores_unscoped_endpoint_rows(self):
		"""Hostname-only callers must not pick scheme evidence from other scans."""
		other_domain = Domain.objects.create(name='other.example.com')
		other_scan = ScanHistory.objects.create(
			domain=other_domain,
			scan_type=self.engine,
			scan_status=0,
			start_scan_date=timezone.now(),
		)
		other_sub = Subdomain.objects.create(
			name='app.scheme-test.example.com',
			scan_history=other_scan,
			target_domain=other_domain,
		)
		EndPoint.objects.create(
			http_url='http://app.scheme-test.example.com/',
			http_status=200,
			scan_history=other_scan,
			target_domain=other_domain,
			subdomain=other_sub,
			is_default=True,
		)

		result = resolve_target_http_url('app.scheme-test.example.com')
		self.assertEqual(result, 'https://app.scheme-test.example.com')

	def test_trailing_slash_option(self):
		self.subdomain.http_url = 'http://app.scheme-test.example.com'
		self.subdomain.save(update_fields=['http_url'])
		result = resolve_target_http_url(
			'app.scheme-test.example.com',
			subdomain=self.subdomain,
			trailing_slash=True,
		)
		self.assertEqual(result, 'http://app.scheme-test.example.com/')

	def test_ctx_subdomain_http_url(self):
		result = resolve_target_http_url(
			'app.scheme-test.example.com',
			ctx={'subdomain_http_url': 'http://app.scheme-test.example.com/path'},
		)
		self.assertEqual(result, 'http://app.scheme-test.example.com/path')

	def test_404_and_500_not_considered_alive(self):
		self._endpoint('https://app.scheme-test.example.com/', http_status=404)
		self._endpoint('https://app.scheme-test.example.com/err', http_status=500)
		self._endpoint('http://app.scheme-test.example.com/', http_status=200)

		result = resolve_target_http_url(
			'app.scheme-test.example.com',
			subdomain=self.subdomain,
			scan_id=self.scan.id,
		)
		self.assertEqual(result, 'http://app.scheme-test.example.com')

	def test_apex_fallback_with_scan_id_uses_http_only_evidence(self):
		"""Vigolium-style apex fallback must honor scan-scoped HTTP-only endpoints."""
		EndPoint.objects.create(
			http_url='http://scheme-test.example.com/',
			http_status=200,
			scan_history=self.scan,
			target_domain=self.domain,
			subdomain=None,
			is_default=True,
		)
		result = resolve_target_http_url(
			'scheme-test.example.com',
			scan_id=self.scan.id,
		)
		self.assertEqual(result, 'http://scheme-test.example.com')

	def test_scan_id_without_host_returns_empty(self):
		"""Ambiguous scan-scoped lookup without a host must not invent a target."""
		self._endpoint('http://app.scheme-test.example.com/', http_status=200)
		result = resolve_target_http_url(scan_id=self.scan.id)
		self.assertEqual(result, '')
