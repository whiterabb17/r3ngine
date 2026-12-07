"""API tests for PerformanceBenchmark list + summary endpoints."""

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient
from rolepermissions.roles import assign_role

from dashboard.models import Project
from scanEngine.models import EngineType
from startScan.models import EndPoint, PerformanceBenchmark, ScanHistory, Subdomain
from targetApp.models import Domain


class PerformanceBenchmarkAPITest(TestCase):
    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_superuser(
            username='perfapi', password='perfapi', email='perf@example.com'
        )
        assign_role(self.user, 'sys_admin')
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.client.force_login(self.user)

        self.project = Project.objects.create(
            name='perf-api-proj', slug='perf-api-proj', insert_date=timezone.now()
        )
        self.domain = Domain.objects.create(
            name='perf-api.example.com', project=self.project, insert_date=timezone.now()
        )
        self.engine = EngineType.objects.create(engine_name='Perf API Engine')
        self.scan = ScanHistory.objects.create(
            domain=self.domain,
            scan_status=2,
            start_scan_date=timezone.now(),
            scan_type=self.engine,
        )
        self.sub = Subdomain.objects.create(
            name='perf-api.example.com',
            scan_history=self.scan,
            target_domain=self.domain,
            http_url='https://perf-api.example.com/',
            http_status=200,
        )
        PerformanceBenchmark.objects.create(
            scan_history=self.scan,
            subdomain=self.sub,
            http_url='https://perf-api.example.com/',
            performance_score=87.0,
            accessibility_score=90.0,
            best_practices_score=80.0,
            seo_score=75.0,
            fcp_ms=1200.0,
            lcp_ms=2400.0,
            cls=0.05,
            ttfb_ms=180.0,
        )
        PerformanceBenchmark.objects.create(
            scan_history=self.scan,
            subdomain=self.sub,
            http_url='https://fail.perf-api.example.com/',
            error='Lighthouse timed out',
        )

    def test_list_by_scan_id(self):
        resp = self.client.get('/api/performanceBenchmarks/', {'scan_id': self.scan.id})
        self.assertEqual(resp.status_code, 200)
        results = resp.data['results'] if isinstance(resp.data, dict) and 'results' in resp.data else resp.data
        self.assertEqual(len(results), 2)
        urls = {row['http_url'] for row in results}
        self.assertIn('https://perf-api.example.com/', urls)

    def test_list_by_target_id(self):
        resp = self.client.get('/api/performanceBenchmarks/', {'target_id': self.domain.id})
        self.assertEqual(resp.status_code, 200)
        results = resp.data['results'] if isinstance(resp.data, dict) and 'results' in resp.data else resp.data
        self.assertEqual(len(results), 2)

    def test_summary_kpis(self):
        resp = self.client.get('/api/performanceBenchmarks/summary/', {'scan_id': self.scan.id})
        self.assertEqual(resp.status_code, 200)
        data = resp.data
        self.assertTrue(data['has_benchmarks'])
        self.assertEqual(data['benchmark_count'], 2)
        self.assertEqual(data['success_count'], 1)
        self.assertEqual(data['avg_performance_score'], 87.0)
        self.assertEqual(data['avg_lcp_ms'], 2400.0)
        self.assertEqual(data['scan_id'], self.scan.id)
        self.assertEqual(len(data['available_scans']), 1)
        # Summary keeps rows empty (table_limit=0); totals still reflect successes only.
        self.assertEqual(data['rows'], [])
        self.assertEqual(data['total_rows'], 1)
        self.assertEqual(data['error_count'], 1)

    def test_summary_empty(self):
        resp = self.client.get('/api/performanceBenchmarks/summary/', {'scan_id': 999999})
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(resp.data['has_benchmarks'])
        self.assertEqual(resp.data['benchmark_count'], 0)

    def test_summary_probe_latency_without_lighthouse_rows(self):
        """scan_id with httpx timings but no Lighthouse rows still returns probe KPIs."""
        bare = ScanHistory.objects.create(
            domain=self.domain,
            scan_status=2,
            start_scan_date=timezone.now(),
            scan_type=self.engine,
        )
        EndPoint.objects.create(
            scan_history=bare,
            target_domain=self.domain,
            subdomain=self.sub,
            http_url='https://probe-only.example.com/',
            http_status=200,
            response_time=0.25,
        )
        resp = self.client.get('/api/performanceBenchmarks/summary/', {'scan_id': bare.id})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.data['scan_id'], bare.id)
        self.assertFalse(resp.data['has_benchmarks'])
        self.assertEqual(resp.data['benchmark_count'], 0)
        self.assertEqual(resp.data['probe_latency']['count'], 1)
        self.assertAlmostEqual(resp.data['probe_latency']['avg_ms'], 250.0)

    def test_list_requires_scope(self):
        resp = self.client.get('/api/performanceBenchmarks/')
        self.assertEqual(resp.status_code, 400)

    def test_summary_requires_scope(self):
        resp = self.client.get('/api/performanceBenchmarks/summary/')
        self.assertEqual(resp.status_code, 400)

    def test_list_orders_null_scores_last(self):
        resp = self.client.get('/api/performanceBenchmarks/', {'scan_id': self.scan.id})
        self.assertEqual(resp.status_code, 200)
        results = resp.data['results'] if isinstance(resp.data, dict) and 'results' in resp.data else resp.data
        self.assertEqual(results[0]['performance_score'], 87.0)
        self.assertIsNone(results[1]['performance_score'])
