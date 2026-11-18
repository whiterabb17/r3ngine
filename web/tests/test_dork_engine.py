"""Tests for the custom dork engine (no GooFuzz).

Run:
    docker exec r3ngine-web-1 bash -c \\
        "cd /usr/src/app && python3 manage.py test tests.test_dork_engine --keepdb --verbosity=2"
"""
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase, TestCase, tag
from django.utils import timezone

from reNgine.osint.dork_engine.compiler import compile_queries, expand_named_category
from reNgine.osint.dork_engine.normalize import normalize_hits
from reNgine.osint.dork_engine.providers.base import CircuitBreaker
from reNgine.osint.dork_engine.providers.searxng import SearxngProvider
from reNgine.osint.dork_engine.scheduler import AdaptiveScheduler
from reNgine.osint.dork_engine.types import DorkQuery, EngineConfig, SearchHit


class TestDorkCompiler(SimpleTestCase):
    def test_named_config_files_consolidates_extensions(self):
        qs = expand_named_category('config_files', 'example.com', max_pages=2)
        self.assertEqual(len(qs), 1)
        self.assertIn('site:example.com', qs[0].query)
        self.assertIn('ext:env', qs[0].query)
        self.assertIn('OR', qs[0].query)

    def test_ui_raw_keeps_site_prefix(self):
        engine = EngineConfig(max_queries_per_scan=50)
        qs = compile_queries(
            config={'dorks': [], 'custom_dorks': []},
            host='example.com',
            engine=engine,
            raw_dorks='site:example.com ext:env\nsite:example.com "password"',
        )
        self.assertEqual(len(qs), 2)
        self.assertTrue(qs[0].query.startswith('site:example.com'))

    def test_budget_trim(self):
        engine = EngineConfig(max_queries_per_scan=3)
        raw = '\n'.join([f'site:example.com q{i}' for i in range(10)])
        qs = compile_queries(
            config={'dorks': [], 'custom_dorks': []},
            host='example.com',
            engine=engine,
            raw_dorks=raw,
        )
        self.assertEqual(len(qs), 3)

    def test_yaml_string_target_substitution(self):
        engine = EngineConfig()
        qs = compile_queries(
            config={
                'dorks': [],
                'custom_dorks': ['site:_target_ ext:php'],
            },
            host='acme.test',
            engine=engine,
        )
        self.assertEqual(qs[0].query, 'site:acme.test ext:php')


class TestNormalize(SimpleTestCase):
    def test_dedupe_and_scope(self):
        hits = [
            SearchHit(url='https://example.com/a', category='config_files'),
            SearchHit(url='https://example.com/a/', category='config_files'),
            SearchHit(url='https://evil.com/x', category='config_files'),
        ]
        out = normalize_hits(hits, host='example.com', site_scope='example.com')
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].url, 'https://example.com/a')


class TestCircuitBreaker(SimpleTestCase):
    def test_opens_after_threshold(self):
        cb = CircuitBreaker(threshold=2, cool_down_s=60)
        self.assertFalse(cb.is_open('xnldorker'))
        self.assertFalse(cb.record_failure('xnldorker'))
        self.assertTrue(cb.record_failure('xnldorker'))
        self.assertTrue(cb.is_open('xnldorker'))
        cb.record_success('xnldorker')
        self.assertFalse(cb.is_open('xnldorker'))


class TestXnldorkerPaging(SimpleTestCase):
    @patch('reNgine.utils.task.run_command')
    def test_skips_page_greater_than_one(self, mock_run):
        from reNgine.osint.dork_engine.providers.xnldorker import XnldorkerProvider

        provider = XnldorkerProvider(use_proxy=False)
        result = provider.search(DorkQuery(query='site:example.com'), page=2)
        self.assertTrue(result.ok)
        self.assertTrue(result.empty)
        mock_run.assert_not_called()


class TestSearxngProvider(SimpleTestCase):
    @patch('reNgine.osint.dork_engine.providers.searxng.http_get')
    def test_parses_json_results(self, mock_get):
        resp = MagicMock()
        resp.status_code = 200
        resp.content = b'{}'
        resp.json.return_value = {
            'results': [
                {'url': 'https://example.com/admin', 'title': 'Admin', 'content': 'panel'},
            ]
        }
        mock_get.return_value = resp
        provider = SearxngProvider(base_url='http://searxng:8080')
        result = provider.search(DorkQuery(query='site:example.com admin'), page=1)
        self.assertTrue(result.ok)
        self.assertEqual(len(result.hits), 1)
        self.assertEqual(result.hits[0].provider, 'searxng')

    @patch('reNgine.osint.dork_engine.providers.searxng.http_get')
    def test_json_disabled_circuits_open(self, mock_get):
        resp = MagicMock()
        resp.status_code = 403
        resp.content = b'forbidden'
        mock_get.return_value = resp
        provider = SearxngProvider(base_url='http://searxng:8080')
        result = provider.search(DorkQuery(query='site:example.com'), page=1)
        self.assertFalse(result.ok)
        self.assertTrue(result.circuit_open)


@tag('integration')
class TestDorkEnginePersistence(TestCase):
    def setUp(self):
        from django.core.cache import cache
        from startScan.models import ScanHistory, Domain
        from scanEngine.models import EngineType

        cache.clear()
        domain = Domain.objects.create(name='example-dork.local')
        engine = EngineType.objects.create(
            engine_name='TestDork',
            yaml_configuration='osint: {}',
        )
        self.scan = ScanHistory.objects.create(
            domain=domain,
            scan_type=engine,
            scan_status=0,
            start_scan_date=timezone.now(),
        )

    @patch('reNgine.osint.dork_engine.scheduler.AdaptiveScheduler.run_query')
    def test_dorking_saves_enriched_rows(self, mock_run_query):
        from reNgine.tasks.osint import dorking
        from startScan.models import Dork

        mock_run_query.return_value = [
            SearchHit(
                url='https://example-dork.local/login',
                title='Login',
                snippet='admin login',
                provider='xnldorker',
                query='site:example-dork.local inurl:login',
                category='custom_dork_ui',
            )
        ]
        config = {
            'dorks': [],
            'custom_dorks': [],
            'dork_engine': {
                'enabled': True,
                'free_cascade': True,
                'scrape_fallback': True,
                'providers': ['xnldorker'],
                'max_queries_per_scan': 10,
            },
        }
        urls = dorking(
            config=config,
            host='example-dork.local',
            scan_history_id=self.scan.id,
            results_dir='/tmp',
            raw_dorks='site:example-dork.local inurl:login',
        )
        self.assertIn('https://example-dork.local/login', urls)
        dork = Dork.objects.get(url='https://example-dork.local/login')
        self.assertEqual(dork.provider, 'xnldorker')
        self.assertTrue(dork.query)

    @patch('reNgine.osint.dork_engine.providers.xnldorker.XnldorkerProvider.search')
    @patch('reNgine.osint.dork_engine.providers.searxng.SearxngProvider.search')
    @patch('reNgine.osint.dork_engine.providers.searxng.SearxngProvider.available', return_value=True)
    def test_free_cascade_without_paid_keys(self, _avail, mock_searx, mock_xnl):
        from reNgine.osint.dork_engine.types import ProviderResult

        mock_searx.return_value = ProviderResult(
            ok=False, circuit_open=True, error='down'
        )
        mock_xnl.return_value = ProviderResult(
            ok=True,
            hits=[
                SearchHit(
                    url='https://example-dork.local/secret',
                    provider='xnldorker',
                    query='site:example-dork.local',
                    category='custom',
                )
            ],
        )
        engine = EngineConfig(
            providers=['serper', 'serpapi', 'brave', 'searxng', 'xnldorker'],
            free_cascade=True,
            scrape_fallback=True,
            max_pages_per_query=1,
            base_delay_ms=0,
            cache_ttl_hours=0,
        )
        sched = AdaptiveScheduler(engine, host='example-dork.local', results_dir='/tmp')
        # No paid keys → serper/serpapi/brave skipped as unavailable
        names = [p.name for p in sched._providers]
        self.assertIn('searxng', names)
        self.assertIn('xnldorker', names)
        self.assertNotIn('serper', names)

        hits = sched.run(
            [DorkQuery(query='site:example-dork.local free-cascade-unique', page_count=1)]
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].provider, 'xnldorker')
        mock_xnl.assert_called()
