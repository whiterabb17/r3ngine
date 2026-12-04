"""Comprehensive dork-engine tests with recorded provider fixtures.

Run:
    docker exec r3ngine-web-1 bash -c \\
        "cd /usr/src/app && python3 manage.py test tests.test_dork_engine --keepdb --verbosity=2"
"""
from __future__ import annotations

import os
import tempfile
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase, TestCase, tag
from django.utils import timezone

from reNgine.osint.dork_engine.compiler import compile_queries, expand_named_category
from reNgine.osint.dork_engine.normalize import normalize_hits
from reNgine.osint.dork_engine.providers.base import CircuitBreaker
from reNgine.osint.dork_engine.providers.brave import BraveProvider
from reNgine.osint.dork_engine.providers.google_cse import GoogleCseProvider
from reNgine.osint.dork_engine.providers.searxng import SearxngProvider
from reNgine.osint.dork_engine.providers.serpapi import SerpApiProvider
from reNgine.osint.dork_engine.providers.serper import SerperProvider
from reNgine.osint.dork_engine.providers.xnldorker import XnldorkerProvider
from reNgine.osint.dork_engine.scheduler import AdaptiveScheduler
from reNgine.osint.dork_engine.types import DorkQuery, EngineConfig, SearchHit
from tests.dork_engine_fixtures import (
    IN_SCOPE_HOST,
    load_json,
    load_text,
    mock_response,
)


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

    def test_login_pages_query_shape(self):
        qs = expand_named_category('login_pages', 'acme.test', max_pages=2)
        self.assertEqual(len(qs), 1)
        self.assertIn('site:acme.test', qs[0].query)
        self.assertIn('/login/', qs[0].query)
        self.assertEqual(qs[0].category, 'login_pages')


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
        provider = XnldorkerProvider(use_proxy=False)
        result = provider.search(DorkQuery(query='site:example.com'), page=2)
        self.assertTrue(result.ok)
        self.assertTrue(result.empty)
        mock_run.assert_not_called()

    @patch('reNgine.osint.dork_engine.providers.xnldorker.shutil.which', return_value=None)
    def test_available_without_binary_still_attempts(self, _which):
        # Cascade must attempt xnldorker under mocks/CI even when PATH is empty;
        # search() fails closed via run_command when the binary is truly missing.
        self.assertTrue(XnldorkerProvider(use_proxy=False).available())

    @patch(
        'reNgine.osint.dork_engine.providers.xnldorker.shutil.which',
        return_value='/usr/bin/xnldorker',
    )
    def test_available_when_binary_present(self, _which):
        self.assertTrue(XnldorkerProvider(use_proxy=False).available())

    def test_drops_unsupported_brave_source(self):
        provider = XnldorkerProvider(
            sources=['duckduckgo', 'brave', 'bing'], use_proxy=False
        )
        self.assertEqual(provider.sources, ['duckduckgo', 'bing'])


class TestProviderFixtureParsing(SimpleTestCase):
    """Each provider must parse recorded fixture payloads into proper SearchHits."""

    def _query(self, category='custom_dork_ui'):
        return DorkQuery(
            query=f'site:{IN_SCOPE_HOST} inurl:login',
            category=category,
            source='ui',
            page_count=1,
        )

    @patch('reNgine.osint.dork_engine.providers.serper.http_post_json')
    def test_serper_parses_organic_fixture(self, mock_post):
        payload = load_json('serper_organic.json')
        mock_post.return_value = mock_response(200, payload)
        provider = SerperProvider(api_keys=['test-serper-key'])
        result = provider.search(self._query(), page=1)
        self.assertTrue(result.ok)
        self.assertGreaterEqual(len(result.hits), 2)
        first = result.hits[0]
        self.assertEqual(first.url, 'https://example-dork.local/login')
        self.assertEqual(first.title, 'Acme Login Portal')
        self.assertEqual(first.snippet, 'Sign in to the Acme admin console')
        self.assertEqual(first.provider, 'serper')
        self.assertEqual(first.category, 'custom_dork_ui')
        self.assertIn(IN_SCOPE_HOST, first.query)

    @patch('reNgine.osint.dork_engine.providers.serper.http_post_json')
    def test_serper_401_marks_key_dead(self, mock_post):
        mock_post.return_value = mock_response(401, {'error': 'auth'})
        provider = SerperProvider(api_keys=['bad-key'])
        result = provider.search(self._query(), page=1)
        self.assertFalse(result.ok)
        self.assertEqual(result.status_code, 401)
        self.assertFalse(provider.available())

    @patch('reNgine.osint.dork_engine.providers.serper.http_post_json')
    def test_serper_429_sets_retry_after(self, mock_post):
        mock_post.return_value = mock_response(
            429, {'error': 'rate'}, headers={'Retry-After': '2.5'}
        )
        provider = SerperProvider(api_keys=['k'])
        result = provider.search(self._query(), page=1)
        self.assertFalse(result.ok)
        self.assertEqual(result.status_code, 429)
        self.assertEqual(result.retry_after, 2.5)

    @patch('reNgine.osint.dork_engine.providers.serpapi.http_get')
    def test_serpapi_parses_organic_fixture(self, mock_get):
        payload = load_json('serpapi_organic.json')
        mock_get.return_value = mock_response(200, payload)
        provider = SerpApiProvider(api_keys=['serpapi-key'])
        result = provider.search(self._query('config_files'), page=1)
        self.assertTrue(result.ok)
        self.assertEqual(result.hits[0].url, 'https://example-dork.local/wp-login.php')
        self.assertEqual(result.hits[0].title, 'WordPress Login')
        self.assertEqual(result.hits[0].provider, 'serpapi')
        self.assertEqual(result.hits[1].url, 'https://example-dork.local/.env')

    @patch('reNgine.osint.dork_engine.providers.brave.http_get')
    def test_brave_parses_web_fixture(self, mock_get):
        payload = load_json('brave_web.json')
        mock_get.return_value = mock_response(200, payload)
        provider = BraveProvider(api_keys=['brave-key'])
        result = provider.search(self._query('dashboard_pages'), page=1)
        self.assertTrue(result.ok)
        self.assertEqual(result.hits[0].url, 'https://example-dork.local/dashboard')
        self.assertEqual(result.hits[0].snippet, 'Operations dashboard for example-dork.local')
        self.assertEqual(result.hits[0].provider, 'brave')

    @patch('reNgine.osint.dork_engine.providers.google_cse.http_get')
    def test_google_cse_parses_items_fixture(self, mock_get):
        payload = load_json('google_cse_items.json')
        mock_get.return_value = mock_response(200, payload)
        provider = GoogleCseProvider(credentials=[('cse-key', 'cx-id')])
        result = provider.search(self._query('git_exposed'), page=1)
        self.assertTrue(result.ok)
        self.assertEqual(result.hits[0].url, 'https://example-dork.local/config.bak')
        self.assertEqual(result.hits[1].title, 'Git config')
        self.assertEqual(result.hits[0].provider, 'google_cse')

    @patch('reNgine.osint.dork_engine.providers.searxng.http_get')
    def test_searxng_parses_results_fixture(self, mock_get):
        payload = load_json('searxng_results.json')
        mock_get.return_value = mock_response(200, payload)
        provider = SearxngProvider(base_url='http://searxng:8080')
        result = provider.search(self._query('login_pages'), page=1)
        self.assertTrue(result.ok)
        self.assertEqual(len(result.hits), 3)
        self.assertEqual(result.hits[0].url, 'https://example-dork.local/login')
        self.assertEqual(result.hits[0].title, 'Login — example-dork')
        self.assertEqual(
            result.hits[0].snippet, 'Employee login page discovered via metasearch'
        )
        self.assertEqual(result.hits[0].provider, 'searxng')

    @patch('reNgine.osint.dork_engine.providers.searxng.http_get')
    def test_searxng_403_circuits_open(self, mock_get):
        mock_get.return_value = mock_response(403, text='forbidden')
        provider = SearxngProvider(base_url='http://searxng:8080')
        result = provider.search(self._query(), page=1)
        self.assertFalse(result.ok)
        self.assertTrue(result.circuit_open)

    @patch('reNgine.utils.task.run_command')
    def test_xnldorker_parses_stdout_fixture(self, mock_run):
        mock_run.return_value = (0, load_text('xnldorker_urls.txt'))
        provider = XnldorkerProvider(use_proxy=False)
        q = self._query('xnldorker')
        result = provider.search(q, page=1)
        self.assertTrue(result.ok)
        urls = [h.url for h in result.hits]
        self.assertIn('https://example-dork.local/secret', urls)
        self.assertIn('https://example-dork.local/api', urls)
        self.assertTrue(all(h.provider == 'xnldorker' for h in result.hits))
        cmd = mock_run.call_args[0][0]
        self.assertNotIn('-rp', cmd)
        self.assertNotIn('proxychains4', cmd)
        self.assertEqual(mock_run.call_args.kwargs.get('stdin_data'), q.query)

    @patch('reNgine.utils.task.run_command')
    def test_xnldorker_passes_request_proxy_flag(self, mock_run):
        mock_run.return_value = (0, 'https://example-dork.local/ok\n')
        provider = XnldorkerProvider(use_proxy=True)
        with patch(
            'reNgine.common_func.get_random_proxy',
            return_value='socks5://127.0.0.1:1080',
        ), patch('scanEngine.models.Proxy.objects.first') as mock_first:
            proxy_obj = mock_first.return_value
            proxy_obj.use_proxy = True
            proxy_obj.use_proxychains = True  # must NOT become a cmd prefix
            result = provider.search(self._query('xnldorker'), page=1)
        self.assertTrue(result.ok)
        cmd = mock_run.call_args[0][0]
        self.assertEqual(cmd[0], 'xnldorker')
        self.assertNotIn('proxychains4', cmd)
        self.assertIn('-rp', cmd)
        self.assertEqual(cmd[cmd.index('-rp') + 1], 'socks5://127.0.0.1:1080')

    @patch('reNgine.utils.task.run_command')
    def test_xnldorker_nonzero_exit_with_error_text_is_failure(self, mock_run):
        mock_run.return_value = (
            127,
            'ERROR processInput 1: BrowserType.launch: Executable doesn\'t exist\n',
        )
        provider = XnldorkerProvider(use_proxy=False)
        result = provider.search(self._query('xnldorker'), page=1)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, 'exit_127')
        self.assertEqual(result.hits, [])

    @patch('reNgine.utils.task.run_command')
    def test_xnldorker_url_containing_blocked_is_not_captcha(self, mock_run):
        mock_run.return_value = (
            0,
            'https://example-dork.local/admin/blocked\n',
        )
        provider = XnldorkerProvider(use_proxy=False)
        result = provider.search(self._query('xnldorker'), page=1)
        self.assertTrue(result.ok)
        self.assertEqual(
            [h.url for h in result.hits],
            ['https://example-dork.local/admin/blocked'],
        )


class TestSchedulerFixtureData(TestCase):
    def setUp(self):
        from django.core.cache import cache

        cache.clear()

    def _engine(self, **kwargs):
        defaults = dict(
            providers=['serper', 'searxng', 'xnldorker'],
            free_cascade=True,
            scrape_fallback=True,
            max_pages_per_query=1,
            base_delay_ms=0,
            cache_ttl_hours=0,
        )
        defaults.update(kwargs)
        return EngineConfig(**defaults)

    @patch('reNgine.utils.task.run_command')
    @patch('reNgine.osint.dork_engine.providers.searxng.http_get')
    @patch('reNgine.osint.dork_engine.providers.serper.http_post_json')
    @patch(
        'reNgine.osint.dork_engine.scheduler._load_vault_keys',
        return_value={
            'serper': ['k'],
            'serpapi': [],
            'brave': [],
            'google_cse': [],
        },
    )
    def test_failover_serper_to_xnldorker_returns_fixture_urls(
        self, _vault, mock_serper, mock_searx, mock_run
    ):
        mock_serper.return_value = mock_response(
            429, {'error': 'rate'}, headers={'Retry-After': '0'}
        )
        mock_searx.return_value = mock_response(200, load_json('searxng_empty.json'))
        mock_run.return_value = (0, load_text('xnldorker_urls.txt'))

        sched = AdaptiveScheduler(self._engine(), host=IN_SCOPE_HOST, results_dir='/tmp')
        hits = sched.run(
            [
                DorkQuery(
                    query=f'site:{IN_SCOPE_HOST} failover-unique',
                    category='custom',
                    page_count=1,
                )
            ]
        )
        urls = {h.url for h in hits}
        self.assertIn('https://example-dork.local/secret', urls)
        self.assertIn('https://example-dork.local/api', urls)
        self.assertTrue(any(h.provider == 'xnldorker' for h in hits))
        mock_run.assert_called()

    @patch('reNgine.utils.task.run_command')
    @patch('reNgine.osint.dork_engine.providers.searxng.http_get')
    @patch(
        'reNgine.osint.dork_engine.scheduler._load_vault_keys',
        return_value={'serper': [], 'serpapi': [], 'brave': [], 'google_cse': []},
    )
    def test_searxng_success_short_circuits_xnldorker(
        self, _vault, mock_searx, mock_run
    ):
        mock_searx.return_value = mock_response(200, load_json('searxng_results.json'))
        sched = AdaptiveScheduler(
            self._engine(providers=['searxng', 'xnldorker']),
            host=IN_SCOPE_HOST,
            results_dir='/tmp',
        )
        hits = sched.run(
            [
                DorkQuery(
                    query=f'site:{IN_SCOPE_HOST} short-circuit',
                    category='login_pages',
                    page_count=1,
                    site_scope=IN_SCOPE_HOST,
                )
            ]
        )
        mock_run.assert_not_called()
        self.assertGreaterEqual(len(hits), 2)
        self.assertTrue(all(h.provider == 'searxng' for h in hits))
        # Out-of-scope noise.invalid filtered by site_scope
        self.assertFalse(any('noise.invalid' in h.url for h in hits))

    @patch('reNgine.osint.dork_engine.providers.searxng.http_get')
    @patch(
        'reNgine.osint.dork_engine.scheduler._load_vault_keys',
        return_value={'serper': [], 'serpapi': [], 'brave': [], 'google_cse': []},
    )
    def test_dedupe_overlapping_urls(self, _vault, mock_searx):
        payload = load_json('searxng_results.json')
        # Same in-scope URL twice across two "pages" via repeated responses
        mock_searx.return_value = mock_response(200, payload)
        sched = AdaptiveScheduler(
            self._engine(providers=['searxng'], scrape_fallback=False, free_cascade=False),
            host=IN_SCOPE_HOST,
            results_dir='/tmp',
        )
        q = DorkQuery(
            query=f'site:{IN_SCOPE_HOST} dedupe',
            category='login_pages',
            page_count=2,
            site_scope=IN_SCOPE_HOST,
        )
        hits = sched.run([q])
        urls = [h.url for h in hits]
        self.assertEqual(len(urls), len(set(urls)))
        self.assertIn('https://example-dork.local/login', urls)


class TestDorkEngineE2EPersistence(TestCase):
    def setUp(self):
        from django.core.cache import cache
        from startScan.models import ScanHistory, Domain
        from scanEngine.models import EngineType

        cache.clear()
        domain = Domain.objects.create(name=IN_SCOPE_HOST)
        engine = EngineType.objects.create(
            engine_name='TestDorkData',
            yaml_configuration='osint: {}',
        )
        self.scan = ScanHistory.objects.create(
            domain=domain,
            scan_type=engine,
            scan_status=0,
            start_scan_date=timezone.now(),
        )
        self.tmpdir = tempfile.mkdtemp(prefix='dork-e2e-')

    @patch('reNgine.osint.dork_engine.providers.searxng.http_get')
    @patch(
        'reNgine.osint.dork_engine.scheduler._load_vault_keys',
        return_value={'serper': [], 'serpapi': [], 'brave': [], 'google_cse': []},
    )
    def test_dorking_persists_enriched_searxng_rows(self, _vault, mock_get):
        from reNgine.tasks.osint import dorking
        from startScan.models import Dork

        mock_get.return_value = mock_response(200, load_json('searxng_results.json'))
        config = {
            # login_pages sets site_scope=host so out-of-scope fixture URLs drop
            'dorks': ['login_pages'],
            'custom_dorks': [],
            'dork_engine': {
                'enabled': True,
                'free_cascade': True,
                'scrape_fallback': False,
                'providers': ['searxng'],
                'max_queries_per_scan': 10,
                'max_pages_per_query': 1,
                'base_delay_ms': 0,
                'cache_ttl_hours': 0,
            },
        }
        urls = dorking(
            config=config,
            host=IN_SCOPE_HOST,
            scan_history_id=self.scan.id,
            results_dir=self.tmpdir,
        )
        self.assertIn('https://example-dork.local/login', urls)
        self.assertIn('https://example-dork.local/admin.html', urls)
        self.assertNotIn('https://noise.invalid/page', urls)

        dork = Dork.objects.get(url='https://example-dork.local/login')
        self.assertEqual(dork.provider, 'searxng')
        self.assertEqual(dork.title, 'Login — example-dork')
        self.assertEqual(
            dork.snippet, 'Employee login page discovered via metasearch'
        )
        self.assertIn(IN_SCOPE_HOST, dork.query or '')
        self.assertEqual(dork.category, 'login_pages')
        self.assertIsNotNone(dork.found_at)
        self.assertTrue(self.scan.dorks.filter(id=dork.id).exists())

    @patch('reNgine.osint.dork_engine.providers.serper.http_post_json')
    @patch(
        'reNgine.osint.dork_engine.scheduler._load_vault_keys',
        return_value={
            'serper': ['live-serper-key'],
            'serpapi': [],
            'brave': [],
            'google_cse': [],
        },
    )
    def test_serper_preferred_when_vault_key_present(self, _vault, mock_post):
        from dashboard.models import SerperAPIKey
        from reNgine.tasks.osint import dorking
        from startScan.models import Dork

        SerperAPIKey.objects.create(key='live-serper-key')
        mock_post.return_value = mock_response(200, load_json('serper_organic.json'))
        config = {
            'dorks': [],
            'custom_dorks': [],
            'dork_engine': {
                'enabled': True,
                'free_cascade': True,
                'scrape_fallback': False,
                'providers': ['serper', 'searxng'],
                'max_queries_per_scan': 5,
                'max_pages_per_query': 1,
                'base_delay_ms': 0,
                'cache_ttl_hours': 0,
            },
        }
        urls = dorking(
            config=config,
            host=IN_SCOPE_HOST,
            scan_history_id=self.scan.id,
            results_dir=self.tmpdir,
            raw_dorks=f'site:{IN_SCOPE_HOST} ext:env',
        )
        self.assertIn('https://example-dork.local/login', urls)
        dork = Dork.objects.get(url='https://example-dork.local/login')
        self.assertEqual(dork.provider, 'serper')
        self.assertEqual(dork.title, 'Acme Login Portal')

    @patch('reNgine.osint.dork_engine.providers.searxng.http_get')
    @patch(
        'reNgine.osint.dork_engine.scheduler._load_vault_keys',
        return_value={'serper': [], 'serpapi': [], 'brave': [], 'google_cse': []},
    )
    def test_high_value_category_writes_crawl_seeds(self, _vault, mock_get):
        from reNgine.osint.dork_engine import run_dork_engine

        # Force config_files category via YAML custom + searxng hits that look high value
        payload = {
            'results': [
                {
                    'url': 'https://example-dork.local/.env',
                    'title': 'Env',
                    'content': 'secrets',
                    'engine': 'bing',
                }
            ]
        }
        mock_get.return_value = mock_response(200, payload)
        config = {
            'dorks': [],
            'custom_dorks': [
                {'lookup_site': '_target_', 'lookup_extensions': 'env'},
            ],
            'dork_engine': {
                'enabled': True,
                'providers': ['searxng'],
                'scrape_fallback': False,
                'free_cascade': False,
                'base_delay_ms': 0,
                'cache_ttl_hours': 0,
                'max_pages_per_query': 1,
            },
        }
        # Tag category as high-value by using persistence path with category from query
        from reNgine.osint.dork_engine.types import SearchHit
        from reNgine.osint.dork_engine.persistence import save_hits

        saved = save_hits(
            [
                SearchHit(
                    url='https://example-dork.local/.env',
                    title='Env',
                    snippet='secrets',
                    provider='searxng',
                    query=f'site:{IN_SCOPE_HOST} ext:env',
                    category='config_files',
                )
            ],
            self.scan,
            results_dir=self.tmpdir,
        )
        self.assertEqual(saved, ['https://example-dork.local/.env'])
        seed_path = os.path.join(self.tmpdir, 'dork_crawl_seeds.txt')
        self.assertTrue(os.path.isfile(seed_path))
        self.assertIn('https://example-dork.local/.env', open(seed_path, encoding='utf-8').read())

    def test_engine_disabled_saves_zero_rows(self):
        from reNgine.tasks.osint import dorking
        from startScan.models import Dork

        before = Dork.objects.count()
        urls = dorking(
            config={
                'dorks': ['login_pages'],
                'dork_engine': {'enabled': False},
            },
            host=IN_SCOPE_HOST,
            scan_history_id=self.scan.id,
            results_dir=self.tmpdir,
            raw_dorks=f'site:{IN_SCOPE_HOST} should-skip',
        )
        self.assertEqual(urls, [])
        self.assertEqual(Dork.objects.count(), before)


class TestCompilerProviderQueryContract(SimpleTestCase):
    def test_compiled_queries_reach_provider_search(self):
        engine = EngineConfig(
            providers=['searxng'],
            free_cascade=False,
            scrape_fallback=False,
            max_pages_per_query=1,
            base_delay_ms=0,
            cache_ttl_hours=0,
            max_queries_per_scan=20,
        )
        queries = compile_queries(
            config={
                'dorks': ['login_pages'],
                'custom_dorks': ['site:_target_ ext:php'],
            },
            host='acme.test',
            engine=engine,
            raw_dorks='site:acme.test intitle:"index of"',
        )
        captured = []

        class RecordingProvider:
            name = 'searxng'

            def available(self):
                return True

            def search(self, query, page=1):
                captured.append(query.query)
                from reNgine.osint.dork_engine.types import ProviderResult

                return ProviderResult(ok=True, hits=[], empty=True)

        sched = AdaptiveScheduler(engine, host='acme.test', results_dir='/tmp')
        sched._providers = [RecordingProvider()]
        sched.run(queries)

        self.assertTrue(any('site:acme.test' in q and '/login/' in q for q in captured))
        self.assertIn('site:acme.test ext:php', captured)
        self.assertIn('site:acme.test intitle:"index of"', captured)


@tag('integration')
class TestSearxngLiveSmoke(TestCase):
    def test_searxng_live_smoke(self):
        import requests

        base = (os.environ.get('SEARXNG_URL') or 'http://searxng:8080').rstrip('/')
        try:
            probe = requests.get(
                f'{base}/search',
                params={'q': 'site:example.com', 'format': 'json'},
                timeout=5,
            )
        except Exception as e:
            self.skipTest(f'SearXNG unreachable: {e}')
        if probe.status_code != 200:
            self.skipTest(f'SearXNG returned {probe.status_code}')

        provider = SearxngProvider(base_url=base)
        result = provider.search(
            DorkQuery(query='site:example.com', category='smoke', page_count=1),
            page=1,
        )
        self.assertTrue(result.ok)
        # Live indexes vary; accept empty healthy response or at least structured hits
        if result.hits:
            self.assertTrue(result.hits[0].url.startswith('http'))
            self.assertEqual(result.hits[0].provider, 'searxng')
