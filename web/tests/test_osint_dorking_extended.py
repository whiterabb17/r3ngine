"""Tests for extended dorking engines: dorks_hunter and xnldorker (via dork engine).

run_command returns a 2-tuple: (return_code: int, output: str)

Run inside Docker:
    docker exec r3ngine-web-1 bash -c \
        "cd /usr/src/app && python3 manage.py test tests.test_osint_dorking_extended --keepdb --verbosity=2"
"""
from unittest.mock import patch, mock_open

from django.test import TestCase
from django.utils import timezone

from startScan.models import ScanHistory, Domain, Dork
from scanEngine.models import EngineType


class TestDorkingExtended(TestCase):
    def setUp(self):
        from django.core.cache import cache

        cache.clear()
        domain = Domain.objects.create(name='example-test.local')
        engine = EngineType.objects.create(
            engine_name='Test',
            yaml_configuration='osint: {}',
        )
        self.scan = ScanHistory.objects.create(
            domain=domain,
            scan_type=engine,
            scan_status=0,
            start_scan_date=timezone.now(),
        )

    @patch('builtins.open', new_callable=mock_open, read_data='')
    @patch('reNgine.osint.dork_engine.providers.xnldorker.run_command', create=True)
    @patch('reNgine.utils.task.run_command')
    def test_dorking_calls_dorks_hunter_when_in_engines(self, mock_run, mock_run2, mock_file):
        from reNgine.tasks.osint import dorking

        mock_run.return_value = (0, '')
        mock_run2.return_value = (0, '')
        config = {
            'dork_engines': ['dorks_hunter'],
            'dork_engine': {
                'enabled': True,
                'free_cascade': False,
                'scrape_fallback': False,
                'providers': [],
                'max_queries_per_scan': 5,
            },
        }
        dorking(
            config=config,
            host='example-test.local',
            scan_history_id=self.scan.id,
            results_dir='/tmp',
        )
        calls_str = str(mock_run.call_args_list) + str(mock_run2.call_args_list)
        self.assertIn('dorks_hunter', calls_str)

    @patch('reNgine.utils.task.run_command')
    def test_dorking_calls_xnldorker_when_in_engines(self, mock_run):
        from reNgine.tasks.osint import dorking

        mock_run.return_value = (0, 'https://example-test.local/admin\n')
        config = {
            'dork_engines': ['xnldorker'],
            'dork_engine': {
                'enabled': True,
                'free_cascade': True,
                'scrape_fallback': True,
                'providers': ['xnldorker'],
                'base_delay_ms': 0,
                'max_queries_per_scan': 5,
                'cache_ttl_hours': 0,
            },
        }
        dorking(
            config=config,
            host='example-test.local',
            scan_history_id=self.scan.id,
            results_dir='/tmp',
            raw_dorks='site:example-test.local inurl:admin-unique-a',
        )
        calls_str = str(mock_run.call_args_list)
        self.assertIn('xnldorker', calls_str)

    @patch('builtins.open', new_callable=mock_open, read_data='')
    @patch('reNgine.utils.task.run_command')
    def test_dorking_both_engines_run_additively(self, mock_run, mock_file):
        from reNgine.tasks.osint import dorking

        mock_run.return_value = (0, '')
        config = {
            'dork_engines': ['dorks_hunter', 'xnldorker'],
            'dork_engine': {
                'enabled': True,
                'free_cascade': True,
                'scrape_fallback': True,
                'providers': ['xnldorker'],
                'base_delay_ms': 0,
                'max_queries_per_scan': 5,
                'cache_ttl_hours': 0,
            },
        }
        dorking(
            config=config,
            host='example-test.local',
            scan_history_id=self.scan.id,
            results_dir='/tmp',
            raw_dorks='site:example-test.local inurl:both-unique-b',
        )
        calls_str = str(mock_run.call_args_list)
        self.assertIn('dorks_hunter', calls_str)
        self.assertIn('xnldorker', calls_str)

    @patch(
        'builtins.open',
        new_callable=mock_open,
        read_data='https://example-test.local/login\nhttps://example-test.local/admin\n',
    )
    @patch('reNgine.utils.task.run_command')
    def test_dorks_hunter_urls_saved_to_dorks(self, mock_run, mock_file):
        from reNgine.tasks.osint import dorking

        mock_run.return_value = (0, '')
        config = {
            'dork_engines': ['dorks_hunter'],
            'dork_engine': {
                'enabled': True,
                'free_cascade': False,
                'scrape_fallback': False,
                'providers': [],
                'max_queries_per_scan': 5,
            },
        }
        dorking(
            config=config,
            host='example-test.local',
            scan_history_id=self.scan.id,
            results_dir='/tmp',
        )
        saved_dork_urls = list(
            Dork.objects.filter(type='dorks_hunter').values_list('url', flat=True)
        )
        self.assertIn('https://example-test.local/login', saved_dork_urls)
        self.assertIn('https://example-test.local/admin', saved_dork_urls)

    @patch('reNgine.utils.task.run_command')
    def test_xnldorker_urls_saved_to_dorks(self, mock_run):
        from reNgine.tasks.osint import dorking

        mock_run.return_value = (
            0,
            'https://example-test.local/secret\nhttps://example-test.local/api\n',
        )
        config = {
            'dork_engines': ['xnldorker'],
            'dork_engine': {
                'enabled': True,
                'free_cascade': True,
                'scrape_fallback': True,
                'providers': ['xnldorker'],
                'base_delay_ms': 0,
                'max_queries_per_scan': 5,
                'cache_ttl_hours': 0,
            },
        }
        dorking(
            config=config,
            host='example-test.local',
            scan_history_id=self.scan.id,
            results_dir='/tmp',
            raw_dorks='site:example-test.local filetype:secret-unique',
        )
        saved_dork_urls = list(
            Dork.objects.filter(
                url__in=[
                    'https://example-test.local/secret',
                    'https://example-test.local/api',
                ]
            ).values_list('url', flat=True)
        )
        self.assertIn('https://example-test.local/secret', saved_dork_urls)
        self.assertIn('https://example-test.local/api', saved_dork_urls)

    @patch('reNgine.utils.task.run_command')
    def test_no_extended_engines_when_config_empty(self, mock_run):
        from reNgine.tasks.osint import dorking

        mock_run.return_value = (0, '')
        config = {
            'dork_engine': {
                'enabled': False,
            },
        }
        dorking(
            config=config,
            host='example-test.local',
            scan_history_id=self.scan.id,
            results_dir='/tmp',
        )
        self.assertEqual(mock_run.call_count, 0)
