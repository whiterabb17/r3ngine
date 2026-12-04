"""Tests for web/reNgine/osint/api_leaks.py.

run_command returns a 2-tuple: (return_code: int, output: str)
"""
from unittest.mock import patch, MagicMock

from django.test import TestCase
from django.utils import timezone

from startScan.models import ScanHistory, Domain, Subdomain, SecretLeak
from scanEngine.models import EngineType


class FakeSelf:
    """Minimal self-like object expected by the api_leaks functions."""
    pass


class TestAPILeaks(TestCase):
    def setUp(self):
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
        self.subdomain = Subdomain.objects.create(
            name='api.example-test.local',
            scan_history=self.scan,
            http_status=200,
            http_url='http://api.example-test.local',
        )

    # ------------------------------------------------------------------
    # porch-pirate
    # ------------------------------------------------------------------

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_porch_pirate_saves_leaks(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_porch_pirate

        mock_run.return_value = (0, '- Header: X-API-Key: sk-abc123xyz\nSECRET_KEY=mysecret\n')

        run_porch_pirate(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        cmd = mock_run.call_args.args[0] if mock_run.call_args.args else mock_run.call_args[0][0]
        self.assertIsInstance(cmd, str)
        self.assertIn('porch-pirate', cmd)
        self.assertNotIn('proxychains4 -q', cmd)
        self.assertEqual(mock_run.call_args.kwargs.get('proxy'), None)

        leaks = SecretLeak.objects.filter(scan_history=self.scan, tool_name='porch-pirate')
        self.assertGreater(leaks.count(), 0)

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value='http://127.0.0.1:8080')
    def test_porch_pirate_passes_proxy_without_bare_proxychains(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_porch_pirate

        mock_run.return_value = (0, '')

        run_porch_pirate(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        cmd = mock_run.call_args.args[0] if mock_run.call_args.args else mock_run.call_args[0][0]
        self.assertIsInstance(cmd, str)
        self.assertNotIn('proxychains4 -q', cmd)
        self.assertEqual(mock_run.call_args.kwargs.get('proxy'), 'http://127.0.0.1:8080')

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_porch_pirate_no_leaks_on_empty_output(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_porch_pirate

        mock_run.return_value = (0, '')

        run_porch_pirate(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        leaks = SecretLeak.objects.filter(scan_history=self.scan, tool_name='porch-pirate')
        self.assertEqual(leaks.count(), 0)

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_porch_pirate_skips_lines_without_separator(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_porch_pirate

        mock_run.return_value = (0, 'plainlinewithoutkey\nanothernomatch\n')

        run_porch_pirate(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        leaks = SecretLeak.objects.filter(scan_history=self.scan, tool_name='porch-pirate')
        self.assertEqual(leaks.count(), 0)

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_porch_pirate_skips_on_nonzero_exit_after_retries(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_porch_pirate

        # Simulate 3 consecutive failures (initial + 2 retries)
        mock_run.return_value = (1, 'Traceback (most recent call last):\n  sock = conn.create_connection(\nConnectionRefusedError: [Errno 111] Connection refused\n')

        run_porch_pirate(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        # run_command must have been called 3 times (initial + 2 retries)
        self.assertEqual(mock_run.call_count, 3)
        # No traceback lines saved as findings
        leaks = SecretLeak.objects.filter(scan_history=self.scan, tool_name='porch-pirate')
        self.assertEqual(leaks.count(), 0)

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_porch_pirate_retries_then_succeeds(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_porch_pirate

        # First call fails, second succeeds
        mock_run.side_effect = [
            (1, 'ConnectionRefusedError: connection refused\n'),
            (0, '- Header: Authorization: Bearer eyJsecrettoken\n'),
        ]

        run_porch_pirate(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        self.assertEqual(mock_run.call_count, 2)
        leaks = SecretLeak.objects.filter(scan_history=self.scan, tool_name='porch-pirate')
        self.assertGreater(leaks.count(), 0)

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_porch_pirate_strips_ansi_and_skips_metadata(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_porch_pirate

        # Realistic porch-pirate output with ANSI codes and metadata noise
        ansi_output = (
            '\x1b[1m- Name: \x1b[0m\x1b[36mMy API\x1b[0m\n'
            '\x1b[1m- Request Method: \x1b[0m\x1b[33mGET\x1b[0m\n'
            '\x1b[1m- URL: \x1b[0m\x1b[33m{{baseUrl}}/endpoint\x1b[0m\n'
            '\x1b[1m- Authorization: \x1b[0m\x1b[33mapikey\x1b[0m\n'
            '\x1b[1m- Parameter: \x1b[0msecret_key\x1b[0m=\x1b[32mreal-secret-abc\x1b[0m\n'
        )
        mock_run.return_value = (0, ansi_output)

        run_porch_pirate(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        leaks = SecretLeak.objects.filter(scan_history=self.scan, tool_name='porch-pirate')
        # Only the parameter line with a real value should be saved
        self.assertEqual(leaks.count(), 1)
        self.assertIn('secret_key', leaks.first().match_content)

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_porch_pirate_skips_template_placeholder_values(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_porch_pirate

        mock_run.return_value = (0, '- Parameter: api_key={{api_key}}\n')

        run_porch_pirate(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        leaks = SecretLeak.objects.filter(scan_history=self.scan, tool_name='porch-pirate')
        self.assertEqual(leaks.count(), 0)

    # ------------------------------------------------------------------
    # postleaksNg
    # ------------------------------------------------------------------

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_postleaks_saves_leaks(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_postleaks

        mock_run.return_value = (0, 'API_KEY=test_key\nDB_PASSWORD=secret\n')

        run_postleaks(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        leaks = SecretLeak.objects.filter(scan_history=self.scan, tool_name='postleaksNg')
        self.assertEqual(leaks.count(), 2)

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_postleaks_no_leaks_on_empty_output(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_postleaks

        mock_run.return_value = (0, '')

        run_postleaks(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        leaks = SecretLeak.objects.filter(scan_history=self.scan, tool_name='postleaksNg')
        self.assertEqual(leaks.count(), 0)

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_postleaks_skips_on_nonzero_exit_after_retries(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_postleaks

        # Real failure shape from scan 4 / postleaksNg Connection refused
        traceback_output = (
            '\x1b[94m[*] Looking for data in Postman.com\n'
            '\x1b[94m[*] Searching for requests IDs\x1b[0m\n'
            'Traceback (most recent call last):\n'
            '  File "/root/.local/share/uv/tools/postleaksng/lib/python3.14/site-packages/urllib3/connection.py", line 239, in _new_conn\n'
            '    sock = connection.create_connection(\n'
            'ConnectionRefusedError: [Errno 111] Connection refused\n'
            "urllib3.exceptions.NewConnectionError: HTTPSConnection(host='www.postman.com', port=443): "
            'Failed to establish a new connection: [Errno 111] Connection refused\n'
            'requests.exceptions.ConnectionError: HTTPSConnectionPool(host=\'www.postman.com\', port=443): '
            'Max retries exceeded with url: /_api/ws/proxy\n'
        )
        mock_run.return_value = (1, traceback_output)

        run_postleaks(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        self.assertEqual(mock_run.call_count, 3)
        leaks = SecretLeak.objects.filter(scan_history=self.scan, tool_name='postleaksNg')
        self.assertEqual(leaks.count(), 0)

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_postleaks_retries_then_succeeds(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_postleaks

        mock_run.side_effect = [
            (1, 'ConnectionRefusedError: connection refused\n'),
            (0, 'API_KEY=recovered_secret\n'),
        ]

        run_postleaks(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        self.assertEqual(mock_run.call_count, 2)
        leaks = SecretLeak.objects.filter(scan_history=self.scan, tool_name='postleaksNg')
        self.assertEqual(leaks.count(), 1)
        self.assertIn('API_KEY=recovered_secret', leaks.first().match_content)

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_postleaks_filters_noise_on_success_exit(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_postleaks

        # exit 0 but stdout still contains banners / traceback-shaped noise
        mixed = (
            '\x1b[94m[*] Looking for data in Postman.com\n'
            'API_KEY=real_value\n'
            'Traceback (most recent call last):\n'
            'File "/tmp/site-packages/foo.py", line 1\n'
            'plain_status_line_without_sep\n'
            'DB_PASSWORD=other\n'
        )
        mock_run.return_value = (0, mixed)

        run_postleaks(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        leaks = SecretLeak.objects.filter(scan_history=self.scan, tool_name='postleaksNg')
        self.assertEqual(leaks.count(), 2)
        contents = set(leaks.values_list('match_content', flat=True))
        self.assertEqual(contents, {'API_KEY=real_value', 'DB_PASSWORD=other'})

    # ------------------------------------------------------------------
    # SwaggerSpy internet mode
    # ------------------------------------------------------------------

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_swaggerspy_internet_saves_dorks(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_swaggerspy_internet

        # 2-tuple: (return_code, output) — output contains discovered URLs
        mock_run.return_value = (
            0,
            'https://api.example-test.local/swagger.json\nhttps://other.com/api-docs\n',
        )

        run_swaggerspy_internet(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        self.assertGreater(self.scan.dorks.count(), 0)

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_swaggerspy_internet_no_dorks_on_empty_output(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_swaggerspy_internet

        mock_run.return_value = (0, '')

        run_swaggerspy_internet(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        self.assertEqual(self.scan.dorks.count(), 0)

    @patch('reNgine.osint.api_leaks.run_command')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_swaggerspy_internet_ignores_non_url_lines(self, mock_proxy, mock_run):
        from reNgine.osint.api_leaks import run_swaggerspy_internet

        # Lines that don't start with 'http' should be ignored
        mock_run.return_value = (0, '[*] Searching...\nno url here\nftp://bad.example.com\n')

        run_swaggerspy_internet(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        self.assertEqual(self.scan.dorks.count(), 0)

    # ------------------------------------------------------------------
    # SwaggerSpy path mode
    # ------------------------------------------------------------------

    @patch('reNgine.osint.api_leaks.requests')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_swaggerspy_path_mode_probes_live_subdomains(self, mock_proxy, mock_requests):
        from reNgine.osint.api_leaks import run_swaggerspy_path_mode

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.text = '{"swagger": "2.0", "info": {"title": "Test API"}}'
        mock_requests.get.return_value = mock_response

        run_swaggerspy_path_mode(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        # At least one path probe should have matched the swagger keyword
        self.assertGreater(self.scan.dorks.count(), 0)

    @patch('reNgine.osint.api_leaks.requests')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_swaggerspy_path_mode_skips_non_200(self, mock_proxy, mock_requests):
        from reNgine.osint.api_leaks import run_swaggerspy_path_mode

        mock_response = MagicMock()
        mock_response.status_code = 404
        mock_response.text = 'Not Found'
        mock_requests.get.return_value = mock_response

        run_swaggerspy_path_mode(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        self.assertEqual(self.scan.dorks.count(), 0)

    @patch('reNgine.osint.api_leaks.requests')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_swaggerspy_path_mode_handles_request_exceptions(self, mock_proxy, mock_requests):
        from reNgine.osint.api_leaks import run_swaggerspy_path_mode

        mock_requests.get.side_effect = Exception('Connection refused')

        # Should not raise — exceptions are swallowed per path
        run_swaggerspy_path_mode(FakeSelf(), 'example-test.local', self.scan, '/tmp')

        self.assertEqual(self.scan.dorks.count(), 0)

    @patch('reNgine.osint.api_leaks.requests')
    @patch('reNgine.osint.api_leaks._get_proxy', return_value=None)
    def test_swaggerspy_path_mode_no_live_subdomains(self, mock_proxy, mock_requests):
        from reNgine.osint.api_leaks import run_swaggerspy_path_mode

        # Create a scan with no live subdomains
        domain2 = Domain.objects.create(name='empty-test.local')
        engine2 = EngineType.objects.create(
            engine_name='EmptyTest',
            yaml_configuration='osint: {}',
        )
        scan2 = ScanHistory.objects.create(
            domain=domain2,
            scan_type=engine2,
            scan_status=0,
            start_scan_date=timezone.now(),
        )

        run_swaggerspy_path_mode(FakeSelf(), 'empty-test.local', scan2, '/tmp')

        # No subdomains → no requests made → no dorks
        mock_requests.get.assert_not_called()
        self.assertEqual(scan2.dorks.count(), 0)
