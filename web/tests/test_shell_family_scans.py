"""Tests for Django4Shell / *4shell Stage-2 scanners.

Covers gating, version heuristics, and focused-Nuclei skip paths.
"""

import os
import shutil
import tempfile
from unittest.mock import MagicMock, patch

from django.test import TestCase
from django.utils import timezone

from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain, Technology, Vulnerability
from targetApp.models import Domain


def _make_proxy(scan, subdomain=None, yaml_config=None):
    proxy = MagicMock()
    proxy.scan = scan
    proxy.scan_id = scan.id
    proxy.domain = scan.domain
    proxy.subdomain = subdomain
    proxy.subscan = None
    proxy.yaml_configuration = yaml_config or {
        'vulnerability_scan': {
            'django_scanner': {'run_django4shell': True},
            'log4shell_scanner': {'run_log4shell': True},
            'spring_scanner': {'run_spring4shell': True},
            'text_scanner': {'run_text4shell': True},
            'java_scanner': {'run_java4shell': True},
            'shellshock_scanner': {'run_shellshock': True},
        }
    }
    proxy.results_dir = scan.results_dir
    proxy.activity_id = None
    return proxy


class TestDjango4ShellHelpers(TestCase):
    def test_version_below_floor_is_possible(self):
        from reNgine.tasks.vulnerability import _django_version_possibly_vulnerable

        self.assertTrue(_django_version_possibly_vulnerable((5, 2, 19)))
        self.assertTrue(_django_version_possibly_vulnerable((6, 0, 10)))
        self.assertTrue(_django_version_possibly_vulnerable((6, 1, 3)))
        self.assertTrue(_django_version_possibly_vulnerable(None))
        self.assertTrue(_django_version_possibly_vulnerable((4, 2, 20)))

    def test_patched_versions_not_flagged(self):
        from reNgine.tasks.vulnerability import _django_version_possibly_vulnerable

        self.assertFalse(_django_version_possibly_vulnerable((5, 2, 20)))
        self.assertFalse(_django_version_possibly_vulnerable((6, 0, 11)))
        self.assertFalse(_django_version_possibly_vulnerable((6, 1, 4)))
        self.assertFalse(_django_version_possibly_vulnerable((6, 2, 0)))

    def test_parse_django_version(self):
        from reNgine.tasks.vulnerability import _parse_django_version

        self.assertEqual(_parse_django_version('Django/5.2.19'), (5, 2, 19))
        self.assertEqual(_parse_django_version('Server: WSGIServer/0.2 Django/6.1.2'), (6, 1, 2))
        self.assertIsNone(_parse_django_version('nginx/1.25.0'))


class TestShellFamilyGating(TestCase):
    def setUp(self):
        self.domain = Domain.objects.create(name='shell-family.example.com')
        self.engine = EngineType.objects.create(engine_name='Shell Family Test Engine')
        results_dir = tempfile.mkdtemp(prefix='rengine_test_shell_family_')
        self.addCleanup(shutil.rmtree, results_dir, ignore_errors=True)
        self.scan = ScanHistory.objects.create(
            domain=self.domain,
            scan_status=1,
            start_scan_date=timezone.now(),
            scan_type=self.engine,
            results_dir=results_dir,
        )

    def _make_subdomain(self, name):
        return Subdomain.objects.create(
            name=name,
            scan_history=self.scan,
            target_domain=self.domain,
        )

    def _add_tech(self, subdomain, tech_name):
        tech, _ = Technology.objects.get_or_create(name=tech_name)
        subdomain.technologies.add(tech)
        subdomain.save()

    def test_django_skips_when_disabled(self):
        sub = self._make_subdomain('app.shell-family.example.com')
        self._add_tech(sub, 'Django')
        proxy = _make_proxy(self.scan, yaml_config={
            'vulnerability_scan': {'django_scanner': {'run_django4shell': False}},
        })
        from reNgine.tasks.vulnerability import django4shell_scan
        result = django4shell_scan(proxy)
        self.assertIsNone(result)

    def test_django_skips_without_tech(self):
        self._make_subdomain('app.shell-family.example.com')
        proxy = _make_proxy(self.scan)
        from reNgine.tasks.vulnerability import django4shell_scan
        result = django4shell_scan(proxy)
        self.assertIsNone(result)

    @patch('reNgine.tasks.vulnerability._probe_django_signals')
    def test_django_persists_possible_exposure(self, mock_probe):
        sub = self._make_subdomain('django.shell-family.example.com')
        self._add_tech(sub, 'Django')
        self._add_tech(sub, 'PostGIS')
        mock_probe.return_value = {
            'reachable': True,
            'admin_reachable': True,
            'csrf_cookie': True,
            'django_marker': True,
            'geodjango_hint': True,
            'version': (5, 2, 19),
            'server_header': 'WSGIServer/0.2',
            'body_snippet': '',
            'probed_url': 'https://django.shell-family.example.com',
        }
        proxy = _make_proxy(self.scan)
        from reNgine.tasks.vulnerability import django4shell_scan
        django4shell_scan(proxy)
        self.assertTrue(
            Vulnerability.objects.filter(
                scan_history=self.scan,
                name__icontains='Django4Shell',
            ).exists()
        )

    def test_log4shell_skips_without_java_tech(self):
        self._make_subdomain('app.shell-family.example.com')
        proxy = _make_proxy(self.scan)
        from reNgine.tasks.vulnerability import log4shell_scan
        with patch('reNgine.utils.task.stream_command') as mock_stream:
            result = log4shell_scan(proxy)
            mock_stream.assert_not_called()
        self.assertIn('skipped', result)

    def test_log4shell_skips_javascript_false_positive(self):
        """JavaScript must not match the Java/JVM tech gate."""
        sub = self._make_subdomain('js.shell-family.example.com')
        self._add_tech(sub, 'JavaScript')
        proxy = _make_proxy(self.scan)
        from reNgine.tasks.vulnerability import log4shell_scan
        with patch('reNgine.utils.task.stream_command') as mock_stream:
            result = log4shell_scan(proxy)
            mock_stream.assert_not_called()
        self.assertIn('skipped', result)

    def test_shell_family_tasks_exported_for_generic_dispatch(self):
        import reNgine.tasks as tasks_module
        for name in (
            'django4shell_scan', 'log4shell_scan', 'spring4shell_scan',
            'text4shell_scan', 'java4shell_scan', 'shellshock_scan',
            'php2shell_scan', 'node2shell_scan',
        ):
            self.assertTrue(
                callable(getattr(tasks_module, name, None)),
                f'{name} must be importable from reNgine.tasks for RunGenericTaskActivity',
            )

    def test_spring4shell_skips_when_disabled(self):
        sub = self._make_subdomain('spring.shell-family.example.com')
        self._add_tech(sub, 'Spring Boot')
        proxy = _make_proxy(self.scan, yaml_config={
            'vulnerability_scan': {'spring_scanner': {'run_spring4shell': False}},
        })
        from reNgine.tasks.vulnerability import spring4shell_scan
        result = spring4shell_scan(proxy)
        self.assertIsNone(result)

    @patch('reNgine.tasks.vulnerability.requests.Session')
    def test_java4shell_persists_on_java_tech(self, mock_session_cls):
        sub = self._make_subdomain('java.shell-family.example.com')
        self._add_tech(sub, 'Tomcat')
        session = MagicMock()
        mock_session_cls.return_value = session
        resp = MagicMock()
        resp.headers = {
            'Server': 'Apache Tomcat/9.0',
            'WWW-Authenticate': 'Basic realm="Tomcat Manager"',
            'Set-Cookie': 'JSESSIONID=abc',
        }
        resp.text = ''
        resp.status_code = 401
        resp.url = 'https://java.shell-family.example.com'
        session.get.return_value = resp

        proxy = _make_proxy(self.scan)
        from reNgine.tasks.vulnerability import java4shell_scan
        java4shell_scan(proxy)
        self.assertTrue(
            Vulnerability.objects.filter(
                scan_history=self.scan,
                name__icontains='Java4Shell',
            ).exists()
        )

    def test_shellshock_skips_without_matching_tech(self):
        self._make_subdomain('app.shell-family.example.com')
        proxy = _make_proxy(self.scan)
        from reNgine.tasks.vulnerability import shellshock_scan
        with patch('reNgine.utils.task.stream_command') as mock_stream:
            result = shellshock_scan(proxy)
            mock_stream.assert_not_called()
        self.assertIn('skipped', result)

    def test_shellshock_uses_proxy_list_file(self):
        sub = self._make_subdomain('cgi.shell-family.example.com')
        self._add_tech(sub, 'Apache')
        proxy = _make_proxy(self.scan)
        proxies = [
            'http://proxy1.example:8080',
            'socks5://proxy2.example:1080',
        ]
        from reNgine.tasks.vulnerability import shellshock_scan
        with patch(
            'reNgine.tasks.vulnerability.get_proxy_list',
            return_value=proxies,
        ), patch(
            'reNgine.utils.task.stream_command',
            return_value=iter([]),
        ) as mock_stream, patch(
            'reNgine.tasks.vulnerability.get_random_proxy',
        ) as mock_random:
            result = shellshock_scan(proxy)
            mock_stream.assert_called_once()
            cmd = mock_stream.call_args.args[0]
            proxies_path = os.path.join(
                self.scan.results_dir, 'vulnerability', 'shellshock', 'nuclei_proxies.txt'
            )
            self.assertIn(f'-proxy {proxies_path}', cmd)
            with open(proxies_path, encoding='utf-8') as pf:
                self.assertEqual(pf.read().splitlines(), proxies)
            mock_random.assert_not_called()
        self.assertIn('completed', result)
