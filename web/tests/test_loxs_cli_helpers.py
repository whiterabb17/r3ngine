"""Unit tests for loxs_cli URL/header helpers (no network)."""

import importlib.util
import sys
import unittest
from pathlib import Path

_CLI = Path(__file__).resolve().parents[1] / 'tools' / 'loxs' / 'loxs_cli.py'
_spec = importlib.util.spec_from_file_location('loxs_cli_under_test', _CLI)
_cli = importlib.util.module_from_spec(_spec)
sys.modules['loxs_cli_under_test'] = _cli
_spec.loader.exec_module(_cli)


class LoxsCliHelperTests(unittest.TestCase):
    def test_normalize_empties_query_values(self):
        urls = _cli._normalize_injection_urls([
            'https://example.com/a?id=1&name=bob',
            'https://example.com/a?id=1&name=bob',
        ])
        self.assertEqual(len(urls), 1)
        self.assertIn('id=', urls[0])
        self.assertIn('name=', urls[0])
        self.assertNotIn('id=1', urls[0])
        self.assertNotIn('bob', urls[0])

    def test_targets_with_payload_per_param(self):
        targets = _cli._targets_with_payload('https://example.com/x?id=&q=', 'PROBE')
        self.assertEqual(len(targets), 2)
        self.assertTrue(any('id=PROBE' in t for t in targets))
        self.assertTrue(any('q=PROBE' in t for t in targets))

    def test_cookie_goes_in_cookie_header(self):
        headers = _cli._request_headers('session=abc; other=1')
        self.assertEqual(headers['Cookie'], 'session=abc; other=1')
        self.assertIn('User-Agent', headers)


if __name__ == '__main__':
    unittest.main()
