"""Unit tests for parse_loxs_result — SCAN & REMEDIATE (no payloads in DB)."""

from django.test import SimpleTestCase

from reNgine.tasks.parsers import parse_loxs_result


class ParseLoxsResultTests(SimpleTestCase):
    def test_strips_payload_and_includes_hardening_xss(self):
        line = {
            'type': 'xss',
            'url': 'https://example.com/search?q=<script>alert(1)</script>',
            'param': 'q',
            'payload': '<script>alert(1)</script>',
            'vulnerable': True,
            'evidence': 'alert dialog observed',
            'severity': 'high',
            'hardening': ['Apply context-aware output encoding', 'Enforce a strict Content-Security-Policy'],
        }
        out = parse_loxs_result(line)
        self.assertEqual(out['source'], 'loxs')
        self.assertEqual(out['type'], 'XSS')
        self.assertEqual(out['severity'], 3)
        clean = out['_clean_http_url']
        self.assertNotIn('<script', clean)
        self.assertNotIn('alert(1)', clean)
        self.assertIn('Remediation', out['description'])
        self.assertIn('output encoding', out['description'])
        self.assertNotIn('<script', out['description'])
        self.assertNotIn(line['payload'], out['description'])

    def test_sqli_never_persists_probe(self):
        probe = "'XOR(if(now()=sysdate(),sleep(10),0))XOR'"
        line = {
            'type': 'sqli',
            'url': f'https://example.com/page?id=1{probe}',
            'param': 'id',
            'payload': probe,
            'vulnerable': True,
            'evidence': 'response delay ≥ 10s (10.40s observed)',
            'severity': 'high',
        }
        out = parse_loxs_result(line)
        self.assertEqual(out['type'], 'SQLi')
        self.assertNotIn('sleep(', out['description'])
        self.assertNotIn(probe, out['description'])
        self.assertNotIn('sleep(', out.get('_clean_http_url', ''))
        self.assertIn('parameterized', out['description'].lower())

    def test_evidence_with_banned_substring_is_sanitized(self):
        line = {
            'type': 'lfi',
            'url': 'https://example.com/file?path=',
            'param': 'path',
            'vulnerable': True,
            'evidence': 'matched ../etc/passwd via payload',
            'severity': 'high',
        }
        out = parse_loxs_result(line)
        self.assertIn('indicator matched', out['description'])
        self.assertNotIn('../', out['description'])

    def test_all_modes_have_cwe(self):
        for mode, cwe in (
            ('lfi', 'CWE-98'),
            ('or', 'CWE-601'),
            ('sqli', 'CWE-89'),
            ('xss', 'CWE-79'),
            ('crlf', 'CWE-93'),
        ):
            out = parse_loxs_result({
                'type': mode,
                'url': 'https://example.com/x?a=',
                'param': 'a',
                'vulnerable': True,
                'evidence': 'indicator matched during scan',
                'severity': 'medium' if mode in ('or', 'crlf') else 'high',
            })
            self.assertEqual(out['cwe_ids'], [cwe], mode)
