"""SmuggleX 0.4 writes a single JSON report document, not NDJSON."""
import json
import os
import tempfile
import unittest

from reNgine.tasks.parsers import load_smugglex_findings, parse_smugglex_result


class LoadSmugglexFindingsTests(unittest.TestCase):
	def _write(self, payload) -> str:
		fd, path = tempfile.mkstemp(suffix='.json')
		os.close(fd)
		with open(path, 'w', encoding='utf-8') as fh:
			if isinstance(payload, str):
				fh.write(payload)
			else:
				json.dump(payload, fh, indent=2)
		self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
		return path

	def test_report_envelope_only_returns_vulnerable_checks(self):
		path = self._write({
			'smugglex_version': '0.4.0',
			'results': [
				{
					'target': 'http://imap.example.test',
					'method': 'POST',
					'checks': [
						{
							'check_type': 'cl-te',
							'vulnerable': True,
							'confidence': 'low',
							'payload': 'POST / HTTP/1.1',
							'detection_signals': ['connection_timeout'],
							'normal_status': 'HTTP/1.1 302 Found',
							'attack_status': 'Connection Timeout',
						},
						{
							'check_type': 'h2',
							'vulnerable': False,
							'diagnostics': ['check_failed: timeout'],
						},
					],
				}
			],
			'summary': {'vulnerable_checks': 1},
		})

		findings = load_smugglex_findings(path)
		self.assertEqual(len(findings), 1)
		self.assertEqual(findings[0]['check_type'], 'cl-te')
		self.assertEqual(findings[0]['endpoint'], 'http://imap.example.test')
		self.assertEqual(findings[0]['method'], 'POST')

		vuln = parse_smugglex_result(findings[0])
		self.assertEqual(vuln['http_url'], 'http://imap.example.test')
		self.assertIn('cl-te', vuln['name'])
		self.assertEqual(vuln['source'], 'Smugglex')
		self.assertIsInstance(vuln['extracted_results'], list)
		self.assertTrue(vuln['extracted_results'])
		self.assertTrue(all(isinstance(x, str) for x in vuln['extracted_results']))

	def test_pretty_printed_diagnostics_do_not_crash_as_findings(self):
		# Regression: line-by-line json.loads treated diagnostic strings as findings.
		path = self._write(
			'{\n'
			'  "results": [\n'
			'    {\n'
			'      "target": "http://a.example.test",\n'
			'      "method": "POST",\n'
			'      "checks": [\n'
			'        {\n'
			'          "check_type": "cl-te",\n'
			'          "vulnerable": false,\n'
			'          "diagnostics": [\n'
			'            "check_failed: I/O error"\n'
			'          ]\n'
			'        }\n'
			'      ]\n'
			'    }\n'
			'  ]\n'
			'}\n'
		)
		self.assertEqual(load_smugglex_findings(path), [])

	def test_ndjson_fallback(self):
		path = self._write(
			'{"check_type":"te-cl","vulnerable":true,"endpoint":"https://a.test/"}\n'
			'{"check_type":"h2","vulnerable":false,"endpoint":"https://a.test/"}\n'
		)
		findings = load_smugglex_findings(path)
		self.assertEqual(len(findings), 1)
		self.assertEqual(findings[0]['check_type'], 'te-cl')

	def test_parse_rejects_non_dict(self):
		with self.assertRaises(TypeError):
			parse_smugglex_result('check_failed: I/O error')
