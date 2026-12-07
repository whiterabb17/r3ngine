"""Tests for migrated email_security internal module."""
from unittest.mock import patch, MagicMock
from django.test import TestCase


class TestMailLikeHostname(TestCase):
	def test_mail_labels_match(self):
		from reNgine.tasks.email_security import is_mail_like_hostname
		for host in (
			'mail.example.com',
			'smtp.example.com',
			'imap.staging.example.com',
			'pop.example.com',
			'autoconfig.example.com',
			'autodiscover.example.com',
		):
			self.assertTrue(is_mail_like_hostname(host, apex='example.com'), host)

	def test_web_vhosts_do_not_match(self):
		from reNgine.tasks.email_security import is_mail_like_hostname
		for host in (
			'www.example.com',
			'staging.example.com',
			'portal.example.com',
			'api.example.com',
			'example.com',
		):
			self.assertFalse(
				is_mail_like_hostname(host, apex='example.com', mx_hosts=set()),
				host,
			)

	def test_ip_literals_are_probeable(self):
		from reNgine.tasks.email_security import is_mail_like_hostname
		self.assertTrue(is_mail_like_hostname('203.0.113.50'))
		self.assertTrue(is_mail_like_hostname('2001:db8::1'))

	def test_apex_matches_only_when_mx(self):
		from reNgine.tasks.email_security import is_mail_like_hostname
		self.assertFalse(
			is_mail_like_hostname('example.com', apex='example.com', mx_hosts=set()),
		)
		self.assertTrue(
			is_mail_like_hostname(
				'example.com', apex='example.com', mx_hosts={'example.com'},
			),
		)
		self.assertTrue(
			is_mail_like_hostname(
				'mx1.mailprovider.com',
				apex='example.com',
				mx_hosts={'mx1.mailprovider.com'},
			),
		)


class TestSwaksStarttlsEhloOk(TestCase):
	@patch('reNgine.tasks.email_security.run_command')
	def test_connect_failure_is_not_ehlo_ok(self, mock_run):
		from reNgine.tasks.email_security import swaks_starttls_check
		mock_run.return_value = (1, '*** Error connecting to www.example.com:25')
		result = swaks_starttls_check('www.example.com', 25)
		self.assertFalse(result['ehlo_ok'])
		self.assertFalse(result['starttls_supported'])

	@patch('reNgine.tasks.email_security.run_command')
	def test_ehlo_without_starttls(self, mock_run):
		from reNgine.tasks.email_security import swaks_starttls_check
		mock_run.return_value = (0, '<- 220 mail.example.com\n<- 250-SIZE\n<- 250 HELP\n')
		result = swaks_starttls_check('mail.example.com', 587)
		self.assertTrue(result['ehlo_ok'])
		self.assertFalse(result['starttls_supported'])

	@patch('reNgine.tasks.email_security.run_command')
	def test_ehlo_with_starttls(self, mock_run):
		from reNgine.tasks.email_security import swaks_starttls_check
		mock_run.return_value = (0, '<- 250-STARTTLS\n<- 250 HELP\n')
		result = swaks_starttls_check('mail.example.com', 587)
		self.assertTrue(result['ehlo_ok'])
		self.assertTrue(result['starttls_supported'])


class TestEmailSecurityImport(TestCase):
    def test_check_spf_importable(self):
        from reNgine.tasks.email_security import check_spf
        self.assertTrue(callable(check_spf))

    def test_check_dmarc_importable(self):
        from reNgine.tasks.email_security import check_dmarc
        self.assertTrue(callable(check_dmarc))

    def test_check_dkim_importable(self):
        from reNgine.tasks.email_security import check_dkim
        self.assertTrue(callable(check_dkim))

    def test_check_spf_returns_dict(self):
        from reNgine.tasks.email_security import check_spf
        with patch('dns.resolver.resolve', side_effect=Exception('no DNS')), \
             patch('reNgine.tasks.email_security.time.sleep'):
            result = check_spf('example.com')
        self.assertIn('found', result)
        self.assertIn('weak', result)
        self.assertIn('lookup_ok', result)
        self.assertFalse(result['found'])
        self.assertFalse(result['lookup_ok'])

    def test_check_dmarc_returns_dict(self):
        from reNgine.tasks.email_security import check_dmarc
        with patch('dns.resolver.resolve', side_effect=Exception('no DNS')), \
             patch('reNgine.tasks.email_security.time.sleep'):
            result = check_dmarc('example.com')
        self.assertIn('found', result)
        self.assertIn('lookup_ok', result)
        self.assertFalse(result['found'])
        self.assertFalse(result['lookup_ok'])

    def test_check_ssl_cert_importable(self):
        from reNgine.tasks.email_security import check_ssl_cert
        self.assertTrue(callable(check_ssl_cert))

    def test_check_ssl_cert_returns_dict_on_connection_failure(self):
        from reNgine.tasks.email_security import check_ssl_cert
        with patch('socket.create_connection', side_effect=ConnectionRefusedError):
            result = check_ssl_cert('mail.example.com', 465)
        self.assertFalse(result['connected'])
        self.assertIn('expired', result)
        self.assertIn('self_signed', result)
        self.assertIn('hostname_mismatch', result)


class TestEmailSecurityHasNoSmtpUserEnum(TestCase):
    def test_smtp_user_enum_removed(self):
        import reNgine.tasks.email_security as mod
        self.assertFalse(hasattr(mod, 'smtp_user_enum'))


class TestEmailSecurityCallsVerifier(TestCase):
    def test_activity_calls_verify_even_without_smtp_hosts(self):
        from django.utils import timezone
        from startScan.models import ScanHistory
        from targetApp.models import Domain
        from scanEngine.models import EngineType
        from reNgine.temporal.activities import _run_email_security_sync

        engine = EngineType.objects.create(engine_name='es-wire', yaml_configuration='')
        domain = Domain.objects.create(name='example.com', insert_date=timezone.now())
        scan = ScanHistory.objects.create(
            domain=domain, scan_type=engine, scan_status=2, start_scan_date=timezone.now(),
        )
        ctx = {
            'scan_history_id': scan.id,
            'domain_name': 'example.com',
            'yaml_configuration': {},
        }
        with patch('reNgine.tasks.email_security.check_spf', return_value={'found': True, 'record': 'v=spf1 -all', 'weak': False}), \
             patch('reNgine.tasks.email_security.check_dmarc', return_value={'found': True, 'record': 'v=DMARC1; p=reject', 'policy': 'reject'}), \
             patch('reNgine.tasks.email_security.check_dkim', return_value={'found': True, 'selector': 'google', 'record': 'v=DKIM1'}), \
             patch('reNgine.common_func.get_random_proxy', return_value=None), \
             patch('reNgine.tasks.email_verification.verify_domain_mailboxes', return_value={
                 'catch_all': False,
                 'checked': 1,
                 'confirmed': ['admin@example.com'],
                 'findings': [{'name': 'Valid Mailboxes Confirmed', 'severity': 2, 'description': '1 valid mailbox'}],
                 'skipped_reason': None,
             }) as mock_v, \
             patch('reNgine.common_func.save_vulnerability') as mock_sv:
            result = _run_email_security_sync(ctx)
        mock_v.assert_called_once()
        self.assertEqual(mock_v.call_args[0][0], 'example.com')
        self.assertIn('activity_id', mock_v.call_args.kwargs)
        self.assertIsNone(mock_v.call_args.kwargs.get('proxy_url'))
        names = [call.kwargs.get('name') for call in mock_sv.call_args_list]
        self.assertIn('Valid Mailboxes Confirmed', names)
        self.assertEqual(result.get('mailboxes_confirmed'), 1)

    def test_activity_selects_socks5_proxy_for_mailbox(self):
        from django.utils import timezone
        from startScan.models import ScanHistory
        from targetApp.models import Domain
        from scanEngine.models import EngineType
        from reNgine.temporal.activities import _run_email_security_sync

        engine = EngineType.objects.create(engine_name='es-proxy', yaml_configuration='')
        domain = Domain.objects.create(name='example.com', insert_date=timezone.now())
        scan = ScanHistory.objects.create(
            domain=domain, scan_type=engine, scan_status=2, start_scan_date=timezone.now(),
        )
        ctx = {
            'scan_history_id': scan.id,
            'domain_name': 'example.com',
            'yaml_configuration': {},
        }
        with patch('reNgine.tasks.email_security.check_spf', return_value={'found': True, 'record': 'v=spf1 -all', 'weak': False}), \
             patch('reNgine.tasks.email_security.check_dmarc', return_value={'found': True, 'record': 'v=DMARC1; p=reject', 'policy': 'reject'}), \
             patch('reNgine.tasks.email_security.check_dkim', return_value={'found': True, 'selector': 'google', 'record': 'v=DKIM1'}), \
             patch('reNgine.common_func.get_random_proxy', return_value='socks5://u:p@10.0.0.2:1080') as mock_proxy, \
             patch('reNgine.tasks.email_verification.verify_domain_mailboxes', return_value={
                 'catch_all': False,
                 'checked': 0,
                 'confirmed': [],
                 'findings': [],
                 'skipped_reason': None,
             }) as mock_v, \
             patch('reNgine.common_func.save_vulnerability'):
            _run_email_security_sync(ctx)
        mock_proxy.assert_called_once_with(socks5_only=True)
        self.assertEqual(mock_v.call_args.kwargs.get('proxy_url'), 'socks5://u:p@10.0.0.2:1080')


class TestEmailSecurityDnsHardening(TestCase):
    """False-positive guards: inconclusive DNS must not become Missing/Spoofing findings."""

    def test_decode_txt_joins_multi_string(self):
        from reNgine.tasks.email_security import _decode_txt_rdata
        rdata = MagicMock()
        rdata.strings = (b'v=spf1 include:spf.protection.outlook.com ', b'~all')
        self.assertEqual(
            _decode_txt_rdata(rdata),
            'v=spf1 include:spf.protection.outlook.com ~all',
        )

    def test_spf_timeout_is_inconclusive(self):
        import dns.exception
        from reNgine.tasks.email_security import check_spf
        with patch('dns.resolver.resolve', side_effect=dns.exception.Timeout()), \
             patch('reNgine.tasks.email_security.time.sleep'):
            result = check_spf('dns-hardening.example.com')
        self.assertFalse(result['found'])
        self.assertFalse(result['lookup_ok'])

    def test_spf_noanswer_is_confirmed_missing(self):
        import dns.resolver
        from reNgine.tasks.email_security import check_spf
        with patch('dns.resolver.resolve', side_effect=dns.resolver.NoAnswer()):
            result = check_spf('example.com')
        self.assertFalse(result['found'])
        self.assertTrue(result['lookup_ok'])

    def test_spf_finds_record_among_other_txt(self):
        from reNgine.tasks.email_security import check_spf
        other = MagicMock()
        other.strings = (b'76s15nunhisgbfiojm9nqp5990',)
        spf = MagicMock()
        spf.strings = (
            b'v=spf1 include:spf.protection.outlook.com include:spfza.rocketseed.com ~all',
        )
        with patch('dns.resolver.resolve', return_value=[other, spf]):
            result = check_spf('dns-hardening.example.com')
        self.assertTrue(result['lookup_ok'])
        self.assertTrue(result['found'])
        self.assertTrue(result['weak'])
        self.assertIn('outlook.com', result['record'])

    def test_dmarc_reject_parsed(self):
        from reNgine.tasks.email_security import check_dmarc, dmarc_is_enforcing
        rdata = MagicMock()
        rdata.strings = (b'v=DMARC1;p=reject;sp=reject;pct=100',)
        with patch('dns.resolver.resolve', return_value=[rdata]):
            result = check_dmarc('dns-hardening.example.com')
        self.assertTrue(result['found'])
        self.assertEqual(result['policy'], 'reject')
        self.assertTrue(dmarc_is_enforcing(result))

    def test_assess_spoofability_skips_inconclusive(self):
        from reNgine.tasks.email_security import assess_spoofability
        findings = assess_spoofability(
            {"found": False, "record": None, "weak": False, "lookup_ok": False},
            {"found": False, "record": None, "policy": None, "lookup_ok": False},
        )
        self.assertEqual(findings, [])

    def test_assess_spoofability_confirmed_missing_still_fires(self):
        from reNgine.tasks.email_security import assess_spoofability
        findings = assess_spoofability(
            {"found": False, "record": None, "weak": False, "lookup_ok": True},
            {"found": False, "record": None, "policy": None, "lookup_ok": True},
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['name'], 'Direct Email Spoofing Feasible')

    def test_activity_skips_missing_findings_on_inconclusive_dns(self):
        from django.utils import timezone
        from startScan.models import ScanHistory
        from targetApp.models import Domain
        from scanEngine.models import EngineType
        from reNgine.temporal.activities import _run_email_security_sync

        engine = EngineType.objects.create(engine_name='es-fp', yaml_configuration='')
        domain = Domain.objects.create(name='dns-hardening.example.com', insert_date=timezone.now())
        scan = ScanHistory.objects.create(
            domain=domain, scan_type=engine, scan_status=2, start_scan_date=timezone.now(),
        )
        ctx = {
            'scan_history_id': scan.id,
            'domain_name': 'dns-hardening.example.com',
            'yaml_configuration': {'email_security': {'mailbox_verification': {'enabled': False}}},
        }
        inconclusive = {'found': False, 'record': None, 'weak': False, 'lookup_ok': False}
        inconclusive_dmarc = {'found': False, 'record': None, 'policy': None, 'lookup_ok': False}
        inconclusive_dkim = {'found': False, 'selector': None, 'record': None, 'lookup_ok': False}
        with patch('reNgine.tasks.email_security.check_spf', return_value=inconclusive), \
             patch('reNgine.tasks.email_security.check_dmarc', return_value=inconclusive_dmarc), \
             patch('reNgine.tasks.email_security.check_dkim', return_value=inconclusive_dkim), \
             patch('reNgine.common_func.get_random_proxy', return_value=None), \
             patch('reNgine.tasks.email_verification.verify_domain_mailboxes', return_value={
                 'catch_all': False, 'checked': 0, 'confirmed': [], 'findings': [], 'skipped_reason': None,
             }), \
             patch('reNgine.common_func.save_vulnerability') as mock_sv:
            result = _run_email_security_sync(ctx)
        self.assertEqual(result.get('findings_count'), 0)
        self.assertEqual(mock_sv.call_count, 0)

    def test_activity_suppresses_spf_weak_when_dmarc_enforcing(self):
        from django.utils import timezone
        from startScan.models import ScanHistory
        from targetApp.models import Domain
        from scanEngine.models import EngineType
        from reNgine.temporal.activities import _run_email_security_sync

        engine = EngineType.objects.create(engine_name='es-m365', yaml_configuration='')
        domain = Domain.objects.create(name='m365.example.com', insert_date=timezone.now())
        scan = ScanHistory.objects.create(
            domain=domain, scan_type=engine, scan_status=2, start_scan_date=timezone.now(),
        )
        ctx = {
            'scan_history_id': scan.id,
            'domain_name': 'm365.example.com',
            'yaml_configuration': {'email_security': {'mailbox_verification': {'enabled': False}}},
        }
        with patch('reNgine.tasks.email_security.check_spf', return_value={
                 'found': True,
                 'record': 'v=spf1 include:spf.protection.outlook.com ~all',
                 'weak': True,
                 'lookup_ok': True,
             }), \
             patch('reNgine.tasks.email_security.check_dmarc', return_value={
                 'found': True,
                 'record': 'v=DMARC1;p=reject',
                 'policy': 'reject',
                 'lookup_ok': True,
             }), \
             patch('reNgine.tasks.email_security.check_dkim', return_value={
                 'found': True, 'selector': 'selector1', 'record': 'v=DKIM1;p=abc', 'lookup_ok': True,
             }), \
             patch('reNgine.common_func.get_random_proxy', return_value=None), \
             patch('reNgine.tasks.email_verification.verify_domain_mailboxes', return_value={
                 'catch_all': False, 'checked': 0, 'confirmed': [], 'findings': [], 'skipped_reason': None,
             }), \
             patch('reNgine.common_func.save_vulnerability') as mock_sv:
            result = _run_email_security_sync(ctx)
        names = [call.kwargs.get('name') for call in mock_sv.call_args_list]
        self.assertNotIn('SPF Weak Policy', names)
        self.assertNotIn('SPF Record Missing', names)
        self.assertNotIn('DMARC Record Missing', names)
        self.assertNotIn('Direct Email Spoofing Feasible', names)
        self.assertEqual(result.get('findings_count'), 0)


class TestEmailSecurityMailHostGate(TestCase):
    """Web vhosts sharing SMTP ports must not create STARTTLS findings."""

    def _make_scan(self, domain_name):
        from django.utils import timezone
        from startScan.models import ScanHistory, Subdomain, IpAddress, Port
        from targetApp.models import Domain
        from scanEngine.models import EngineType

        engine = EngineType.objects.create(
            engine_name='es-mail-gate-%s' % domain_name, yaml_configuration='',
        )
        domain = Domain.objects.create(name=domain_name, insert_date=timezone.now())
        scan = ScanHistory.objects.create(
            domain=domain, scan_type=engine, scan_status=2, start_scan_date=timezone.now(),
        )
        ip = IpAddress.objects.create(address='203.0.113.50')
        port = Port.objects.create(number=587, service_name='smtp')
        ip.ports.add(port)

        www = Subdomain.objects.create(
            name='www.%s' % domain_name, target_domain=domain, scan_history=scan,
        )
        www.ip_addresses.add(ip)
        mail = Subdomain.objects.create(
            name='mail.%s' % domain_name, target_domain=domain, scan_history=scan,
        )
        mail.ip_addresses.add(ip)
        return scan, domain_name

    def test_activity_skips_web_vhost_starttls_but_checks_mail(self):
        from reNgine.temporal.activities import _run_email_security_sync

        scan, domain_name = self._make_scan('mailgate.example.com')
        ctx = {
            'scan_history_id': scan.id,
            'domain_name': domain_name,
            'yaml_configuration': {'email_security': {'mailbox_verification': {'enabled': False}}},
        }
        with patch('reNgine.tasks.email_security.check_spf', return_value={
                 'found': True, 'record': 'v=spf1 -all', 'weak': False, 'lookup_ok': True,
             }), \
             patch('reNgine.tasks.email_security.check_dmarc', return_value={
                 'found': True, 'record': 'v=DMARC1; p=reject', 'policy': 'reject', 'lookup_ok': True,
             }), \
             patch('reNgine.tasks.email_security.check_dkim', return_value={
                 'found': True, 'selector': 'google', 'record': 'v=DKIM1', 'lookup_ok': True,
             }), \
             patch('reNgine.tasks.email_security.resolve_mx_hosts', return_value={
                 'hosts': set(), 'lookup_ok': True,
             }), \
             patch('reNgine.tasks.email_security.swaks_relay_test', return_value={
                 'open_relay': False, 'banner': None, 'raw': '',
             }), \
             patch('reNgine.tasks.email_security.swaks_starttls_check', return_value={
                 'starttls_supported': False, 'ehlo_ok': True, 'ehlo_raw': '250-SIZE',
             }) as mock_tls, \
             patch('reNgine.common_func.get_random_proxy', return_value=None), \
             patch('reNgine.tasks.email_verification.verify_domain_mailboxes', return_value={
                 'catch_all': False, 'checked': 0, 'confirmed': [], 'findings': [], 'skipped_reason': None,
             }), \
             patch('reNgine.common_func.save_vulnerability') as mock_sv:
            _run_email_security_sync(ctx)

        probed_hosts = [call.args[0] for call in mock_tls.call_args_list]
        self.assertIn('mail.mailgate.example.com', probed_hosts)
        self.assertNotIn('www.mailgate.example.com', probed_hosts)
        # Shared SMTP still covered via IP fallback for the web vhost row.
        self.assertIn('203.0.113.50', probed_hosts)

        starttls_urls = [
            call.kwargs.get('http_url')
            for call in mock_sv.call_args_list
            if call.kwargs.get('name') == 'STARTTLS Not Supported'
        ]
        self.assertTrue(any('mail.mailgate.example.com' in (u or '') for u in starttls_urls))
        self.assertFalse(any('www.mailgate.example.com' in (u or '') for u in starttls_urls))
