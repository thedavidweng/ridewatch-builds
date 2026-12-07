from base64 import urlsafe_b64decode
from datetime import datetime
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from testflight import (
    APP, GROUP, TEAM, WIDGET, Connect, confirmed_build, next_build, pem_certificates, signing_p12, validate_profile,
)


def build(state, number='3'):
    return {'id': 'build-id', 'attributes': {'processingState': state, 'version': number}}


class TestRelease(TestCase):
    def test_token_includes_issue_time_and_expires_ten_minutes_later(self):
        sign = Mock(return_value=bytes.fromhex('3006020101020102'))
        asc = Connect(sign, 'openssl', 'test-key', 'test-key-id', 'test-issuer')
        with patch('testflight.time.time', return_value=1_800_000_000.75):
            token = asc.token()
        payload = token.split('.')[1]
        self.assertEqual(json.loads(urlsafe_b64decode(payload + '=' * (-len(payload) % 4))), {
            'iss': 'test-issuer', 'aud': 'appstoreconnect-v1', 'iat': 1_800_000_000, 'exp': 1_800_000_600,
        })

    def test_build_number_is_above_all_existing_builds_and_source_floor(self):
        self.assertEqual(next_build([build('VALID', '1'), build('PROCESSING', '3.1')], '2'), '4')
        self.assertEqual(next_build([], '2'), '3')
        with self.assertRaises(RuntimeError):
            next_build([build('VALID', 'unknown')], '2')

    def test_pem_certificates_decodes_each_certificate_to_der(self):
        self.assertEqual(pem_certificates(
            b'-----BEGIN CERTIFICATE-----\nY2Vy\ndDE=\n-----END CERTIFICATE-----\n'
            b'-----BEGIN CERTIFICATE-----\nY2VydDI=\n-----END CERTIFICATE-----\n'
        ), [b'cert1', b'cert2'])

    def test_signing_p12_reads_legacy_archives_and_selects_the_matching_certificate(self):
        private_key = b'-----BEGIN PRIVATE KEY-----\ndGVzdA==\n-----END PRIVATE KEY-----\n'
        issuer = b'-----BEGIN CERTIFICATE-----\naXNzdWVy\n-----END CERTIFICATE-----\n'
        leaf = b'-----BEGIN CERTIFICATE-----\nbGVhZg==\n-----END CERTIFICATE-----\n'
        run = Mock(side_effect=[private_key + issuer + leaf, b'leaf key', b'issuer key', b'leaf key', b''])
        with TemporaryDirectory() as directory:
            work = Path(directory)
            output, cert = signing_p12(run, 'openssl', work, b'test p12', {}, 'import password', 'source password')
            self.assertEqual(run.call_args_list[0].args[0],
                             ['openssl', 'pkcs12', '-legacy', '-noenc', '-passin', 'env:P12_INPUT_PASSWORD'])
            self.assertEqual(output, work / 'signing.p12')
            self.assertEqual(cert, b'leaf')
            self.assertEqual((work / 'distribution.pem').read_bytes(), leaf)

    def test_profiles_check_entitlements_expiration_and_distribution_type(self):
        now = datetime(2026, 1, 1)
        for bundle in (APP, WIDGET):
            with self.subTest(bundle=bundle):
                e = {'application-identifier': f'{TEAM}.{bundle}', 'beta-reports-active': True,
                     'com.apple.security.application-groups': [GROUP]}
                if bundle == APP:
                    e.update({'aps-environment': 'production', 'com.apple.developer.applesignin': ['Default']})
                profile = {'TeamIdentifier': [TEAM], 'UUID': '7949497c-fd0f-4254-b168-b3a01631d16d',
                           'ExpirationDate': datetime(2027, 1, 1), 'Entitlements': e, 'DeveloperCertificates': [b'cert']}
                self.assertEqual(validate_profile(profile, bundle, now), {b'cert'})
                for invalid in ({**profile, 'ProvisionedDevices': ['device']},
                                {**profile, 'ExpirationDate': now},
                                {**profile, 'Entitlements': {**e, 'com.apple.security.application-groups': []}}):
                    with self.assertRaises(RuntimeError):
                        validate_profile(invalid, bundle, now)

    def test_processing_waits_for_matching_valid_ios_build(self):
        asc = Mock()
        asc.builds.return_value = [build('PROCESSING')]
        self.assertIsNone(confirmed_build(asc, '0.1.0', '3'))
        asc.builds.return_value = [build('VALID')]
        asc.request.return_value = {'data': {'attributes': {'version': '0.1.0', 'platform': 'IOS'}}}
        self.assertEqual(confirmed_build(asc, '0.1.0', '3'), 'build-id')
        with self.assertRaises(RuntimeError):
            confirmed_build(asc, '0.2.0', '3')
        asc.builds.return_value = [build('FAILED')]
        with self.assertRaises(RuntimeError):
            confirmed_build(asc, '0.1.0', '3')

    def test_group_assignment_posts_only_when_missing_and_checks_readback(self):
        asc = Connect(None, None, None, None, None)
        asc.list = Mock(side_effect=[[], [{'id': 'build-id'}]])
        asc.request = Mock()
        asc.add_internal('build-id', 'internal-id')
        asc.request.assert_called_once_with('/v1/betaGroups/internal-id/relationships/builds',
                                            {'data': [{'type': 'builds', 'id': 'build-id'}]})
        asc.request.reset_mock()
        asc.list.side_effect = [[{'id': 'build-id'}], [{'id': 'build-id'}]]
        asc.add_internal('build-id', 'internal-id')
        asc.request.assert_not_called()
