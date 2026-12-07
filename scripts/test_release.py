from datetime import datetime
from unittest import TestCase
from unittest.mock import Mock

from testflight import APP, GROUP, TEAM, WIDGET, Connect, confirmed_build, next_build, validate_profile


def build(state, number='3'):
    return {'id': 'build-id', 'attributes': {'processingState': state, 'version': number}}


class TestRelease(TestCase):
    def test_build_number_is_above_all_existing_builds_and_source_floor(self):
        self.assertEqual(next_build([build('VALID', '1'), build('PROCESSING', '3.1')], '2'), '4')
        self.assertEqual(next_build([], '2'), '3')
        with self.assertRaises(RuntimeError):
            next_build([build('VALID', 'unknown')], '2')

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
                self.assertEqual(len(validate_profile(profile, bundle, now)), 1)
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
