"""Compliance baselines and IPsec profiles (security spec §4): one test per validation rule, plus compliance."""

from django.db.models import ProtectedError
from django.test import TestCase

from netbox_vpnaas.choices import ComplianceStateChoices, IKEVersionChoices
from netbox_vpnaas.models import ComplianceBaseline, IPsecProfile

from .helpers import (
    make_baseline,
    make_ike_policy,
    make_ike_proposal,
    make_ipsec_policy,
    make_ipsec_profile,
    make_ipsec_proposal,
)
from .test_models import ValidationAssertions


def v1_policy(name='ikev1-psk'):
    proposal = make_ike_proposal(
        f'{name}-p',
        ike_version=IKEVersionChoices.VERSION_1,
        encryption_algorithms=['aes-256-cbc'],
        integrity_algorithms=['hmac-sha256'],
        key_exchange_methods=[20],
    )
    return make_ike_policy(
        name, proposals=[proposal], ike_version=IKEVersionChoices.VERSION_1, ike_mode='main', peer_auth_type='psk'
    )


class ComplianceBaselineTestCase(ValidationAssertions, TestCase):
    def test_spec_example_is_valid(self):
        baseline = make_baseline(
            applies_to=['ipsec', 'openvpn'],
            require_post_quantum=True,
            allowed_peer_auth_types=['certificate'],
            allowed_encryption_algorithms=['aes-256-gcm', 'aes-128-gcm', 'chacha20-poly1305'],
            allowed_integrity_algorithms=['hmac-sha256', 'hmac-sha384', 'hmac-sha512'],
            allowed_prf_algorithms=['prf-hmac-sha384', 'prf-hmac-sha512'],
            allowed_key_exchange_methods=[20, 21, 29, 31, 32, 36, 37],
            allowed_authentication_methods=['ecdsa-p384', 'digital-signature'],
            max_ike_lifetime=86400,
            max_child_lifetime=28800,
            ovpn_min_tls_version='1.3',
            ovpn_allowed_data_ciphers=['AES-256-GCM', 'CHACHA20-POLY1305'],
            ovpn_allowed_tls_groups=['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'],
            ovpn_required_wrapping=['tls-crypt', 'tls-crypt-v2'],
            ovpn_max_reneg_seconds=3600,
        )
        self.assertIs(baseline.require_pfs, True)  # spec default while visible
        self.assertIs(baseline.allow_ikev1, False)

    def test_applies_to_required(self):
        self.assertInvalid(ComplianceBaseline(name='b', applies_to=[]), 'applies_to')

    def test_ipsec_fields_hidden_without_ipsec(self):
        self.assertInvalid(
            ComplianceBaseline(name='b', applies_to=['openvpn'], allowed_encryption_algorithms=['aes-256-gcm']),
            'allowed_encryption_algorithms',
        )
        self.assertInvalid(ComplianceBaseline(name='b', applies_to=['openvpn'], allow_ikev1=True), 'allow_ikev1')

    def test_openvpn_fields_hidden_without_openvpn(self):
        self.assertInvalid(
            ComplianceBaseline(name='b', applies_to=['ipsec'], ovpn_min_tls_version='1.3'), 'ovpn_min_tls_version'
        )

    def test_hidden_defaults_stored_as_null(self):
        baseline = make_baseline(applies_to=['openvpn'])
        self.assertIsNone(baseline.require_pfs)
        self.assertIsNone(baseline.allow_ikev1)
        self.assertEqual(baseline.ovpn_min_tls_version, '1.2')

    def test_authentication_methods_hidden_without_certificate(self):
        self.assertInvalid(
            ComplianceBaseline(
                name='b',
                applies_to=['ipsec'],
                allowed_peer_auth_types=['psk'],
                allowed_authentication_methods=['digital-signature'],
            ),
            'allowed_authentication_methods',
        )

    def test_authentication_methods_signature_only(self):
        self.assertInvalid(
            ComplianceBaseline(name='b', applies_to=['ipsec'], allowed_authentication_methods=['preshared-keys']),
            'allowed_authentication_methods',
        )

    def test_forbidden_minimum_rejected(self):
        self.assertInvalid(
            ComplianceBaseline(name='b', applies_to=['ipsec'], minimum_security_status='forbidden'),
            'minimum_security_status',
        )

    def test_forbidden_allowed_value_rejected(self):
        self.assertInvalid(
            ComplianceBaseline(name='b', applies_to=['ipsec'], allowed_encryption_algorithms=['3des-cbc']),
            'allowed_encryption_algorithms',
        )

    def test_allowed_value_below_minimum_rejected(self):
        self.assertInvalid(
            ComplianceBaseline(
                name='b',
                applies_to=['ipsec'],
                minimum_security_status='recommended',
                allowed_integrity_algorithms=['hmac-sha256', 'hmac-sha1'],
            ),
            'allowed_integrity_algorithms',
        )

    def test_zero_limit_rejected(self):
        self.assertInvalid(ComplianceBaseline(name='b', applies_to=['ipsec'], max_ike_lifetime=0), 'max_ike_lifetime')

    def test_cannot_drop_ipsec_while_used(self):
        baseline = make_baseline()
        make_ipsec_profile(compliance_baseline=baseline)
        baseline.applies_to = ['openvpn']
        baseline.require_pfs = baseline.allow_ikev1 = None
        self.assertInvalid(baseline, 'applies_to')

    def test_cannot_forbid_ikev1_while_used(self):
        baseline = make_baseline(allow_ikev1=True)
        make_ipsec_profile(ike_policy=v1_policy(), compliance_baseline=baseline)
        baseline.allow_ikev1 = False
        self.assertInvalid(baseline, 'allow_ikev1')

    def test_protected_while_used(self):
        baseline = make_baseline()
        make_ipsec_profile(compliance_baseline=baseline)
        with self.assertRaises(ProtectedError):
            baseline.delete()


class IPsecProfileTestCase(ValidationAssertions, TestCase):
    def test_contract_from_ike_policy(self):
        proposal = make_ike_proposal('pq', addke1=[36])
        policy = make_ike_policy('eap', proposals=[proposal], user_authentication='replaces-remote-peer-auth')
        profile = make_ipsec_profile(ike_policy=policy)
        self.assertTrue(profile.is_post_quantum)
        self.assertEqual(profile.peer_auth_type, 'certificate')
        self.assertTrue(profile.requires_user_authentication)
        self.assertEqual(profile.user_auth_transport, 'ikev2-eap')
        self.assertEqual(profile.used_by, 0)
        self.assertEqual(profile.status, 'planned')
        self.assertEqual(profile.target_platform, 'generic')

    def test_baseline_must_apply_to_ipsec(self):
        baseline = make_baseline(applies_to=['openvpn'])
        profile = make_ipsec_profile()
        profile.compliance_baseline = baseline
        self.assertInvalid(profile, 'compliance_baseline')

    def test_ikev1_rejected_by_baseline(self):
        baseline = make_baseline()
        profile = IPsecProfile(
            name='v1',
            ike_policy=v1_policy(),
            ipsec_policy=make_ipsec_policy('child', proposals=[make_ipsec_proposal('esp')]),
            compliance_baseline=baseline,
        )
        self.assertInvalid(profile, 'ike_policy')

    def test_ike_policy_cannot_switch_to_ikev1_under_baseline(self):
        baseline = make_baseline()
        profile = make_ipsec_profile(compliance_baseline=baseline)
        policy = profile.ike_policy
        policy.ike_version = IKEVersionChoices.VERSION_1
        self.assertInvalid(policy, 'ike_version')

    def test_fortigate_rejects_unsupported_algorithms(self):
        ike = make_ike_proposal('ctr', encryption_algorithms=['aes-256-ctr'], integrity_algorithms=['hmac-sha256'])
        profile = make_ipsec_profile(ike_policy=make_ike_policy('pol', proposals=[ike]))
        profile.target_platform = 'fortigate'
        errors = self.assertInvalid(profile, 'target_platform')
        self.assertTrue(any('AES-256-CTR' in e for e in errors['target_platform']), errors)
        profile.target_platform = 'strongswan'
        profile.full_clean()

    def test_fortigate_rejects_mlkem_as_primary(self):
        ike = make_ike_proposal('mlkem-primary', key_exchange_methods=[36])
        profile = make_ipsec_profile(ike_policy=make_ike_policy('pol', proposals=[ike]))
        profile.target_platform = 'fortigate'
        self.assertInvalid(profile, 'target_platform')

    def test_fortigate_rejects_ah(self):
        ah = make_ipsec_proposal(
            'ah', protocol='ah', integrity_algorithms=['hmac-sha256'], pfs_key_exchange_methods=[20]
        )
        profile = make_ipsec_profile(ipsec_policy=make_ipsec_policy('child-ah', proposals=[ah]))
        profile.target_platform = 'fortigate'
        self.assertInvalid(profile, 'target_platform')

    def test_strongswan_rejects_fortigate_only_algorithms(self):
        ike = make_ike_proposal('aria', encryption_algorithms=['aria-256'], integrity_algorithms=['hmac-sha256'])
        profile = make_ipsec_profile(ike_policy=make_ike_policy('pol', proposals=[ike]))
        profile.target_platform = 'strongswan'
        self.assertInvalid(profile, 'target_platform')

    def test_fortigate_lifetime_packets_warning(self):
        child = make_ipsec_policy('child', proposals=[make_ipsec_proposal('esp')], lifetime_packets=1000)
        profile = make_ipsec_profile(ipsec_policy=child, target_platform='fortigate')
        self.assertIn('Child SA lifetime (packets) is ignored on FortiGate.', profile.warnings)

    def test_policies_protected_while_used(self):
        profile = make_ipsec_profile()
        with self.assertRaises(ProtectedError):
            profile.ike_policy.delete()
        with self.assertRaises(ProtectedError):
            profile.ipsec_policy.delete()


class ComplianceTestCase(TestCase):
    def test_not_evaluated_without_baseline(self):
        profile = make_ipsec_profile()
        self.assertEqual(profile.compliance_state, ComplianceStateChoices.NOT_EVALUATED)
        self.assertEqual(profile.compliance_findings, [])
        self.assertIsNotNone(profile.last_evaluated)

    def test_compliant(self):
        profile = make_ipsec_profile(compliance_baseline=make_baseline(require_post_quantum=True))
        self.assertEqual(profile.compliance_state, ComplianceStateChoices.COMPLIANT, profile.compliance_findings)

    def test_deprecated_algorithm_finding(self):
        legacy = make_ike_proposal(
            'legacy-aes-sha1',
            encryption_algorithms=['aes-256-cbc'],
            integrity_algorithms=['hmac-sha1'],
            prf_algorithms=['prf-hmac-sha256'],
            key_exchange_methods=[20],
        )
        profile = make_ipsec_profile(
            ike_policy=make_ike_policy('pol', proposals=[legacy]), compliance_baseline=make_baseline()
        )
        self.assertEqual(profile.compliance_state, ComplianceStateChoices.NON_COMPLIANT)
        self.assertIn(
            "IKE proposal 'legacy-aes-sha1' uses deprecated integrity HMAC-SHA1-96.", profile.compliance_findings
        )

    def test_allow_lists_pq_pfs_lifetimes_and_user_auth(self):
        baseline = make_baseline(
            require_post_quantum=True,
            require_user_authentication=True,
            allowed_peer_auth_types=['certificate'],
            allowed_encryption_algorithms=['aes-256-gcm'],
            max_ike_lifetime=3600,
            max_child_lifetime=1800,
        )
        ike = make_ike_proposal('classic', encryption_algorithms=['chacha20-poly1305'])
        policy = make_ike_policy('psk', proposals=[ike], peer_auth_type='psk')
        child = make_ipsec_policy('nopfs', proposals=[make_ipsec_proposal('nopfs', pfs_key_exchange_methods=None)])
        profile = make_ipsec_profile(ike_policy=policy, ipsec_policy=child, compliance_baseline=baseline)
        findings = '\n'.join(profile.compliance_findings)
        for expected in (
            'ChaCha20-Poly1305, which the baseline does not allow',
            'is not post-quantum',
            'does not require user authentication',
            'peer authentication Pre-Shared Key, which the baseline does not allow',
            'no PFS key exchange',
            'IKE SA lifetime of 28800 s (baseline maximum 3600 s)',
            'Child SA lifetime of 3600 s (baseline maximum 1800 s)',
        ):
            self.assertIn(expected, findings)

    def test_recalculated_when_linked_objects_change(self):
        baseline = make_baseline()
        profile = make_ipsec_profile(compliance_baseline=baseline)
        self.assertEqual(profile.compliance_state, ComplianceStateChoices.COMPLIANT)

        # Baseline tightened -> the profile becomes non-compliant without being saved itself.
        baseline.max_child_lifetime = 600
        baseline.full_clean()
        baseline.save()
        profile.refresh_from_db()
        self.assertEqual(profile.compliance_state, ComplianceStateChoices.NON_COMPLIANT)

        # Fixed on the IPsec policy.
        child = profile.ipsec_policy
        child.lifetime_seconds = 600
        child.save()
        profile.refresh_from_db()
        self.assertEqual(profile.compliance_state, ComplianceStateChoices.COMPLIANT)

        # A proposal change propagates through the policy.
        esp = child.get_ordered_proposals()[0]
        esp.pfs_key_exchange_methods = None
        esp.save()
        profile.refresh_from_db()
        self.assertEqual(profile.compliance_state, ComplianceStateChoices.NON_COMPLIANT)

        # So does the policy's proposal list.
        child.set_proposals([make_ipsec_proposal('esp-pfs')])
        profile.refresh_from_db()
        self.assertEqual(profile.compliance_state, ComplianceStateChoices.COMPLIANT)
