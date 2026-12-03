"""OpenVPN 2.7.x (security spec §5): TLS profiles, data channel profiles, OpenVPN profiles and their compliance."""

from django.db.models import ProtectedError
from django.test import TestCase

from netbox_vpnaas.choices import ComplianceStateChoices
from netbox_vpnaas.models import OpenVPNDataChannelProfile, OpenVPNProfile, OpenVPNTLSProfile

from .helpers import (
    make_baseline,
    make_data_channel_profile,
    make_openvpn_profile,
    make_tls_profile,
    make_vpn,
)
from .test_models import ValidationAssertions


def tls(**kwargs):
    data = {'name': 't', 'tls13_cipher_suites': ['TLS_AES_256_GCM_SHA384'], 'tls_groups': ['X25519MLKEM768']}
    data.update(kwargs)
    return OpenVPNTLSProfile(**data)


class OpenVPNTLSProfileTestCase(ValidationAssertions, TestCase):
    def test_defaults_and_rendering(self):
        profile = make_tls_profile()
        self.assertEqual(profile.crypto_library, 'openssl-3.5')
        self.assertEqual(profile.control_channel_wrapping, 'tls-crypt-v2')
        self.assertIs(profile.tls_crypt_v2_force_cookie, True)  # default while visible
        self.assertIsNone(profile.tls_auth_digest)
        self.assertTrue(profile.is_post_quantum)
        self.assertTrue(profile.pq_preferred)
        self.assertEqual(profile.peer_auth_type, 'certificate')
        self.assertEqual(
            profile.openvpn_config.splitlines()[:5],
            [
                'tls-version-min 1.3',
                'tls-version-max 1.3',
                'tls-ciphersuites TLS_AES_256_GCM_SHA384',
                'tls-groups X25519MLKEM768:SecP384r1MLKEM1024',
                'tls-cert-profile preferred',
            ],
        )
        self.assertIn('tls-crypt-v2 <key – provided by VPN section> force-cookie', profile.openvpn_config)

    def test_min_not_above_max(self):
        self.assertInvalid(tls(tls_version_min='1.3', tls_version_max='1.2', tls12_ciphers=None), 'tls_version_max')

    def test_tls12_requires_ciphers_and_hides_suites(self):
        self.assertInvalid(tls(tls_version_min='1.2'), 'tls12_ciphers')
        profile = tls(
            tls_version_min='1.2',
            tls12_ciphers=['TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384'],
            tls_groups=['X25519MLKEM768', 'X25519'],
        )
        profile.full_clean()
        self.assertFalse(profile.is_post_quantum)  # TLS 1.2 fallback allowed
        self.assertTrue(profile.pq_preferred)
        self.assertIn('dh none', profile.openvpn_config)
        self.assertInvalid(
            tls(tls_version_max='1.2', tls_version_min='1.2', tls12_ciphers=['TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384']),
            'tls13_cipher_suites',  # hidden: max is 1.2
        )

    def test_pq_groups_need_tls13_and_mlkem_library(self):
        self.assertInvalid(tls(crypto_library='openssl-3.0'), 'tls_groups')
        tls(crypto_library='aws-lc').full_clean()

    def test_tls12_only_filters_groups(self):
        self.assertInvalid(
            tls(
                tls_version_min='1.2',
                tls_version_max='1.2',
                tls13_cipher_suites=None,
                tls12_ciphers=['TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384'],
                tls_groups=['ffdhe3072'],
            ),
            'tls_groups',
        )

    def test_insecure_cert_profile_rejected(self):
        self.assertInvalid(tls(tls_cert_profile='insecure'), 'tls_cert_profile')

    def test_mldsa_needs_library(self):
        self.assertInvalid(
            tls(crypto_library='openssl-3.0', tls_groups=['X25519'], cert_signature_schemes=['ml-dsa-65']),
            'cert_signature_schemes',
        )

    def test_wrapping_visibility(self):
        self.assertInvalid(tls(control_channel_wrapping='tls-auth'), 'tls_auth_digest')  # required when visible
        profile = tls(control_channel_wrapping='tls-auth', tls_auth_digest='SHA256')
        profile.full_clean()
        self.assertIsNone(profile.tls_crypt_v2_force_cookie)  # hidden -> null
        self.assertIn('auth SHA256', profile.openvpn_config)
        self.assertInvalid(tls(tls_auth_digest='SHA256'), 'tls_auth_digest')  # hidden for tls-crypt-v2

    def test_no_wrapping_warning(self):
        self.assertTrue(any('No control channel wrapping' in w for w in tls(control_channel_wrapping='none').warnings))


class OpenVPNDataChannelProfileTestCase(ValidationAssertions, TestCase):
    def test_aead_only(self):
        profile = make_data_channel_profile()
        self.assertTrue(profile.aead_only)
        self.assertTrue(profile.epoch_data_keys)
        self.assertIsNone(profile.auth_digest)
        self.assertEqual(
            profile.openvpn_config,
            'data-ciphers AES-256-GCM:CHACHA20-POLY1305\nallow-compression no\nreplay-window 64 15',
        )

    def test_dco_requires_aead(self):
        self.assertInvalid(
            OpenVPNDataChannelProfile(name='d', data_ciphers=['AES-256-CBC'], auth_digest='SHA256'), 'data_ciphers'
        )
        profile = OpenVPNDataChannelProfile(name='d', data_ciphers=['AES-256-CBC'], auth_digest='SHA256', dco=False)
        profile.full_clean()
        self.assertIn('disable-dco', profile.openvpn_config)

    def test_non_aead_requires_auth_digest(self):
        self.assertInvalid(OpenVPNDataChannelProfile(name='d', data_ciphers=['AES-256-CBC'], dco=False), 'auth_digest')
        self.assertInvalid(
            OpenVPNDataChannelProfile(name='d', data_ciphers=['AES-256-GCM'], auth_digest='SHA256'), 'auth_digest'
        )

    def test_forbidden_fallback_rejected(self):
        self.assertInvalid(
            OpenVPNDataChannelProfile(name='d', data_ciphers=['AES-256-GCM'], data_ciphers_fallback='BF-CBC'),
            'data_ciphers_fallback',
        )

    def test_fallback_with_dco_warning(self):
        profile = OpenVPNDataChannelProfile(name='d', data_ciphers=['AES-256-GCM'], data_ciphers_fallback='AES-128-GCM')
        profile.full_clean()
        self.assertTrue(any('DCO' in w for w in profile.warnings))


class OpenVPNProfileTestCase(ValidationAssertions, TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.tls = make_tls_profile()
        cls.dc = make_data_channel_profile()

    def profile(self, **kwargs):
        return OpenVPNProfile(name='p', tls_profile=self.tls, data_channel_profile=self.dc, **kwargs)

    def test_contract(self):
        profile = make_openvpn_profile(
            tls_profile=self.tls, data_channel_profile=self.dc, user_authentication='in-addition-to-peer-auth'
        )
        self.assertTrue(profile.is_post_quantum)
        self.assertEqual(profile.peer_auth_type, 'certificate')
        self.assertTrue(profile.requires_user_authentication)
        self.assertEqual(profile.user_auth_transport, 'openvpn-user-pass')
        self.assertEqual(profile.compliance_state, ComplianceStateChoices.NOT_EVALUATED)

    def test_optional_certificate_iff_user_auth_replaces(self):
        self.assertInvalid(self.profile(client_certificate='optional'), 'user_authentication')
        self.assertInvalid(self.profile(user_authentication='replaces-remote-peer-auth'), 'client_certificate')
        profile = self.profile(client_certificate='optional', user_authentication='replaces-remote-peer-auth')
        profile.full_clean()
        self.assertTrue(profile.warnings)

    def test_optional_certificate_rejected_by_recommended_baseline(self):
        baseline = make_baseline(applies_to=['openvpn'], minimum_security_status='recommended')
        self.assertInvalid(
            self.profile(
                client_certificate='optional',
                user_authentication='replaces-remote-peer-auth',
                compliance_baseline=baseline,
            ),
            'client_certificate',
        )

    def test_baseline_requires_user_authentication(self):
        baseline = make_baseline(applies_to=['openvpn'], require_user_authentication=True)
        self.assertInvalid(self.profile(compliance_baseline=baseline), 'user_authentication')

    def test_baseline_must_apply_to_openvpn(self):
        self.assertInvalid(self.profile(compliance_baseline=make_baseline()), 'compliance_baseline')

    def test_compliance(self):
        baseline = make_baseline(
            'b',
            applies_to=['openvpn'],
            require_post_quantum=True,
            ovpn_min_tls_version='1.3',
            ovpn_allowed_data_ciphers=['AES-256-GCM', 'CHACHA20-POLY1305'],
            ovpn_required_wrapping=['tls-crypt-v2'],
            ovpn_max_reneg_seconds=3600,
        )
        profile = make_openvpn_profile(tls_profile=self.tls, data_channel_profile=self.dc, compliance_baseline=baseline)
        self.assertEqual(profile.compliance_state, ComplianceStateChoices.COMPLIANT, profile.compliance_findings)

        # A classical TLS group added to the TLS profile makes it non-compliant (recalculated via signals).
        self.tls.tls_groups = ['X25519MLKEM768', 'X25519']
        self.tls.save()
        profile.refresh_from_db()
        self.assertEqual(profile.compliance_state, ComplianceStateChoices.NON_COMPLIANT)
        self.assertIn(
            "TLS profile 'ovpn-tls13-pq' allows classical-only group X25519 while the baseline requires PQ.",
            profile.compliance_findings,
        )

        # A data cipher outside the baseline list, via the data channel profile.
        self.tls.tls_groups = ['X25519MLKEM768']
        self.tls.save()
        self.dc.data_ciphers = ['AES-128-GCM']
        self.dc.save()
        profile.refresh_from_db()
        self.assertEqual(
            profile.compliance_findings,
            ["Data channel profile 'ovpn-dc-aead' uses data cipher AES-128-GCM, which the baseline does not allow."],
        )

    def test_protected(self):
        profile = make_openvpn_profile(tls_profile=self.tls, data_channel_profile=self.dc)
        with self.assertRaises(ProtectedError):
            self.tls.delete()
        self.assertEqual(profile.used_by, 0)

    def test_used_by_vpn_protects(self):
        from .helpers import make_aaa_profile, make_authentication, make_connection_profile

        profile = make_openvpn_profile(tls_profile=self.tls, data_channel_profile=self.dc)
        cp = make_connection_profile(protocol='openvpn')
        aaa = make_aaa_profile(authentications=[make_authentication('cert', 'certificate')])
        make_vpn(cp=cp, aaa=aaa, security_profile=profile)
        self.assertEqual(profile.used_by, 1)
        with self.assertRaises(ProtectedError):
            profile.delete()
