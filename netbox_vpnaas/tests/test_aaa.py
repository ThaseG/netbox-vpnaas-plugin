"""AAA (AAA spec): authentication credentials (references only), authorization rules, accounting, AAA profiles."""

from unittest import mock

from django.test import TestCase

from netbox_vpnaas.models import AAAProfile, Accounting, Authentication, Authorization

from .helpers import make_aaa_profile, make_authentication, make_pki_certificate, make_vpn
from .test_models import ValidationAssertions


class AuthenticationTestCase(ValidationAssertions, TestCase):
    def test_psk_is_a_vault_url(self):
        auth = make_authentication()
        self.assertEqual(auth.psk_ref, 'https://vault.example.com/v1/vpn/auth-psk')
        self.assertInvalid(Authentication(name='a', authentication_type='psk'), 'psk_ref')
        # Rule 1: a value that looks like the key itself (no URL) is rejected.
        self.assertInvalid(Authentication(name='a', authentication_type='psk', psk_ref='s3cr3t-psk'), 'psk_ref')

    def test_psk_hides_certificate_fields(self):
        certificate, ca = make_pki_certificate()
        self.assertInvalid(
            Authentication(
                name='a', authentication_type='psk', psk_ref='https://v/x', pki_certificate_id=certificate.pk
            ),
            'pki_certificate_id',
        )

    def test_certificate_with_plugin(self):
        auth = make_authentication('cert', 'certificate')
        self.assertEqual(str(auth.certificate), 'cert.example.com')
        self.assertEqual(str(auth.ca), 'vpnaas-ca')
        self.assertIsNone(auth.psk_ref)
        self.assertInvalid(
            Authentication(name='a', authentication_type='certificate'), 'pki_certificate_id', 'pki_ca_id'
        )
        self.assertInvalid(
            Authentication(name='a', authentication_type='certificate', pki_certificate_id=999999, pki_ca_id=999999),
            'pki_certificate_id',
            'pki_ca_id',
        )
        # The string fallback is hidden while the plugin is installed.
        self.assertInvalid(
            Authentication(
                name='a',
                authentication_type='certificate',
                pki_certificate_id=auth.pki_certificate_id,
                pki_ca_id=auth.pki_ca_id,
                certificate_ref='CN=gw',
            ),
            'certificate_ref',
        )

    def test_certificate_without_plugin(self):
        with mock.patch('netbox_vpnaas.models.aaa.pki_installed', return_value=False):
            self.assertInvalid(Authentication(name='a', authentication_type='certificate'), 'certificate_ref', 'ca_ref')
            auth = Authentication(name='a', authentication_type='certificate', certificate_ref='CN=gw', ca_ref='CN=ca')
            auth.full_clean()
            self.assertEqual(auth.certificate, 'CN=gw')
            self.assertInvalid(
                Authentication(
                    name='b', authentication_type='certificate', certificate_ref='x', ca_ref='y', pki_certificate_id=1
                ),
                'pki_certificate_id',
            )

    def test_type_change_rejected_while_a_vpn_needs_it(self):
        vpn = make_vpn()
        auth = vpn.aaa.authentications.get()
        auth.authentication_type = 'certificate'
        certificate, ca = make_pki_certificate()
        auth.psk_ref, auth.pki_certificate_id, auth.pki_ca_id = None, certificate.pk, ca.pk
        self.assertInvalid(auth, 'authentication_type')


class AuthorizationTestCase(ValidationAssertions, TestCase):
    def test_cert_dn_must_be_a_regex(self):
        Authorization(name='a', cert_dn=r'C=DE, O=Example, OU=VPN, CN=.*').full_clean()
        self.assertInvalid(Authorization(name='a', cert_dn='CN=(unclosed'), 'cert_dn')

    def test_flags_default_off(self):
        authorization = Authorization(name='a')
        authorization.full_clean()
        self.assertFalse(authorization.ocsp or authorization.per_tunnel_rules or authorization.mobike)


class AccountingTestCase(TestCase):
    def test_links(self):
        from extras.models import ConfigContext, ConfigTemplate

        context = ConfigContext.objects.create(name='ctx', data={'radius': True})
        template = ConfigTemplate.objects.create(name='tpl', template_code='{{ x }}')
        accounting = Accounting(
            name='acct', rules='interim {{ 300 }}', config_context=context, config_template=template
        )
        accounting.full_clean()
        accounting.save()
        context.delete()
        accounting.refresh_from_db()
        self.assertIsNone(accounting.config_context)  # SET_NULL


class AAAProfileTestCase(ValidationAssertions, TestCase):
    def test_authentication_required(self):
        profile = AAAProfile(name='p', aaa_type='local')
        profile._m2m_values = {'authentications': []}
        self.assertInvalid(profile, 'authentications')

    def test_types(self):
        profile = make_aaa_profile(authentications=[make_authentication('a'), make_authentication('c', 'certificate')])
        self.assertEqual(profile.authentication_types, ['certificate', 'psk'])

    def test_authentications_must_match_vpns(self):
        vpn = make_vpn()
        profile = vpn.aaa
        profile._m2m_values = {'authentications': [make_authentication('cert', 'certificate')]}
        self.assertInvalid(profile, 'authentications')
