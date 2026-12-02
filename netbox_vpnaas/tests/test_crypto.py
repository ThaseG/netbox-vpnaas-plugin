"""Choice metadata and proposal-string rendering (pure functions, no database)."""

from django.test import SimpleTestCase

from netbox_vpnaas import crypto
from netbox_vpnaas.choices import (
    EncryptionAlgorithmChoices,
    IntegrityAlgorithmChoices,
    KeyExchangeMethodChoices,
    SecurityStatusChoices,
)


class ChoiceMetadataTestCase(SimpleTestCase):
    def test_core_values_kept(self):
        # Rule 1.2: NetBox core values are kept 1:1.
        core = {
            'aes-128-cbc',
            'aes-128-gcm',
            'aes-192-cbc',
            'aes-192-gcm',
            'aes-256-cbc',
            'aes-256-gcm',
            '3des-cbc',
            'des-cbc',
        }
        self.assertTrue(core <= set(EncryptionAlgorithmChoices.values()))
        self.assertTrue(
            {'hmac-sha1', 'hmac-sha256', 'hmac-sha384', 'hmac-sha512', 'hmac-md5'}
            <= set(IntegrityAlgorithmChoices.values())
        )
        self.assertTrue(set(range(14, 35)) <= set(KeyExchangeMethodChoices.values()))

    def test_forbidden_never_offered(self):
        offered = {value for value, _ in EncryptionAlgorithmChoices.offered()}
        self.assertNotIn('3des-cbc', offered)
        self.assertNotIn('null', offered)
        self.assertIn('aes-256-gcm', offered)
        for value, _ in KeyExchangeMethodChoices.offered():
            self.assertNotEqual(KeyExchangeMethodChoices.get(value).status, SecurityStatusChoices.FORBIDDEN)

    def test_flags(self):
        self.assertIn(36, KeyExchangeMethodChoices.values_with('primary', 'pq'))
        self.assertNotIn(37, KeyExchangeMethodChoices.values_with('primary'))
        self.assertIn('aes-256-gmac', EncryptionAlgorithmChoices.values_with('aead'))
        self.assertNotIn('aes-256-gmac', EncryptionAlgorithmChoices.values_with('ike'))
        self.assertEqual(
            {v for v, _ in EncryptionAlgorithmChoices.offered('ike', 'ikev1')},
            {'aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc', 'aria-256', 'seed'},
        )

    def test_choices_carry_status_colors(self):
        self.assertEqual(EncryptionAlgorithmChoices.colors['aes-256-gcm'], 'green')
        self.assertEqual(EncryptionAlgorithmChoices.colors['3des-cbc'], 'red')


class RenderingTestCase(SimpleTestCase):
    def test_strongswan_ike_pq(self):
        self.assertEqual(
            crypto.strongswan_proposal(
                encryption=['aes-256-gcm'], prf=['prf-hmac-sha384'], key_exchange=[31], addke=[([36], False)]
            ),
            'aes256gcm16-prfsha384-x25519-ke1_mlkem768',
        )

    def test_strongswan_optional_addke_and_esn(self):
        self.assertEqual(
            crypto.strongswan_proposal(
                encryption=['aes-256-cbc'],
                integrity=['hmac-sha256'],
                key_exchange=[20],
                addke=[([36, 37], True)],
                esn='both',
            ),
            'aes256-sha256-ecp384-ke1_mlkem768-ke1_mlkem1024-ke1_none-esn-noesn',
        )

    def test_strongswan_unsupported(self):
        self.assertIsNone(crypto.strongswan_proposal(encryption=['aria-256'], integrity=['hmac-sha256']))

    def test_fortigate(self):
        self.assertEqual(
            crypto.fortigate_proposal(encryption=['aes-256-gcm', 'aes-128-gcm'], prf=['prf-hmac-sha384']),
            'aes256gcm-prfsha384 aes128gcm-prfsha384',
        )
        self.assertEqual(
            crypto.fortigate_proposal(encryption=['aes-256-cbc'], integrity=['hmac-sha256', 'hmac-sha384']),
            'aes256-sha256 aes256-sha384',
        )
        self.assertEqual(crypto.fortigate_proposal(encryption=['aes-256-gcm']), 'aes256gcm')
        self.assertIsNone(crypto.fortigate_proposal(encryption=['aes-256-ccm-16']))

    def test_pq(self):
        self.assertTrue(crypto.has_pq([31], [36]))
        self.assertFalse(crypto.has_pq([31, 20], None))
