"""Model validation: every allowed-combination rule from the security spec (Rule 1.3) and the computed fields."""

from django.core.exceptions import ValidationError
from django.db.models import ProtectedError
from django.test import TestCase

from netbox_vpnaas.choices import IKEVersionChoices, IPsecProtocolChoices, PeerAuthTypeChoices
from netbox_vpnaas.models import IKEPolicy, IKEProposal, IPsecPolicy, IPsecProposal

from .helpers import make_ike_policy, make_ike_proposal, make_ipsec_policy, make_ipsec_proposal


class ValidationAssertions:
    def assertInvalid(self, obj, *fields):
        with self.assertRaises(ValidationError) as ctx:
            obj.full_clean()
        for field in fields:
            self.assertIn(field, ctx.exception.message_dict, ctx.exception.message_dict)
        return ctx.exception.message_dict


def ike(**kwargs):
    data = {
        'name': 'p',
        'ike_version': IKEVersionChoices.VERSION_2,
        'encryption_algorithms': ['aes-256-gcm'],
        'prf_algorithms': ['prf-hmac-sha384'],
        'key_exchange_methods': [31],
    }
    data.update(kwargs)
    return IKEProposal(**data)


class IKEProposalTestCase(ValidationAssertions, TestCase):
    def test_valid_aead(self):
        ike().full_clean()

    def test_aead_hides_integrity(self):
        self.assertInvalid(ike(integrity_algorithms=['hmac-sha256']), 'integrity_algorithms')

    def test_non_aead_requires_integrity(self):
        self.assertInvalid(ike(encryption_algorithms=['aes-256-cbc']), 'integrity_algorithms')
        ike(encryption_algorithms=['aes-256-cbc'], integrity_algorithms=['hmac-sha256']).full_clean()

    def test_no_aead_mix(self):
        self.assertInvalid(
            ike(encryption_algorithms=['aes-256-gcm', 'aes-256-cbc'], integrity_algorithms=None),
            'encryption_algorithms',
        )

    def test_ikev2_requires_prf(self):
        self.assertInvalid(ike(prf_algorithms=None), 'prf_algorithms')

    def test_ikev1_rules(self):
        v1 = {
            'ike_version': IKEVersionChoices.VERSION_1,
            'encryption_algorithms': ['aes-256-cbc'],
            'integrity_algorithms': ['hmac-sha256'],
            'prf_algorithms': None,
            'key_exchange_methods': [20],
        }
        ike(**v1).full_clean()
        self.assertInvalid(ike(**{**v1, 'prf_algorithms': ['prf-hmac-sha256']}), 'prf_algorithms')
        self.assertInvalid(ike(**{**v1, 'addke1': [36]}), 'addke1')
        self.assertInvalid(ike(**{**v1, 'key_exchange_methods': [20, 21]}), 'key_exchange_methods')
        self.assertInvalid(ike(**{**v1, 'encryption_algorithms': ['aes-256-ctr']}), 'encryption_algorithms')
        self.assertInvalid(
            ike(**{**v1, 'encryption_algorithms': ['aes-256-gcm'], 'integrity_algorithms': None}),
            'encryption_algorithms',
        )

    def test_forbidden_rejected(self):
        self.assertInvalid(
            ike(encryption_algorithms=['3des-cbc'], integrity_algorithms=['hmac-md5']),
            'encryption_algorithms',
            'integrity_algorithms',
        )
        self.assertInvalid(ike(key_exchange_methods=[2]), 'key_exchange_methods')

    def test_mlkem1024_not_primary(self):
        self.assertInvalid(ike(key_exchange_methods=[37]), 'key_exchange_methods')
        ike(key_exchange_methods=[31], addke1=[37]).full_clean()

    def test_addke_chain_and_uniqueness(self):
        self.assertInvalid(ike(addke2=[36]), 'addke2')  # addke2 hidden while addke1 is empty
        self.assertInvalid(ike(addke1=[31]), 'addke1')  # already the primary group
        self.assertInvalid(ike(addke1=[36], addke2=[36]), 'addke2')
        self.assertInvalid(ike(addke1_optional=True), 'addke1_optional')

    def test_addke_optional_normalized(self):
        proposal = ike(addke1=[36], addke1_optional=None, addke2_optional=False)
        proposal.full_clean()
        self.assertIs(proposal.addke1_optional, False)  # visible -> defaults to False
        self.assertIsNone(proposal.addke2_optional)  # hidden -> null

    def test_computed(self):
        proposal = make_ike_proposal(addke1=[36])
        self.assertTrue(proposal.is_post_quantum)
        self.assertEqual(proposal.strongswan_proposal, 'aes256gcm16-prfsha384-x25519-ke1_mlkem768')
        self.assertEqual(proposal.fortigate_proposal, 'aes256gcm-prfsha384')
        self.assertFalse(make_ike_proposal('classic').is_post_quantum)

    def test_deprecated_warning(self):
        proposal = ike(encryption_algorithms=['aes-256-cbc'], integrity_algorithms=['hmac-sha1'])
        self.assertIn('Uses deprecated HMAC-SHA1-96.', proposal.warnings)

    def test_version_change_blocked_while_used(self):
        proposal = make_ike_proposal()
        make_ike_policy(proposals=[proposal])
        proposal.ike_version = IKEVersionChoices.VERSION_1
        proposal.prf_algorithms = None
        self.assertInvalid(proposal, 'ike_version')

    def test_delete_protected_while_used(self):
        proposal = make_ike_proposal()
        make_ike_policy(proposals=[proposal])
        with self.assertRaises(ProtectedError):
            proposal.delete()


class IKEPolicyTestCase(ValidationAssertions, TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.p1 = make_ike_proposal('p1')
        cls.p2 = make_ike_proposal('p2', addke1=[36])
        cls.v1 = make_ike_proposal(
            'v1',
            ike_version=IKEVersionChoices.VERSION_1,
            encryption_algorithms=['aes-256-cbc'],
            integrity_algorithms=['hmac-sha256'],
            key_exchange_methods=[20],
        )

    def policy(self, **kwargs):
        data = {
            'name': 'pol',
            'peer_auth_type': PeerAuthTypeChoices.CERTIFICATE,
            'certificate_auth_method': 'digital-signature',
            'signature_scheme': 'rsa-pss',
        }
        data.update(kwargs)
        return IKEPolicy(**data)

    def test_ordered_proposals(self):
        policy = make_ike_policy(proposals=[self.p2, self.p1])
        self.assertEqual(policy.ordered_proposals, [self.p2, self.p1])
        policy.set_proposals([self.p1, self.p2])
        self.assertEqual(policy.ordered_proposals, [self.p1, self.p2])
        self.assertEqual(policy.serialize_object()['proposals'], [self.p1.pk, self.p2.pk])

    def test_proposals_same_version(self):
        policy = self.policy()
        policy._pending_proposals = [self.p1, self.v1]
        self.assertInvalid(policy, 'ike_version')

    def test_ikev1(self):
        self.assertInvalid(self.policy(ike_version=IKEVersionChoices.VERSION_1), 'ike_mode')
        policy = self.policy(
            ike_version=IKEVersionChoices.VERSION_1,
            ike_mode='main',
            certificate_auth_method='rsa-signatures',
            signature_scheme='rsa-pkcs1',
        )
        policy.full_clean()
        policy.user_authentication = 'in-addition-to-peer-auth'
        self.assertInvalid(policy, 'user_authentication')
        self.assertInvalid(self.policy(ike_mode='main'), 'ike_mode')  # hidden for IKEv2
        self.assertInvalid(
            self.policy(
                ike_version=IKEVersionChoices.VERSION_1,
                ike_mode='main',
                certificate_auth_method='ecdsa-p384',
                signature_scheme='ecdsa',
            ),
            'certificate_auth_method',
        )

    def test_psk_hides_certificate_fields(self):
        self.policy(peer_auth_type='psk', certificate_auth_method=None, signature_scheme=None).full_clean()
        self.assertInvalid(self.policy(peer_auth_type='psk'), 'certificate_auth_method', 'signature_scheme')

    def test_certificate_requires_method_and_scheme(self):
        self.assertInvalid(
            self.policy(certificate_auth_method=None, signature_scheme=None),
            'certificate_auth_method',
            'signature_scheme',
        )

    def test_signature_scheme_rules(self):
        self.assertInvalid(
            self.policy(certificate_auth_method='ecdsa-p384', signature_scheme='ed25519'), 'signature_scheme'
        )
        self.policy(certificate_auth_method='ecdsa-p384', signature_scheme='ecdsa').full_clean()
        self.assertInvalid(
            self.policy(certificate_auth_method='rsa-signatures', signature_scheme='ecdsa'), 'signature_scheme'
        )
        self.assertInvalid(self.policy(signature_scheme='ml-dsa-65', signature_hash='sha2-384'), 'signature_hash')
        self.policy(signature_scheme='ml-dsa-65', signature_hash='identity').full_clean()
        self.assertInvalid(
            self.policy(certificate_auth_method='ecdsa-p384', signature_scheme='ecdsa', signature_hash='sha2-384'),
            'signature_hash',
        )

    def test_eap_only_requires_certificate(self):
        self.assertInvalid(
            self.policy(
                peer_auth_type='psk',
                certificate_auth_method=None,
                signature_scheme=None,
                user_authentication='replaces-remote-peer-auth',
            ),
            'user_authentication',
        )
        policy = self.policy(user_authentication='replaces-remote-peer-auth')
        policy.full_clean()
        self.assertTrue(policy.requires_user_authentication)
        self.assertEqual(policy.user_auth_transport, 'ikev2-eap')

    def test_ppk(self):
        policy = self.policy(ppk_enabled=True)
        policy.full_clean()
        self.assertIs(policy.ppk_required, True)  # default when visible
        self.assertTrue(policy.is_post_quantum)
        self.assertInvalid(self.policy(ppk_required=True), 'ppk_required')  # hidden while PPK is off

    def test_post_quantum_from_proposals(self):
        self.assertFalse(make_ike_policy('a', proposals=[self.p1, self.p2]).is_post_quantum)
        self.assertTrue(make_ike_policy('b', proposals=[self.p2]).is_post_quantum)

    def test_aggressive_psk_warning(self):
        policy = self.policy(
            ike_version=IKEVersionChoices.VERSION_1,
            ike_mode='aggressive',
            peer_auth_type='psk',
            certificate_auth_method=None,
            signature_scheme=None,
        )
        self.assertTrue(any('Aggressive' in w for w in policy.warnings))


def ipsec(**kwargs):
    data = {
        'name': 'e',
        'protocol': IPsecProtocolChoices.ESP,
        'encryption_algorithms': ['aes-256-gcm'],
        'pfs_key_exchange_methods': [31],
    }
    data.update(kwargs)
    return IPsecProposal(**data)


class IPsecProposalTestCase(ValidationAssertions, TestCase):
    def test_valid(self):
        ipsec().full_clean()
        ipsec(encryption_algorithms=['aes-256-cbc'], integrity_algorithms=['hmac-sha256']).full_clean()

    def test_ah(self):
        ipsec(protocol='ah', encryption_algorithms=None, integrity_algorithms=['hmac-sha256']).full_clean()
        self.assertInvalid(ipsec(protocol='ah'), 'encryption_algorithms', 'integrity_algorithms')

    def test_aead_hides_integrity(self):
        self.assertInvalid(ipsec(integrity_algorithms=['hmac-sha256']), 'integrity_algorithms')

    def test_gmac_allowed_for_esp_only(self):
        ipsec(encryption_algorithms=['aes-256-gmac']).full_clean()

    def test_null_forbidden(self):
        self.assertInvalid(
            ipsec(encryption_algorithms=['null'], integrity_algorithms=['hmac-sha256']), 'encryption_algorithms'
        )

    def test_addke_requires_pfs(self):
        self.assertInvalid(ipsec(pfs_key_exchange_methods=None, addke1=[36]), 'addke1')
        proposal = ipsec(addke1=[36], esn='esn')
        proposal.full_clean()
        self.assertTrue(proposal.is_post_quantum)
        self.assertEqual(proposal.strongswan_proposal, 'aes256gcm16-x25519-ke1_mlkem768-esn')

    def test_no_pfs_warning(self):
        self.assertTrue(any('No PFS' in w for w in ipsec(pfs_key_exchange_methods=None).warnings))

    def test_protocol_change_blocked_when_mixing(self):
        esp1 = make_ipsec_proposal('esp1')
        esp2 = make_ipsec_proposal('esp2')
        make_ipsec_policy(proposals=[esp1, esp2])
        esp2.protocol = 'ah'
        esp2.encryption_algorithms = None
        esp2.integrity_algorithms = ['hmac-sha256']
        self.assertInvalid(esp2, 'protocol')


class IPsecPolicyTestCase(ValidationAssertions, TestCase):
    def test_same_protocol(self):
        esp = make_ipsec_proposal('esp')
        ah = make_ipsec_proposal('ah', protocol='ah', integrity_algorithms=['hmac-sha256'])
        policy = IPsecPolicy(name='mixed')
        policy._pending_proposals = [esp, ah]
        self.assertInvalid(policy, 'proposals')

    def test_ordering_and_pq(self):
        a = make_ipsec_proposal('a', addke1=[36])
        b = make_ipsec_proposal('b', addke1=[37])
        policy = make_ipsec_policy(proposals=[b, a])
        self.assertEqual(policy.ordered_proposals, [b, a])
        self.assertTrue(policy.is_post_quantum)
        self.assertEqual(policy.protocol, 'esp')

    def test_replay_warning(self):
        self.assertTrue(IPsecPolicy(name='x', replay_window=0).warnings)
        self.assertFalse(IPsecPolicy(name='y').warnings)
