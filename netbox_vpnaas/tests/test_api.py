from django.test import TestCase
from django.urls import reverse
from rest_framework.test import APIClient
from users.models import User

from netbox_vpnaas.models import IKEPolicy, IKEProposal, IPsecPolicy

from .helpers import make_ike_policy, make_ike_proposal, make_ipsec_proposal


def api_url(name, *args):
    return reverse(f'plugins-api:netbox_vpnaas-api:{name}', args=args)


class APITestCase(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(User.objects.create_superuser(username='api-admin', password='x'))

    def post(self, name, data):
        return self.client.post(api_url(f'{name}-list'), data, format='json')


class IKEProposalAPITestCase(APITestCase):
    def test_create_pq_proposal(self):
        response = self.post(
            'ikeproposal',
            {
                'name': 'ike-aes256gcm-prfsha384-x25519-mlkem768',
                'ike_version': 2,
                'encryption_algorithms': ['aes-256-gcm', 'chacha20-poly1305'],
                'prf_algorithms': ['prf-hmac-sha384'],
                'key_exchange_methods': [31, 20],
                'addke1': [36],
                'optional': {'source': 'ci'},
            },
        )
        self.assertEqual(response.status_code, 201, response.content)
        body = response.json()
        self.assertEqual(body['ike_version']['value'], 2)
        self.assertEqual(body['encryption_algorithms'], ['aes-256-gcm', 'chacha20-poly1305'])  # order kept
        self.assertEqual(body['key_exchange_methods'], [31, 20])
        self.assertTrue(body['is_post_quantum'])
        self.assertEqual(
            body['strongswan_proposal'], 'aes256gcm16-chacha20poly1305-prfsha384-x25519-ecp384-ke1_mlkem768'
        )
        self.assertIs(body['addke1_optional'], False)
        self.assertIsNone(body['integrity_algorithms'])

    def test_hidden_field_rejected(self):
        response = self.post(
            'ikeproposal',
            {
                'name': 'bad',
                'encryption_algorithms': ['aes-256-gcm'],
                'integrity_algorithms': ['hmac-sha256'],
                'prf_algorithms': ['prf-hmac-sha384'],
                'key_exchange_methods': [31],
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn('integrity_algorithms', response.json())
        self.assertFalse(IKEProposal.objects.exists())

    def test_forbidden_rejected(self):
        response = self.post(
            'ikeproposal',
            {
                'name': 'legacy',
                'encryption_algorithms': ['3des-cbc'],
                'integrity_algorithms': ['hmac-sha1'],
                'prf_algorithms': ['prf-hmac-sha1'],
                'key_exchange_methods': [2],
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            set(response.json()) & {'encryption_algorithms', 'key_exchange_methods'},
            {'encryption_algorithms', 'key_exchange_methods'},
        )

    def test_filter(self):
        make_ike_proposal('gcm')
        make_ike_proposal('cbc', encryption_algorithms=['aes-256-cbc'], integrity_algorithms=['hmac-sha256'])
        response = self.client.get(api_url('ikeproposal-list'), {'encryption_algorithm': 'aes-256-cbc'})
        self.assertEqual([r['name'] for r in response.json()['results']], ['cbc'])


class IKEPolicyAPITestCase(APITestCase):
    @classmethod
    def setUpTestData(cls):
        cls.a = make_ike_proposal('a')
        cls.b = make_ike_proposal('b', addke1=[36])

    def test_create_with_ordered_proposals(self):
        response = self.post(
            'ikepolicy',
            {
                'name': 'ikev2-cert-eap-pq',
                'proposals': [self.b.pk, self.a.pk],
                'peer_auth_type': 'certificate',
                'certificate_auth_method': 'digital-signature',
                'signature_scheme': 'rsa-pss',
                'signature_hash': 'sha2-384',
                'user_authentication': 'replaces-remote-peer-auth',
            },
        )
        self.assertEqual(response.status_code, 201, response.content)
        body = response.json()
        self.assertEqual([p['id'] for p in body['proposals']], [self.b.pk, self.a.pk])
        self.assertTrue(body['requires_user_authentication'])
        self.assertEqual(body['user_auth_transport'], 'ikev2-eap')
        self.assertFalse(body['is_post_quantum'])
        policy = IKEPolicy.objects.get()
        self.assertEqual(policy.ordered_proposals, [self.b, self.a])

    def test_reorder_with_patch(self):
        policy = make_ike_policy(proposals=[self.a, self.b])
        response = self.client.patch(api_url('ikepolicy-detail', policy.pk), {'proposals': [self.b.pk]}, format='json')
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(policy.ordered_proposals, [self.b])
        self.assertTrue(response.json()['is_post_quantum'])

    def test_patch_without_proposals_keeps_them(self):
        policy = make_ike_policy(proposals=[self.b, self.a])
        response = self.client.patch(api_url('ikepolicy-detail', policy.pk), {'description': 'x'}, format='json')
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(policy.ordered_proposals, [self.b, self.a])

    def test_proposal_version_mismatch(self):
        v1 = make_ike_proposal(
            'v1',
            ike_version=1,
            encryption_algorithms=['aes-256-cbc'],
            integrity_algorithms=['hmac-sha256'],
            key_exchange_methods=[20],
        )
        response = self.post(
            'ikepolicy',
            {
                'name': 'mixed',
                'proposals': [self.a.pk, v1.pk],
                'certificate_auth_method': 'digital-signature',
                'signature_scheme': 'rsa-pss',
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(IKEPolicy.objects.exists())

    def test_psk_with_certificate_fields_rejected(self):
        response = self.post(
            'ikepolicy',
            {'name': 'psk', 'proposals': [self.a.pk], 'peer_auth_type': 'psk', 'signature_scheme': 'rsa-pss'},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn('signature_scheme', response.json())


class IPsecAPITestCase(APITestCase):
    def test_policy_round_trip(self):
        esp = make_ipsec_proposal('esp', addke1=[36])
        response = self.post(
            'ipsecproposal',
            {'name': 'ah', 'protocol': 'ah', 'integrity_algorithms': ['hmac-sha256'], 'pfs_key_exchange_methods': [20]},
        )
        self.assertEqual(response.status_code, 201, response.content)
        ah_id = response.json()['id']
        response = self.post('ipsecpolicy', {'name': 'mixed', 'proposals': [esp.pk, ah_id]})
        self.assertEqual(response.status_code, 400)
        response = self.post('ipsecpolicy', {'name': 'child', 'proposals': [esp.pk], 'replay_window': 1024})
        self.assertEqual(response.status_code, 201, response.content)
        body = response.json()
        self.assertTrue(body['is_post_quantum'])
        self.assertEqual(body['replay_window'], 1024)
        self.assertEqual(IPsecPolicy.objects.get().ordered_proposals, [esp])
