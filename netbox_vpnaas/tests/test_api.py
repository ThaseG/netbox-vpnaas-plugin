from django.test import TestCase
from django.urls import reverse
from rest_framework.test import APIClient
from users.models import User

from netbox_vpnaas.models import IKEPolicy, IKEProposal, IPsecPolicy, IPsecProfile

from .helpers import (
    make_baseline,
    make_ike_policy,
    make_ike_proposal,
    make_ipsec_policy,
    make_ipsec_profile,
    make_ipsec_proposal,
)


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
                'encryption_algorithm': 'aes-256-gcm',
                'prf_algorithm': 'prf-hmac-sha384',
                'key_exchange_method': 31,
                'addke1': 36,
                'optional': {'source': 'ci'},
            },
        )
        self.assertEqual(response.status_code, 201, response.content)
        body = response.json()
        self.assertEqual(body['ike_version']['value'], 2)
        self.assertEqual(body['encryption_algorithm']['value'], 'aes-256-gcm')
        self.assertEqual(body['key_exchange_method'], {'value': 31, 'label': 'Group 31 (Curve25519)'})
        self.assertEqual(body['addke1']['value'], 36)
        self.assertIsNone(body['addke2'])
        self.assertTrue(body['is_post_quantum'])
        self.assertEqual(body['strongswan_proposal'], 'aes256gcm16-prfsha384-x25519-ke1_mlkem768')
        self.assertIs(body['addke1_optional'], False)
        self.assertIsNone(body['integrity_algorithm'])

    def test_list_rejected(self):
        """One proposal = one combination: lists are not accepted any more."""
        response = self.post(
            'ikeproposal',
            {
                'name': 'list',
                'encryption_algorithm': ['aes-256-gcm', 'aes-128-gcm'],
                'prf_algorithm': 'prf-hmac-sha384',
                'key_exchange_method': 31,
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn('encryption_algorithm', response.json())

    def test_duplicate_combination_rejected(self):
        make_ike_proposal('first')
        response = self.post(
            'ikeproposal',
            {
                'name': 'second',
                'encryption_algorithm': 'aes-256-gcm',
                'prf_algorithm': 'prf-hmac-sha384',
                'key_exchange_method': 31,
            },
        )
        self.assertEqual(response.status_code, 400, response.content)
        self.assertIn('first', str(response.json()))

    def test_hidden_field_rejected(self):
        response = self.post(
            'ikeproposal',
            {
                'name': 'bad',
                'encryption_algorithm': 'aes-256-gcm',
                'integrity_algorithm': 'hmac-sha256',
                'prf_algorithm': 'prf-hmac-sha384',
                'key_exchange_method': 31,
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn('integrity_algorithm', response.json())
        self.assertFalse(IKEProposal.objects.exists())

    def test_forbidden_rejected(self):
        response = self.post(
            'ikeproposal',
            {
                'name': 'legacy',
                'encryption_algorithm': '3des-cbc',
                'integrity_algorithm': 'hmac-sha1',
                'prf_algorithm': 'prf-hmac-sha1',
                'key_exchange_method': 2,
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            set(response.json()) & {'encryption_algorithm', 'key_exchange_method'},
            {'encryption_algorithm', 'key_exchange_method'},
        )

    def test_filter(self):
        make_ike_proposal('gcm')
        make_ike_proposal('cbc', encryption_algorithm='aes-256-cbc', integrity_algorithm='hmac-sha256')
        response = self.client.get(api_url('ikeproposal-list'), {'encryption_algorithm': 'aes-256-cbc'})
        self.assertEqual([r['name'] for r in response.json()['results']], ['cbc'])


class IKEPolicyAPITestCase(APITestCase):
    @classmethod
    def setUpTestData(cls):
        cls.a = make_ike_proposal('a')
        cls.b = make_ike_proposal('b', addke1=36)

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
            encryption_algorithm='aes-256-cbc',
            integrity_algorithm='hmac-sha256',
            key_exchange_method=20,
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
        esp = make_ipsec_proposal('esp', addke1=36)
        response = self.post(
            'ipsecproposal',
            {'name': 'ah', 'protocol': 'ah', 'integrity_algorithm': 'hmac-sha256', 'pfs_key_exchange_method': 20},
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


class ComplianceBaselineAPITestCase(APITestCase):
    def test_create_with_defaults(self):
        response = self.post(
            'compliancebaseline',
            {'name': 'Compliance-PQ-2026', 'applies_to': ['ipsec'], 'allowed_key_exchange_methods': [31, 36]},
        )
        self.assertEqual(response.status_code, 201, response.content)
        body = response.json()
        self.assertEqual(body['minimum_security_status']['value'], 'acceptable')
        self.assertIs(body['require_pfs'], True)
        self.assertIs(body['allow_ikev1'], False)
        self.assertIsNone(body['ovpn_min_tls_version'])

    def test_hidden_field_rejected(self):
        response = self.post(
            'compliancebaseline',
            {'name': 'b', 'applies_to': ['openvpn'], 'allowed_encryption_algorithms': ['aes-256-gcm']},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn('allowed_encryption_algorithms', response.json())

    def test_filter_applies_to(self):
        make_baseline('ipsec-only')
        make_baseline('openvpn-only', applies_to=['openvpn'])
        response = self.client.get(api_url('compliancebaseline-list'), {'applies_to': 'ipsec'})
        self.assertEqual([r['name'] for r in response.json()['results']], ['ipsec-only'])


class IPsecProfileAPITestCase(APITestCase):
    @classmethod
    def setUpTestData(cls):
        cls.ike_policy = make_ike_policy('ikev2-cert-eap-pq', proposals=[make_ike_proposal('pq', addke1=36)])
        cls.ipsec_policy = make_ipsec_policy('child-aead-pq-1h', proposals=[make_ipsec_proposal('esp', addke1=36)])
        cls.baseline = make_baseline(require_post_quantum=True)

    def test_create_read_only_computed(self):
        response = self.post(
            'ipsecprofile',
            {
                'name': 'IPSEC-PQ-CERT-EAP',
                'ike_policy': self.ike_policy.pk,
                'ipsec_policy': self.ipsec_policy.pk,
                'compliance_baseline': self.baseline.pk,
                'target_platform': 'strongswan',
                'status': 'active',
                'compliance_state': 'non-compliant',  # read-only: ignored
                'used_by': 5,  # read-only: ignored
            },
        )
        self.assertEqual(response.status_code, 201, response.content)
        body = response.json()
        self.assertEqual(body['compliance_state']['value'], 'compliant')
        self.assertEqual(body['compliance_findings'], [])
        self.assertIsNotNone(body['last_evaluated'])
        self.assertTrue(body['is_post_quantum'])
        self.assertEqual(body['peer_auth_type'], 'certificate')
        self.assertFalse(body['requires_user_authentication'])
        self.assertIsNone(body['user_auth_transport'])
        self.assertEqual(body['used_by'], 0)
        self.assertEqual(body['ike_policy']['id'], self.ike_policy.pk)

    def test_platform_rejected(self):
        ah = make_ipsec_proposal('ah', protocol='ah', integrity_algorithm='hmac-sha256', pfs_key_exchange_method=20)
        child = make_ipsec_policy('child-ah', proposals=[ah])
        response = self.post(
            'ipsecprofile',
            {'name': 'fg', 'ike_policy': self.ike_policy.pk, 'ipsec_policy': child.pk, 'target_platform': 'fortigate'},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn('target_platform', response.json())
        self.assertFalse(IPsecProfile.objects.exists())

    def test_policy_delete_conflict(self):
        make_ipsec_profile(ike_policy=self.ike_policy, ipsec_policy=self.ipsec_policy)
        response = self.client.delete(api_url('ikepolicy-detail', self.ike_policy.pk))
        self.assertEqual(response.status_code, 409)

    def test_filter_compliance_state(self):
        make_ipsec_profile(
            'evaluated', ike_policy=self.ike_policy, ipsec_policy=self.ipsec_policy, compliance_baseline=self.baseline
        )
        make_ipsec_profile('plain', ike_policy=self.ike_policy, ipsec_policy=self.ipsec_policy)
        response = self.client.get(api_url('ipsecprofile-list'), {'compliance_state': 'not-evaluated'})
        self.assertEqual([r['name'] for r in response.json()['results']], ['plain'])


class VPNAPITestCase(APITestCase):
    @classmethod
    def setUpTestData(cls):
        from .helpers import make_aaa_profile, make_authentication, make_connection_profile, make_openvpn_profile

        cls.cp = make_connection_profile()
        cls.aaa = make_aaa_profile(authentications=[make_authentication('psk')])
        policy = make_ike_policy('psk-ike', proposals=[make_ike_proposal('psk-p')], peer_auth_type='psk')
        cls.ipsec = make_ipsec_profile('IPSEC-PSK', ike_policy=policy)
        cls.ovpn = make_openvpn_profile()

    def test_security_profile_by_id_follows_protocol(self):
        response = self.post(
            'vpn', {'name': 'VPN1', 'cp': self.cp.pk, 'aaa': self.aaa.pk, 'security_profile': self.ipsec.pk}
        )
        self.assertEqual(response.status_code, 201, response.content)
        body = response.json()
        self.assertEqual(body['security_profile']['id'], self.ipsec.pk)
        self.assertEqual(body['security_profile']['type'], 'ipsec')
        self.assertNotIn('ipsec_profile', body)  # one field in the API

    def test_security_profile_type_mismatch(self):
        response = self.post(
            'vpn',
            {
                'name': 'VPN1',
                'cp': self.cp.pk,
                'aaa': self.aaa.pk,
                'security_profile': {'type': 'openvpn', 'id': self.ovpn.pk},
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn('security_profile', response.json())

    def test_security_profile_required(self):
        response = self.post('vpn', {'name': 'VPN1', 'cp': self.cp.pk, 'aaa': self.aaa.pk})
        self.assertEqual(response.status_code, 400)
        self.assertIn('security_profile', response.json())

    def test_protected_profile_delete_conflict(self):
        self.post('vpn', {'name': 'VPN1', 'cp': self.cp.pk, 'aaa': self.aaa.pk, 'security_profile': self.ipsec.pk})
        response = self.client.delete(api_url('ipsecprofile-detail', self.ipsec.pk))
        self.assertEqual(response.status_code, 409)


class ConnectionAPITestCase(APITestCase):
    def test_connection_profile_and_gateway(self):
        from .helpers import make_device, make_ip, make_prefix

        network = make_prefix('10.60.0.0/24')
        response = self.post(
            'connectionprofile',
            {'name': 'cp', 'connection_type': 'remote-access', 'protocol': 'openvpn', 'remote_networks': [network.pk]},
        )
        self.assertEqual(response.status_code, 201, response.content)
        cp_id = response.json()['id']
        # Site-to-site needs host remote gateway IPs.
        response = self.post(
            'connectionprofile',
            {
                'name': 's2s',
                'connection_type': 'site-to-site',
                'protocol': 'ipsec',
                'routing': 'static',
                'remote_networks': [network.pk],
                'remote_gateways': [make_ip('203.0.113.0/24').pk],
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn('remote_gateways', response.json())

        device = make_device('gw-dev', platform='strongswan')
        response = self.post(
            'vpngateway',
            {'name': 'gw', 'profile': cp_id, 'device': device.pk, 'vpn_subnets': [make_prefix('10.99.0.0/24').pk]},
        )
        self.assertEqual(response.status_code, 400)  # not a remote network of the profile
        interface = device.interfaces.get()
        ip = make_ip('198.51.100.7/32', assigned_to=interface)
        response = self.post(
            'vpngateway',
            {
                'name': 'gw',
                'profile': cp_id,
                'device': device.pk,
                'interface': interface.pk,
                'vpn_subnets': [network.pk],
            },
        )
        self.assertEqual(response.status_code, 201, response.content)
        self.assertEqual(response.json()['platform']['slug'], 'strongswan')
        self.assertEqual(response.json()['ip_address']['id'], ip.pk)  # the interface's only IP, pre-selected


class AAAAPITestCase(APITestCase):
    def test_authentication_psk_reference_only(self):
        response = self.post('authentication', {'name': 'psk', 'authentication_type': 'psk', 'psk_ref': 'plain-secret'})
        self.assertEqual(response.status_code, 400)
        response = self.post(
            'authentication',
            {'name': 'psk', 'authentication_type': 'psk', 'psk_ref': 'https://vault.example.com/v1/psk'},
        )
        self.assertEqual(response.status_code, 201, response.content)

    def test_certificate_from_plugin(self):
        from .helpers import make_pki_certificate

        certificate, ca = make_pki_certificate()
        response = self.post(
            'authentication',
            {
                'name': 'cert',
                'authentication_type': 'certificate',
                'pki_certificate_id': certificate.pk,
                'pki_ca_id': ca.pk,
            },
        )
        self.assertEqual(response.status_code, 201, response.content)
        self.assertEqual(response.json()['certificate']['display'], str(certificate))
        auth_id = response.json()['id']
        response = self.post('aaaprofile', {'name': 'aaa', 'aaa_type': 'radius', 'authentications': [auth_id]})
        self.assertEqual(response.status_code, 201, response.content)
        response = self.post('aaaprofile', {'name': 'empty', 'aaa_type': 'local', 'authentications': []})
        self.assertEqual(response.status_code, 400)
