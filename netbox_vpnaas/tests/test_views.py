"""Edit forms through the real views: hidden fields are cleared, ordered fields keep the submitted order."""

from django.test import TestCase
from django.urls import reverse
from users.models import User

from netbox_vpnaas.forms import IKEPolicyForm, IKEProposalForm
from netbox_vpnaas.models import ComplianceBaseline, IKEPolicy, IKEProposal, IPsecPolicy, IPsecProfile

from .helpers import make_baseline, make_ike_policy, make_ike_proposal, make_ipsec_policy, make_ipsec_proposal


class ViewsTestCase(TestCase):
    def setUp(self):
        self.client.force_login(User.objects.create_superuser(username='ui-admin', password='x'))

    def post(self, name, data, *args):
        return self.client.post(reverse(f'plugins:netbox_vpnaas:{name}', args=args), data)

    def test_create_ike_proposal_clears_hidden_fields(self):
        response = self.post(
            'ikeproposal_add',
            {
                'name': 'ui-proposal',
                'ike_version': '2',
                'encryption_algorithm': 'chacha20-poly1305',
                'integrity_algorithm': 'hmac-sha256',  # hidden by the AEAD cipher -> dropped
                'prf_algorithm': 'prf-hmac-sha512',
                'key_exchange_method': '32',
                'addke1': '36',
                'addke3': '37',  # hidden while addke2 is empty -> dropped
                'lifetime_seconds': '28800',
            },
        )
        self.assertEqual(response.status_code, 302, response.content.decode()[:2000])
        proposal = IKEProposal.objects.get(name='ui-proposal')
        self.assertEqual(proposal.encryption_algorithm, 'chacha20-poly1305')
        self.assertEqual(proposal.key_exchange_method, 32)
        self.assertEqual(proposal.addke1, 36)
        self.assertIsNone(proposal.integrity_algorithm)
        self.assertIsNone(proposal.addke3)
        self.assertIs(proposal.addke1_optional, False)

    def test_invalid_ike_proposal_rerenders(self):
        response = self.post(
            'ikeproposal_add',
            {
                'name': 'bad',
                'ike_version': '2',
                'encryption_algorithm': 'aes-256-cbc',
                'key_exchange_method': '31',
                'lifetime_seconds': '28800',
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(IKEProposal.objects.filter(name='bad').exists())

    def test_ike_policy_keeps_proposal_order(self):
        a = make_ike_proposal('a')
        b = make_ike_proposal('b', key_exchange_method=20)
        response = self.post(
            'ikepolicy_add',
            {
                'name': 'ui-policy',
                'ike_version': '2',
                'proposals': [str(b.pk), str(a.pk)],
                'strict_proposals': 'on',
                'peer_auth_type': 'psk',
                'certificate_auth_method': 'digital-signature',  # hidden for PSK -> dropped
                'user_authentication': 'none',
            },
        )
        self.assertEqual(response.status_code, 302, response.content.decode()[:2000])
        policy = IKEPolicy.objects.get(name='ui-policy')
        self.assertEqual(policy.ordered_proposals, [b, a])
        self.assertIsNone(policy.certificate_auth_method)

        # Re-ordering through the edit view.
        response = self.post(
            'ikepolicy_edit',
            {
                'name': 'ui-policy',
                'ike_version': '2',
                'proposals': [str(a.pk), str(b.pk)],
                'peer_auth_type': 'psk',
                'user_authentication': 'none',
            },
            policy.pk,
        )
        self.assertEqual(response.status_code, 302, response.content.decode()[:2000])
        self.assertEqual(policy.ordered_proposals, [a, b])

    def test_ipsec_policy_form(self):
        esp = make_ipsec_proposal('esp')
        response = self.post(
            'ipsecpolicy_add',
            {'name': 'child', 'proposals': [str(esp.pk)], 'lifetime_seconds': '3600', 'replay_window': '64'},
        )
        self.assertEqual(response.status_code, 302, response.content.decode()[:2000])
        self.assertEqual(IPsecPolicy.objects.get().ordered_proposals, [esp])

    def test_duplicate_combination_rerenders(self):
        make_ike_proposal('first')
        response = self.post(
            'ikeproposal_add',
            {
                'name': 'second',
                'ike_version': '2',
                'encryption_algorithm': 'aes-256-gcm',
                'prf_algorithm': 'prf-hmac-sha384',
                'key_exchange_method': '31',
                'lifetime_seconds': '28800',
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn('already has exactly this combination', response.content.decode())

    def test_edit_form_renders_stored_order(self):
        proposal = make_ike_proposal('single', encryption_algorithm='chacha20-poly1305')
        html = str(IKEProposalForm(instance=proposal)['encryption_algorithm'])
        self.assertEqual(IKEProposalForm(instance=proposal).initial['encryption_algorithm'], 'chacha20-poly1305')
        self.assertRegex(html, r'value="chacha20-poly1305"\s+selected')
        self.assertNotIn('3des-cbc', html)  # forbidden values are never offered

        a = make_ike_proposal('a')
        b = make_ike_proposal('b', key_exchange_method=20)
        policy = make_ike_policy(proposals=[b, a])
        form = IKEPolicyForm(instance=policy)
        self.assertEqual(form.initial['proposals'], [b.pk, a.pk])
        html = str(form['proposals'])
        self.assertLess(html.index(f'value="{b.pk}"'), html.index(f'value="{a.pk}"'))

    def test_compliance_baseline_form_clears_hidden_fields(self):
        response = self.post(
            'compliancebaseline_add',
            {
                'name': 'ui-baseline',
                'applies_to': ['openvpn'],
                'minimum_security_status': 'acceptable',
                'allowed_encryption_algorithms': ['aes-256-gcm'],  # IPsec field, hidden -> dropped
                'require_pfs': 'on',  # hidden -> null
                'ovpn_min_tls_version': '1.3',
                'ovpn_allowed_tls_groups': ['X25519MLKEM768'],
            },
        )
        self.assertEqual(response.status_code, 302, response.content.decode()[:2000])
        baseline = ComplianceBaseline.objects.get(name='ui-baseline')
        self.assertIsNone(baseline.allowed_encryption_algorithms)
        self.assertIsNone(baseline.require_pfs)
        self.assertEqual(baseline.ovpn_min_tls_version, '1.3')
        self.assertEqual(baseline.ovpn_allowed_tls_groups, ['X25519MLKEM768'])

    def test_ipsec_profile_form(self):
        ike_policy = make_ike_policy(proposals=[make_ike_proposal('p', addke1=36)])
        child = make_ipsec_policy(proposals=[make_ipsec_proposal('esp')])
        baseline = make_baseline()
        response = self.post(
            'ipsecprofile_add',
            {
                'name': 'IPSEC-PQ-CERT-EAP',
                'ike_policy': ike_policy.pk,
                'ipsec_policy': child.pk,
                'compliance_baseline': baseline.pk,
                'target_platform': 'strongswan',
                'status': 'active',
            },
        )
        self.assertEqual(response.status_code, 302, response.content.decode()[:2000])
        profile = IPsecProfile.objects.get()
        self.assertEqual(profile.compliance_state, 'compliant')

        # An OpenVPN-only baseline is not offered and is rejected.
        openvpn = make_baseline('openvpn', applies_to=['openvpn'])
        response = self.post(
            'ipsecprofile_edit',
            {
                'name': 'IPSEC-PQ-CERT-EAP',
                'ike_policy': ike_policy.pk,
                'ipsec_policy': child.pk,
                'compliance_baseline': openvpn.pk,
                'target_platform': 'strongswan',
                'status': 'active',
            },
            profile.pk,
        )
        self.assertEqual(response.status_code, 200)
        profile.refresh_from_db()
        self.assertEqual(profile.compliance_baseline, baseline)
