"""
Every web page of the plugin, rendered against data that exercises every value a column can hold.

The other view tests check behaviour; this module only makes sure nothing crashes while
rendering (a KeyError in a column, a template typo, a missing select_related, ...). Django's
test client re-raises any exception a view throws, so a broken page fails with its traceback.

It is deliberately generic, so new code is covered without touching this file:

- every URL in netbox_vpnaas/urls.py is requested, for every object of that URL's model;
- every list is rendered with ALL its columns switched on (not just the default ones), as the
  HTMX table refresh, and as both CSV exports.

What has to be kept up to date is the fixture data: when a model gets a new field or choice,
add an object that uses it in setUpTestData — and new models go into MODELS / LISTS / FILTERS.
"""

import copy

from django.db.models.deletion import Collector, ProtectedError
from django.test import TestCase
from django.urls import URLPattern, URLResolver, reverse
from extras.models import ConfigContext, ConfigTemplate, Tag
from users.models import User

from netbox_vpnaas import navigation, tables, urls
from netbox_vpnaas.choices import IKEVersionChoices
from netbox_vpnaas.models import (
    VPN,
    AAAProfile,
    Accounting,
    Authentication,
    Authorization,
    ComplianceBaseline,
    ConnectionProfile,
    IKEPolicy,
    IKEProposal,
    IPsecPolicy,
    IPsecProfile,
    IPsecProposal,
    OpenVPNDataChannelProfile,
    OpenVPNProfile,
    OpenVPNTLSProfile,
    VPNGateway,
    VPNService,
)

from .helpers import (
    make_aaa_profile,
    make_authentication,
    make_baseline,
    make_connection_profile,
    make_data_channel_profile,
    make_device,
    make_gateway,
    make_ike_policy,
    make_ike_proposal,
    make_ip,
    make_ipsec_policy,
    make_ipsec_profile,
    make_ipsec_proposal,
    make_openvpn_profile,
    make_prefix,
    make_tls_profile,
    make_vm,
    make_vpn,
    make_vpn_service,
    validated,
)

# URL name prefix -> model.
MODELS = {
    'ikeproposal': IKEProposal,
    'ikepolicy': IKEPolicy,
    'ipsecproposal': IPsecProposal,
    'ipsecpolicy': IPsecPolicy,
    'compliancebaseline': ComplianceBaseline,
    'ipsecprofile': IPsecProfile,
    'openvpntlsprofile': OpenVPNTLSProfile,
    'openvpndatachannelprofile': OpenVPNDataChannelProfile,
    'openvpnprofile': OpenVPNProfile,
    'authentication': Authentication,
    'authorization': Authorization,
    'accounting': Accounting,
    'aaaprofile': AAAProfile,
    'connectionprofile': ConnectionProfile,
    'vpngateway': VPNGateway,
    'vpn': VPN,
    'vpnservice': VPNService,
}

# Views that only accept POST; a GET redirects back to the object.
POST_ONLY = {'vpnservice_action'}

# List view URL name -> its table.
LISTS = {
    'ikeproposal_list': tables.IKEProposalTable,
    'ikepolicy_list': tables.IKEPolicyTable,
    'ipsecproposal_list': tables.IPsecProposalTable,
    'ipsecpolicy_list': tables.IPsecPolicyTable,
    'compliancebaseline_list': tables.ComplianceBaselineTable,
    'ipsecprofile_list': tables.IPsecProfileTable,
    'openvpntlsprofile_list': tables.OpenVPNTLSProfileTable,
    'openvpndatachannelprofile_list': tables.OpenVPNDataChannelProfileTable,
    'openvpnprofile_list': tables.OpenVPNProfileTable,
    'authentication_list': tables.AuthenticationTable,
    'authorization_list': tables.AuthorizationTable,
    'accounting_list': tables.AccountingTable,
    'aaaprofile_list': tables.AAAProfileTable,
    'connectionprofile_list': tables.ConnectionProfileTable,
    'vpngateway_list': tables.VPNGatewayTable,
    'vpn_list': tables.VPNTable,
    'vpnservice_list': tables.VPNServiceTable,
}

# A few filtered lists per view, so the filter forms render with values selected.
FILTERS = {
    'ikeproposal_list': [
        {'ike_version': [1, 2]},
        {'encryption_algorithm': ['aes-256-gcm', 'aes-256-cbc']},
        {'key_exchange_method': [31, 20]},
        {'additional_key_exchange_method': [36, 37]},
        {'q': 'ike'},
    ],
    'ikepolicy_list': [
        {'ike_version': [1]},
        {'peer_auth_type': ['psk', 'certificate']},
        {'user_authentication': ['replaces-remote-peer-auth']},
        {'q': 'pol'},
    ],
    'ipsecproposal_list': [
        {'protocol': ['esp', 'ah']},
        {'esn': ['both']},
        {'pfs_key_exchange_method': [31]},
        {'additional_key_exchange_method': [36]},
        {'q': 'esp'},
    ],
    'ipsecpolicy_list': [
        {'strict_proposals': 'false'},
        {'q': 'child'},
    ],
    'compliancebaseline_list': [
        {'applies_to': ['ipsec', 'openvpn']},
        {'minimum_security_status': ['recommended']},
        {'require_post_quantum': 'true'},
        {'allow_ikev1': 'true'},
        {'q': 'base'},
    ],
    'openvpntlsprofile_list': [
        {'crypto_library': ['openssl-3.5', 'openssl-3.0']},
        {'tls_version_min': ['1.2']},
        {'tls_group': ['X25519MLKEM768']},
        {'control_channel_wrapping': ['tls-auth', 'none']},
        {'q': 'tls'},
    ],
    'openvpndatachannelprofile_list': [{'data_cipher': ['AES-256-CBC']}, {'dco': 'false'}, {'q': 'dc'}],
    'openvpnprofile_list': [
        {'status': ['active']},
        {'client_certificate': ['optional']},
        {'compliance_state': ['compliant', 'non-compliant', 'not-evaluated']},
        {'q': 'ovpn'},
    ],
    'authentication_list': [{'authentication_type': ['psk', 'certificate']}, {'q': 'auth'}],
    'authorization_list': [{'ocsp': 'true'}, {'mobike': 'false'}, {'q': 'authz'}],
    'accounting_list': [{'q': 'acct'}],
    'aaaprofile_list': [{'aaa_type': ['local', 'radius']}, {'q': 'aaa'}],
    'connectionprofile_list': [
        {'connection_type': ['site-to-site']},
        {'protocol': ['openvpn']},
        {'routing': ['static', 'dynamic']},
        {'q': 'cp'},
    ],
    'vpngateway_list': [{'endpoint_type': ['virtual-machine']}, {'q': 'gw'}],
    'vpn_list': [{'q': 'VPN'}],
    'vpnservice_list': [{'q': 'Service'}],
    'ipsecprofile_list': [
        {'status': ['active', 'retired']},
        {'target_platform': ['fortigate']},
        {'compliance_state': ['compliant', 'non-compliant', 'not-evaluated']},
        {'q': 'prof'},
    ],
}


def body(response):
    """Content of a normal or a streamed (CSV export) response."""
    if response.streaming:
        return b''.join(response.streaming_content).decode()
    return response.content.decode()


def is_protected(obj):
    """True when a PROTECT foreign key still points at obj (e.g. a proposal in a policy, a profile in a VPN)."""
    try:
        Collector(using='default').collect([obj])
    except ProtectedError:
        return True
    return False


def walk(patterns, needs_pk=False):
    """Yield (url name, needs a pk) for every named URL, following include()s."""
    for pattern in patterns:
        has_pk = needs_pk or '<int:pk>' in str(pattern.pattern)
        if isinstance(pattern, URLResolver):
            yield from walk(pattern.url_patterns, has_pk)
        elif isinstance(pattern, URLPattern) and pattern.name:
            yield pattern.name, has_pk


class PagesTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        tag = Tag.objects.create(name='Demo', slug='demo')

        # IKE proposals: AEAD + PQ with every ADDKE slot, non-AEAD, IKEv1, unsupported on both platforms.
        full = make_ike_proposal(
            'ike-full',
            encryption_algorithm='chacha20-poly1305',
            prf_algorithm='prf-hmac-sha512',
            key_exchange_method=31,
            addke1=36,
            addke1_optional=True,
            addke2=37,
            addke3=35,
            addke4=32,
            addke5=21,
            addke6=30,
            addke7=29,
            rekey_jitter_seconds=1800,
            optional={'source': 'test', 'nested': {'list': [1, 2]}},
            description='Fully populated',
            comments='**Markdown** comment',
        )
        full.tags.set([tag])
        cbc = make_ike_proposal(
            'ike-cbc',
            encryption_algorithm='aes-256-cbc',
            integrity_algorithm='hmac-sha1',
            prf_algorithm='prf-hmac-sha1',
            key_exchange_method=14,
        )
        v1 = make_ike_proposal(
            'ike-v1',
            ike_version=IKEVersionChoices.VERSION_1,
            encryption_algorithm='aria-256',
            integrity_algorithm='hmac-sha256',
            key_exchange_method=20,
        )

        # IKE policies: certificate + EAP + PPK, PSK, IKEv1 aggressive (warning), no proposals at all.
        cert = make_ike_policy(
            'pol-cert-eap-ppk',
            proposals=[full, cbc],
            certificate_auth_method='digital-signature',
            signature_scheme='ml-dsa-65',
            signature_hash='identity',
            user_authentication='replaces-remote-peer-auth',
            ppk_enabled=True,
            reauth_time_seconds=0,
            optional={'k': 'v'},
            description='x',
        )
        cert.tags.set([tag])
        make_ike_policy(
            'pol-psk', proposals=[cbc], peer_auth_type='psk', user_authentication='in-addition-to-peer-auth'
        )
        make_ike_policy(
            'pol-v1',
            proposals=[v1],
            ike_version=IKEVersionChoices.VERSION_1,
            ike_mode='aggressive',
            peer_auth_type='psk',
        )
        make_ike_policy(
            'pol-empty', strict_proposals=False, certificate_auth_method='ecdsa-p384', signature_scheme='ecdsa'
        )

        # IPsec proposals: AEAD + PQ, non-AEAD + ESN both, AH, no PFS.
        esp_pq = make_ipsec_proposal(
            'esp-pq', addke1=36, addke1_optional=True, addke2=37, esn='esn', description='x', optional={'k': 'v'}
        )
        esp_pq.tags.set([tag])
        esp_cbc = make_ipsec_proposal(
            'esp-cbc',
            encryption_algorithm='camellia-256-cbc',
            integrity_algorithm='aes-xcbc-96',
            esn='both',
        )
        ah = make_ipsec_proposal('ah', protocol='ah', integrity_algorithm='hmac-sha512')
        make_ipsec_proposal('esp-nopfs', pfs_key_exchange_method=None)

        child = make_ipsec_policy(
            'child-full',
            proposals=[esp_pq, esp_cbc],
            lifetime_kilobytes=1000000,
            lifetime_packets=0,
            rekey_jitter_seconds=360,
            replay_window=1024,
            tfc_padding=0,
            optional={'k': 'v'},
            comments='c',
        )
        child.tags.set([tag])
        child_ah = make_ipsec_policy('child-ah', proposals=[ah], replay_window=0, strict_proposals=False)
        make_ipsec_policy('child-empty')

        # Compliance baselines: both protocols with every list filled, IPsec only (IKEv1 allowed), OpenVPN only.
        strict = make_baseline(
            'base-strict',
            applies_to=['ipsec', 'openvpn'],
            reference='BSI TR-02102-3',
            version='1.0',
            minimum_security_status='recommended',
            require_post_quantum=True,
            allowed_peer_auth_types=['certificate'],
            require_user_authentication=True,
            allowed_encryption_algorithms=['aes-256-gcm'],
            allowed_integrity_algorithms=['hmac-sha384'],
            allowed_prf_algorithms=['prf-hmac-sha384'],
            allowed_key_exchange_methods=[31, 36],
            allowed_authentication_methods=['digital-signature'],
            max_ike_lifetime=3600,
            max_child_lifetime=1800,
            ovpn_min_tls_version='1.3',
            ovpn_allowed_data_ciphers=['AES-256-GCM'],
            ovpn_allowed_tls_groups=['X25519MLKEM768'],
            ovpn_required_wrapping=['tls-crypt-v2'],
            ovpn_max_reneg_seconds=3600,
            optional={'k': 'v'},
            comments='c',
        )
        strict.tags.set([tag])
        legacy = make_baseline('base-legacy', allow_ikev1=True, require_pfs=False)
        make_baseline('base-openvpn', applies_to=['openvpn'])

        # IPsec profiles: non-compliant with findings, compliant IKEv1, not evaluated on FortiGate (warning).
        profile = make_ipsec_profile(
            'prof-strict', ike_policy=cert, ipsec_policy=child, compliance_baseline=strict, status='active'
        )
        profile.tags.set([tag])
        make_ipsec_profile(
            'prof-v1',
            ike_policy=IKEPolicy.objects.get(name='pol-v1'),
            ipsec_policy=child_ah,
            compliance_baseline=legacy,
        )
        fg_child = make_ipsec_policy(
            'child-fg', proposals=[make_ipsec_proposal('esp-fg', pfs_key_exchange_method=20)], lifetime_packets=10
        )
        fg_ike = make_ike_policy('pol-fg', proposals=[make_ike_proposal('ike-fg', key_exchange_method=20)])
        make_ipsec_profile(
            'prof-fg', ike_policy=fg_ike, ipsec_policy=fg_child, target_platform='fortigate', status='retired'
        )

        # OpenVPN: PQ TLS 1.3 / TLS 1.2 + tls-auth / no wrapping; AEAD + DCO / CBC without DCO; profiles with and
        # without a baseline, optional client certificate.
        pq_tls = make_tls_profile('tls-pq', cert_signature_schemes=['ecdsa', 'ml-dsa-65'], reneg_bytes=0)
        pq_tls.tags.set([tag])
        legacy_tls = make_tls_profile(
            'tls-legacy',
            crypto_library='openssl-3.0',
            tls_version_min='1.2',
            tls12_ciphers=['TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384'],
            tls_groups=['X25519', 'secp384r1'],
            tls_cert_profile='legacy',
            certificate_trust_model='peer-fingerprint',
            control_channel_wrapping='tls-auth',
            tls_auth_digest='SHA1',
        )
        make_tls_profile('tls-nowrap', control_channel_wrapping='none', reneg_seconds=None)
        aead_dc = make_data_channel_profile('dc-aead', optional={'k': 'v'})
        cbc_dc = make_data_channel_profile(
            'dc-cbc',
            data_ciphers=['AES-256-GCM', 'AES-256-CBC'],
            data_ciphers_fallback='AES-128-CBC',
            auth_digest='SHA256',
            dco=False,
        )
        ovpn = make_openvpn_profile(
            'ovpn-pq',
            tls_profile=pq_tls,
            data_channel_profile=aead_dc,
            user_authentication='in-addition-to-peer-auth',
            compliance_baseline=strict,
            status='active',
        )
        ovpn.tags.set([tag])
        make_openvpn_profile(
            'ovpn-legacy',
            tls_profile=legacy_tls,
            data_channel_profile=cbc_dc,
            client_certificate='optional',
            user_authentication='replaces-remote-peer-auth',
        )

        # AAA: PSK, certificate (netbox-certificate-plugin), authorization / accounting with and without values.
        psk = make_authentication('auth-psk', optional={'k': 'v'})
        psk.tags.set([tag])
        cert = make_authentication('auth-cert', 'certificate')
        authz = validated(
            Authorization(name='authz-full', cert_dn='CN=.*', ocsp=True, per_tunnel_rules=True, mobike=True)
        )
        validated(Authorization(name='authz-empty'))
        context = ConfigContext.objects.create(name='vpn-ctx', data={'radius': True})
        template = ConfigTemplate.objects.create(name='vpn-tpl', template_code='{{ object }}')
        acct = validated(
            Accounting(name='acct-full', rules='interim-update 300', config_context=context, config_template=template)
        )
        validated(Accounting(name='acct-empty'))
        psk_aaa = make_aaa_profile('aaa-psk', authentications=[psk], authorizations=[authz], accounting=acct)
        cert_aaa = make_aaa_profile('aaa-cert', authentications=[cert], aaa_type='radius')

        # Connection profiles + gateways: remote access IPsec (device), remote access OpenVPN, site-to-site (VM).
        ra = make_connection_profile('cp-ra', networks=[make_prefix('10.50.0.0/24')], optional={'k': 'v'})
        ra.tags.set([tag])
        ra_ovpn = make_connection_profile('cp-ovpn', protocol='openvpn', networks=[make_prefix('10.51.0.0/24')])
        s2s = make_connection_profile(
            'cp-s2s',
            'site-to-site',
            networks=[make_prefix('10.52.0.0/24')],
            routing='dynamic',
            remote_gateways=[make_ip('203.0.113.50/32'), make_ip('2001:db8::50/128')],
        )
        device = make_device('gw-dev', platform='strongswan')
        eth0 = device.interfaces.get()
        make_ip('198.51.100.50/32', assigned_to=eth0)
        gw = make_gateway('gw-ra', profile=ra, device=device, interface=eth0)
        gw.tags.set([tag])
        make_gateway('gw-ovpn', profile=ra_ovpn, device=make_device('gw-ovpn-dev'))
        vm = make_vm('gw-vm', platform='fortigate')
        make_gateway('gw-s2s', profile=s2s, virtual_machine=vm, vm_interface=vm.interfaces.get())

        # VPNs (one per protocol / type) and a VPN service.
        vpn1 = make_vpn('VPN-RA', cp=ra, aaa=psk_aaa, security_profile=IPsecProfile.objects.get(name='prof-v1'))
        vpn1.tags.set([tag])
        vpn2 = make_vpn('VPN-OVPN', cp=ra_ovpn, aaa=cert_aaa, security_profile=ovpn)
        vpn3 = make_vpn('VPN-S2S', cp=s2s, aaa=cert_aaa, security_profile=profile)
        service = make_vpn_service(
            'VPN Service A', vpns=[vpn1, vpn2, vpn3], config_context=context, config_template=template
        )
        service.tags.set([tag])
        make_vpn_service('VPN Service B', vpns=[vpn2])

    def setUp(self):
        self.user = User.objects.create_superuser(username='pages-admin', password='x')
        # A new user's config *is* the shared DEFAULT_USER_PREFERENCES dict (users/signals.py), so
        # config.set() below would leak "all columns" into every other test's users. Use a copy.
        self.user.config.data = copy.deepcopy(self.user.config.data)
        self.client.force_login(self.user)

    def get(self, url, query=None, expected=200, **kwargs):
        response = self.client.get(url, query, **kwargs)
        self.assertEqual(response.status_code, expected, f'GET {url}')
        return response

    def test_every_url_renders_for_every_object(self):
        """Each URL in urls.py, for each object of its model: detail, edit, delete, changelog, journal, ..."""
        tested = set()
        for name, needs_pk in walk(urls.urlpatterns):
            model = MODELS[name.split('_')[0]]
            with self.subTest(url=name):
                if needs_pk:
                    objects = list(model.objects.all())
                    self.assertTrue(objects, f'No {model.__name__} test data for {name}')
                    for obj in objects:
                        # Deleting an object still referenced elsewhere is blocked (PROTECT): NetBox redirects
                        # back with an error message instead of showing the confirmation page.
                        protected = name.endswith('_delete') and is_protected(obj)
                        expected = 302 if protected or name in POST_ONLY else 200
                        self.get(reverse(f'plugins:netbox_vpnaas:{name}', args=[obj.pk]), expected=expected)
                elif name.endswith(('_bulk_edit', '_bulk_delete')):
                    # Without _apply / _confirm this renders the confirmation page with its table.
                    url = reverse(f'plugins:netbox_vpnaas:{name}')
                    pks = list(model.objects.values_list('pk', flat=True))
                    response = self.client.post(url, {'pk': pks})
                    self.assertEqual(response.status_code, 200, f'POST {url}')
                else:
                    self.get(reverse(f'plugins:netbox_vpnaas:{name}'))
            tested.add(name)
        self.assertGreaterEqual(len(tested), len(MODELS) * 9)

    def test_every_menu_item_renders(self):
        """Every navigation menu entry (list) and its buttons (add) respond for a logged-in user."""
        items = [item for group in navigation.menu.groups for item in group.items]
        self.assertEqual({item.link for item in items}, {f'plugins:netbox_vpnaas:{name}' for name in LISTS})
        for item in items:
            with self.subTest(menu=item.link_text):
                self.get(reverse(item.link))
                for button in item.buttons:
                    self.get(reverse(button.link))

    def test_lists_render_every_column(self):
        for name, table in LISTS.items():
            columns = [column for column in table.base_columns if column not in ('pk', 'actions')]
            self.user.config.set(f'tables.{table.__name__}.columns', columns, commit=True)
            url = reverse(f'plugins:netbox_vpnaas:{name}')
            with self.subTest(list=name):
                response = self.get(url, {'per_page': 1000})
                shown = {column for column, _ in response.context['table'].selected_columns}
                self.assertEqual(set(columns) - shown, set(), 'columns not rendered')
                self.get(url, HTTP_HX_REQUEST='true')  # HTMX table refresh
                # CSV export of the selected (here: all) columns, and the plain "export all".
                exported = body(self.get(url, {'export': 'table'}))
                self.assertGreater(len(exported.splitlines()), 1)
                self.assertGreater(len(body(self.get(url, {'export': ''})).splitlines()), 1)

    def test_lists_render_default_columns(self):
        for name in LISTS:
            with self.subTest(list=name):
                self.get(reverse(f'plugins:netbox_vpnaas:{name}'))

    def test_filtered_lists_render(self):
        for name, queries in FILTERS.items():
            for query in queries:
                with self.subTest(list=name, query=query):
                    self.get(reverse(f'plugins:netbox_vpnaas:{name}'), query)
