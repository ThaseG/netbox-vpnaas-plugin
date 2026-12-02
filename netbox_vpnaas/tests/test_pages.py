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

from django.test import TestCase
from django.urls import URLPattern, URLResolver, reverse
from extras.models import Tag
from users.models import User

from netbox_vpnaas import tables, urls
from netbox_vpnaas.choices import IKEVersionChoices
from netbox_vpnaas.models import IKEPolicy, IKEProposal, IPsecPolicy, IPsecProposal

from .helpers import make_ike_policy, make_ike_proposal, make_ipsec_policy, make_ipsec_proposal

# URL name prefix -> model.
MODELS = {
    'ikeproposal': IKEProposal,
    'ikepolicy': IKEPolicy,
    'ipsecproposal': IPsecProposal,
    'ipsecpolicy': IPsecPolicy,
}

# List view URL name -> its table.
LISTS = {
    'ikeproposal_list': tables.IKEProposalTable,
    'ikepolicy_list': tables.IKEPolicyTable,
    'ipsecproposal_list': tables.IPsecProposalTable,
    'ipsecpolicy_list': tables.IPsecPolicyTable,
}

# A few filtered lists per view, so the filter forms render with values selected.
FILTERS = {
    'ikeproposal_list': [
        {'ike_version': [1, 2]},
        {'encryption_algorithm': ['aes-256-gcm', 'aes-256-cbc']},
        {'key_exchange_method': [31, 36]},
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
        {'q': 'esp'},
    ],
    'ipsecpolicy_list': [
        {'strict_proposals': 'false'},
        {'q': 'child'},
    ],
}


def body(response):
    """Content of a normal or a streamed (CSV export) response."""
    if response.streaming:
        return b''.join(response.streaming_content).decode()
    return response.content.decode()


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
            encryption_algorithms=['aes-256-gcm', 'chacha20-poly1305'],
            prf_algorithms=['prf-hmac-sha384', 'prf-hmac-sha512'],
            key_exchange_methods=[31, 20],
            addke1=[36],
            addke1_optional=True,
            addke2=[37],
            addke3=[35],
            addke4=[32],
            addke5=[21],
            addke6=[30],
            addke7=[29],
            rekey_jitter_seconds=1800,
            optional={'source': 'test', 'nested': {'list': [1, 2]}},
            description='Fully populated',
            comments='**Markdown** comment',
        )
        full.tags.set([tag])
        cbc = make_ike_proposal(
            'ike-cbc',
            encryption_algorithms=['aes-256-cbc'],
            integrity_algorithms=['hmac-sha1'],
            prf_algorithms=['prf-hmac-sha1'],
            key_exchange_methods=[14],
        )
        v1 = make_ike_proposal(
            'ike-v1',
            ike_version=IKEVersionChoices.VERSION_1,
            encryption_algorithms=['aria-256'],
            integrity_algorithms=['hmac-sha256'],
            key_exchange_methods=[20],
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
            'esp-pq', addke1=[36], addke1_optional=True, addke2=[37], esn='esn', description='x', optional={'k': 'v'}
        )
        esp_pq.tags.set([tag])
        esp_cbc = make_ipsec_proposal(
            'esp-cbc',
            encryption_algorithms=['aes-256-cbc', 'camellia-256-cbc'],
            integrity_algorithms=['hmac-sha256', 'aes-xcbc-96'],
            esn='both',
        )
        ah = make_ipsec_proposal('ah', protocol='ah', integrity_algorithms=['hmac-sha512'])
        make_ipsec_proposal('esp-nopfs', pfs_key_exchange_methods=None)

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
        make_ipsec_policy('child-ah', proposals=[ah], replay_window=0, strict_proposals=False)
        make_ipsec_policy('child-empty')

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
                        # Deleting a proposal still used by a policy is blocked (PROTECT): NetBox redirects
                        # back with an error message instead of showing the confirmation page.
                        protected = name.endswith('_delete') and getattr(obj, 'policy_assignments', None)
                        expected = 302 if protected and obj.policy_assignments.exists() else 200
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
        self.assertGreaterEqual(len(tested), 4 * 9)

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
