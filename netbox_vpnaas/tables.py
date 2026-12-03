import django_tables2 as tables
from django.utils.html import format_html, format_html_join
from django.utils.safestring import mark_safe
from netbox.tables import NetBoxTable, columns

from .choices import (
    STATUS_COLORS,
    AuthenticationMethodChoices,
    CertificateTrustModelChoices,
    ControlChannelWrappingChoices,
    EncryptionAlgorithmChoices,
    IntegrityAlgorithmChoices,
    KeyExchangeMethodChoices,
    OpenVpnAuthDigestChoices,
    OpenVpnCryptoLibraryChoices,
    OpenVpnDataCipherChoices,
    PeerAuthTypeChoices,
    PrfAlgorithmChoices,
    SignatureSchemeChoices,
    Tls12CipherChoices,
    Tls13CipherSuiteChoices,
    TlsCertProfileChoices,
    TlsGroupChoices,
    VPNProtocolChoices,
)
from .models import (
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


def choice_badges(choice_set, values):
    """Badges for one pre-defined value or an ordered list of them, colored by security status."""
    if values in (None, '', [], ()):
        return '—'
    if not isinstance(values, (list, tuple)):
        values = [values]
    items = []
    for value in values:
        item = choice_set.get(value)
        color = STATUS_COLORS.get(item.status, 'gray') if item else 'gray'
        items.append((color, choice_set.label(value)))
    return format_html_join(' ', '<span class="badge text-bg-{}">{}</span>', items)


class ChoiceArrayColumn(tables.Column):
    """One pre-defined value or an ordered ArrayField of them, as status-colored badges (labels in CSV exports)."""

    def __init__(self, choice_set, **kwargs):
        self.choice_set = choice_set
        kwargs.setdefault('orderable', False)
        super().__init__(**kwargs)

    def render(self, value):
        return choice_badges(self.choice_set, value)

    def value(self, value):
        if value in (None, ''):
            return ''
        if not isinstance(value, (list, tuple)):
            value = [value]
        return ', '.join(self.choice_set.label(v) for v in value)


class ChoiceColumn(ChoiceArrayColumn):
    """A single pre-defined value (orderable, unlike a list)."""

    def __init__(self, choice_set, **kwargs):
        kwargs.setdefault('orderable', True)
        super().__init__(choice_set, **kwargs)


class ComputedColumn(tables.Column):
    """A read-only property of the model (not orderable)."""

    def __init__(self, **kwargs):
        kwargs.setdefault('orderable', False)
        kwargs.setdefault('empty_values', ())
        super().__init__(**kwargs)

    def render(self, value):
        if value is True:
            return mark_safe('<span class="text-success"><i class="mdi mdi-check-bold"></i></span>')
        if value is False:
            return mark_safe('<span class="text-danger"><i class="mdi mdi-close-thick"></i></span>')
        return value if value not in (None, '') else '—'

    def value(self, value):
        return '' if value is None else value


class ChoiceLabelColumn(ComputedColumn):
    """A computed choice value (e.g. the AAA contract's peer auth type), shown with its label."""

    def __init__(self, choice_set, **kwargs):
        self.labels = {item[0]: item[1] for item in choice_set.CHOICES}
        super().__init__(**kwargs)

    def render(self, value):
        return self.labels.get(value, value) if value not in (None, '') else '—'

    def value(self, value):
        return self.labels.get(value, value) if value not in (None, '') else ''


class PlainArrayColumn(tables.Column):
    """An array of plain (status-less) choice values, as labels."""

    def __init__(self, choice_set, **kwargs):
        self.labels = {item[0]: item[1] for item in choice_set.CHOICES}
        kwargs.setdefault('orderable', False)
        super().__init__(**kwargs)

    def render(self, value):
        return ', '.join(self.labels.get(v, v) for v in value) if value else '—'

    def value(self, value):
        return ', '.join(self.labels.get(v, v) for v in value or ())


class FindingsColumn(tables.Column):
    def __init__(self, **kwargs):
        kwargs.setdefault('orderable', False)
        kwargs.setdefault('empty_values', ())
        super().__init__(**kwargs)

    def render(self, value):
        if not value:
            return '—'
        return format_html('<ul class="mb-0 ps-3">{}</ul>', format_html_join('', '<li>{}</li>', ((f,) for f in value)))

    def value(self, value):
        return '; '.join(value or ())


class OrderedProposalsColumn(tables.Column):
    def __init__(self, **kwargs):
        kwargs.setdefault('orderable', False)
        kwargs.setdefault('empty_values', ())
        kwargs.setdefault('accessor', 'ordered_proposals')
        super().__init__(**kwargs)

    def render(self, value):
        if not value:
            return '—'
        return format_html_join(', ', '<a href="{}">{}</a>', ((p.get_absolute_url(), p.name) for p in value))

    def value(self, value):
        return ', '.join(p.name for p in value or ())


class IKEProposalTable(NetBoxTable):
    name = tables.Column(linkify=True)
    ike_version = columns.ChoiceFieldColumn(verbose_name='IKE Version')
    encryption_algorithm = ChoiceColumn(EncryptionAlgorithmChoices, verbose_name='Encryption')
    integrity_algorithm = ChoiceColumn(IntegrityAlgorithmChoices, verbose_name='Integrity')
    prf_algorithm = ChoiceColumn(PrfAlgorithmChoices, verbose_name='PRF')
    key_exchange_method = ChoiceColumn(KeyExchangeMethodChoices, verbose_name='Key Exchange')
    addke1 = ChoiceColumn(KeyExchangeMethodChoices, verbose_name='Additional KE 1')
    addke2 = ChoiceColumn(KeyExchangeMethodChoices, verbose_name='Additional KE 2')
    addke3 = ChoiceColumn(KeyExchangeMethodChoices, verbose_name='Additional KE 3')
    is_post_quantum = ComputedColumn(verbose_name='Post-Quantum')
    strongswan_proposal = ComputedColumn(verbose_name='strongSwan Proposal')
    fortigate_proposal = ComputedColumn(verbose_name='FortiGate Proposal')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:ikeproposal_list')

    class Meta(NetBoxTable.Meta):
        model = IKEProposal
        fields = (
            'pk',
            'id',
            'name',
            'ike_version',
            'encryption_algorithm',
            'integrity_algorithm',
            'prf_algorithm',
            'key_exchange_method',
            'addke1',
            'addke2',
            'addke3',
            'lifetime_seconds',
            'rekey_jitter_seconds',
            'is_post_quantum',
            'strongswan_proposal',
            'fortigate_proposal',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = (
            'name',
            'ike_version',
            'encryption_algorithm',
            'integrity_algorithm',
            'prf_algorithm',
            'key_exchange_method',
            'addke1',
            'is_post_quantum',
        )


class IKEPolicyTable(NetBoxTable):
    name = tables.Column(linkify=True)
    ike_version = columns.ChoiceFieldColumn(verbose_name='IKE Version')
    ike_mode = columns.ChoiceFieldColumn(verbose_name='IKEv1 Mode')
    proposals = OrderedProposalsColumn(verbose_name='IKE Proposals')
    strict_proposals = columns.BooleanColumn(verbose_name='Strict')
    peer_auth_type = columns.ChoiceFieldColumn(verbose_name='Peer Authentication')
    certificate_auth_method = columns.ChoiceFieldColumn(verbose_name='Certificate Auth Method')
    signature_scheme = columns.ChoiceFieldColumn(verbose_name='Signature Scheme')
    signature_hash = columns.ChoiceFieldColumn(verbose_name='Signature Hash')
    user_authentication = columns.ChoiceFieldColumn(verbose_name='User Authentication')
    ppk_enabled = columns.BooleanColumn(verbose_name='PPK')
    ppk_required = columns.BooleanColumn(verbose_name='PPK Required')
    is_post_quantum = ComputedColumn(verbose_name='Post-Quantum')
    requires_user_authentication = ComputedColumn(verbose_name='Requires User Auth')
    user_auth_transport = ComputedColumn(verbose_name='User Auth Transport')
    strongswan_proposals = ComputedColumn(verbose_name='strongSwan Proposals')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:ikepolicy_list')

    class Meta(NetBoxTable.Meta):
        model = IKEPolicy
        fields = (
            'pk',
            'id',
            'name',
            'ike_version',
            'ike_mode',
            'proposals',
            'strict_proposals',
            'peer_auth_type',
            'certificate_auth_method',
            'signature_scheme',
            'signature_hash',
            'user_authentication',
            'ppk_enabled',
            'ppk_required',
            'reauth_time_seconds',
            'is_post_quantum',
            'requires_user_authentication',
            'user_auth_transport',
            'strongswan_proposals',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = (
            'name',
            'ike_version',
            'proposals',
            'peer_auth_type',
            'user_authentication',
            'ppk_enabled',
            'is_post_quantum',
        )


class IPsecProposalTable(NetBoxTable):
    name = tables.Column(linkify=True)
    protocol = columns.ChoiceFieldColumn()
    encryption_algorithm = ChoiceColumn(EncryptionAlgorithmChoices, verbose_name='Encryption')
    integrity_algorithm = ChoiceColumn(IntegrityAlgorithmChoices, verbose_name='Integrity')
    pfs_key_exchange_method = ChoiceColumn(KeyExchangeMethodChoices, verbose_name='PFS Key Exchange')
    addke1 = ChoiceColumn(KeyExchangeMethodChoices, verbose_name='Additional KE 1')
    addke2 = ChoiceColumn(KeyExchangeMethodChoices, verbose_name='Additional KE 2')
    addke3 = ChoiceColumn(KeyExchangeMethodChoices, verbose_name='Additional KE 3')
    esn = columns.ChoiceFieldColumn(verbose_name='ESN')
    is_post_quantum = ComputedColumn(verbose_name='Post-Quantum')
    strongswan_proposal = ComputedColumn(verbose_name='strongSwan Proposal')
    fortigate_proposal = ComputedColumn(verbose_name='FortiGate Proposal')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:ipsecproposal_list')

    class Meta(NetBoxTable.Meta):
        model = IPsecProposal
        fields = (
            'pk',
            'id',
            'name',
            'protocol',
            'encryption_algorithm',
            'integrity_algorithm',
            'pfs_key_exchange_method',
            'addke1',
            'addke2',
            'addke3',
            'esn',
            'is_post_quantum',
            'strongswan_proposal',
            'fortigate_proposal',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = (
            'name',
            'protocol',
            'encryption_algorithm',
            'integrity_algorithm',
            'pfs_key_exchange_method',
            'addke1',
            'is_post_quantum',
        )


class IPsecPolicyTable(NetBoxTable):
    name = tables.Column(linkify=True)
    proposals = OrderedProposalsColumn(verbose_name='IPsec Proposals')
    strict_proposals = columns.BooleanColumn(verbose_name='Strict')
    is_post_quantum = ComputedColumn(verbose_name='Post-Quantum')
    strongswan_proposals = ComputedColumn(verbose_name='strongSwan Proposals')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:ipsecpolicy_list')

    class Meta(NetBoxTable.Meta):
        model = IPsecPolicy
        fields = (
            'pk',
            'id',
            'name',
            'proposals',
            'strict_proposals',
            'lifetime_seconds',
            'lifetime_kilobytes',
            'lifetime_packets',
            'rekey_jitter_seconds',
            'replay_window',
            'tfc_padding',
            'is_post_quantum',
            'strongswan_proposals',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = ('name', 'proposals', 'lifetime_seconds', 'replay_window', 'is_post_quantum')


class ComplianceBaselineTable(NetBoxTable):
    name = tables.Column(linkify=True)
    applies_to = PlainArrayColumn(VPNProtocolChoices, verbose_name='Applies To')
    minimum_security_status = columns.ChoiceFieldColumn(verbose_name='Minimum Status')
    require_post_quantum = columns.BooleanColumn(verbose_name='Require PQ')
    allowed_peer_auth_types = ChoiceArrayColumn(PeerAuthTypeChoices, verbose_name='Allowed Peer Auth')
    require_user_authentication = columns.BooleanColumn(verbose_name='Require User Auth')
    allowed_encryption_algorithms = ChoiceArrayColumn(EncryptionAlgorithmChoices, verbose_name='Allowed Encryption')
    allowed_integrity_algorithms = ChoiceArrayColumn(IntegrityAlgorithmChoices, verbose_name='Allowed Integrity')
    allowed_prf_algorithms = ChoiceArrayColumn(PrfAlgorithmChoices, verbose_name='Allowed PRF')
    allowed_key_exchange_methods = ChoiceArrayColumn(KeyExchangeMethodChoices, verbose_name='Allowed Key Exchange')
    allowed_authentication_methods = ChoiceArrayColumn(
        AuthenticationMethodChoices, verbose_name='Allowed Cert Auth Methods'
    )
    require_pfs = columns.BooleanColumn(verbose_name='Require PFS')
    allow_ikev1 = columns.BooleanColumn(verbose_name='Allow IKEv1')
    ovpn_min_tls_version = columns.ChoiceFieldColumn(verbose_name='OpenVPN Min TLS')
    ovpn_allowed_data_ciphers = ChoiceArrayColumn(OpenVpnDataCipherChoices, verbose_name='OpenVPN Data Ciphers')
    ovpn_allowed_tls_groups = ChoiceArrayColumn(TlsGroupChoices, verbose_name='OpenVPN TLS Groups')
    ovpn_required_wrapping = ChoiceArrayColumn(ControlChannelWrappingChoices, verbose_name='OpenVPN Wrapping')
    profile_count = columns.LinkedCountColumn(
        viewname='plugins:netbox_vpnaas:ipsecprofile_list',
        url_params={'compliance_baseline_id': 'pk'},
        verbose_name='IPsec Profiles',
    )
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:compliancebaseline_list')

    class Meta(NetBoxTable.Meta):
        model = ComplianceBaseline
        fields = (
            'pk',
            'id',
            'name',
            'reference',
            'version',
            'applies_to',
            'minimum_security_status',
            'require_post_quantum',
            'allowed_peer_auth_types',
            'require_user_authentication',
            'allowed_encryption_algorithms',
            'allowed_integrity_algorithms',
            'allowed_prf_algorithms',
            'allowed_key_exchange_methods',
            'allowed_authentication_methods',
            'require_pfs',
            'allow_ikev1',
            'max_ike_lifetime',
            'max_child_lifetime',
            'ovpn_min_tls_version',
            'ovpn_allowed_data_ciphers',
            'ovpn_allowed_tls_groups',
            'ovpn_required_wrapping',
            'ovpn_max_reneg_seconds',
            'profile_count',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = (
            'name',
            'reference',
            'version',
            'applies_to',
            'minimum_security_status',
            'require_post_quantum',
            'profile_count',
        )


class IPsecProfileTable(NetBoxTable):
    name = tables.Column(linkify=True)
    ike_policy = tables.Column(linkify=True, verbose_name='IKE Policy')
    ipsec_policy = tables.Column(linkify=True, verbose_name='IPsec Policy')
    compliance_baseline = tables.Column(linkify=True, verbose_name='Compliance Baseline')
    target_platform = columns.ChoiceFieldColumn(verbose_name='Target Platform')
    status = columns.ChoiceFieldColumn()
    is_post_quantum = ComputedColumn(verbose_name='Post-Quantum')
    peer_auth_type = ChoiceLabelColumn(PeerAuthTypeChoices, verbose_name='Peer Authentication')
    requires_user_authentication = ComputedColumn(verbose_name='Requires User Auth')
    user_auth_transport = ComputedColumn(verbose_name='User Auth Transport')
    compliance_state = columns.ChoiceFieldColumn(verbose_name='Compliance')
    compliance_findings = FindingsColumn(verbose_name='Compliance Findings')
    last_evaluated = columns.DateTimeColumn(verbose_name='Last Evaluated')
    used_by = ComputedColumn(verbose_name='Used By')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:ipsecprofile_list')

    class Meta(NetBoxTable.Meta):
        model = IPsecProfile
        fields = (
            'pk',
            'id',
            'name',
            'ike_policy',
            'ipsec_policy',
            'compliance_baseline',
            'target_platform',
            'status',
            'is_post_quantum',
            'peer_auth_type',
            'requires_user_authentication',
            'user_auth_transport',
            'compliance_state',
            'compliance_findings',
            'last_evaluated',
            'used_by',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = (
            'name',
            'status',
            'target_platform',
            'ike_policy',
            'ipsec_policy',
            'compliance_baseline',
            'compliance_state',
            'is_post_quantum',
        )


class SecurityProfileColumn(tables.Column):
    """A VPN's one "Security Profile" (IPsec or OpenVPN)."""

    def __init__(self, **kwargs):
        kwargs.setdefault('orderable', False)
        kwargs.setdefault('empty_values', ())
        kwargs.setdefault('accessor', 'security_profile')
        super().__init__(**kwargs)

    def render(self, value):
        if value is None:
            return '—'
        return format_html(
            '<a href="{}">{}</a> <span class="text-muted">({})</span>',
            value.get_absolute_url(),
            value,
            'IPsec' if value.profile_type == 'ipsec' else 'OpenVPN',
        )

    def value(self, value):
        return str(value) if value else ''


#
# OpenVPN
#


class OpenVPNTLSProfileTable(NetBoxTable):
    name = tables.Column(linkify=True)
    crypto_library = ChoiceColumn(OpenVpnCryptoLibraryChoices, verbose_name='Crypto Library')
    tls_version_min = columns.ChoiceFieldColumn(verbose_name='TLS Min')
    tls_version_max = columns.ChoiceFieldColumn(verbose_name='TLS Max')
    tls13_cipher_suites = ChoiceArrayColumn(Tls13CipherSuiteChoices, verbose_name='TLS 1.3 Suites')
    tls12_ciphers = ChoiceArrayColumn(Tls12CipherChoices, verbose_name='TLS 1.2 Ciphers')
    tls_groups = ChoiceArrayColumn(TlsGroupChoices, verbose_name='TLS Groups')
    tls_cert_profile = ChoiceColumn(TlsCertProfileChoices, verbose_name='Cert Profile')
    cert_signature_schemes = ChoiceArrayColumn(SignatureSchemeChoices, verbose_name='Signature Schemes')
    certificate_trust_model = ChoiceColumn(CertificateTrustModelChoices, verbose_name='Trust Model')
    control_channel_wrapping = ChoiceColumn(ControlChannelWrappingChoices, verbose_name='Wrapping')
    tls_auth_digest = ChoiceColumn(OpenVpnAuthDigestChoices, verbose_name='tls-auth Digest')
    tls_crypt_v2_force_cookie = columns.BooleanColumn(verbose_name='Force Cookie')
    is_post_quantum = ComputedColumn(verbose_name='Post-Quantum')
    pq_preferred = ComputedColumn(verbose_name='PQ Preferred')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:openvpntlsprofile_list')

    class Meta(NetBoxTable.Meta):
        model = OpenVPNTLSProfile
        fields = (
            'pk',
            'id',
            'name',
            'crypto_library',
            'tls_version_min',
            'tls_version_max',
            'tls13_cipher_suites',
            'tls12_ciphers',
            'tls_groups',
            'tls_cert_profile',
            'cert_signature_schemes',
            'certificate_trust_model',
            'control_channel_wrapping',
            'tls_auth_digest',
            'tls_crypt_v2_force_cookie',
            'reneg_seconds',
            'reneg_bytes',
            'hand_window_seconds',
            'tran_window_seconds',
            'is_post_quantum',
            'pq_preferred',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = (
            'name',
            'crypto_library',
            'tls_version_min',
            'tls_groups',
            'control_channel_wrapping',
            'is_post_quantum',
        )


class OpenVPNDataChannelProfileTable(NetBoxTable):
    name = tables.Column(linkify=True)
    data_ciphers = ChoiceArrayColumn(OpenVpnDataCipherChoices, verbose_name='Data Ciphers')
    data_ciphers_fallback = ChoiceColumn(OpenVpnDataCipherChoices, verbose_name='Fallback')
    auth_digest = ChoiceColumn(OpenVpnAuthDigestChoices, verbose_name='HMAC Digest')
    dco = columns.BooleanColumn(verbose_name='DCO')
    aead_only = ComputedColumn(verbose_name='AEAD Only')
    epoch_data_keys = ComputedColumn(verbose_name='Epoch Data Keys')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:openvpndatachannelprofile_list')

    class Meta(NetBoxTable.Meta):
        model = OpenVPNDataChannelProfile
        fields = (
            'pk',
            'id',
            'name',
            'data_ciphers',
            'data_ciphers_fallback',
            'auth_digest',
            'dco',
            'replay_window',
            'replay_window_seconds',
            'aead_only',
            'epoch_data_keys',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = ('name', 'data_ciphers', 'data_ciphers_fallback', 'dco', 'aead_only')


class OpenVPNProfileTable(NetBoxTable):
    name = tables.Column(linkify=True)
    openvpn_version = columns.ChoiceFieldColumn(verbose_name='Version')
    tls_profile = tables.Column(linkify=True, verbose_name='TLS Profile')
    data_channel_profile = tables.Column(linkify=True, verbose_name='Data Channel Profile')
    client_certificate = columns.ChoiceFieldColumn(verbose_name='Client Certificate')
    user_authentication = columns.ChoiceFieldColumn(verbose_name='User Authentication')
    compliance_baseline = tables.Column(linkify=True, verbose_name='Compliance Baseline')
    status = columns.ChoiceFieldColumn()
    is_post_quantum = ComputedColumn(verbose_name='Post-Quantum')
    requires_user_authentication = ComputedColumn(verbose_name='Requires User Auth')
    user_auth_transport = ComputedColumn(verbose_name='User Auth Transport')
    compliance_state = columns.ChoiceFieldColumn(verbose_name='Compliance')
    compliance_findings = FindingsColumn(verbose_name='Compliance Findings')
    last_evaluated = columns.DateTimeColumn(verbose_name='Last Evaluated')
    used_by = ComputedColumn(verbose_name='Used By')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:openvpnprofile_list')

    class Meta(NetBoxTable.Meta):
        model = OpenVPNProfile
        fields = (
            'pk',
            'id',
            'name',
            'openvpn_version',
            'tls_profile',
            'data_channel_profile',
            'client_certificate',
            'user_authentication',
            'compliance_baseline',
            'status',
            'is_post_quantum',
            'requires_user_authentication',
            'user_auth_transport',
            'compliance_state',
            'compliance_findings',
            'last_evaluated',
            'used_by',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = (
            'name',
            'status',
            'tls_profile',
            'data_channel_profile',
            'user_authentication',
            'compliance_state',
            'is_post_quantum',
        )


#
# AAA
#


class AuthenticationTable(NetBoxTable):
    name = tables.Column(linkify=True)
    authentication_type = columns.ChoiceFieldColumn(verbose_name='Authentication Type')
    psk_ref = tables.Column(verbose_name='PSK (Vault URL)')
    certificate = ComputedColumn(verbose_name='Certificate')
    ca = ComputedColumn(verbose_name='CA')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:authentication_list')

    class Meta(NetBoxTable.Meta):
        model = Authentication
        fields = (
            'pk',
            'id',
            'name',
            'authentication_type',
            'psk_ref',
            'certificate',
            'ca',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = ('name', 'authentication_type', 'psk_ref', 'certificate', 'ca')


class AuthorizationTable(NetBoxTable):
    name = tables.Column(linkify=True)
    cert_dn = tables.Column(verbose_name='Certificate DN REGEX')
    ocsp = columns.BooleanColumn(verbose_name='OCSP')
    per_tunnel_rules = columns.BooleanColumn(verbose_name='Per Tunnel RADIUS rules')
    mobike = columns.BooleanColumn(verbose_name='MOBIKE')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:authorization_list')

    class Meta(NetBoxTable.Meta):
        model = Authorization
        fields = (
            'pk',
            'id',
            'name',
            'cert_dn',
            'ocsp',
            'per_tunnel_rules',
            'mobike',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = ('name', 'cert_dn', 'ocsp', 'per_tunnel_rules', 'mobike')


class AccountingTable(NetBoxTable):
    name = tables.Column(linkify=True)
    config_context = tables.Column(linkify=True, verbose_name='Config Context')
    config_template = tables.Column(linkify=True, verbose_name='Config Template')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:accounting_list')

    class Meta(NetBoxTable.Meta):
        model = Accounting
        fields = (
            'pk',
            'id',
            'name',
            'rules',
            'config_context',
            'config_template',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = ('name', 'config_context', 'config_template', 'description')


class AAAProfileTable(NetBoxTable):
    name = tables.Column(linkify=True)
    aaa_type = columns.ChoiceFieldColumn(verbose_name='AAA Type')
    authentications = columns.ManyToManyColumn(linkify_item=True, verbose_name='Authentication')
    authorizations = columns.ManyToManyColumn(linkify_item=True, verbose_name='Authorization')
    accounting = tables.Column(linkify=True)
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:aaaprofile_list')

    class Meta(NetBoxTable.Meta):
        model = AAAProfile
        fields = (
            'pk',
            'id',
            'name',
            'aaa_type',
            'authentications',
            'authorizations',
            'accounting',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = ('name', 'aaa_type', 'authentications', 'authorizations', 'accounting')


#
# Connection Profile / Gateway
#


class ConnectionProfileTable(NetBoxTable):
    name = tables.Column(linkify=True)
    connection_type = columns.ChoiceFieldColumn(verbose_name='Type')
    protocol = columns.ChoiceFieldColumn()
    remote_gateways = columns.ManyToManyColumn(linkify_item=True, verbose_name='Remote Gateway IPs')
    routing = columns.ChoiceFieldColumn()
    remote_networks = columns.ManyToManyColumn(linkify_item=True, verbose_name='Remote Networks')
    gateway_count = ComputedColumn(verbose_name='Gateways')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:connectionprofile_list')

    class Meta(NetBoxTable.Meta):
        model = ConnectionProfile
        fields = (
            'pk',
            'id',
            'name',
            'connection_type',
            'protocol',
            'remote_gateways',
            'routing',
            'remote_networks',
            'gateway_count',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = ('name', 'connection_type', 'protocol', 'remote_networks', 'gateway_count')


class VPNGatewayTable(NetBoxTable):
    name = tables.Column(linkify=True)
    profile = tables.Column(linkify=True, verbose_name='Connection Profile')
    endpoint_type = columns.ChoiceFieldColumn(verbose_name='Gateway Type')
    endpoint = tables.Column(linkify=True, orderable=False, verbose_name='VPN Gateway')
    platform = tables.Column(linkify=True, orderable=False, verbose_name='Platform')
    endpoint_interface = tables.Column(linkify=True, orderable=False, verbose_name='Interface')
    ip_address = tables.Column(linkify=True, verbose_name='IP address')
    vpn_subnets = columns.ManyToManyColumn(linkify_item=True, verbose_name='Subnets behind gateway')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:vpngateway_list')

    class Meta(NetBoxTable.Meta):
        model = VPNGateway
        fields = (
            'pk',
            'id',
            'name',
            'profile',
            'endpoint_type',
            'endpoint',
            'platform',
            'endpoint_interface',
            'ip_address',
            'vpn_subnets',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = ('name', 'profile', 'endpoint', 'platform', 'ip_address', 'vpn_subnets')


#
# VPN / VPN Service
#


class VPNTable(NetBoxTable):
    name = tables.Column(linkify=True)
    cp = tables.Column(linkify=True, verbose_name='Connection Profile')
    aaa = tables.Column(linkify=True, verbose_name='AAA Profile')
    security_profile = SecurityProfileColumn(verbose_name='Security Profile')
    services = columns.ManyToManyColumn(linkify_item=True, verbose_name='VPN Services')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:vpn_list')

    class Meta(NetBoxTable.Meta):
        model = VPN
        fields = (
            'pk',
            'id',
            'name',
            'cp',
            'aaa',
            'security_profile',
            'services',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = ('name', 'cp', 'aaa', 'security_profile', 'services')


class VPNServiceTable(NetBoxTable):
    name = tables.Column(linkify=True)
    vpns = columns.ManyToManyColumn(linkify_item=True, verbose_name='VPNs')
    config_context = tables.Column(linkify=True, verbose_name='Config Context')
    config_template = tables.Column(linkify=True, verbose_name='Config Template')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:vpnservice_list')

    class Meta(NetBoxTable.Meta):
        model = VPNService
        fields = (
            'pk',
            'id',
            'name',
            'vpns',
            'config_context',
            'config_template',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = ('name', 'vpns', 'config_context', 'config_template', 'description')
