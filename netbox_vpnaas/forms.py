from dcim.models import Device, Interface
from django import forms
from django.db.models import Case, IntegerField, Value, When
from extras.models import ConfigContext, ConfigTemplate
from ipam.models import IPAddress, Prefix
from netbox.forms import NetBoxModelBulkEditForm, NetBoxModelFilterSetForm, NetBoxModelForm
from utilities.forms import add_blank_choice
from utilities.forms.fields import (
    CommentField,
    DynamicModelChoiceField,
    DynamicModelMultipleChoiceField,
    JSONField,
    TagFilterField,
)
from utilities.forms.rendering import FieldSet
from virtualization.models import VirtualMachine, VMInterface

from . import crypto
from .choices import (
    AAATypeChoices,
    AuthenticationMethodChoices,
    AuthenticationTypeChoices,
    CertificateTrustModelChoices,
    ClientCertificateChoices,
    ComplianceStateChoices,
    ConnectionProtocolChoices,
    ConnectionTypeChoices,
    ControlChannelWrappingChoices,
    EncryptionAlgorithmChoices,
    EndpointTypeChoices,
    ESNChoices,
    IKEModeChoices,
    IKEVersionChoices,
    IntegrityAlgorithmChoices,
    IPsecProtocolChoices,
    KeyExchangeMethodChoices,
    OpenVpnAuthDigestChoices,
    OpenVpnCryptoLibraryChoices,
    OpenVpnDataCipherChoices,
    OpenVPNVersionChoices,
    PeerAuthTypeChoices,
    PrfAlgorithmChoices,
    ProfileStatusChoices,
    RoutingChoices,
    SecurityStatusChoices,
    SignatureHashChoices,
    SignatureSchemeChoices,
    TargetPlatformChoices,
    Tls12CipherChoices,
    Tls13CipherSuiteChoices,
    TlsCertProfileChoices,
    TlsGroupChoices,
    TlsVersionChoices,
    UserAuthenticationModeChoices,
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
from .models.aaa import pki_installed, pki_model

ADDKE_FIELDS = [f'addke{n}' for n in crypto.ADDKE_SLOTS]
ADDKE_OPTIONAL_FIELDS = [f'addke{n}_optional' for n in crypto.ADDKE_SLOTS]
ADDKE_FORM_FIELDS = [name for pair in zip(ADDKE_FIELDS, ADDKE_OPTIONAL_FIELDS) for name in pair]


#
# Single-choice fields of a proposal (one combination per proposal)
#


def encryption_field(*flags, required=False):
    """Encryption; data-aead tells conditional_edit.html which ciphers hide the Integrity field."""
    aead = ','.join(sorted(EncryptionAlgorithmChoices.values_with('aead')))
    return forms.ChoiceField(
        choices=add_blank_choice(EncryptionAlgorithmChoices.offered(*flags)),
        required=required,
        label='Encryption',
        widget=forms.Select(attrs={'data-aead': aead}),
    )


def ke_field(label, primary=False, required=False):
    choices = KeyExchangeMethodChoices.offered('primary') if primary else KeyExchangeMethodChoices.offered()
    return forms.TypedChoiceField(
        choices=add_blank_choice(choices), coerce=int, empty_value=None, required=required, label=label
    )


class OrderedSelectMultiple(forms.SelectMultiple):
    """
    Renders the selected options first, in their stored order, so TomSelect (drag-and-drop reordering is enabled for
    every multi-select) shows them in preference order. The browser submits them in the order the user arranged.
    """

    def optgroups(self, name, value, attrs=None):
        groups = super().optgroups(name, value, attrs)
        position = {str(v): i for i, v in enumerate(value)}
        options = [option for _group, group_options, _index in groups for option in group_options]
        selected = sorted((o for o in options if str(o['value']) in position), key=lambda o: position[str(o['value'])])
        others = [o for o in options if str(o['value']) not in position]
        return [(None, [option], index) for index, option in enumerate(selected + others)]


def ordered_choice_field(choices, label, required=False, attrs=None, help_text=''):
    """Ordered multi-choice of static values (order = preference)."""
    return forms.TypedMultipleChoiceField(
        choices=choices,
        required=required,
        label=label,
        help_text=help_text or 'Order = preference (drag to reorder)',
        widget=OrderedSelectMultiple(attrs=attrs),
    )


def multi_choice_field(choices, label, required=False, coerce=str, help_text=''):
    """Unordered multi-choice of static values."""
    return forms.TypedMultipleChoiceField(
        choices=choices, coerce=coerce, required=required, label=label, help_text=help_text
    )


def single_choice_field(choices, label, required=False):
    return forms.TypedChoiceField(choices=add_blank_choice(choices), empty_value=None, required=required, label=label)


class HiddenFieldsFormMixin:
    """
    Clears every field the model hides for the submitted driving values (Rule 1.3) before the model validates,
    so switching e.g. the IKE version or to an AEAD cipher just drops the values that no longer apply. The
    show/hide in the browser is done by static/netbox_vpnaas/conditional-fields.js; this is the server-side
    guarantee.
    """

    def clean(self):
        super().clean()
        cleaned_data = self.cleaned_data
        hidden = self._meta.model.hidden_fields(lambda name: cleaned_data.get(name))
        for name in hidden:
            if name in cleaned_data:
                many = isinstance(self.fields.get(name), forms.ModelMultipleChoiceField)
                cleaned_data[name] = [] if many else None
        return cleaned_data


class M2MValuesFormMixin:
    """
    Hands the submitted many-to-many values to the model's clean() (as `_m2m_values`, like NetBox's API serializer
    does), so the model validates them together with the other fields. List it before HiddenFieldsFormMixin.
    """

    m2m_fields = ()

    def clean(self):
        super().clean()
        cleaned_data = self.cleaned_data
        self.instance._m2m_values = {
            name: list(cleaned_data.get(name) or []) for name in self.m2m_fields if name in cleaned_data
        }
        return cleaned_data


class OrderedProposalsFormMixin:
    """
    `proposals` is an ordered many-to-many (see models.OrderedProposalsMixin). It is not a ModelForm field:
    the order is taken from the submitted values and saved with set_proposals().
    """

    def init_proposals(self):
        field = self.fields['proposals']
        if self.is_bound:
            order = [str(pk) for pk in self.data.getlist(self.add_prefix('proposals'))]
        else:
            order = [str(p.pk) for p in self.instance.get_ordered_proposals()]
            self.initial['proposals'] = [int(pk) for pk in order]
        if order:
            whens = [When(pk=int(pk), then=Value(i)) for i, pk in enumerate(order) if pk.isdigit()]
            field.queryset = field.queryset.annotate(
                _position=Case(*whens, default=Value(len(order)), output_field=IntegerField())
            ).order_by('_position', 'name')

    def ordered_cleaned_proposals(self):
        proposals = list(self.cleaned_data.get('proposals') or [])
        order = [str(pk) for pk in self.data.getlist(self.add_prefix('proposals'))]
        return sorted(proposals, key=lambda p: order.index(str(p.pk)) if str(p.pk) in order else len(order))

    def clean(self):
        super().clean()
        cleaned_data = self.cleaned_data
        if 'proposals' in cleaned_data:
            self.instance._pending_proposals = self.ordered_cleaned_proposals()
        return cleaned_data

    def save(self, *args, **kwargs):
        instance = super().save(*args, **kwargs)
        instance.set_proposals(self.instance._pending_proposals)
        return instance


COMMON_FIELDS = ('optional', 'description', 'comments', 'tags')


#
# IKE Proposal
#


class IKEProposalForm(HiddenFieldsFormMixin, NetBoxModelForm):
    ike_version = forms.TypedChoiceField(
        choices=IKEVersionChoices,
        coerce=int,
        initial=IKEVersionChoices.VERSION_2,
        label='IKE Version',
    )
    encryption_algorithm = encryption_field('ike', required=True)
    integrity_algorithm = single_choice_field(IntegrityAlgorithmChoices.offered('ike'), 'Integrity')
    prf_algorithm = single_choice_field(PrfAlgorithmChoices.offered(), 'PRF')
    key_exchange_method = ke_field('Key Exchange (primary / DH group)', primary=True, required=True)
    addke1 = ke_field('Additional KE 1')
    addke1_optional = forms.BooleanField(required=False, label='ADDKE 1 optional (offer NONE)')
    addke2 = ke_field('Additional KE 2')
    addke2_optional = forms.BooleanField(required=False, label='ADDKE 2 optional')
    addke3 = ke_field('Additional KE 3')
    addke3_optional = forms.BooleanField(required=False, label='ADDKE 3 optional')
    addke4 = ke_field('Additional KE 4')
    addke4_optional = forms.BooleanField(required=False, label='ADDKE 4 optional')
    addke5 = ke_field('Additional KE 5')
    addke5_optional = forms.BooleanField(required=False, label='ADDKE 5 optional')
    addke6 = ke_field('Additional KE 6')
    addke6_optional = forms.BooleanField(required=False, label='ADDKE 6 optional')
    addke7 = ke_field('Additional KE 7')
    addke7_optional = forms.BooleanField(required=False, label='ADDKE 7 optional')
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'ike_version', 'description', name='IKE Proposal'),
        FieldSet(
            'encryption_algorithm', 'integrity_algorithm', 'prf_algorithm', 'key_exchange_method', name='Transforms'
        ),
        FieldSet(*ADDKE_FORM_FIELDS, name='Additional Key Exchanges (RFC 9370)'),
        FieldSet('lifetime_seconds', 'rekey_jitter_seconds', name='Lifetime'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = IKEProposal
        fields = (
            'name',
            'ike_version',
            'encryption_algorithm',
            'integrity_algorithm',
            'prf_algorithm',
            'key_exchange_method',
            *ADDKE_FORM_FIELDS,
            'lifetime_seconds',
            'rekey_jitter_seconds',
            *COMMON_FIELDS,
        )


class IKEProposalBulkEditForm(NetBoxModelBulkEditForm):
    model = IKEProposal
    lifetime_seconds = forms.IntegerField(min_value=1, required=False, label='IKE SA Lifetime (s)')
    rekey_jitter_seconds = forms.IntegerField(min_value=0, required=False, label='Rekey Jitter (s)')
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('lifetime_seconds', 'rekey_jitter_seconds', 'description'),)
    nullable_fields = ('rekey_jitter_seconds', 'description', 'comments')


class IKEProposalFilterForm(NetBoxModelFilterSetForm):
    model = IKEProposal
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet(
            'ike_version',
            'encryption_algorithm',
            'integrity_algorithm',
            'prf_algorithm',
            'key_exchange_method',
            'additional_key_exchange_method',
            name='Attributes',
        ),
    )
    ike_version = forms.MultipleChoiceField(choices=IKEVersionChoices, required=False, label='IKE Version')
    encryption_algorithm = forms.MultipleChoiceField(choices=EncryptionAlgorithmChoices, required=False)
    integrity_algorithm = forms.MultipleChoiceField(choices=IntegrityAlgorithmChoices, required=False)
    prf_algorithm = forms.MultipleChoiceField(choices=PrfAlgorithmChoices, required=False, label='PRF')
    key_exchange_method = forms.MultipleChoiceField(choices=KeyExchangeMethodChoices, required=False)
    additional_key_exchange_method = forms.MultipleChoiceField(
        choices=KeyExchangeMethodChoices, required=False, label='Additional KE (any slot)'
    )
    tag = TagFilterField(IKEProposal)


#
# IKE Policy
#


class IKEPolicyForm(OrderedProposalsFormMixin, HiddenFieldsFormMixin, NetBoxModelForm):
    ike_version = forms.TypedChoiceField(
        choices=IKEVersionChoices,
        coerce=int,
        initial=IKEVersionChoices.VERSION_2,
        label='IKE Version',
    )
    ike_mode = single_choice_field(IKEModeChoices, 'IKEv1 Mode')
    proposals = DynamicModelMultipleChoiceField(
        queryset=IKEProposal.objects.all(),
        label='IKE Proposals',
        help_text='Order = preference (drag to reorder). Only proposals of the same IKE version.',
        query_params={'ike_version': '$ike_version'},
    )
    peer_auth_type = forms.ChoiceField(
        choices=PeerAuthTypeChoices.offered('ipsec'),
        initial=PeerAuthTypeChoices.CERTIFICATE,
        label='Peer Authentication Type',
    )
    certificate_auth_method = single_choice_field(
        AuthenticationMethodChoices.offered('signature'), 'Certificate Authentication Method'
    )
    signature_scheme = single_choice_field(SignatureSchemeChoices.offered(), 'Signature Scheme')
    signature_hash = single_choice_field(SignatureHashChoices.offered(), 'Signature Hash (RFC 7427)')
    user_authentication = forms.ChoiceField(
        choices=UserAuthenticationModeChoices.offered('ipsec'),
        initial=UserAuthenticationModeChoices.NONE,
        label='Remote User Authentication',
        help_text='Who the users are and how they log in is defined in the AAA section.',
    )
    ppk_required = forms.BooleanField(required=False, initial=True, label='PPK Required (no fallback)')
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'ike_version', 'ike_mode', 'description', name='IKE Policy'),
        FieldSet('proposals', 'strict_proposals', name='Proposals'),
        FieldSet(
            'peer_auth_type',
            'certificate_auth_method',
            'signature_scheme',
            'signature_hash',
            name='Peer Authentication',
        ),
        FieldSet('user_authentication', name='User Authentication'),
        FieldSet('ppk_enabled', 'ppk_required', name='Post-Quantum Preshared Key (RFC 8784)'),
        FieldSet('reauth_time_seconds', name='SA Security'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = IKEPolicy
        fields = (
            'name',
            'ike_version',
            'ike_mode',
            'strict_proposals',
            'peer_auth_type',
            'certificate_auth_method',
            'signature_scheme',
            'signature_hash',
            'user_authentication',
            'ppk_enabled',
            'ppk_required',
            'reauth_time_seconds',
            *COMMON_FIELDS,
        )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.init_proposals()

    def clean(self):
        super().clean()
        cleaned_data = self.cleaned_data
        # Fixed for IKEv1 (fields hidden in the form): no XAuth, no PPK.
        if cleaned_data.get('ike_version') == IKEVersionChoices.VERSION_1:
            cleaned_data['user_authentication'] = UserAuthenticationModeChoices.NONE
            cleaned_data['ppk_enabled'] = False
        return cleaned_data


class IKEPolicyBulkEditForm(NetBoxModelBulkEditForm):
    model = IKEPolicy
    strict_proposals = forms.NullBooleanField(required=False, widget=forms.NullBooleanSelect, label='Strict')
    reauth_time_seconds = forms.IntegerField(min_value=0, required=False, label='Reauthentication Time (s)')
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('strict_proposals', 'reauth_time_seconds', 'description'),)
    nullable_fields = ('reauth_time_seconds', 'description', 'comments')


class IKEPolicyFilterForm(NetBoxModelFilterSetForm):
    model = IKEPolicy
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('ike_version', 'ike_mode', 'peer_auth_type', 'user_authentication', 'proposal_id', name='Attributes'),
    )
    ike_version = forms.MultipleChoiceField(choices=IKEVersionChoices, required=False, label='IKE Version')
    ike_mode = forms.MultipleChoiceField(choices=IKEModeChoices, required=False, label='IKEv1 Mode')
    peer_auth_type = forms.MultipleChoiceField(choices=PeerAuthTypeChoices, required=False)
    user_authentication = forms.MultipleChoiceField(choices=UserAuthenticationModeChoices, required=False)
    proposal_id = DynamicModelMultipleChoiceField(
        queryset=IKEProposal.objects.all(),
        required=False,
        label='IKE Proposal',
    )
    tag = TagFilterField(IKEPolicy)


#
# IPsec Proposal
#


class IPsecProposalForm(HiddenFieldsFormMixin, NetBoxModelForm):
    protocol = forms.ChoiceField(choices=IPsecProtocolChoices, initial=IPsecProtocolChoices.ESP)
    encryption_algorithm = encryption_field('esp')
    integrity_algorithm = single_choice_field(IntegrityAlgorithmChoices.offered('esp'), 'Integrity')
    pfs_key_exchange_method = ke_field('PFS Key Exchange', primary=True)
    addke1 = ke_field('Additional KE 1 (Child SA)')
    addke1_optional = forms.BooleanField(required=False, label='ADDKE 1 optional')
    addke2 = ke_field('Additional KE 2')
    addke2_optional = forms.BooleanField(required=False, label='ADDKE 2 optional')
    addke3 = ke_field('Additional KE 3')
    addke3_optional = forms.BooleanField(required=False, label='ADDKE 3 optional')
    addke4 = ke_field('Additional KE 4')
    addke4_optional = forms.BooleanField(required=False, label='ADDKE 4 optional')
    addke5 = ke_field('Additional KE 5')
    addke5_optional = forms.BooleanField(required=False, label='ADDKE 5 optional')
    addke6 = ke_field('Additional KE 6')
    addke6_optional = forms.BooleanField(required=False, label='ADDKE 6 optional')
    addke7 = ke_field('Additional KE 7')
    addke7_optional = forms.BooleanField(required=False, label='ADDKE 7 optional')
    esn = forms.ChoiceField(choices=ESNChoices, initial=ESNChoices.NOESN, label='Extended Sequence Numbers')
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'protocol', 'description', name='IPsec Proposal'),
        FieldSet('encryption_algorithm', 'integrity_algorithm', 'pfs_key_exchange_method', 'esn', name='Transforms'),
        FieldSet(*ADDKE_FORM_FIELDS, name='Additional Key Exchanges (RFC 9370)'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = IPsecProposal
        fields = (
            'name',
            'protocol',
            'encryption_algorithm',
            'integrity_algorithm',
            'pfs_key_exchange_method',
            *ADDKE_FORM_FIELDS,
            'esn',
            *COMMON_FIELDS,
        )


class IPsecProposalBulkEditForm(NetBoxModelBulkEditForm):
    model = IPsecProposal
    esn = forms.ChoiceField(choices=add_blank_choice(ESNChoices), required=False, label='Extended Sequence Numbers')
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('esn', 'description'),)
    nullable_fields = ('description', 'comments')


class IPsecProposalFilterForm(NetBoxModelFilterSetForm):
    model = IPsecProposal
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet(
            'protocol',
            'esn',
            'encryption_algorithm',
            'integrity_algorithm',
            'pfs_key_exchange_method',
            'additional_key_exchange_method',
            name='Attributes',
        ),
    )
    protocol = forms.MultipleChoiceField(choices=IPsecProtocolChoices, required=False)
    esn = forms.MultipleChoiceField(choices=ESNChoices, required=False, label='Extended Sequence Numbers')
    encryption_algorithm = forms.MultipleChoiceField(choices=EncryptionAlgorithmChoices, required=False)
    integrity_algorithm = forms.MultipleChoiceField(choices=IntegrityAlgorithmChoices, required=False)
    pfs_key_exchange_method = forms.MultipleChoiceField(choices=KeyExchangeMethodChoices, required=False)
    additional_key_exchange_method = forms.MultipleChoiceField(
        choices=KeyExchangeMethodChoices, required=False, label='Additional KE (any slot)'
    )
    tag = TagFilterField(IPsecProposal)


#
# IPsec Policy
#


class IPsecPolicyForm(OrderedProposalsFormMixin, NetBoxModelForm):
    proposals = DynamicModelMultipleChoiceField(
        queryset=IPsecProposal.objects.all(),
        label='IPsec Proposals',
        help_text='Order = preference (drag to reorder). All proposals must use the same protocol.',
    )
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'description', name='IPsec Policy'),
        FieldSet('proposals', 'strict_proposals', name='Proposals'),
        FieldSet('lifetime_seconds', 'lifetime_kilobytes', 'lifetime_packets', 'rekey_jitter_seconds', name='Lifetime'),
        FieldSet('replay_window', 'tfc_padding', name='Anti-Replay / TFC'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = IPsecPolicy
        fields = (
            'name',
            'strict_proposals',
            'lifetime_seconds',
            'lifetime_kilobytes',
            'lifetime_packets',
            'rekey_jitter_seconds',
            'replay_window',
            'tfc_padding',
            *COMMON_FIELDS,
        )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.init_proposals()


class IPsecPolicyBulkEditForm(NetBoxModelBulkEditForm):
    model = IPsecPolicy
    strict_proposals = forms.NullBooleanField(required=False, widget=forms.NullBooleanSelect, label='Strict')
    lifetime_seconds = forms.IntegerField(min_value=1, required=False, label='Child SA Lifetime (s)')
    replay_window = forms.IntegerField(min_value=0, required=False, label='Replay Window (packets)')
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('strict_proposals', 'lifetime_seconds', 'replay_window', 'description'),)
    nullable_fields = ('replay_window', 'description', 'comments')


class IPsecPolicyFilterForm(NetBoxModelFilterSetForm):
    model = IPsecPolicy
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('strict_proposals', 'proposal_id', name='Attributes'),
    )
    strict_proposals = forms.NullBooleanField(required=False, widget=forms.NullBooleanSelect, label='Strict')
    proposal_id = DynamicModelMultipleChoiceField(
        queryset=IPsecProposal.objects.all(),
        required=False,
        label='IPsec Proposal',
    )
    tag = TagFilterField(IPsecPolicy)


#
# Compliance Baseline
#

# Minimum security status: "forbidden" is never a valid minimum.
MINIMUM_STATUS_CHOICES = [
    (value, label) for value, label, _color in SecurityStatusChoices.CHOICES if value != SecurityStatusChoices.FORBIDDEN
]


class ComplianceBaselineForm(HiddenFieldsFormMixin, NetBoxModelForm):
    applies_to = multi_choice_field(VPNProtocolChoices, 'Applies To', required=True)
    minimum_security_status = forms.ChoiceField(
        choices=MINIMUM_STATUS_CHOICES,
        initial=SecurityStatusChoices.ACCEPTABLE,
        label='Minimum Security Status',
        help_text='Every selected choice must have this status or better',
    )
    allowed_peer_auth_types = multi_choice_field(
        PeerAuthTypeChoices.offered(), 'Allowed Peer Authentication Types', help_text='Empty = all'
    )
    allowed_encryption_algorithms = multi_choice_field(
        EncryptionAlgorithmChoices.offered(),
        'Allowed Encryption',
        help_text='Empty = all choices passing the minimum security status',
    )
    allowed_integrity_algorithms = multi_choice_field(IntegrityAlgorithmChoices.offered(), 'Allowed Integrity')
    allowed_prf_algorithms = multi_choice_field(PrfAlgorithmChoices.offered(), 'Allowed PRF')
    allowed_key_exchange_methods = multi_choice_field(
        KeyExchangeMethodChoices.offered(), 'Allowed Key Exchange', coerce=int
    )
    allowed_authentication_methods = multi_choice_field(
        AuthenticationMethodChoices.offered('signature'), 'Allowed Certificate Authentication Methods'
    )
    require_pfs = forms.BooleanField(required=False, initial=True, label='Require PFS on Child SA')
    allow_ikev1 = forms.BooleanField(required=False, label='Allow IKEv1')
    ovpn_min_tls_version = forms.ChoiceField(
        choices=TlsVersionChoices,
        required=False,
        initial=TlsVersionChoices.TLS_1_2,
        label='OpenVPN Min TLS Version',
    )
    ovpn_allowed_data_ciphers = multi_choice_field(OpenVpnDataCipherChoices.offered(), 'OpenVPN Allowed Data Ciphers')
    ovpn_allowed_tls_groups = multi_choice_field(TlsGroupChoices.offered(), 'OpenVPN Allowed TLS Groups')
    ovpn_required_wrapping = multi_choice_field(
        ControlChannelWrappingChoices.offered(), 'OpenVPN Accepted Control Channel Wrapping'
    )
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'reference', 'version', 'description', name='Compliance Baseline'),
        FieldSet(
            'applies_to',
            'minimum_security_status',
            'require_post_quantum',
            'allowed_peer_auth_types',
            'require_user_authentication',
            name='Scope',
        ),
        FieldSet(
            'allowed_encryption_algorithms',
            'allowed_integrity_algorithms',
            'allowed_prf_algorithms',
            'allowed_key_exchange_methods',
            'allowed_authentication_methods',
            'require_pfs',
            'allow_ikev1',
            'max_ike_lifetime',
            'max_child_lifetime',
            name='IPsec',
        ),
        FieldSet(
            'ovpn_min_tls_version',
            'ovpn_allowed_data_ciphers',
            'ovpn_allowed_tls_groups',
            'ovpn_required_wrapping',
            'ovpn_max_reneg_seconds',
            name='OpenVPN 2.7.x',
        ),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = ComplianceBaseline
        fields = (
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
            *COMMON_FIELDS,
        )

    def clean(self):
        super().clean()
        cleaned_data = self.cleaned_data
        if cleaned_data.get('ovpn_min_tls_version') == '':
            cleaned_data['ovpn_min_tls_version'] = None
        return cleaned_data


class ComplianceBaselineBulkEditForm(NetBoxModelBulkEditForm):
    model = ComplianceBaseline
    reference = forms.CharField(max_length=200, required=False, label='Reference Standard(s)')
    version = forms.CharField(max_length=50, required=False)
    minimum_security_status = forms.ChoiceField(
        choices=add_blank_choice(MINIMUM_STATUS_CHOICES), required=False, label='Minimum Security Status'
    )
    require_post_quantum = forms.NullBooleanField(required=False, widget=forms.NullBooleanSelect, label='Require PQ')
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('reference', 'version', 'minimum_security_status', 'require_post_quantum', 'description'),)
    nullable_fields = ('reference', 'version', 'description', 'comments')


class ComplianceBaselineFilterForm(NetBoxModelFilterSetForm):
    model = ComplianceBaseline
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet(
            'applies_to',
            'minimum_security_status',
            'require_post_quantum',
            'require_user_authentication',
            'allow_ikev1',
            name='Attributes',
        ),
    )
    applies_to = forms.MultipleChoiceField(choices=VPNProtocolChoices, required=False, label='Applies To')
    minimum_security_status = forms.MultipleChoiceField(
        choices=MINIMUM_STATUS_CHOICES, required=False, label='Minimum Security Status'
    )
    require_post_quantum = forms.NullBooleanField(required=False, widget=forms.NullBooleanSelect, label='Require PQ')
    require_user_authentication = forms.NullBooleanField(
        required=False, widget=forms.NullBooleanSelect, label='Require User Authentication'
    )
    allow_ikev1 = forms.NullBooleanField(required=False, widget=forms.NullBooleanSelect, label='Allow IKEv1')
    tag = TagFilterField(ComplianceBaseline)


#
# IPsec Profile
#


class IPsecProfileForm(NetBoxModelForm):
    ike_policy = DynamicModelChoiceField(queryset=IKEPolicy.objects.all(), label='IKE Policy')
    ipsec_policy = DynamicModelChoiceField(queryset=IPsecPolicy.objects.all(), label='IPsec Policy')
    compliance_baseline = DynamicModelChoiceField(
        queryset=ComplianceBaseline.objects.filter(applies_to__contains=['ipsec']),
        required=False,
        label='Compliance Baseline',
        query_params={'applies_to': 'ipsec'},
    )
    target_platform = forms.ChoiceField(
        choices=TargetPlatformChoices,
        initial=TargetPlatformChoices.GENERIC,
        label='Target Platform',
        help_text='strongSwan / FortiGate: every selected algorithm must be supported on that platform',
    )
    status = forms.ChoiceField(choices=ProfileStatusChoices, initial=ProfileStatusChoices.PLANNED)
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'status', 'target_platform', 'description', name='IPsec Profile'),
        FieldSet('ike_policy', 'ipsec_policy', 'compliance_baseline', name='Policies'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = IPsecProfile
        fields = (
            'name',
            'ike_policy',
            'ipsec_policy',
            'compliance_baseline',
            'target_platform',
            'status',
            *COMMON_FIELDS,
        )


class IPsecProfileBulkEditForm(NetBoxModelBulkEditForm):
    model = IPsecProfile
    status = forms.ChoiceField(choices=add_blank_choice(ProfileStatusChoices), required=False)
    target_platform = forms.ChoiceField(
        choices=add_blank_choice(TargetPlatformChoices), required=False, label='Target Platform'
    )
    compliance_baseline = DynamicModelChoiceField(
        queryset=ComplianceBaseline.objects.filter(applies_to__contains=['ipsec']),
        required=False,
        label='Compliance Baseline',
        query_params={'applies_to': 'ipsec'},
    )
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('status', 'target_platform', 'compliance_baseline', 'description'),)
    nullable_fields = ('compliance_baseline', 'description', 'comments')


class IPsecProfileFilterForm(NetBoxModelFilterSetForm):
    model = IPsecProfile
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('status', 'target_platform', 'compliance_state', name='Attributes'),
        FieldSet('ike_policy_id', 'ipsec_policy_id', 'compliance_baseline_id', name='Policies'),
    )
    status = forms.MultipleChoiceField(choices=ProfileStatusChoices, required=False)
    target_platform = forms.MultipleChoiceField(choices=TargetPlatformChoices, required=False, label='Target Platform')
    compliance_state = forms.MultipleChoiceField(
        choices=ComplianceStateChoices, required=False, label='Compliance State'
    )
    ike_policy_id = DynamicModelMultipleChoiceField(
        queryset=IKEPolicy.objects.all(), required=False, label='IKE Policy'
    )
    ipsec_policy_id = DynamicModelMultipleChoiceField(
        queryset=IPsecPolicy.objects.all(), required=False, label='IPsec Policy'
    )
    compliance_baseline_id = DynamicModelMultipleChoiceField(
        queryset=ComplianceBaseline.objects.all(), required=False, label='Compliance Baseline'
    )
    tag = TagFilterField(IPsecProfile)


#
# OpenVPN 2.7.x
#


class OpenVPNTLSProfileForm(HiddenFieldsFormMixin, NetBoxModelForm):
    crypto_library = forms.ChoiceField(
        choices=OpenVpnCryptoLibraryChoices.offered(), initial='openssl-3.5', label='Crypto Library (minimum)'
    )
    tls_version_min = forms.ChoiceField(choices=TlsVersionChoices, initial='1.3', label='TLS Version Min')
    tls_version_max = forms.TypedChoiceField(
        choices=add_blank_choice(TlsVersionChoices),
        empty_value=None,
        required=False,
        initial='1.3',
        label='TLS Version Max',
    )
    tls13_cipher_suites = ordered_choice_field(Tls13CipherSuiteChoices.offered(), 'TLS 1.3 Cipher Suites')
    tls12_ciphers = ordered_choice_field(Tls12CipherChoices.offered(), 'TLS 1.2 Ciphers')
    tls_groups = ordered_choice_field(TlsGroupChoices.offered(), 'TLS Groups (key exchange)', required=True)
    tls_cert_profile = forms.ChoiceField(
        choices=TlsCertProfileChoices.offered(), initial='preferred', label='TLS Certificate Profile'
    )
    cert_signature_schemes = multi_choice_field(
        SignatureSchemeChoices.offered('openvpn'), 'Allowed Certificate Signature Schemes'
    )
    certificate_trust_model = forms.ChoiceField(
        choices=CertificateTrustModelChoices.offered(), initial='pki-ca', label='Certificate Trust Model'
    )
    control_channel_wrapping = forms.ChoiceField(
        choices=ControlChannelWrappingChoices.offered(), initial='tls-crypt-v2', label='Control Channel Wrapping'
    )
    tls_auth_digest = single_choice_field(OpenVpnAuthDigestChoices.offered(), 'tls-auth HMAC Digest')
    tls_crypt_v2_force_cookie = forms.BooleanField(
        required=False, initial=True, label='tls-crypt-v2 Force Cookie (anti-DoS)'
    )
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'crypto_library', 'description', name='TLS Profile'),
        FieldSet(
            'tls_version_min',
            'tls_version_max',
            'tls13_cipher_suites',
            'tls12_ciphers',
            'tls_groups',
            'tls_cert_profile',
            'cert_signature_schemes',
            name='TLS',
        ),
        FieldSet('certificate_trust_model', name='Peer Authentication (always certificate)'),
        FieldSet('control_channel_wrapping', 'tls_auth_digest', 'tls_crypt_v2_force_cookie', name='Control Channel'),
        FieldSet('reneg_seconds', 'reneg_bytes', 'hand_window_seconds', 'tran_window_seconds', name='Renegotiation'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = OpenVPNTLSProfile
        fields = (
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
            *COMMON_FIELDS,
        )


class OpenVPNTLSProfileBulkEditForm(NetBoxModelBulkEditForm):
    model = OpenVPNTLSProfile
    reneg_seconds = forms.IntegerField(min_value=0, required=False, label='Renegotiation Interval (s)')
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('reneg_seconds', 'description'),)
    nullable_fields = ('reneg_seconds', 'description', 'comments')


class OpenVPNTLSProfileFilterForm(NetBoxModelFilterSetForm):
    model = OpenVPNTLSProfile
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('crypto_library', 'tls_version_min', 'tls_group', 'control_channel_wrapping', name='Attributes'),
    )
    crypto_library = forms.MultipleChoiceField(choices=OpenVpnCryptoLibraryChoices, required=False)
    tls_version_min = forms.MultipleChoiceField(choices=TlsVersionChoices, required=False, label='TLS Version Min')
    tls_group = forms.MultipleChoiceField(choices=TlsGroupChoices, required=False, label='TLS Group')
    control_channel_wrapping = forms.MultipleChoiceField(choices=ControlChannelWrappingChoices, required=False)
    tag = TagFilterField(OpenVPNTLSProfile)


class OpenVPNDataChannelProfileForm(HiddenFieldsFormMixin, NetBoxModelForm):
    data_ciphers = ordered_choice_field(
        OpenVpnDataCipherChoices.offered(),
        'Data Ciphers (negotiated)',
        required=True,
        attrs={'data-aead': ','.join(sorted(OpenVpnDataCipherChoices.values_with('aead')))},
    )
    data_ciphers_fallback = forms.TypedChoiceField(
        choices=add_blank_choice(OpenVpnDataCipherChoices.offered()),
        empty_value=None,
        required=False,
        label='Data Cipher Fallback (peers without cipher negotiation)',
        widget=forms.Select(attrs={'data-aead': ','.join(sorted(OpenVpnDataCipherChoices.values_with('aead')))}),
    )
    auth_digest = single_choice_field(OpenVpnAuthDigestChoices.offered(), 'HMAC Digest (--auth)')
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'description', name='Data Channel Profile'),
        FieldSet('data_ciphers', 'data_ciphers_fallback', 'auth_digest', 'dco', name='Data Channel'),
        FieldSet('replay_window', 'replay_window_seconds', name='Replay Protection'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = OpenVPNDataChannelProfile
        fields = (
            'name',
            'data_ciphers',
            'data_ciphers_fallback',
            'auth_digest',
            'dco',
            'replay_window',
            'replay_window_seconds',
            *COMMON_FIELDS,
        )


class OpenVPNDataChannelProfileBulkEditForm(NetBoxModelBulkEditForm):
    model = OpenVPNDataChannelProfile
    dco = forms.NullBooleanField(required=False, widget=forms.NullBooleanSelect, label='DCO')
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('dco', 'description'),)
    nullable_fields = ('description', 'comments')


class OpenVPNDataChannelProfileFilterForm(NetBoxModelFilterSetForm):
    model = OpenVPNDataChannelProfile
    fieldsets = (FieldSet('q', 'filter_id', 'tag'), FieldSet('data_cipher', 'dco', name='Attributes'))
    data_cipher = forms.MultipleChoiceField(choices=OpenVpnDataCipherChoices, required=False, label='Data Cipher')
    dco = forms.NullBooleanField(required=False, widget=forms.NullBooleanSelect, label='DCO')
    tag = TagFilterField(OpenVPNDataChannelProfile)


class OpenVPNProfileForm(NetBoxModelForm):
    openvpn_version = forms.ChoiceField(choices=OpenVPNVersionChoices, initial='2.7', label='OpenVPN Version')
    tls_profile = DynamicModelChoiceField(queryset=OpenVPNTLSProfile.objects.all(), label='TLS Profile')
    data_channel_profile = DynamicModelChoiceField(
        queryset=OpenVPNDataChannelProfile.objects.all(), label='Data Channel Profile'
    )
    client_certificate = forms.ChoiceField(
        choices=ClientCertificateChoices, initial='required', label='Client Certificate (--verify-client-cert)'
    )
    user_authentication = forms.ChoiceField(
        choices=UserAuthenticationModeChoices.offered('openvpn'),
        initial=UserAuthenticationModeChoices.NONE,
        label='User Authentication (--auth-user-pass)',
        help_text='Backend, tokens, authorization and accounting are defined in the AAA section.',
    )
    compliance_baseline = DynamicModelChoiceField(
        queryset=ComplianceBaseline.objects.filter(applies_to__contains=['openvpn']),
        required=False,
        label='Compliance Baseline',
        query_params={'applies_to': 'openvpn'},
    )
    status = forms.ChoiceField(choices=ProfileStatusChoices, initial=ProfileStatusChoices.PLANNED)
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'status', 'openvpn_version', 'description', name='OpenVPN Profile'),
        FieldSet('tls_profile', 'data_channel_profile', 'compliance_baseline', name='Profiles'),
        FieldSet('client_certificate', 'user_authentication', name='Authentication'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = OpenVPNProfile
        fields = (
            'name',
            'openvpn_version',
            'tls_profile',
            'data_channel_profile',
            'client_certificate',
            'user_authentication',
            'compliance_baseline',
            'status',
            *COMMON_FIELDS,
        )


class OpenVPNProfileBulkEditForm(NetBoxModelBulkEditForm):
    model = OpenVPNProfile
    status = forms.ChoiceField(choices=add_blank_choice(ProfileStatusChoices), required=False)
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('status', 'description'),)
    nullable_fields = ('description', 'comments')


class OpenVPNProfileFilterForm(NetBoxModelFilterSetForm):
    model = OpenVPNProfile
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('status', 'client_certificate', 'user_authentication', 'compliance_state', name='Attributes'),
        FieldSet('tls_profile_id', 'data_channel_profile_id', 'compliance_baseline_id', name='Profiles'),
    )
    status = forms.MultipleChoiceField(choices=ProfileStatusChoices, required=False)
    client_certificate = forms.MultipleChoiceField(choices=ClientCertificateChoices, required=False)
    user_authentication = forms.MultipleChoiceField(choices=UserAuthenticationModeChoices, required=False)
    compliance_state = forms.MultipleChoiceField(choices=ComplianceStateChoices, required=False)
    tls_profile_id = DynamicModelMultipleChoiceField(
        queryset=OpenVPNTLSProfile.objects.all(), required=False, label='TLS Profile'
    )
    data_channel_profile_id = DynamicModelMultipleChoiceField(
        queryset=OpenVPNDataChannelProfile.objects.all(), required=False, label='Data Channel Profile'
    )
    compliance_baseline_id = DynamicModelMultipleChoiceField(
        queryset=ComplianceBaseline.objects.all(), required=False, label='Compliance Baseline'
    )
    tag = TagFilterField(OpenVPNProfile)


#
# AAA
#


class AuthenticationForm(HiddenFieldsFormMixin, NetBoxModelForm):
    authentication_type = forms.ChoiceField(
        choices=AuthenticationTypeChoices, initial=AuthenticationTypeChoices.CERTIFICATE, label='Authentication Type'
    )
    psk_ref = forms.CharField(
        required=False,
        label='Pre-Shared Key URL to Vault',
        help_text='A reference only (e.g. https://vault.example.com/v1/vpn/psk) — never the key itself',
    )
    certificate_ref = forms.CharField(required=False, label='Certificate')
    ca_ref = forms.CharField(required=False, label='CA')
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'authentication_type', 'description', name='Authentication'),
        FieldSet('psk_ref', name='Pre-Shared Key'),
        FieldSet('pki_certificate_id', 'pki_ca_id', 'certificate_ref', 'ca_ref', name='Certificate'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = Authentication
        fields = (
            'name',
            'authentication_type',
            'psk_ref',
            'pki_certificate_id',
            'pki_ca_id',
            'certificate_ref',
            'ca_ref',
            *COMMON_FIELDS,
        )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if pki_installed():
            # netbox-certificate-plugin objects; stored as IDs (see models.aaa).
            self.fields['pki_certificate_id'] = DynamicModelChoiceField(
                queryset=pki_model('Certificate').objects.all(), required=False, label='Certificate'
            )
            self.fields['pki_ca_id'] = DynamicModelChoiceField(
                queryset=pki_model('CertificateAuthority').objects.all(), required=False, label='CA'
            )
            del self.fields['certificate_ref'], self.fields['ca_ref']
        else:
            del self.fields['pki_certificate_id'], self.fields['pki_ca_id']

    def clean(self):
        super().clean()
        cleaned_data = self.cleaned_data
        for name in ('pki_certificate_id', 'pki_ca_id'):
            value = cleaned_data.get(name)
            if value is not None and not isinstance(value, int):
                cleaned_data[name] = value.pk
        for name in ('psk_ref', 'certificate_ref', 'ca_ref'):
            if cleaned_data.get(name) == '':
                cleaned_data[name] = None
        return cleaned_data


class AuthenticationBulkEditForm(NetBoxModelBulkEditForm):
    model = Authentication
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('description'),)
    nullable_fields = ('description', 'comments')


class AuthenticationFilterForm(NetBoxModelFilterSetForm):
    model = Authentication
    fieldsets = (FieldSet('q', 'filter_id', 'tag'), FieldSet('authentication_type', name='Attributes'))
    authentication_type = forms.MultipleChoiceField(choices=AuthenticationTypeChoices, required=False)
    tag = TagFilterField(Authentication)


class AuthorizationForm(NetBoxModelForm):
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'description', name='Authorization'),
        FieldSet('cert_dn', 'ocsp', 'per_tunnel_rules', 'mobike', name='Rules'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = Authorization
        fields = ('name', 'cert_dn', 'ocsp', 'per_tunnel_rules', 'mobike', *COMMON_FIELDS)


class AuthorizationBulkEditForm(NetBoxModelBulkEditForm):
    model = Authorization
    ocsp = forms.NullBooleanField(required=False, widget=forms.NullBooleanSelect, label='OCSP')
    per_tunnel_rules = forms.NullBooleanField(
        required=False, widget=forms.NullBooleanSelect, label='Per Tunnel RADIUS rules'
    )
    mobike = forms.NullBooleanField(required=False, widget=forms.NullBooleanSelect, label='MOBIKE')
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('ocsp', 'per_tunnel_rules', 'mobike', 'description'),)
    nullable_fields = ('description', 'comments')


class AuthorizationFilterForm(NetBoxModelFilterSetForm):
    model = Authorization
    fieldsets = (FieldSet('q', 'filter_id', 'tag'), FieldSet('ocsp', 'per_tunnel_rules', 'mobike', name='Attributes'))
    ocsp = forms.NullBooleanField(required=False, widget=forms.NullBooleanSelect, label='OCSP')
    per_tunnel_rules = forms.NullBooleanField(required=False, widget=forms.NullBooleanSelect, label='Per Tunnel Rules')
    mobike = forms.NullBooleanField(required=False, widget=forms.NullBooleanSelect, label='MOBIKE')
    tag = TagFilterField(Authorization)


class AccountingForm(NetBoxModelForm):
    config_context = DynamicModelChoiceField(
        queryset=ConfigContext.objects.all(), required=False, label='Config Context'
    )
    config_template = DynamicModelChoiceField(
        queryset=ConfigTemplate.objects.all(), required=False, label='Config Template'
    )
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'description', name='Accounting'),
        FieldSet('rules', 'config_context', 'config_template', name='Rules'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = Accounting
        fields = ('name', 'rules', 'config_context', 'config_template', *COMMON_FIELDS)


class AccountingBulkEditForm(NetBoxModelBulkEditForm):
    model = Accounting
    config_context = DynamicModelChoiceField(queryset=ConfigContext.objects.all(), required=False)
    config_template = DynamicModelChoiceField(queryset=ConfigTemplate.objects.all(), required=False)
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('config_context', 'config_template', 'description'),)
    nullable_fields = ('config_context', 'config_template', 'description', 'comments')


class AccountingFilterForm(NetBoxModelFilterSetForm):
    model = Accounting
    fieldsets = (FieldSet('q', 'filter_id', 'tag'), FieldSet('config_context_id', 'config_template_id', name='Links'))
    config_context_id = DynamicModelMultipleChoiceField(
        queryset=ConfigContext.objects.all(), required=False, label='Config Context'
    )
    config_template_id = DynamicModelMultipleChoiceField(
        queryset=ConfigTemplate.objects.all(), required=False, label='Config Template'
    )
    tag = TagFilterField(Accounting)


class AAAProfileForm(M2MValuesFormMixin, NetBoxModelForm):
    aaa_type = forms.ChoiceField(choices=AAATypeChoices, label='AAA Type')
    authentications = DynamicModelMultipleChoiceField(queryset=Authentication.objects.all(), label='Authentication')
    authorizations = DynamicModelMultipleChoiceField(
        queryset=Authorization.objects.all(), required=False, label='Authorization'
    )
    accounting = DynamicModelChoiceField(queryset=Accounting.objects.all(), required=False, label='Accounting')
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    m2m_fields = ('authentications', 'authorizations')
    fieldsets = (
        FieldSet('name', 'aaa_type', 'description', name='AAA Profile'),
        FieldSet('authentications', 'authorizations', 'accounting', name='AAA'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = AAAProfile
        fields = ('name', 'aaa_type', 'authentications', 'authorizations', 'accounting', *COMMON_FIELDS)


class AAAProfileBulkEditForm(NetBoxModelBulkEditForm):
    model = AAAProfile
    aaa_type = forms.ChoiceField(choices=add_blank_choice(AAATypeChoices), required=False, label='AAA Type')
    accounting = DynamicModelChoiceField(queryset=Accounting.objects.all(), required=False)
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('aaa_type', 'accounting', 'description'),)
    nullable_fields = ('accounting', 'description', 'comments')


class AAAProfileFilterForm(NetBoxModelFilterSetForm):
    model = AAAProfile
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('aaa_type', 'authentication_id', 'authorization_id', 'accounting_id', name='Attributes'),
    )
    aaa_type = forms.MultipleChoiceField(choices=AAATypeChoices, required=False, label='AAA Type')
    authentication_id = DynamicModelMultipleChoiceField(
        queryset=Authentication.objects.all(), required=False, label='Authentication'
    )
    authorization_id = DynamicModelMultipleChoiceField(
        queryset=Authorization.objects.all(), required=False, label='Authorization'
    )
    accounting_id = DynamicModelMultipleChoiceField(
        queryset=Accounting.objects.all(), required=False, label='Accounting'
    )
    tag = TagFilterField(AAAProfile)


#
# Connection Profile / Gateway
#


class ConnectionProfileForm(M2MValuesFormMixin, HiddenFieldsFormMixin, NetBoxModelForm):
    connection_type = forms.ChoiceField(choices=ConnectionTypeChoices, label='Connection Profile Type')
    protocol = forms.ChoiceField(
        choices=ConnectionProtocolChoices, label='Protocol', help_text='Site-to-Site: IPsec only'
    )
    remote_gateways = DynamicModelMultipleChoiceField(
        queryset=IPAddress.objects.all(),
        required=False,
        label='Remote Gateway IPs',
        help_text='Public IPs of Remote Gateways (host addresses: /32 or /128)',
        query_params={'mask_length': [32, 128]},
    )
    routing = single_choice_field(RoutingChoices, 'VPN Tunnel Routing')
    remote_networks = DynamicModelMultipleChoiceField(queryset=Prefix.objects.all(), label='Remote Networks')
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    m2m_fields = ('remote_gateways', 'remote_networks')
    fieldsets = (
        FieldSet('name', 'connection_type', 'protocol', 'description', name='Connection Profile'),
        FieldSet('remote_gateways', 'routing', name='Site-to-Site'),
        FieldSet('remote_networks', name='Networks'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = ConnectionProfile
        fields = (
            'name',
            'connection_type',
            'protocol',
            'remote_gateways',
            'routing',
            'remote_networks',
            *COMMON_FIELDS,
        )


class ConnectionProfileBulkEditForm(NetBoxModelBulkEditForm):
    model = ConnectionProfile
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('description'),)
    nullable_fields = ('description', 'comments')


class ConnectionProfileFilterForm(NetBoxModelFilterSetForm):
    model = ConnectionProfile
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('connection_type', 'protocol', 'routing', name='Attributes'),
    )
    connection_type = forms.MultipleChoiceField(choices=ConnectionTypeChoices, required=False)
    protocol = forms.MultipleChoiceField(choices=ConnectionProtocolChoices, required=False)
    routing = forms.MultipleChoiceField(choices=RoutingChoices, required=False)
    tag = TagFilterField(ConnectionProfile)


class VPNGatewayForm(M2MValuesFormMixin, HiddenFieldsFormMixin, NetBoxModelForm):
    profile = DynamicModelChoiceField(queryset=ConnectionProfile.objects.all(), label='Connection Profile')
    endpoint_type = forms.ChoiceField(choices=EndpointTypeChoices, initial='device', label='Gateway Type')
    device = DynamicModelChoiceField(queryset=Device.objects.all(), required=False, label='VPN Gateway')
    virtual_machine = DynamicModelChoiceField(
        queryset=VirtualMachine.objects.all(), required=False, label='VPN Gateway'
    )
    interface = DynamicModelChoiceField(
        queryset=Interface.objects.all(),
        required=False,
        label='Interface on Gateway',
        query_params={'device_id': '$device'},
    )
    vm_interface = DynamicModelChoiceField(
        queryset=VMInterface.objects.all(),
        required=False,
        label='Interface on Gateway',
        query_params={'virtual_machine_id': '$virtual_machine'},
    )
    ip_address = DynamicModelChoiceField(
        queryset=IPAddress.objects.all(),
        required=False,
        label='IP address',
        help_text="Left empty, the interface's only IP address is used",
        query_params={
            'device_id': '$device',
            'interface_id': '$interface',
            'virtual_machine_id': '$virtual_machine',
            'vminterface_id': '$vm_interface',
        },
    )
    vpn_subnets = DynamicModelMultipleChoiceField(
        queryset=Prefix.objects.all(),
        label='Subnet behind gateway',
        help_text="Remote Access: client IP pools. Site-to-Site: peer networks behind the VPN. From the profile's "
        'Remote Networks.',
    )
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    m2m_fields = ('vpn_subnets',)
    fieldsets = (
        FieldSet('name', 'profile', 'description', name='VPN Gateway'),
        FieldSet(
            'endpoint_type', 'device', 'virtual_machine', 'interface', 'vm_interface', 'ip_address', name='Endpoint'
        ),
        FieldSet('vpn_subnets', name='Networks'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = VPNGateway
        fields = (
            'name',
            'profile',
            'endpoint_type',
            'device',
            'virtual_machine',
            'interface',
            'vm_interface',
            'ip_address',
            'vpn_subnets',
            *COMMON_FIELDS,
        )


class VPNGatewayBulkEditForm(NetBoxModelBulkEditForm):
    model = VPNGateway
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('description'),)
    nullable_fields = ('description', 'comments')


class VPNGatewayFilterForm(NetBoxModelFilterSetForm):
    model = VPNGateway
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('profile_id', 'endpoint_type', 'device_id', 'virtual_machine_id', name='Attributes'),
    )
    profile_id = DynamicModelMultipleChoiceField(
        queryset=ConnectionProfile.objects.all(), required=False, label='Connection Profile'
    )
    endpoint_type = forms.MultipleChoiceField(choices=EndpointTypeChoices, required=False, label='Gateway Type')
    device_id = DynamicModelMultipleChoiceField(queryset=Device.objects.all(), required=False, label='Device')
    virtual_machine_id = DynamicModelMultipleChoiceField(
        queryset=VirtualMachine.objects.all(), required=False, label='Virtual Machine'
    )
    tag = TagFilterField(VPNGateway)


#
# VPN / VPN Service
#


def security_profile_choices(current=None):
    """
    One "Security Profile" select over both profile types: values "ipsec:<id>" / "openvpn:<id>". Deprecated or
    retired profiles can't be newly referenced, so they are offered only when already set on this VPN.
    """

    def group(model, key, label):
        options = []
        for profile in model.objects.order_by('name'):
            value = f'{key}:{profile.pk}'
            if profile.status in ProfileStatusChoices.NOT_REFERENCEABLE and value != current:
                continue
            options.append((value, f'{profile} ({profile.get_status_display()})'))
        return (label, options)

    return [
        ('', '---------'),
        group(IPsecProfile, 'ipsec', 'IPsec Profiles'),
        group(OpenVPNProfile, 'openvpn', 'OpenVPN Profiles'),
    ]


class VPNForm(NetBoxModelForm):
    cp = DynamicModelChoiceField(queryset=ConnectionProfile.objects.all(), label='VPN Connection Profile')
    aaa = DynamicModelChoiceField(queryset=AAAProfile.objects.all(), label='VPN AAA Profile')
    security_profile = forms.ChoiceField(
        label='Security Profile',
        help_text="IPsec or OpenVPN profile, matching the connection profile's protocol",
    )
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'description', name='VPN'),
        FieldSet('cp', 'aaa', 'security_profile', name='Profiles'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = VPN
        fields = ('name', 'cp', 'aaa', *COMMON_FIELDS)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        profile = self.instance.security_profile if self.instance.pk else None
        current = f'{profile.profile_type}:{profile.pk}' if profile else None
        self.fields['security_profile'].choices = security_profile_choices(current)
        if current and not self.is_bound:
            self.initial['security_profile'] = current

    def clean(self):
        super().clean()
        value = self.cleaned_data.get('security_profile') or ''
        kind, _sep, pk = value.partition(':')
        model = {'ipsec': IPsecProfile, 'openvpn': OpenVPNProfile}.get(kind)
        self.instance.security_profile = model.objects.filter(pk=pk).first() if model and pk.isdigit() else None
        return self.cleaned_data


class VPNBulkEditForm(NetBoxModelBulkEditForm):
    model = VPN
    aaa = DynamicModelChoiceField(queryset=AAAProfile.objects.all(), required=False, label='VPN AAA Profile')
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('aaa', 'description'),)
    nullable_fields = ('description', 'comments')


class VPNFilterForm(NetBoxModelFilterSetForm):
    model = VPN
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('cp_id', 'aaa_id', 'ipsec_profile_id', 'openvpn_profile_id', 'service_id', name='Attributes'),
    )
    cp_id = DynamicModelMultipleChoiceField(
        queryset=ConnectionProfile.objects.all(), required=False, label='Connection Profile'
    )
    aaa_id = DynamicModelMultipleChoiceField(queryset=AAAProfile.objects.all(), required=False, label='AAA Profile')
    ipsec_profile_id = DynamicModelMultipleChoiceField(
        queryset=IPsecProfile.objects.all(), required=False, label='IPsec Profile'
    )
    openvpn_profile_id = DynamicModelMultipleChoiceField(
        queryset=OpenVPNProfile.objects.all(), required=False, label='OpenVPN Profile'
    )
    service_id = DynamicModelMultipleChoiceField(queryset=VPNService.objects.all(), required=False, label='VPN Service')
    tag = TagFilterField(VPN)


class VPNServiceForm(NetBoxModelForm):
    vpns = DynamicModelMultipleChoiceField(queryset=VPN.objects.all(), label='VPNs')
    config_context = DynamicModelChoiceField(
        queryset=ConfigContext.objects.all(), required=False, label='Assigned config context'
    )
    config_template = DynamicModelChoiceField(
        queryset=ConfigTemplate.objects.all(), required=False, label='Assigned config template'
    )
    optional = JSONField(required=False, label='Optional JSON parameters')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'description', name='VPN Service'),
        FieldSet('vpns', name='VPNs'),
        FieldSet('config_context', 'config_template', name='Configuration'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = VPNService
        fields = ('name', 'vpns', 'config_context', 'config_template', *COMMON_FIELDS)


class VPNServiceBulkEditForm(NetBoxModelBulkEditForm):
    model = VPNService
    config_context = DynamicModelChoiceField(queryset=ConfigContext.objects.all(), required=False)
    config_template = DynamicModelChoiceField(queryset=ConfigTemplate.objects.all(), required=False)
    description = forms.CharField(max_length=200, required=False)
    comments = CommentField()

    fieldsets = (FieldSet('config_context', 'config_template', 'description'),)
    nullable_fields = ('config_context', 'config_template', 'description', 'comments')


class VPNServiceFilterForm(NetBoxModelFilterSetForm):
    model = VPNService
    fieldsets = (FieldSet('q', 'filter_id', 'tag'), FieldSet('vpn_id', name='Attributes'))
    vpn_id = DynamicModelMultipleChoiceField(queryset=VPN.objects.all(), required=False, label='VPN')
    tag = TagFilterField(VPNService)
