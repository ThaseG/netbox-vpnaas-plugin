from django import forms
from django.db.models import Case, IntegerField, Value, When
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

from . import crypto
from .choices import (
    AuthenticationMethodChoices,
    ComplianceStateChoices,
    ControlChannelWrappingChoices,
    EncryptionAlgorithmChoices,
    ESNChoices,
    IKEModeChoices,
    IKEVersionChoices,
    IntegrityAlgorithmChoices,
    IPsecProtocolChoices,
    KeyExchangeMethodChoices,
    OpenVpnDataCipherChoices,
    PeerAuthTypeChoices,
    PrfAlgorithmChoices,
    ProfileStatusChoices,
    SecurityStatusChoices,
    SignatureHashChoices,
    SignatureSchemeChoices,
    TargetPlatformChoices,
    TlsGroupChoices,
    TlsVersionChoices,
    UserAuthenticationModeChoices,
    VPNProtocolChoices,
)
from .models import ComplianceBaseline, IKEPolicy, IKEProposal, IPsecPolicy, IPsecProfile, IPsecProposal

ADDKE_FIELDS = [f'addke{n}' for n in crypto.ADDKE_SLOTS]
ADDKE_OPTIONAL_FIELDS = [f'addke{n}_optional' for n in crypto.ADDKE_SLOTS]
ADDKE_FORM_FIELDS = [name for pair in zip(ADDKE_FIELDS, ADDKE_OPTIONAL_FIELDS) for name in pair]


#
# Ordered multi-choice (order = preference)
#


class OrderedSelectMultiple(forms.SelectMultiple):
    """
    Renders the selected options first, in their stored order, so TomSelect (which has drag-and-drop
    reordering enabled for every multi-select) shows them in preference order. The browser submits the options
    in the order the user arranged them, and Django keeps that order in cleaned_data.
    """

    def optgroups(self, name, value, attrs=None):
        groups = super().optgroups(name, value, attrs)
        position = {str(v): i for i, v in enumerate(value)}
        options = [option for _group, group_options, _index in groups for option in group_options]
        selected = sorted((o for o in options if str(o['value']) in position), key=lambda o: position[str(o['value'])])
        others = [o for o in options if str(o['value']) not in position]
        return [(None, [option], index) for index, option in enumerate(selected + others)]


def ordered_choice_field(choices, label, required=False, coerce=str, help_text='', attrs=None):
    return forms.TypedMultipleChoiceField(
        choices=choices,
        coerce=coerce,
        required=required,
        label=label,
        help_text=help_text or 'Order = preference (drag to reorder)',
        widget=OrderedSelectMultiple(attrs=attrs),
    )


def encryption_field(*flags, required=False):
    """Encryption list; data-aead tells conditional_edit.html which ciphers hide the Integrity field."""
    aead = ','.join(sorted(EncryptionAlgorithmChoices.values_with('aead')))
    return ordered_choice_field(
        EncryptionAlgorithmChoices.offered(*flags), 'Encryption', required=required, attrs={'data-aead': aead}
    )


def ke_field(label, primary=False, required=False):
    choices = KeyExchangeMethodChoices.offered('primary') if primary else KeyExchangeMethodChoices.offered()
    return ordered_choice_field(choices, label, required=required, coerce=int)


def multi_choice_field(choices, label, required=False, coerce=str, help_text=''):
    """Unordered multi-choice of static values."""
    return forms.TypedMultipleChoiceField(
        choices=choices, coerce=coerce, required=required, label=label, help_text=help_text
    )


def single_choice_field(choices, label, required=False):
    return forms.ChoiceField(choices=add_blank_choice(choices), required=required, label=label)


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
                cleaned_data[name] = None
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
    encryption_algorithms = encryption_field('ike', required=True)
    integrity_algorithms = ordered_choice_field(IntegrityAlgorithmChoices.offered('ike'), 'Integrity')
    prf_algorithms = ordered_choice_field(PrfAlgorithmChoices.offered(), 'PRF')
    key_exchange_methods = ke_field('Key Exchange (primary / DH group)', primary=True, required=True)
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
            'encryption_algorithms', 'integrity_algorithms', 'prf_algorithms', 'key_exchange_methods', name='Transforms'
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
            'encryption_algorithms',
            'integrity_algorithms',
            'prf_algorithms',
            'key_exchange_methods',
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
            'ike_version', 'encryption_algorithm', 'integrity_algorithm', 'key_exchange_method', name='Attributes'
        ),
    )
    ike_version = forms.MultipleChoiceField(choices=IKEVersionChoices, required=False, label='IKE Version')
    encryption_algorithm = forms.MultipleChoiceField(choices=EncryptionAlgorithmChoices, required=False)
    integrity_algorithm = forms.MultipleChoiceField(choices=IntegrityAlgorithmChoices, required=False)
    key_exchange_method = forms.MultipleChoiceField(choices=KeyExchangeMethodChoices, required=False)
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
        for name in ('ike_mode', 'certificate_auth_method', 'signature_scheme', 'signature_hash'):
            if cleaned_data.get(name) == '':
                cleaned_data[name] = None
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
    encryption_algorithms = encryption_field('esp')
    integrity_algorithms = ordered_choice_field(IntegrityAlgorithmChoices.offered('esp'), 'Integrity')
    pfs_key_exchange_methods = ke_field('PFS Key Exchange', primary=True)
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
        FieldSet('encryption_algorithms', 'integrity_algorithms', 'pfs_key_exchange_methods', 'esn', name='Transforms'),
        FieldSet(*ADDKE_FORM_FIELDS, name='Additional Key Exchanges (RFC 9370)'),
        FieldSet('optional', 'tags', name='Additional'),
    )

    class Meta:
        model = IPsecProposal
        fields = (
            'name',
            'protocol',
            'encryption_algorithms',
            'integrity_algorithms',
            'pfs_key_exchange_methods',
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
            name='Attributes',
        ),
    )
    protocol = forms.MultipleChoiceField(choices=IPsecProtocolChoices, required=False)
    esn = forms.MultipleChoiceField(choices=ESNChoices, required=False, label='Extended Sequence Numbers')
    encryption_algorithm = forms.MultipleChoiceField(choices=EncryptionAlgorithmChoices, required=False)
    integrity_algorithm = forms.MultipleChoiceField(choices=IntegrityAlgorithmChoices, required=False)
    pfs_key_exchange_method = forms.MultipleChoiceField(choices=KeyExchangeMethodChoices, required=False)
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
