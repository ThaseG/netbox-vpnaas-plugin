from netbox.api.fields import ChoiceField
from netbox.api.serializers import NetBoxModelSerializer
from rest_framework import serializers

from .. import crypto
from ..choices import (
    AuthenticationMethodChoices,
    ComplianceStateChoices,
    EncryptionAlgorithmChoices,
    ESNChoices,
    IKEModeChoices,
    IKEVersionChoices,
    IntegrityAlgorithmChoices,
    IPsecProtocolChoices,
    KeyExchangeMethodChoices,
    PeerAuthTypeChoices,
    PrfAlgorithmChoices,
    ProfileStatusChoices,
    SecurityStatusChoices,
    SignatureHashChoices,
    SignatureSchemeChoices,
    TargetPlatformChoices,
    TlsVersionChoices,
    UserAuthenticationModeChoices,
)
from ..models import ComplianceBaseline, IKEPolicy, IKEProposal, IPsecPolicy, IPsecProfile, IPsecProposal

ADDKE_FIELDS = tuple(name for n in crypto.ADDKE_SLOTS for name in (f'addke{n}', f'addke{n}_optional'))
COMMON_TAIL = ('optional', 'description', 'comments', 'tags', 'custom_fields', 'created', 'last_updated')
HEAD = ('id', 'url', 'display_url', 'display', 'name')
BRIEF = ('id', 'url', 'display', 'name', 'description')


class ReadOnlyBool(serializers.BooleanField):
    def __init__(self, **kwargs):
        super().__init__(read_only=True, **kwargs)


class ReadOnlyString(serializers.CharField):
    def __init__(self, **kwargs):
        super().__init__(read_only=True, allow_null=True, **kwargs)


class OrderedProposalsSerializerMixin:
    """
    `proposals` is an ordered list (order = preference) of proposal ids / objects. It is read and written through
    the model's `proposal_list` property, so the model's clean() validates the new list, and saved afterwards with
    set_proposals() to keep the order.
    """

    def create(self, validated_data):
        proposals = validated_data.pop('proposal_list', None)
        instance = super().create(validated_data)
        instance.set_proposals(proposals or [])
        return instance

    def update(self, instance, validated_data):
        proposals = validated_data.pop('proposal_list', None)
        instance = super().update(instance, validated_data)
        if proposals is not None:
            instance.set_proposals(proposals)
        instance._pending_proposals = None
        return instance


#
# IKE Proposal
#


def addke_field():
    return ChoiceField(choices=KeyExchangeMethodChoices, required=False, allow_null=True)


class AddKEFieldsMixin(serializers.Serializer):
    """addke1..addke7: one key exchange method each, as {value, label} like every other choice."""

    addke1 = addke_field()
    addke2 = addke_field()
    addke3 = addke_field()
    addke4 = addke_field()
    addke5 = addke_field()
    addke6 = addke_field()
    addke7 = addke_field()


class IKEProposalSerializer(AddKEFieldsMixin, NetBoxModelSerializer):
    ike_version = ChoiceField(choices=IKEVersionChoices, required=False)
    encryption_algorithm = ChoiceField(choices=EncryptionAlgorithmChoices)
    integrity_algorithm = ChoiceField(choices=IntegrityAlgorithmChoices, required=False, allow_null=True)
    prf_algorithm = ChoiceField(choices=PrfAlgorithmChoices, required=False, allow_null=True)
    key_exchange_method = ChoiceField(choices=KeyExchangeMethodChoices)
    is_post_quantum = ReadOnlyBool()
    strongswan_proposal = ReadOnlyString()
    fortigate_proposal = ReadOnlyString()
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = IKEProposal
        fields = (
            *HEAD,
            'ike_version',
            'encryption_algorithm',
            'integrity_algorithm',
            'prf_algorithm',
            'key_exchange_method',
            *ADDKE_FIELDS,
            'lifetime_seconds',
            'rekey_jitter_seconds',
            'is_post_quantum',
            'strongswan_proposal',
            'fortigate_proposal',
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


#
# IKE Policy
#


class IKEPolicySerializer(OrderedProposalsSerializerMixin, NetBoxModelSerializer):
    ike_version = ChoiceField(choices=IKEVersionChoices, required=False)
    ike_mode = ChoiceField(choices=IKEModeChoices, required=False, allow_null=True)
    proposals = IKEProposalSerializer(nested=True, many=True, source='proposal_list')
    peer_auth_type = ChoiceField(choices=PeerAuthTypeChoices, required=False)
    certificate_auth_method = ChoiceField(choices=AuthenticationMethodChoices, required=False, allow_null=True)
    signature_scheme = ChoiceField(choices=SignatureSchemeChoices, required=False, allow_null=True)
    signature_hash = ChoiceField(choices=SignatureHashChoices, required=False, allow_null=True)
    user_authentication = ChoiceField(choices=UserAuthenticationModeChoices, required=False)
    is_post_quantum = ReadOnlyBool()
    requires_user_authentication = ReadOnlyBool()
    user_auth_transport = ReadOnlyString()
    strongswan_proposals = ReadOnlyString()
    fortigate_rendering = ReadOnlyString()
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = IKEPolicy
        fields = (
            *HEAD,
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
            'fortigate_rendering',
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


#
# IPsec Proposal
#


class IPsecProposalSerializer(AddKEFieldsMixin, NetBoxModelSerializer):
    protocol = ChoiceField(choices=IPsecProtocolChoices, required=False)
    encryption_algorithm = ChoiceField(choices=EncryptionAlgorithmChoices, required=False, allow_null=True)
    integrity_algorithm = ChoiceField(choices=IntegrityAlgorithmChoices, required=False, allow_null=True)
    pfs_key_exchange_method = ChoiceField(choices=KeyExchangeMethodChoices, required=False, allow_null=True)
    esn = ChoiceField(choices=ESNChoices, required=False)
    is_post_quantum = ReadOnlyBool()
    strongswan_proposal = ReadOnlyString()
    fortigate_proposal = ReadOnlyString()
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = IPsecProposal
        fields = (
            *HEAD,
            'protocol',
            'encryption_algorithm',
            'integrity_algorithm',
            'pfs_key_exchange_method',
            *ADDKE_FIELDS,
            'esn',
            'is_post_quantum',
            'strongswan_proposal',
            'fortigate_proposal',
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


#
# IPsec Policy
#


class IPsecPolicySerializer(OrderedProposalsSerializerMixin, NetBoxModelSerializer):
    proposals = IPsecProposalSerializer(nested=True, many=True, source='proposal_list')
    is_post_quantum = ReadOnlyBool()
    strongswan_proposals = ReadOnlyString()
    fortigate_rendering = ReadOnlyString()
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = IPsecPolicy
        fields = (
            *HEAD,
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
            'fortigate_rendering',
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


#
# Compliance Baseline
#


class ComplianceBaselineSerializer(NetBoxModelSerializer):
    minimum_security_status = ChoiceField(choices=SecurityStatusChoices, required=False)
    ovpn_min_tls_version = ChoiceField(choices=TlsVersionChoices, required=False, allow_null=True)

    class Meta:
        model = ComplianceBaseline
        fields = (
            *HEAD,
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
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


#
# IPsec Profile
#


class IPsecProfileSerializer(NetBoxModelSerializer):
    ike_policy = IKEPolicySerializer(nested=True)
    ipsec_policy = IPsecPolicySerializer(nested=True)
    compliance_baseline = ComplianceBaselineSerializer(nested=True, required=False, allow_null=True)
    target_platform = ChoiceField(choices=TargetPlatformChoices, required=False)
    status = ChoiceField(choices=ProfileStatusChoices, required=False)
    is_post_quantum = ReadOnlyBool()
    peer_auth_type = ReadOnlyString()
    requires_user_authentication = ReadOnlyBool()
    user_auth_transport = ReadOnlyString()
    compliance_state = ChoiceField(choices=ComplianceStateChoices, read_only=True)
    compliance_findings = serializers.ListField(child=serializers.CharField(), read_only=True)
    last_evaluated = serializers.DateTimeField(read_only=True)
    used_by = serializers.IntegerField(read_only=True)
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = IPsecProfile
        fields = (
            *HEAD,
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
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = (*BRIEF, 'status')
