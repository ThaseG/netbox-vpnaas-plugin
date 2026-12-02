from netbox.api.fields import ChoiceField
from netbox.api.serializers import NetBoxModelSerializer
from rest_framework import serializers

from .. import crypto
from ..choices import (
    AuthenticationMethodChoices,
    ESNChoices,
    IKEModeChoices,
    IKEVersionChoices,
    IPsecProtocolChoices,
    PeerAuthTypeChoices,
    SignatureHashChoices,
    SignatureSchemeChoices,
    UserAuthenticationModeChoices,
)
from ..models import IKEPolicy, IKEProposal, IPsecPolicy, IPsecProposal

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


class IKEProposalSerializer(NetBoxModelSerializer):
    ike_version = ChoiceField(choices=IKEVersionChoices, required=False)
    is_post_quantum = ReadOnlyBool()
    strongswan_proposal = ReadOnlyString()
    fortigate_proposal = ReadOnlyString()
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = IKEProposal
        fields = (
            *HEAD,
            'ike_version',
            'encryption_algorithms',
            'integrity_algorithms',
            'prf_algorithms',
            'key_exchange_methods',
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
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


#
# IPsec Proposal
#


class IPsecProposalSerializer(NetBoxModelSerializer):
    protocol = ChoiceField(choices=IPsecProtocolChoices, required=False)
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
            'encryption_algorithms',
            'integrity_algorithms',
            'pfs_key_exchange_methods',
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
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF
