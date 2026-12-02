import django_filters
from django.db.models import Q
from netbox.filtersets import NetBoxModelFilterSet

from .choices import (
    EncryptionAlgorithmChoices,
    ESNChoices,
    IKEModeChoices,
    IKEVersionChoices,
    IntegrityAlgorithmChoices,
    IPsecProtocolChoices,
    KeyExchangeMethodChoices,
    PeerAuthTypeChoices,
    UserAuthenticationModeChoices,
)
from .models import IKEPolicy, IKEProposal, IPsecPolicy, IPsecProposal


class ArrayContainsFilter(django_filters.MultipleChoiceFilter):
    """Matches objects whose array field contains ANY of the selected values."""

    def filter(self, qs, value):
        if not value:
            return qs
        query = Q()
        for v in value:
            query |= Q(**{f'{self.field_name}__contains': [self.coerce(v)]})
        return qs.filter(query).distinct()

    def coerce(self, value):
        return value


class KEContainsFilter(ArrayContainsFilter):
    def coerce(self, value):
        return int(value)


class SearchMixin:
    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(Q(name__icontains=value) | Q(description__icontains=value))


class IKEProposalFilterSet(SearchMixin, NetBoxModelFilterSet):
    ike_version = django_filters.MultipleChoiceFilter(choices=IKEVersionChoices)
    encryption_algorithm = ArrayContainsFilter(
        field_name='encryption_algorithms',
        choices=EncryptionAlgorithmChoices,
        label='Encryption algorithm',
    )
    integrity_algorithm = ArrayContainsFilter(
        field_name='integrity_algorithms',
        choices=IntegrityAlgorithmChoices,
        label='Integrity algorithm',
    )
    key_exchange_method = KEContainsFilter(
        field_name='key_exchange_methods',
        choices=KeyExchangeMethodChoices,
        label='Key exchange method',
    )
    ike_policy_id = django_filters.ModelMultipleChoiceFilter(
        field_name='ike_policies',
        queryset=IKEPolicy.objects.all(),
        label='IKE policy (ID)',
    )

    class Meta:
        model = IKEProposal
        fields = ('id', 'name', 'lifetime_seconds', 'rekey_jitter_seconds', 'description')


class IKEPolicyFilterSet(SearchMixin, NetBoxModelFilterSet):
    ike_version = django_filters.MultipleChoiceFilter(choices=IKEVersionChoices)
    ike_mode = django_filters.MultipleChoiceFilter(choices=IKEModeChoices)
    peer_auth_type = django_filters.MultipleChoiceFilter(choices=PeerAuthTypeChoices)
    user_authentication = django_filters.MultipleChoiceFilter(choices=UserAuthenticationModeChoices)
    proposal_id = django_filters.ModelMultipleChoiceFilter(
        field_name='proposals',
        queryset=IKEProposal.objects.all(),
        label='IKE proposal (ID)',
    )

    class Meta:
        model = IKEPolicy
        fields = (
            'id',
            'name',
            'strict_proposals',
            'certificate_auth_method',
            'signature_scheme',
            'signature_hash',
            'ppk_enabled',
            'ppk_required',
            'reauth_time_seconds',
            'description',
        )


class IPsecProposalFilterSet(SearchMixin, NetBoxModelFilterSet):
    protocol = django_filters.MultipleChoiceFilter(choices=IPsecProtocolChoices)
    esn = django_filters.MultipleChoiceFilter(choices=ESNChoices)
    encryption_algorithm = ArrayContainsFilter(
        field_name='encryption_algorithms',
        choices=EncryptionAlgorithmChoices,
        label='Encryption algorithm',
    )
    integrity_algorithm = ArrayContainsFilter(
        field_name='integrity_algorithms',
        choices=IntegrityAlgorithmChoices,
        label='Integrity algorithm',
    )
    pfs_key_exchange_method = KEContainsFilter(
        field_name='pfs_key_exchange_methods',
        choices=KeyExchangeMethodChoices,
        label='PFS key exchange method',
    )
    ipsec_policy_id = django_filters.ModelMultipleChoiceFilter(
        field_name='ipsec_policies',
        queryset=IPsecPolicy.objects.all(),
        label='IPsec policy (ID)',
    )

    class Meta:
        model = IPsecProposal
        fields = ('id', 'name', 'description')


class IPsecPolicyFilterSet(SearchMixin, NetBoxModelFilterSet):
    proposal_id = django_filters.ModelMultipleChoiceFilter(
        field_name='proposals',
        queryset=IPsecProposal.objects.all(),
        label='IPsec proposal (ID)',
    )

    class Meta:
        model = IPsecPolicy
        fields = (
            'id',
            'name',
            'strict_proposals',
            'lifetime_seconds',
            'lifetime_kilobytes',
            'lifetime_packets',
            'rekey_jitter_seconds',
            'replay_window',
            'tfc_padding',
            'description',
        )
