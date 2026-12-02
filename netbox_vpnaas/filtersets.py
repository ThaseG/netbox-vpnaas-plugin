import django_filters
from django.db.models import Q
from netbox.filtersets import NetBoxModelFilterSet

from .choices import (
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
    TargetPlatformChoices,
    UserAuthenticationModeChoices,
    VPNProtocolChoices,
)
from .crypto import ADDKE_SLOTS
from .models import ComplianceBaseline, IKEPolicy, IKEProposal, IPsecPolicy, IPsecProfile, IPsecProposal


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


def filter_any_addke(queryset, name, value):
    """Proposals using ANY of the selected methods in ANY additional key exchange slot."""
    if not value:
        return queryset
    values = [int(v) for v in value]
    query = Q()
    for n in ADDKE_SLOTS:
        query |= Q(**{f'addke{n}__in': values})
    return queryset.filter(query)


def AddKEFilter(**kwargs):  # noqa: N802 — reads like the filter class it builds
    return django_filters.MultipleChoiceFilter(choices=KeyExchangeMethodChoices, method=filter_any_addke, **kwargs)


class SearchMixin:
    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(Q(name__icontains=value) | Q(description__icontains=value))


class IKEProposalFilterSet(SearchMixin, NetBoxModelFilterSet):
    ike_version = django_filters.MultipleChoiceFilter(choices=IKEVersionChoices)
    encryption_algorithm = django_filters.MultipleChoiceFilter(choices=EncryptionAlgorithmChoices)
    integrity_algorithm = django_filters.MultipleChoiceFilter(choices=IntegrityAlgorithmChoices)
    prf_algorithm = django_filters.MultipleChoiceFilter(choices=PrfAlgorithmChoices)
    key_exchange_method = django_filters.MultipleChoiceFilter(choices=KeyExchangeMethodChoices)
    additional_key_exchange_method = AddKEFilter(label='Additional key exchange method (any slot)')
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
    encryption_algorithm = django_filters.MultipleChoiceFilter(choices=EncryptionAlgorithmChoices)
    integrity_algorithm = django_filters.MultipleChoiceFilter(choices=IntegrityAlgorithmChoices)
    pfs_key_exchange_method = django_filters.MultipleChoiceFilter(choices=KeyExchangeMethodChoices)
    additional_key_exchange_method = AddKEFilter(label='Additional key exchange method (any slot)')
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


class ComplianceBaselineFilterSet(SearchMixin, NetBoxModelFilterSet):
    applies_to = ArrayContainsFilter(field_name='applies_to', choices=VPNProtocolChoices, label='Applies to')
    minimum_security_status = django_filters.MultipleChoiceFilter(choices=SecurityStatusChoices)

    class Meta:
        model = ComplianceBaseline
        fields = (
            'id',
            'name',
            'reference',
            'version',
            'require_post_quantum',
            'require_user_authentication',
            'require_pfs',
            'allow_ikev1',
            'max_ike_lifetime',
            'max_child_lifetime',
            'ovpn_min_tls_version',
            'ovpn_max_reneg_seconds',
            'description',
        )


class IPsecProfileFilterSet(SearchMixin, NetBoxModelFilterSet):
    ike_policy_id = django_filters.ModelMultipleChoiceFilter(queryset=IKEPolicy.objects.all(), label='IKE policy (ID)')
    ipsec_policy_id = django_filters.ModelMultipleChoiceFilter(
        queryset=IPsecPolicy.objects.all(),
        label='IPsec policy (ID)',
    )
    compliance_baseline_id = django_filters.ModelMultipleChoiceFilter(
        queryset=ComplianceBaseline.objects.all(),
        label='Compliance baseline (ID)',
    )
    target_platform = django_filters.MultipleChoiceFilter(choices=TargetPlatformChoices)
    status = django_filters.MultipleChoiceFilter(choices=ProfileStatusChoices)
    compliance_state = django_filters.MultipleChoiceFilter(choices=ComplianceStateChoices)

    class Meta:
        model = IPsecProfile
        fields = ('id', 'name', 'description')
