import django_filters
from dcim.models import Device
from django.db.models import Q
from extras.models import ConfigContext, ConfigTemplate
from ipam.models import IPAddress, Prefix
from netbox.filtersets import NetBoxModelFilterSet
from virtualization.models import VirtualMachine

from .choices import (
    AAATypeChoices,
    AuthenticationTypeChoices,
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
    OpenVpnCryptoLibraryChoices,
    OpenVpnDataCipherChoices,
    PeerAuthTypeChoices,
    PrfAlgorithmChoices,
    ProfileStatusChoices,
    RoutingChoices,
    SecurityStatusChoices,
    TargetPlatformChoices,
    TlsGroupChoices,
    TlsVersionChoices,
    UserAuthenticationModeChoices,
    VPNProtocolChoices,
)
from .crypto import ADDKE_SLOTS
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


#
# OpenVPN
#


class OpenVPNTLSProfileFilterSet(SearchMixin, NetBoxModelFilterSet):
    crypto_library = django_filters.MultipleChoiceFilter(choices=OpenVpnCryptoLibraryChoices)
    tls_version_min = django_filters.MultipleChoiceFilter(choices=TlsVersionChoices)
    tls_version_max = django_filters.MultipleChoiceFilter(choices=TlsVersionChoices)
    tls_group = ArrayContainsFilter(field_name='tls_groups', choices=TlsGroupChoices, label='TLS group')
    control_channel_wrapping = django_filters.MultipleChoiceFilter(choices=ControlChannelWrappingChoices)

    class Meta:
        model = OpenVPNTLSProfile
        fields = ('id', 'name', 'tls_cert_profile', 'certificate_trust_model', 'reneg_seconds', 'description')


class OpenVPNDataChannelProfileFilterSet(SearchMixin, NetBoxModelFilterSet):
    data_cipher = ArrayContainsFilter(field_name='data_ciphers', choices=OpenVpnDataCipherChoices, label='Data cipher')

    class Meta:
        model = OpenVPNDataChannelProfile
        fields = ('id', 'name', 'data_ciphers_fallback', 'auth_digest', 'dco', 'description')


class OpenVPNProfileFilterSet(SearchMixin, NetBoxModelFilterSet):
    tls_profile_id = django_filters.ModelMultipleChoiceFilter(
        queryset=OpenVPNTLSProfile.objects.all(), label='TLS profile (ID)'
    )
    data_channel_profile_id = django_filters.ModelMultipleChoiceFilter(
        queryset=OpenVPNDataChannelProfile.objects.all(), label='Data channel profile (ID)'
    )
    compliance_baseline_id = django_filters.ModelMultipleChoiceFilter(
        queryset=ComplianceBaseline.objects.all(), label='Compliance baseline (ID)'
    )
    status = django_filters.MultipleChoiceFilter(choices=ProfileStatusChoices)
    client_certificate = django_filters.MultipleChoiceFilter(choices=ClientCertificateChoices)
    user_authentication = django_filters.MultipleChoiceFilter(choices=UserAuthenticationModeChoices)
    compliance_state = django_filters.MultipleChoiceFilter(choices=ComplianceStateChoices)

    class Meta:
        model = OpenVPNProfile
        fields = ('id', 'name', 'openvpn_version', 'description')


#
# AAA
#


class AuthenticationFilterSet(SearchMixin, NetBoxModelFilterSet):
    authentication_type = django_filters.MultipleChoiceFilter(choices=AuthenticationTypeChoices)

    class Meta:
        model = Authentication
        fields = ('id', 'name', 'pki_certificate_id', 'pki_ca_id', 'description')


class AuthorizationFilterSet(SearchMixin, NetBoxModelFilterSet):
    class Meta:
        model = Authorization
        fields = ('id', 'name', 'cert_dn', 'ocsp', 'per_tunnel_rules', 'mobike', 'description')


class AccountingFilterSet(SearchMixin, NetBoxModelFilterSet):
    config_context_id = django_filters.ModelMultipleChoiceFilter(
        queryset=ConfigContext.objects.all(), label='Config context (ID)'
    )
    config_template_id = django_filters.ModelMultipleChoiceFilter(
        queryset=ConfigTemplate.objects.all(), label='Config template (ID)'
    )

    class Meta:
        model = Accounting
        fields = ('id', 'name', 'description')


class AAAProfileFilterSet(SearchMixin, NetBoxModelFilterSet):
    aaa_type = django_filters.MultipleChoiceFilter(choices=AAATypeChoices)
    authentication_id = django_filters.ModelMultipleChoiceFilter(
        field_name='authentications', queryset=Authentication.objects.all(), label='Authentication (ID)'
    )
    authorization_id = django_filters.ModelMultipleChoiceFilter(
        field_name='authorizations', queryset=Authorization.objects.all(), label='Authorization (ID)'
    )
    accounting_id = django_filters.ModelMultipleChoiceFilter(queryset=Accounting.objects.all(), label='Accounting (ID)')

    class Meta:
        model = AAAProfile
        fields = ('id', 'name', 'description')


#
# Connection Profile / Gateway
#


class ConnectionProfileFilterSet(SearchMixin, NetBoxModelFilterSet):
    connection_type = django_filters.MultipleChoiceFilter(choices=ConnectionTypeChoices)
    protocol = django_filters.MultipleChoiceFilter(choices=ConnectionProtocolChoices)
    routing = django_filters.MultipleChoiceFilter(choices=RoutingChoices)
    remote_network_id = django_filters.ModelMultipleChoiceFilter(
        field_name='remote_networks', queryset=Prefix.objects.all(), label='Remote network (ID)'
    )

    class Meta:
        model = ConnectionProfile
        fields = ('id', 'name', 'description')


class VPNGatewayFilterSet(SearchMixin, NetBoxModelFilterSet):
    profile_id = django_filters.ModelMultipleChoiceFilter(
        queryset=ConnectionProfile.objects.all(), label='Connection profile (ID)'
    )
    endpoint_type = django_filters.MultipleChoiceFilter(choices=EndpointTypeChoices)
    device_id = django_filters.ModelMultipleChoiceFilter(queryset=Device.objects.all(), label='Device (ID)')
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(
        queryset=VirtualMachine.objects.all(), label='Virtual machine (ID)'
    )
    ip_address_id = django_filters.ModelMultipleChoiceFilter(queryset=IPAddress.objects.all(), label='IP address (ID)')

    class Meta:
        model = VPNGateway
        fields = ('id', 'name', 'description')


#
# VPN / VPN Service
#


class VPNFilterSet(SearchMixin, NetBoxModelFilterSet):
    cp_id = django_filters.ModelMultipleChoiceFilter(
        queryset=ConnectionProfile.objects.all(), label='Connection profile (ID)'
    )
    aaa_id = django_filters.ModelMultipleChoiceFilter(queryset=AAAProfile.objects.all(), label='AAA profile (ID)')
    ipsec_profile_id = django_filters.ModelMultipleChoiceFilter(
        queryset=IPsecProfile.objects.all(), label='IPsec profile (ID)'
    )
    openvpn_profile_id = django_filters.ModelMultipleChoiceFilter(
        queryset=OpenVPNProfile.objects.all(), label='OpenVPN profile (ID)'
    )
    service_id = django_filters.ModelMultipleChoiceFilter(
        field_name='services', queryset=VPNService.objects.all(), label='VPN service (ID)'
    )

    class Meta:
        model = VPN
        fields = ('id', 'name', 'description')


class VPNServiceFilterSet(SearchMixin, NetBoxModelFilterSet):
    vpn_id = django_filters.ModelMultipleChoiceFilter(field_name='vpns', queryset=VPN.objects.all(), label='VPN (ID)')
    config_context_id = django_filters.ModelMultipleChoiceFilter(
        queryset=ConfigContext.objects.all(), label='Config context (ID)'
    )
    config_template_id = django_filters.ModelMultipleChoiceFilter(
        queryset=ConfigTemplate.objects.all(), label='Config template (ID)'
    )

    class Meta:
        model = VPNService
        fields = ('id', 'name', 'description')
