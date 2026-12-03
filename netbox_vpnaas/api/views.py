from netbox.api.viewsets import NetBoxModelViewSet

from .. import filtersets, models
from . import serializers


class IKEProposalViewSet(NetBoxModelViewSet):
    queryset = models.IKEProposal.objects.prefetch_related('tags')
    serializer_class = serializers.IKEProposalSerializer
    filterset_class = filtersets.IKEProposalFilterSet


class IKEPolicyViewSet(NetBoxModelViewSet):
    queryset = models.IKEPolicy.objects.prefetch_related('tags')
    serializer_class = serializers.IKEPolicySerializer
    filterset_class = filtersets.IKEPolicyFilterSet


class IPsecProposalViewSet(NetBoxModelViewSet):
    queryset = models.IPsecProposal.objects.prefetch_related('tags')
    serializer_class = serializers.IPsecProposalSerializer
    filterset_class = filtersets.IPsecProposalFilterSet


class IPsecPolicyViewSet(NetBoxModelViewSet):
    queryset = models.IPsecPolicy.objects.prefetch_related('tags')
    serializer_class = serializers.IPsecPolicySerializer
    filterset_class = filtersets.IPsecPolicyFilterSet


class ComplianceBaselineViewSet(NetBoxModelViewSet):
    queryset = models.ComplianceBaseline.objects.prefetch_related('tags')
    serializer_class = serializers.ComplianceBaselineSerializer
    filterset_class = filtersets.ComplianceBaselineFilterSet


class IPsecProfileViewSet(NetBoxModelViewSet):
    queryset = models.IPsecProfile.objects.select_related(
        'ike_policy', 'ipsec_policy', 'compliance_baseline'
    ).prefetch_related('tags')
    serializer_class = serializers.IPsecProfileSerializer
    filterset_class = filtersets.IPsecProfileFilterSet


class OpenVPNTLSProfileViewSet(NetBoxModelViewSet):
    queryset = models.OpenVPNTLSProfile.objects.prefetch_related('tags')
    serializer_class = serializers.OpenVPNTLSProfileSerializer
    filterset_class = filtersets.OpenVPNTLSProfileFilterSet


class OpenVPNDataChannelProfileViewSet(NetBoxModelViewSet):
    queryset = models.OpenVPNDataChannelProfile.objects.prefetch_related('tags')
    serializer_class = serializers.OpenVPNDataChannelProfileSerializer
    filterset_class = filtersets.OpenVPNDataChannelProfileFilterSet


class OpenVPNProfileViewSet(NetBoxModelViewSet):
    queryset = models.OpenVPNProfile.objects.select_related(
        'tls_profile', 'data_channel_profile', 'compliance_baseline'
    ).prefetch_related('tags')
    serializer_class = serializers.OpenVPNProfileSerializer
    filterset_class = filtersets.OpenVPNProfileFilterSet


class AuthenticationViewSet(NetBoxModelViewSet):
    queryset = models.Authentication.objects.prefetch_related('tags')
    serializer_class = serializers.AuthenticationSerializer
    filterset_class = filtersets.AuthenticationFilterSet


class AuthorizationViewSet(NetBoxModelViewSet):
    queryset = models.Authorization.objects.prefetch_related('tags')
    serializer_class = serializers.AuthorizationSerializer
    filterset_class = filtersets.AuthorizationFilterSet


class AccountingViewSet(NetBoxModelViewSet):
    queryset = models.Accounting.objects.select_related('config_context', 'config_template').prefetch_related('tags')
    serializer_class = serializers.AccountingSerializer
    filterset_class = filtersets.AccountingFilterSet


class AAAProfileViewSet(NetBoxModelViewSet):
    queryset = models.AAAProfile.objects.prefetch_related('authentications', 'authorizations', 'tags')
    serializer_class = serializers.AAAProfileSerializer
    filterset_class = filtersets.AAAProfileFilterSet


class ConnectionProfileViewSet(NetBoxModelViewSet):
    queryset = models.ConnectionProfile.objects.prefetch_related('remote_gateways', 'remote_networks', 'tags')
    serializer_class = serializers.ConnectionProfileSerializer
    filterset_class = filtersets.ConnectionProfileFilterSet


class VPNGatewayViewSet(NetBoxModelViewSet):
    queryset = models.VPNGateway.objects.select_related(
        'profile', 'device', 'virtual_machine', 'interface', 'vm_interface', 'ip_address'
    ).prefetch_related('vpn_subnets', 'tags')
    serializer_class = serializers.VPNGatewaySerializer
    filterset_class = filtersets.VPNGatewayFilterSet


class VPNViewSet(NetBoxModelViewSet):
    queryset = models.VPN.objects.select_related('cp', 'aaa', 'ipsec_profile', 'openvpn_profile').prefetch_related(
        'tags'
    )
    serializer_class = serializers.VPNSerializer
    filterset_class = filtersets.VPNFilterSet


class VPNServiceViewSet(NetBoxModelViewSet):
    queryset = models.VPNService.objects.prefetch_related('vpns', 'tags')
    serializer_class = serializers.VPNServiceSerializer
    filterset_class = filtersets.VPNServiceFilterSet
