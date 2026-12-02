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
