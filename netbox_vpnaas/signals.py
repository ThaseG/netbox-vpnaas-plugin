"""
Keeps the stored compliance state of security profiles current (security spec §4 / §5): it is recalculated on save
of the profile itself and, here, whenever a linked proposal, policy, TLS / data channel profile or baseline changes
— including a policy's ordered proposal list (m2m_changed).
"""

from django.db.models.signals import m2m_changed, post_save
from django.dispatch import receiver

from .models import (
    ComplianceBaseline,
    IKEPolicy,
    IKEProposal,
    IPsecPolicy,
    IPsecProfile,
    IPsecProposal,
    OpenVPNDataChannelProfile,
    OpenVPNProfile,
    OpenVPNTLSProfile,
)

# Linked model -> [(profile model, lookup from the profile to it)].
PROFILE_LOOKUPS = {
    IKEProposal: [(IPsecProfile, 'ike_policy__proposals')],
    IKEPolicy: [(IPsecProfile, 'ike_policy')],
    IPsecProposal: [(IPsecProfile, 'ipsec_policy__proposals')],
    IPsecPolicy: [(IPsecProfile, 'ipsec_policy')],
    OpenVPNTLSProfile: [(OpenVPNProfile, 'tls_profile')],
    OpenVPNDataChannelProfile: [(OpenVPNProfile, 'data_channel_profile')],
    ComplianceBaseline: [(IPsecProfile, 'compliance_baseline'), (OpenVPNProfile, 'compliance_baseline')],
}


def recalculate_for(instance):
    for profile_model, lookup in PROFILE_LOOKUPS[type(instance)]:
        profile_model.recalculate(profile_model.objects.filter(**{lookup: instance}))


def linked_object_saved(sender, instance, raw=False, **kwargs):
    if not raw:
        recalculate_for(instance)


for model in PROFILE_LOOKUPS:
    post_save.connect(linked_object_saved, sender=model, dispatch_uid=f'netbox_vpnaas_compliance_{model.__name__}')


@receiver(m2m_changed, sender=IKEPolicy.proposals.through)
@receiver(m2m_changed, sender=IPsecPolicy.proposals.through)
def policy_proposals_changed(sender, instance, action, **kwargs):
    if action in ('post_add', 'post_remove', 'post_clear') and isinstance(instance, (IKEPolicy, IPsecPolicy)):
        recalculate_for(instance)
