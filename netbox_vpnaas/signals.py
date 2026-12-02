"""
Keeps the stored compliance state of IPsec profiles current (security spec §4): it is recalculated on save of the
profile itself (IPsecProfile.save) and, here, whenever a linked proposal, policy or baseline changes — including a
policy's ordered proposal list (m2m_changed).
"""

from django.db.models.signals import m2m_changed, post_save
from django.dispatch import receiver

from .models import ComplianceBaseline, IKEPolicy, IKEProposal, IPsecPolicy, IPsecProfile, IPsecProposal

# Linked model -> lookup from IPsecProfile to it.
PROFILE_LOOKUPS = {
    IKEProposal: 'ike_policy__proposals',
    IKEPolicy: 'ike_policy',
    IPsecProposal: 'ipsec_policy__proposals',
    IPsecPolicy: 'ipsec_policy',
    ComplianceBaseline: 'compliance_baseline',
}


def recalculate_for(instance):
    lookup = PROFILE_LOOKUPS[type(instance)]
    IPsecProfile.recalculate(IPsecProfile.objects.filter(**{lookup: instance}))


@receiver(post_save, sender=IKEProposal)
@receiver(post_save, sender=IKEPolicy)
@receiver(post_save, sender=IPsecProposal)
@receiver(post_save, sender=IPsecPolicy)
@receiver(post_save, sender=ComplianceBaseline)
def linked_object_saved(sender, instance, raw=False, **kwargs):
    if not raw:
        recalculate_for(instance)


@receiver(m2m_changed, sender=IKEPolicy.proposals.through)
@receiver(m2m_changed, sender=IPsecPolicy.proposals.through)
def policy_proposals_changed(sender, instance, action, **kwargs):
    if action in ('post_add', 'post_remove', 'post_clear') and isinstance(instance, (IKEPolicy, IPsecPolicy)):
        recalculate_for(instance)
