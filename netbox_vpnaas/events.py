"""
VPN Service actions (VPN spec): each button fires a custom NetBox event type. Attach a Webhook (or script) to it
with an Event Rule on object type "VPN Service". The payload carries ALL fields of the VPN service (its VPNs
included) plus the selected gateways — not just the action name.
"""

from django.utils.translation import gettext_lazy as _
from netbox.events import EVENT_TYPE_KIND_DANGER, EVENT_TYPE_KIND_INFO, EVENT_TYPE_KIND_WARNING, EventType

from .choices import VPNServiceActionChoices

KINDS = {
    VPNServiceActionChoices.STOP: EVENT_TYPE_KIND_DANGER,
    VPNServiceActionChoices.OS_PATCH: EVENT_TYPE_KIND_WARNING,
    VPNServiceActionChoices.SW_UPGRADE: EVENT_TYPE_KIND_WARNING,
}


def event_name(action):
    return f'netbox_vpnaas.vpnservice_{action.replace("-", "_")}'


def register_event_types():
    from netbox.registry import registry

    for action, label, _color in VPNServiceActionChoices.CHOICES:
        name = event_name(action)
        if name not in registry['event_types']:
            EventType(
                name, _('VPN Service {action}').format(action=label), KINDS.get(action, EVENT_TYPE_KIND_INFO)
            ).register()


def trigger_action(service, action, rows, request):
    """
    Fire the action's event for the selected (VPN, gateway) rows through NetBox's events pipeline (Event Rules ->
    Webhooks / scripts) and record it in the VPN service's journal. Returns the payload.
    """
    from core.models import ObjectType
    from extras.choices import JournalEntryKindChoices
    from extras.events import EventContext, flush_events
    from extras.models import JournalEntry

    from .api.serializers import VPNGatewaySerializer, VPNSerializer, VPNServiceSerializer

    context = {'request': None}
    payload = dict(VPNServiceSerializer(service, context=context).data)
    payload['vpns'] = [VPNSerializer(vpn, context=context).data for vpn in service.vpns.order_by('name')]
    payload['action'] = action
    payload['selected_gateways'] = [
        {'vpn': {'id': vpn.pk, 'name': vpn.name}, 'gateway': VPNGatewaySerializer(gateway, context=context).data}
        for vpn, gateway in rows
    ]

    event = EventContext(
        object_type=ObjectType.objects.get_for_model(service),
        object_id=service.pk,
        object=service,
        event_type=event_name(action),
        data=payload,
        snapshots={'prechange': None, 'postchange': None},
        request=request,
        user=request.user,
        username=request.user.username,
        request_id=getattr(request, 'id', None),
    )
    flush_events([event])

    label = dict((value, text) for value, text, _color in VPNServiceActionChoices.CHOICES)[action]
    gateways = ', '.join(f'{gateway} ({vpn})' for vpn, gateway in rows)
    JournalEntry.objects.create(
        assigned_object=service,
        created_by=request.user,
        kind=JournalEntryKindChoices.KIND_INFO,
        comments=f'**{label}** triggered for: {gateways}',
    )
    return payload
