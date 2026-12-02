from django.utils.html import format_html, format_html_join
from netbox.views import generic
from utilities.views import register_model_view

from . import filtersets, forms, models, tables
from .choices import (
    EncryptionAlgorithmChoices,
    IntegrityAlgorithmChoices,
    KeyExchangeMethodChoices,
    PrfAlgorithmChoices,
)
from .tables import choice_badges

DETAIL_TEMPLATE = 'netbox_vpnaas/object_detail.html'
CONDITIONAL_EDIT_TEMPLATE = 'netbox_vpnaas/conditional_edit.html'


#
# Rendering helpers for the shared detail template
#


def yes_no(value):
    if value is None:
        return None
    icon, css = ('mdi-check-bold', 'text-success') if value else ('mdi-close-thick', 'text-danger')
    return format_html('<span class="{}"><i class="mdi {}"></i></span>', css, icon)


def code(value):
    return format_html('<code>{}</code>', value) if value else None


def proposal_links(proposals):
    if not proposals:
        return None
    return format_html_join(
        '', '<div>{}. <a href="{}">{}</a></div>', ((i, p.get_absolute_url(), p) for i, p in enumerate(proposals, 1))
    )


def addke_rows(instance):
    rows = []
    for slot, (values, optional) in enumerate(instance.addke_slots(), start=1):
        badges = choice_badges(KeyExchangeMethodChoices, values)
        if optional:
            badges = format_html('{} <span class="badge text-bg-secondary">optional (NONE offered)</span>', badges)
        rows.append((f'Additional KE {slot}', badges))
    return rows or [('Additional KE', None)]


def common_rows(instance):
    return [('Name', instance.name), ('Description', instance.description)]


class DetailView(generic.ObjectView):
    template_name = DETAIL_TEMPLATE

    def get_sections(self, instance):
        return []

    def get_related(self, request, instance):
        return None, None

    def get_extra_context(self, request, instance):
        title, table = self.get_related(request, instance)
        return {'sections': self.get_sections(instance), 'related_title': title, 'related_table': table}


#
# IKE Proposal
#


@register_model_view(models.IKEProposal, 'list', path='', detail=False)
class IKEProposalListView(generic.ObjectListView):
    queryset = models.IKEProposal.objects.prefetch_related('tags')
    table = tables.IKEProposalTable
    filterset = filtersets.IKEProposalFilterSet
    filterset_form = forms.IKEProposalFilterForm


@register_model_view(models.IKEProposal)
class IKEProposalView(DetailView):
    queryset = models.IKEProposal.objects.all()

    def get_sections(self, obj):
        return [
            ('IKE Proposal', [*common_rows(obj), ('IKE Version', obj.get_ike_version_display())]),
            (
                'Transforms',
                [
                    ('Encryption', choice_badges(EncryptionAlgorithmChoices, obj.encryption_algorithms)),
                    ('Integrity', choice_badges(IntegrityAlgorithmChoices, obj.integrity_algorithms)),
                    ('PRF', choice_badges(PrfAlgorithmChoices, obj.prf_algorithms)),
                    ('Key Exchange', choice_badges(KeyExchangeMethodChoices, obj.key_exchange_methods)),
                ],
            ),
            ('Additional Key Exchanges (RFC 9370)', addke_rows(obj)),
            (
                'Lifetime',
                [('IKE SA Lifetime (s)', obj.lifetime_seconds), ('Rekey Jitter (s)', obj.rekey_jitter_seconds)],
            ),
            (
                'Computed',
                [
                    ('Post-Quantum', yes_no(obj.is_post_quantum)),
                    ('strongSwan Proposal', code(obj.strongswan_proposal)),
                    ('FortiGate Proposal', code(obj.fortigate_proposal)),
                ],
            ),
        ]

    def get_related(self, request, obj):
        policies = obj.ike_policies.restrict(request.user, 'view')
        return 'IKE Policies', tables.IKEPolicyTable(policies, exclude=('pk',), orderable=False)


@register_model_view(models.IKEProposal, 'add', detail=False)
@register_model_view(models.IKEProposal, 'edit')
class IKEProposalEditView(generic.ObjectEditView):
    queryset = models.IKEProposal.objects.all()
    form = forms.IKEProposalForm
    template_name = CONDITIONAL_EDIT_TEMPLATE


@register_model_view(models.IKEProposal, 'delete')
class IKEProposalDeleteView(generic.ObjectDeleteView):
    queryset = models.IKEProposal.objects.all()


@register_model_view(models.IKEProposal, 'bulk_edit', path='edit', detail=False)
class IKEProposalBulkEditView(generic.BulkEditView):
    queryset = models.IKEProposal.objects.all()
    filterset = filtersets.IKEProposalFilterSet
    table = tables.IKEProposalTable
    form = forms.IKEProposalBulkEditForm


@register_model_view(models.IKEProposal, 'bulk_delete', path='delete', detail=False)
class IKEProposalBulkDeleteView(generic.BulkDeleteView):
    queryset = models.IKEProposal.objects.all()
    filterset = filtersets.IKEProposalFilterSet
    table = tables.IKEProposalTable


#
# IKE Policy
#


@register_model_view(models.IKEPolicy, 'list', path='', detail=False)
class IKEPolicyListView(generic.ObjectListView):
    queryset = models.IKEPolicy.objects.prefetch_related('tags')
    table = tables.IKEPolicyTable
    filterset = filtersets.IKEPolicyFilterSet
    filterset_form = forms.IKEPolicyFilterForm


@register_model_view(models.IKEPolicy)
class IKEPolicyView(DetailView):
    queryset = models.IKEPolicy.objects.all()

    def get_sections(self, obj):
        return [
            (
                'IKE Policy',
                [
                    *common_rows(obj),
                    ('IKE Version', obj.get_ike_version_display()),
                    ('IKEv1 Mode', obj.get_ike_mode_display() if obj.ike_mode else None),
                ],
            ),
            (
                'Proposals',
                [('IKE Proposals', proposal_links(obj.ordered_proposals)), ('Strict', yes_no(obj.strict_proposals))],
            ),
            (
                'Peer Authentication',
                [
                    ('Peer Authentication Type', obj.get_peer_auth_type_display()),
                    (
                        'Certificate Authentication Method',
                        obj.get_certificate_auth_method_display() if obj.certificate_auth_method else None,
                    ),
                    ('Signature Scheme', obj.get_signature_scheme_display() if obj.signature_scheme else None),
                    ('Signature Hash', obj.get_signature_hash_display() if obj.signature_hash else None),
                ],
            ),
            (
                'User Authentication',
                [
                    ('Remote User Authentication', obj.get_user_authentication_display()),
                    ('Requires User Authentication (AAA)', yes_no(obj.requires_user_authentication)),
                    ('User Auth Transport', obj.user_auth_transport),
                ],
            ),
            (
                'Post-Quantum',
                [
                    ('Use PPK', yes_no(obj.ppk_enabled)),
                    ('PPK Required (no fallback)', yes_no(obj.ppk_required)),
                    ('Post-Quantum', yes_no(obj.is_post_quantum)),
                ],
            ),
            ('SA Security', [('Reauthentication Time (s)', obj.reauth_time_seconds)]),
        ]

    def get_related(self, request, obj):
        return 'IKE Proposals', tables.IKEProposalTable(obj.ordered_proposals, exclude=('pk',), orderable=False)


@register_model_view(models.IKEPolicy, 'add', detail=False)
@register_model_view(models.IKEPolicy, 'edit')
class IKEPolicyEditView(generic.ObjectEditView):
    queryset = models.IKEPolicy.objects.all()
    form = forms.IKEPolicyForm
    template_name = CONDITIONAL_EDIT_TEMPLATE


@register_model_view(models.IKEPolicy, 'delete')
class IKEPolicyDeleteView(generic.ObjectDeleteView):
    queryset = models.IKEPolicy.objects.all()


@register_model_view(models.IKEPolicy, 'bulk_edit', path='edit', detail=False)
class IKEPolicyBulkEditView(generic.BulkEditView):
    queryset = models.IKEPolicy.objects.all()
    filterset = filtersets.IKEPolicyFilterSet
    table = tables.IKEPolicyTable
    form = forms.IKEPolicyBulkEditForm


@register_model_view(models.IKEPolicy, 'bulk_delete', path='delete', detail=False)
class IKEPolicyBulkDeleteView(generic.BulkDeleteView):
    queryset = models.IKEPolicy.objects.all()
    filterset = filtersets.IKEPolicyFilterSet
    table = tables.IKEPolicyTable


#
# IPsec Proposal
#


@register_model_view(models.IPsecProposal, 'list', path='', detail=False)
class IPsecProposalListView(generic.ObjectListView):
    queryset = models.IPsecProposal.objects.prefetch_related('tags')
    table = tables.IPsecProposalTable
    filterset = filtersets.IPsecProposalFilterSet
    filterset_form = forms.IPsecProposalFilterForm


@register_model_view(models.IPsecProposal)
class IPsecProposalView(DetailView):
    queryset = models.IPsecProposal.objects.all()

    def get_sections(self, obj):
        return [
            ('IPsec Proposal', [*common_rows(obj), ('Protocol', obj.get_protocol_display())]),
            (
                'Transforms',
                [
                    ('Encryption', choice_badges(EncryptionAlgorithmChoices, obj.encryption_algorithms)),
                    ('Integrity', choice_badges(IntegrityAlgorithmChoices, obj.integrity_algorithms)),
                    ('PFS Key Exchange', choice_badges(KeyExchangeMethodChoices, obj.pfs_key_exchange_methods)),
                    ('Extended Sequence Numbers', obj.get_esn_display()),
                ],
            ),
            ('Additional Key Exchanges (RFC 9370)', addke_rows(obj)),
            (
                'Computed',
                [
                    ('Post-Quantum', yes_no(obj.is_post_quantum)),
                    ('strongSwan Proposal', code(obj.strongswan_proposal)),
                    ('FortiGate Proposal', code(obj.fortigate_proposal)),
                ],
            ),
        ]

    def get_related(self, request, obj):
        policies = obj.ipsec_policies.restrict(request.user, 'view')
        return 'IPsec Policies', tables.IPsecPolicyTable(policies, exclude=('pk',), orderable=False)


@register_model_view(models.IPsecProposal, 'add', detail=False)
@register_model_view(models.IPsecProposal, 'edit')
class IPsecProposalEditView(generic.ObjectEditView):
    queryset = models.IPsecProposal.objects.all()
    form = forms.IPsecProposalForm
    template_name = CONDITIONAL_EDIT_TEMPLATE


@register_model_view(models.IPsecProposal, 'delete')
class IPsecProposalDeleteView(generic.ObjectDeleteView):
    queryset = models.IPsecProposal.objects.all()


@register_model_view(models.IPsecProposal, 'bulk_edit', path='edit', detail=False)
class IPsecProposalBulkEditView(generic.BulkEditView):
    queryset = models.IPsecProposal.objects.all()
    filterset = filtersets.IPsecProposalFilterSet
    table = tables.IPsecProposalTable
    form = forms.IPsecProposalBulkEditForm


@register_model_view(models.IPsecProposal, 'bulk_delete', path='delete', detail=False)
class IPsecProposalBulkDeleteView(generic.BulkDeleteView):
    queryset = models.IPsecProposal.objects.all()
    filterset = filtersets.IPsecProposalFilterSet
    table = tables.IPsecProposalTable


#
# IPsec Policy
#


@register_model_view(models.IPsecPolicy, 'list', path='', detail=False)
class IPsecPolicyListView(generic.ObjectListView):
    queryset = models.IPsecPolicy.objects.prefetch_related('tags')
    table = tables.IPsecPolicyTable
    filterset = filtersets.IPsecPolicyFilterSet
    filterset_form = forms.IPsecPolicyFilterForm


@register_model_view(models.IPsecPolicy)
class IPsecPolicyView(DetailView):
    queryset = models.IPsecPolicy.objects.all()

    def get_sections(self, obj):
        return [
            ('IPsec Policy', common_rows(obj)),
            (
                'Proposals',
                [
                    ('IPsec Proposals', proposal_links(obj.ordered_proposals)),
                    ('Strict', yes_no(obj.strict_proposals)),
                ],
            ),
            (
                'Lifetime',
                [
                    ('Child SA Lifetime (s)', obj.lifetime_seconds),
                    ('Child SA Lifetime (KB)', obj.lifetime_kilobytes),
                    ('Child SA Lifetime (packets)', obj.lifetime_packets),
                    ('Rekey Jitter (s)', obj.rekey_jitter_seconds),
                ],
            ),
            (
                'Anti-Replay / TFC',
                [('Replay Window (packets)', obj.replay_window), ('TFC Padding (bytes)', obj.tfc_padding)],
            ),
            ('Computed', [('Post-Quantum', yes_no(obj.is_post_quantum))]),
        ]

    def get_related(self, request, obj):
        return 'IPsec Proposals', tables.IPsecProposalTable(obj.ordered_proposals, exclude=('pk',), orderable=False)


@register_model_view(models.IPsecPolicy, 'add', detail=False)
@register_model_view(models.IPsecPolicy, 'edit')
class IPsecPolicyEditView(generic.ObjectEditView):
    queryset = models.IPsecPolicy.objects.all()
    form = forms.IPsecPolicyForm


@register_model_view(models.IPsecPolicy, 'delete')
class IPsecPolicyDeleteView(generic.ObjectDeleteView):
    queryset = models.IPsecPolicy.objects.all()


@register_model_view(models.IPsecPolicy, 'bulk_edit', path='edit', detail=False)
class IPsecPolicyBulkEditView(generic.BulkEditView):
    queryset = models.IPsecPolicy.objects.all()
    filterset = filtersets.IPsecPolicyFilterSet
    table = tables.IPsecPolicyTable
    form = forms.IPsecPolicyBulkEditForm


@register_model_view(models.IPsecPolicy, 'bulk_delete', path='delete', detail=False)
class IPsecPolicyBulkDeleteView(generic.BulkDeleteView):
    queryset = models.IPsecPolicy.objects.all()
    filterset = filtersets.IPsecPolicyFilterSet
    table = tables.IPsecPolicyTable
