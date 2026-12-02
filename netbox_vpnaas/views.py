from django.db.models import Count
from django.utils.html import format_html, format_html_join
from netbox.views import generic
from utilities.views import register_model_view

from . import filtersets, forms, models, tables
from .choices import (
    AuthenticationMethodChoices,
    ComplianceStateChoices,
    ControlChannelWrappingChoices,
    EncryptionAlgorithmChoices,
    IntegrityAlgorithmChoices,
    KeyExchangeMethodChoices,
    OpenVpnDataCipherChoices,
    PeerAuthTypeChoices,
    PrfAlgorithmChoices,
    ProfileStatusChoices,
    SecurityStatusChoices,
    TlsGroupChoices,
    VPNProtocolChoices,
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


def code_block(value):
    """Multi-line rendering (e.g. FortiGate config lines)."""
    return format_html('<pre class="mb-0">{}</pre>', value) if value else None


def proposal_strings(value):
    """Comma-separated strongSwan proposals, one per line."""
    return format_html_join('', '<div><code>{}</code></div>', ((p,) for p in value.split(','))) if value else None


def proposal_links(proposals):
    if not proposals:
        return None
    return format_html_join(
        '', '<div>{}. <a href="{}">{}</a></div>', ((i, p.get_absolute_url(), p) for i, p in enumerate(proposals, 1))
    )


def addke_rows(instance):
    rows = []
    for slot, (value, optional) in enumerate(instance.addke_slots(), start=1):
        badges = choice_badges(KeyExchangeMethodChoices, value)
        if optional:
            badges = format_html('{} <span class="badge text-bg-secondary">optional (NONE offered)</span>', badges)
        rows.append((f'Additional KE {slot}', badges))
    return rows or [('Additional KE', None)]


def badge(choice_set, value):
    """A colored badge for a value of a plain ChoiceSet with colors."""
    if value in (None, ''):
        return None
    labels = {item[0]: item[1] for item in choice_set.CHOICES}
    color = choice_set.colors.get(value, 'gray')
    return format_html('<span class="badge text-bg-{}">{}</span>', color, labels.get(value, value))


def plain_list(choice_set, values):
    if not values:
        return None
    labels = {item[0]: item[1] for item in choice_set.CHOICES}
    return ', '.join(labels.get(v, v) for v in values)


def link(obj):
    return format_html('<a href="{}">{}</a>', obj.get_absolute_url(), obj) if obj else None


def bullet_list(items):
    if not items:
        return None
    return format_html('<ul class="mb-0 ps-3">{}</ul>', format_html_join('', '<li>{}</li>', ((i,) for i in items)))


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
                    ('Encryption', choice_badges(EncryptionAlgorithmChoices, obj.encryption_algorithm)),
                    ('Integrity', choice_badges(IntegrityAlgorithmChoices, obj.integrity_algorithm)),
                    ('PRF', choice_badges(PrfAlgorithmChoices, obj.prf_algorithm)),
                    ('Key Exchange', choice_badges(KeyExchangeMethodChoices, obj.key_exchange_method)),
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
                [
                    ('IKE Proposals', proposal_links(obj.ordered_proposals)),
                    ('Strict', yes_no(obj.strict_proposals)),
                    ('strongSwan Proposals', proposal_strings(obj.strongswan_proposals)),
                    ('FortiGate Phase 1', code_block(obj.fortigate_rendering)),
                ],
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
                    ('Encryption', choice_badges(EncryptionAlgorithmChoices, obj.encryption_algorithm)),
                    ('Integrity', choice_badges(IntegrityAlgorithmChoices, obj.integrity_algorithm)),
                    ('PFS Key Exchange', choice_badges(KeyExchangeMethodChoices, obj.pfs_key_exchange_method)),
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
                    ('strongSwan Proposals', proposal_strings(obj.strongswan_proposals)),
                    ('FortiGate Phase 2', code_block(obj.fortigate_rendering)),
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


#
# Compliance Baseline
#


@register_model_view(models.ComplianceBaseline, 'list', path='', detail=False)
class ComplianceBaselineListView(generic.ObjectListView):
    queryset = models.ComplianceBaseline.objects.prefetch_related('tags').annotate(
        profile_count=Count('ipsec_profiles')
    )
    table = tables.ComplianceBaselineTable
    filterset = filtersets.ComplianceBaselineFilterSet
    filterset_form = forms.ComplianceBaselineFilterForm


@register_model_view(models.ComplianceBaseline)
class ComplianceBaselineView(DetailView):
    queryset = models.ComplianceBaseline.objects.all()

    def get_sections(self, obj):
        sections = [
            (
                'Compliance Baseline',
                [*common_rows(obj), ('Reference Standard(s)', obj.reference), ('Version', obj.version)],
            ),
            (
                'Scope',
                [
                    ('Applies To', plain_list(VPNProtocolChoices, obj.applies_to)),
                    ('Minimum Security Status', badge(SecurityStatusChoices, obj.minimum_security_status)),
                    ('Require PQ', yes_no(obj.require_post_quantum)),
                    (
                        'Allowed Peer Authentication Types',
                        choice_badges(PeerAuthTypeChoices, obj.allowed_peer_auth_types)
                        if obj.allowed_peer_auth_types
                        else 'All',
                    ),
                    ('Require User Authentication', yes_no(obj.require_user_authentication)),
                ],
            ),
        ]
        if VPNProtocolChoices.IPSEC in (obj.applies_to or []):
            sections.append(
                (
                    'IPsec',
                    [
                        ('Allowed Encryption', allowed(EncryptionAlgorithmChoices, obj.allowed_encryption_algorithms)),
                        ('Allowed Integrity', allowed(IntegrityAlgorithmChoices, obj.allowed_integrity_algorithms)),
                        ('Allowed PRF', allowed(PrfAlgorithmChoices, obj.allowed_prf_algorithms)),
                        ('Allowed Key Exchange', allowed(KeyExchangeMethodChoices, obj.allowed_key_exchange_methods)),
                        (
                            'Allowed Certificate Authentication Methods',
                            allowed(AuthenticationMethodChoices, obj.allowed_authentication_methods),
                        ),
                        ('Require PFS on Child SA', yes_no(obj.require_pfs)),
                        ('Allow IKEv1', yes_no(obj.allow_ikev1)),
                        ('Max IKE SA Lifetime (s)', obj.max_ike_lifetime),
                        ('Max Child SA Lifetime (s)', obj.max_child_lifetime),
                    ],
                )
            )
        if VPNProtocolChoices.OPENVPN in (obj.applies_to or []):
            sections.append(
                (
                    'OpenVPN 2.7.x',
                    [
                        (
                            'Min TLS Version',
                            obj.get_ovpn_min_tls_version_display() if obj.ovpn_min_tls_version else None,
                        ),
                        ('Allowed Data Ciphers', allowed(OpenVpnDataCipherChoices, obj.ovpn_allowed_data_ciphers)),
                        ('Allowed TLS Groups', allowed(TlsGroupChoices, obj.ovpn_allowed_tls_groups)),
                        (
                            'Accepted Control Channel Wrapping',
                            allowed(ControlChannelWrappingChoices, obj.ovpn_required_wrapping),
                        ),
                        ('Max Renegotiation Interval (s)', obj.ovpn_max_reneg_seconds),
                    ],
                )
            )
        return sections

    def get_related(self, request, obj):
        profiles = obj.ipsec_profiles.restrict(request.user, 'view')
        return 'IPsec Profiles', tables.IPsecProfileTable(profiles, exclude=('pk',), orderable=False)


def allowed(choice_set, values):
    """An allow-list: empty means every choice passing the minimum security status."""
    return choice_badges(choice_set, values) if values else 'All (passing the minimum security status)'


@register_model_view(models.ComplianceBaseline, 'add', detail=False)
@register_model_view(models.ComplianceBaseline, 'edit')
class ComplianceBaselineEditView(generic.ObjectEditView):
    queryset = models.ComplianceBaseline.objects.all()
    form = forms.ComplianceBaselineForm
    template_name = CONDITIONAL_EDIT_TEMPLATE


@register_model_view(models.ComplianceBaseline, 'delete')
class ComplianceBaselineDeleteView(generic.ObjectDeleteView):
    queryset = models.ComplianceBaseline.objects.all()


@register_model_view(models.ComplianceBaseline, 'bulk_edit', path='edit', detail=False)
class ComplianceBaselineBulkEditView(generic.BulkEditView):
    queryset = models.ComplianceBaseline.objects.annotate(profile_count=Count('ipsec_profiles'))
    filterset = filtersets.ComplianceBaselineFilterSet
    table = tables.ComplianceBaselineTable
    form = forms.ComplianceBaselineBulkEditForm


@register_model_view(models.ComplianceBaseline, 'bulk_delete', path='delete', detail=False)
class ComplianceBaselineBulkDeleteView(generic.BulkDeleteView):
    queryset = models.ComplianceBaseline.objects.annotate(profile_count=Count('ipsec_profiles'))
    filterset = filtersets.ComplianceBaselineFilterSet
    table = tables.ComplianceBaselineTable


#
# IPsec Profile
#

PROFILE_QUERYSET = models.IPsecProfile.objects.select_related('ike_policy', 'ipsec_policy', 'compliance_baseline')


@register_model_view(models.IPsecProfile, 'list', path='', detail=False)
class IPsecProfileListView(generic.ObjectListView):
    queryset = PROFILE_QUERYSET.prefetch_related('tags')
    table = tables.IPsecProfileTable
    filterset = filtersets.IPsecProfileFilterSet
    filterset_form = forms.IPsecProfileFilterForm


@register_model_view(models.IPsecProfile)
class IPsecProfileView(DetailView):
    queryset = PROFILE_QUERYSET

    def get_sections(self, obj):
        return [
            (
                'IPsec Profile',
                [
                    *common_rows(obj),
                    ('Status', badge(ProfileStatusChoices, obj.status)),
                    ('Target Platform', obj.get_target_platform_display()),
                ],
            ),
            (
                'Policies',
                [
                    ('IKE Policy', link(obj.ike_policy)),
                    ('IKE Proposals', proposal_links(obj.ike_policy.ordered_proposals)),
                    ('IPsec Policy', link(obj.ipsec_policy)),
                    ('IPsec Proposals', proposal_links(obj.ipsec_policy.ordered_proposals)),
                    ('Compliance Baseline', link(obj.compliance_baseline)),
                ],
            ),
            (
                'Computed',
                [
                    ('Post-Quantum', yes_no(obj.is_post_quantum)),
                    ('Peer Authentication Type', PeerAuthTypeChoices.label(obj.peer_auth_type)),
                    ('Requires User Authentication (AAA)', yes_no(obj.requires_user_authentication)),
                    ('User Auth Transport', obj.user_auth_transport),
                    ('Used by (VPN objects)', obj.used_by),
                ],
            ),
            (
                'Compliance',
                [
                    ('Compliance State', badge(ComplianceStateChoices, obj.compliance_state)),
                    ('Compliance Findings', bullet_list(obj.compliance_findings)),
                    ('Last Evaluated', obj.last_evaluated),
                ],
            ),
        ]


@register_model_view(models.IPsecProfile, 'add', detail=False)
@register_model_view(models.IPsecProfile, 'edit')
class IPsecProfileEditView(generic.ObjectEditView):
    queryset = models.IPsecProfile.objects.all()
    form = forms.IPsecProfileForm


@register_model_view(models.IPsecProfile, 'delete')
class IPsecProfileDeleteView(generic.ObjectDeleteView):
    queryset = models.IPsecProfile.objects.all()


@register_model_view(models.IPsecProfile, 'bulk_edit', path='edit', detail=False)
class IPsecProfileBulkEditView(generic.BulkEditView):
    queryset = PROFILE_QUERYSET
    filterset = filtersets.IPsecProfileFilterSet
    table = tables.IPsecProfileTable
    form = forms.IPsecProfileBulkEditForm


@register_model_view(models.IPsecProfile, 'bulk_delete', path='delete', detail=False)
class IPsecProfileBulkDeleteView(generic.BulkDeleteView):
    queryset = PROFILE_QUERYSET
    filterset = filtersets.IPsecProfileFilterSet
    table = tables.IPsecProfileTable
