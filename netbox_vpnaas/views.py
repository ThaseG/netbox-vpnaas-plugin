from django.contrib import messages
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.utils.html import format_html, format_html_join
from django.views.generic import View
from netbox.views import generic
from utilities.views import register_model_view

from . import filtersets, forms, models, tables
from .choices import (
    AuthenticationMethodChoices,
    CertificateTrustModelChoices,
    ComplianceStateChoices,
    ConnectionTypeChoices,
    ControlChannelWrappingChoices,
    EncryptionAlgorithmChoices,
    IntegrityAlgorithmChoices,
    KeyExchangeMethodChoices,
    OpenVpnAuthDigestChoices,
    OpenVpnCryptoLibraryChoices,
    OpenVpnDataCipherChoices,
    PeerAuthTypeChoices,
    PrfAlgorithmChoices,
    ProfileStatusChoices,
    SecurityStatusChoices,
    SignatureSchemeChoices,
    Tls12CipherChoices,
    Tls13CipherSuiteChoices,
    TlsCertProfileChoices,
    TlsGroupChoices,
    VPNProtocolChoices,
    VPNServiceActionChoices,
)
from .events import trigger_action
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


#
# Shared: list / edit / delete / bulk views for the remaining models
#


def standard_views(model, table, filterset, filterset_form, form, bulk_edit_form, queryset=None, edit_template=None):
    """Register the list, add / edit, delete, bulk edit and bulk delete views of `model`."""
    queryset = queryset if queryset is not None else model.objects.all()
    name = model.__name__
    attrs = {'queryset': queryset, 'table': table, 'filterset': filterset}
    register_model_view(model, 'list', path='', detail=False)(
        type(f'{name}ListView', (generic.ObjectListView,), {**attrs, 'filterset_form': filterset_form})
    )
    edit_attrs = {'queryset': model.objects.all(), 'form': form}
    if edit_template:
        edit_attrs['template_name'] = edit_template
    edit_view = type(f'{name}EditView', (generic.ObjectEditView,), edit_attrs)
    register_model_view(model, 'add', detail=False)(edit_view)
    register_model_view(model, 'edit')(edit_view)
    register_model_view(model, 'delete')(
        type(f'{name}DeleteView', (generic.ObjectDeleteView,), {'queryset': model.objects.all()})
    )
    register_model_view(model, 'bulk_edit', path='edit', detail=False)(
        type(f'{name}BulkEditView', (generic.BulkEditView,), {**attrs, 'form': bulk_edit_form})
    )
    register_model_view(model, 'bulk_delete', path='delete', detail=False)(
        type(f'{name}BulkDeleteView', (generic.BulkDeleteView,), attrs)
    )


def links(objects):
    objects = list(objects)
    if not objects:
        return None
    return format_html_join(', ', '<a href="{}">{}</a>', ((o.get_absolute_url(), o) for o in objects))


def reference(value):
    """A netbox-certificate-plugin object (linked) or a plain string reference."""
    if value in (None, ''):
        return None
    if isinstance(value, str):
        return code(value)
    return link(value)


def compliance_section(obj):
    return (
        'Compliance',
        [
            ('Compliance State', badge(ComplianceStateChoices, obj.compliance_state)),
            ('Compliance Findings', bullet_list(obj.compliance_findings)),
            ('Last Evaluated', obj.last_evaluated),
        ],
    )


def contract_rows(profile):
    """The AAA contract every security profile exposes (read-only)."""
    return [
        ('Post-Quantum', yes_no(profile.is_post_quantum)),
        ('Peer Authentication Type', PeerAuthTypeChoices.label(profile.peer_auth_type)),
        ('Requires User Authentication (AAA)', yes_no(profile.requires_user_authentication)),
        ('User Auth Transport', profile.user_auth_transport),
    ]


def vpn_table(request, queryset):
    return 'VPNs', tables.VPNTable(queryset.restrict(request.user, 'view'), exclude=('pk',), orderable=False)


#
# IPsec Profile: VPNs using it
#


def _ipsec_profile_related(self, request, obj):
    return vpn_table(request, obj.vpns.all())


IPsecProfileView.get_related = _ipsec_profile_related


#
# OpenVPN TLS Profile
#


@register_model_view(models.OpenVPNTLSProfile)
class OpenVPNTLSProfileView(DetailView):
    queryset = models.OpenVPNTLSProfile.objects.all()

    def get_sections(self, obj):
        return [
            (
                'TLS Profile',
                [
                    *common_rows(obj),
                    ('Crypto Library (minimum)', choice_badges(OpenVpnCryptoLibraryChoices, obj.crypto_library)),
                ],
            ),
            (
                'TLS',
                [
                    ('TLS Version Min', obj.get_tls_version_min_display()),
                    ('TLS Version Max', obj.get_tls_version_max_display() if obj.tls_version_max else None),
                    ('TLS 1.3 Cipher Suites', choice_badges(Tls13CipherSuiteChoices, obj.tls13_cipher_suites)),
                    ('TLS 1.2 Ciphers', choice_badges(Tls12CipherChoices, obj.tls12_ciphers)),
                    ('TLS Groups', choice_badges(TlsGroupChoices, obj.tls_groups)),
                    ('TLS Certificate Profile', choice_badges(TlsCertProfileChoices, obj.tls_cert_profile)),
                    (
                        'Allowed Certificate Signature Schemes',
                        choice_badges(SignatureSchemeChoices, obj.cert_signature_schemes),
                    ),
                ],
            ),
            (
                'Peer Authentication',
                [
                    ('Peer Authentication Type', PeerAuthTypeChoices.label(obj.peer_auth_type)),
                    (
                        'Certificate Trust Model',
                        choice_badges(CertificateTrustModelChoices, obj.certificate_trust_model),
                    ),
                ],
            ),
            (
                'Control Channel',
                [
                    (
                        'Control Channel Wrapping',
                        choice_badges(ControlChannelWrappingChoices, obj.control_channel_wrapping),
                    ),
                    ('tls-auth HMAC Digest', choice_badges(OpenVpnAuthDigestChoices, obj.tls_auth_digest)),
                    ('tls-crypt-v2 Force Cookie', yes_no(obj.tls_crypt_v2_force_cookie)),
                ],
            ),
            (
                'Renegotiation',
                [
                    ('Renegotiation Interval (s)', obj.reneg_seconds),
                    ('Renegotiation after bytes', obj.reneg_bytes),
                    ('Handshake Window (s)', obj.hand_window_seconds),
                    ('Transition Window (s)', obj.tran_window_seconds),
                ],
            ),
            (
                'Computed',
                [
                    ('Post-Quantum', yes_no(obj.is_post_quantum)),
                    ('PQ Preferred (with classical fallback)', yes_no(obj.pq_preferred)),
                    ('Rendered OpenVPN Options', code_block(obj.openvpn_config)),
                ],
            ),
        ]

    def get_related(self, request, obj):
        profiles = obj.openvpn_profiles.restrict(request.user, 'view')
        return 'OpenVPN Profiles', tables.OpenVPNProfileTable(profiles, exclude=('pk',), orderable=False)


standard_views(
    models.OpenVPNTLSProfile,
    tables.OpenVPNTLSProfileTable,
    filtersets.OpenVPNTLSProfileFilterSet,
    forms.OpenVPNTLSProfileFilterForm,
    forms.OpenVPNTLSProfileForm,
    forms.OpenVPNTLSProfileBulkEditForm,
    queryset=models.OpenVPNTLSProfile.objects.prefetch_related('tags'),
    edit_template=CONDITIONAL_EDIT_TEMPLATE,
)


#
# OpenVPN Data Channel Profile
#


@register_model_view(models.OpenVPNDataChannelProfile)
class OpenVPNDataChannelProfileView(DetailView):
    queryset = models.OpenVPNDataChannelProfile.objects.all()

    def get_sections(self, obj):
        return [
            ('Data Channel Profile', common_rows(obj)),
            (
                'Data Channel',
                [
                    ('Data Ciphers (negotiated)', choice_badges(OpenVpnDataCipherChoices, obj.data_ciphers)),
                    ('Data Cipher Fallback', choice_badges(OpenVpnDataCipherChoices, obj.data_ciphers_fallback)),
                    ('HMAC Digest (--auth)', choice_badges(OpenVpnAuthDigestChoices, obj.auth_digest)),
                    ('Data Channel Offload', yes_no(obj.dco)),
                ],
            ),
            (
                'Replay Protection',
                [('Replay Window (packets)', obj.replay_window), ('Replay Window Time (s)', obj.replay_window_seconds)],
            ),
            (
                'Computed',
                [
                    ('AEAD Only', yes_no(obj.aead_only)),
                    ('Epoch Data Keys (2.7)', yes_no(obj.epoch_data_keys)),
                    ('Rendered OpenVPN Options', code_block(obj.openvpn_config)),
                ],
            ),
        ]

    def get_related(self, request, obj):
        profiles = obj.openvpn_profiles.restrict(request.user, 'view')
        return 'OpenVPN Profiles', tables.OpenVPNProfileTable(profiles, exclude=('pk',), orderable=False)


standard_views(
    models.OpenVPNDataChannelProfile,
    tables.OpenVPNDataChannelProfileTable,
    filtersets.OpenVPNDataChannelProfileFilterSet,
    forms.OpenVPNDataChannelProfileFilterForm,
    forms.OpenVPNDataChannelProfileForm,
    forms.OpenVPNDataChannelProfileBulkEditForm,
    queryset=models.OpenVPNDataChannelProfile.objects.prefetch_related('tags'),
    edit_template=CONDITIONAL_EDIT_TEMPLATE,
)


#
# OpenVPN Profile
#

OPENVPN_PROFILE_QUERYSET = models.OpenVPNProfile.objects.select_related(
    'tls_profile', 'data_channel_profile', 'compliance_baseline'
)


@register_model_view(models.OpenVPNProfile)
class OpenVPNProfileView(DetailView):
    queryset = OPENVPN_PROFILE_QUERYSET

    def get_sections(self, obj):
        return [
            (
                'OpenVPN Profile',
                [
                    *common_rows(obj),
                    ('Status', badge(ProfileStatusChoices, obj.status)),
                    ('OpenVPN Version', obj.get_openvpn_version_display()),
                ],
            ),
            (
                'Profiles',
                [
                    ('TLS Profile', link(obj.tls_profile)),
                    ('Data Channel Profile', link(obj.data_channel_profile)),
                    ('Compliance Baseline', link(obj.compliance_baseline)),
                ],
            ),
            (
                'Authentication',
                [
                    ('Client Certificate', obj.get_client_certificate_display()),
                    ('User Authentication', obj.get_user_authentication_display()),
                ],
            ),
            ('Computed', [*contract_rows(obj), ('Used by (VPN objects)', obj.used_by)]),
            compliance_section(obj),
        ]

    def get_related(self, request, obj):
        return vpn_table(request, obj.vpns.all())


standard_views(
    models.OpenVPNProfile,
    tables.OpenVPNProfileTable,
    filtersets.OpenVPNProfileFilterSet,
    forms.OpenVPNProfileFilterForm,
    forms.OpenVPNProfileForm,
    forms.OpenVPNProfileBulkEditForm,
    queryset=OPENVPN_PROFILE_QUERYSET.prefetch_related('tags'),
)


#
# AAA
#


def aaa_profile_table(request, queryset):
    profiles = queryset.restrict(request.user, 'view')
    return 'AAA Profiles', tables.AAAProfileTable(profiles, exclude=('pk',), orderable=False)


@register_model_view(models.Authentication)
class AuthenticationView(DetailView):
    queryset = models.Authentication.objects.all()

    def get_sections(self, obj):
        return [
            ('Authentication', [*common_rows(obj), ('Authentication Type', obj.get_authentication_type_display())]),
            (
                'Credentials (references only)',
                [
                    ('Pre-Shared Key URL to Vault', code(obj.psk_ref)),
                    ('Certificate', reference(obj.certificate)),
                    ('CA', reference(obj.ca)),
                ],
            ),
        ]

    def get_related(self, request, obj):
        return aaa_profile_table(request, obj.aaa_profiles.all())


standard_views(
    models.Authentication,
    tables.AuthenticationTable,
    filtersets.AuthenticationFilterSet,
    forms.AuthenticationFilterForm,
    forms.AuthenticationForm,
    forms.AuthenticationBulkEditForm,
    queryset=models.Authentication.objects.prefetch_related('tags'),
    edit_template=CONDITIONAL_EDIT_TEMPLATE,
)


@register_model_view(models.Authorization)
class AuthorizationView(DetailView):
    queryset = models.Authorization.objects.all()

    def get_sections(self, obj):
        return [
            ('Authorization', common_rows(obj)),
            (
                'Rules',
                [
                    ('Certificate Distinguished Name REGEX', code(obj.cert_dn)),
                    ('OCSP', yes_no(obj.ocsp)),
                    ('Per Tunnel RADIUS rules', yes_no(obj.per_tunnel_rules)),
                    ('MOBIKE', yes_no(obj.mobike)),
                ],
            ),
        ]

    def get_related(self, request, obj):
        return aaa_profile_table(request, obj.aaa_profiles.all())


standard_views(
    models.Authorization,
    tables.AuthorizationTable,
    filtersets.AuthorizationFilterSet,
    forms.AuthorizationFilterForm,
    forms.AuthorizationForm,
    forms.AuthorizationBulkEditForm,
    queryset=models.Authorization.objects.prefetch_related('tags'),
)


@register_model_view(models.Accounting)
class AccountingView(DetailView):
    queryset = models.Accounting.objects.select_related('config_context', 'config_template')

    def get_sections(self, obj):
        return [
            ('Accounting', common_rows(obj)),
            (
                'Rules',
                [
                    ('List of accounting rules', code_block(obj.rules)),
                    ('Config Context', link(obj.config_context)),
                    ('Config Template', link(obj.config_template)),
                ],
            ),
        ]

    def get_related(self, request, obj):
        return aaa_profile_table(request, obj.aaa_profiles.all())


standard_views(
    models.Accounting,
    tables.AccountingTable,
    filtersets.AccountingFilterSet,
    forms.AccountingFilterForm,
    forms.AccountingForm,
    forms.AccountingBulkEditForm,
    queryset=models.Accounting.objects.select_related('config_context', 'config_template').prefetch_related('tags'),
)


@register_model_view(models.AAAProfile)
class AAAProfileView(DetailView):
    queryset = models.AAAProfile.objects.select_related('accounting')

    def get_sections(self, obj):
        return [
            ('AAA Profile', [*common_rows(obj), ('AAA Type', obj.get_aaa_type_display())]),
            (
                'AAA',
                [
                    ('Authentication', links(obj.authentications.all())),
                    ('Authorization', links(obj.authorizations.all())),
                    ('Accounting', link(obj.accounting)),
                ],
            ),
        ]

    def get_related(self, request, obj):
        return vpn_table(request, obj.vpns.all())


standard_views(
    models.AAAProfile,
    tables.AAAProfileTable,
    filtersets.AAAProfileFilterSet,
    forms.AAAProfileFilterForm,
    forms.AAAProfileForm,
    forms.AAAProfileBulkEditForm,
    queryset=models.AAAProfile.objects.select_related('accounting').prefetch_related(
        'authentications', 'authorizations', 'tags'
    ),
)


#
# Connection Profile / Gateway
#


@register_model_view(models.ConnectionProfile)
class ConnectionProfileView(DetailView):
    queryset = models.ConnectionProfile.objects.all()

    def get_sections(self, obj):
        return [
            (
                'Connection Profile',
                [
                    *common_rows(obj),
                    ('Connection Profile Type', badge(ConnectionTypeChoices, obj.connection_type)),
                    ('Protocol', obj.get_protocol_display()),
                ],
            ),
            (
                'Site-to-Site',
                [
                    ('Remote Gateway IPs', links(obj.remote_gateways.all())),
                    ('VPN Tunnel Routing', obj.get_routing_display() if obj.routing else None),
                ],
            ),
            ('Networks', [('Remote Networks', links(obj.remote_networks.all()))]),
        ]

    def get_related(self, request, obj):
        gateways = obj.gateways.restrict(request.user, 'view')
        return 'VPN Gateways', tables.VPNGatewayTable(gateways, exclude=('pk', 'profile'), orderable=False)

    def get_extra_context(self, request, instance):
        context = super().get_extra_context(request, instance)
        if request.user.has_perm('netbox_vpnaas.add_vpngateway'):
            add_url = reverse('plugins:netbox_vpnaas:vpngateway_add')
            context['related_add_url'] = f'{add_url}?profile={instance.pk}&return_url={instance.get_absolute_url()}'
        return context


standard_views(
    models.ConnectionProfile,
    tables.ConnectionProfileTable,
    filtersets.ConnectionProfileFilterSet,
    forms.ConnectionProfileFilterForm,
    forms.ConnectionProfileForm,
    forms.ConnectionProfileBulkEditForm,
    queryset=models.ConnectionProfile.objects.prefetch_related('remote_gateways', 'remote_networks', 'tags'),
    edit_template=CONDITIONAL_EDIT_TEMPLATE,
)

GATEWAY_QUERYSET = models.VPNGateway.objects.select_related(
    'profile', 'device__platform', 'virtual_machine__platform', 'interface', 'vm_interface', 'ip_address'
)


@register_model_view(models.VPNGateway)
class VPNGatewayView(DetailView):
    queryset = GATEWAY_QUERYSET

    def get_sections(self, obj):
        return [
            ('VPN Gateway', [*common_rows(obj), ('Connection Profile', link(obj.profile))]),
            (
                'Endpoint',
                [
                    ('Gateway Type', obj.get_endpoint_type_display()),
                    ('VPN Gateway', link(obj.endpoint)),
                    ('Platform', link(obj.platform)),
                    ('Interface on Gateway', link(obj.endpoint_interface)),
                    ('IP address', link(obj.ip_address)),
                ],
            ),
            ('Networks', [('Subnet behind gateway', links(obj.vpn_subnets.all()))]),
        ]

    def get_related(self, request, obj):
        return vpn_table(request, models.VPN.objects.filter(cp=obj.profile_id))


standard_views(
    models.VPNGateway,
    tables.VPNGatewayTable,
    filtersets.VPNGatewayFilterSet,
    forms.VPNGatewayFilterForm,
    forms.VPNGatewayForm,
    forms.VPNGatewayBulkEditForm,
    queryset=GATEWAY_QUERYSET.prefetch_related('vpn_subnets', 'tags'),
    edit_template=CONDITIONAL_EDIT_TEMPLATE,
)


#
# VPN / VPN Service
#

VPN_QUERYSET = models.VPN.objects.select_related('cp', 'aaa', 'ipsec_profile', 'openvpn_profile')


@register_model_view(models.VPN)
class VPNView(DetailView):
    queryset = VPN_QUERYSET

    def get_sections(self, obj):
        profile = obj.security_profile
        return [
            ('VPN', common_rows(obj)),
            (
                'Profiles',
                [
                    ('VPN Connection Profile', link(obj.cp)),
                    ('VPN AAA Profile', link(obj.aaa)),
                    ('Security Profile', link(profile)),
                    ('Security Profile Type', profile._meta.verbose_name if profile else None),
                ],
            ),
            ('AAA Contract (from the security profile)', contract_rows(profile) if profile else []),
            ('VPN Services', [('VPN Services', links(obj.services.all()))]),
        ]

    def get_related(self, request, obj):
        gateways = models.VPNGateway.objects.filter(profile=obj.cp_id).restrict(request.user, 'view')
        return 'VPN Gateways', tables.VPNGatewayTable(gateways, exclude=('pk',), orderable=False)


standard_views(
    models.VPN,
    tables.VPNTable,
    filtersets.VPNFilterSet,
    forms.VPNFilterForm,
    forms.VPNForm,
    forms.VPNBulkEditForm,
    queryset=VPN_QUERYSET.prefetch_related('services', 'tags'),
)


@register_model_view(models.VPNService)
class VPNServiceView(DetailView):
    queryset = models.VPNService.objects.select_related('config_context', 'config_template')
    template_name = 'netbox_vpnaas/vpnservice.html'

    def get_sections(self, obj):
        return [
            ('VPN Service', [*common_rows(obj), ('VPNs', links(obj.vpns.order_by('name')))]),
            (
                'Configuration',
                [
                    ('Assigned config context', link(obj.config_context)),
                    ('Assigned config template', link(obj.config_template)),
                ],
            ),
        ]

    def get_extra_context(self, request, instance):
        context = super().get_extra_context(request, instance)
        context['gateway_rows'] = instance.gateway_rows()
        context['service_actions'] = VPNServiceActionChoices.CHOICES
        context['can_trigger'] = request.user.has_perm('netbox_vpnaas.change_vpnservice', instance)
        return context


@register_model_view(models.VPNService, 'action', path='action')
class VPNServiceActionView(View):
    """POST: fire a ReDeploy / ReApply / Stop / OS Patch / SW Upgrade event for the selected gateways."""

    def get(self, request, pk):
        return redirect(get_object_or_404(models.VPNService.objects.restrict(request.user, 'view'), pk=pk))

    def post(self, request, pk):
        service = get_object_or_404(models.VPNService.objects.restrict(request.user, 'change'), pk=pk)
        action = request.POST.get('action')
        labels = {value: label for value, label, _color in VPNServiceActionChoices.CHOICES}
        if action not in labels:
            messages.error(request, 'Unknown action.')
            return redirect(service)
        selected = set(request.POST.getlist('gateway'))
        rows = [(vpn, gw) for vpn, gw in service.gateway_rows() if f'{vpn.pk}:{gw.pk}' in selected]
        if not rows:
            messages.warning(request, f'{labels[action]}: select at least one VPN gateway.')
            return redirect(service)
        trigger_action(service, action, rows, request)
        messages.success(request, f'{labels[action]} triggered for {len(rows)} VPN gateway(s).')
        return redirect(service)


standard_views(
    models.VPNService,
    tables.VPNServiceTable,
    filtersets.VPNServiceFilterSet,
    forms.VPNServiceFilterForm,
    forms.VPNServiceForm,
    forms.VPNServiceBulkEditForm,
    queryset=models.VPNService.objects.select_related('config_context', 'config_template').prefetch_related(
        'vpns', 'tags'
    ),
)
