import django_tables2 as tables
from django.utils.html import format_html_join
from django.utils.safestring import mark_safe
from netbox.tables import NetBoxTable, columns

from .choices import (
    STATUS_COLORS,
    EncryptionAlgorithmChoices,
    IntegrityAlgorithmChoices,
    KeyExchangeMethodChoices,
    PrfAlgorithmChoices,
)
from .models import IKEPolicy, IKEProposal, IPsecPolicy, IPsecProposal


def choice_badges(choice_set, values):
    """Badges for an ordered list of pre-defined values, colored by security status."""
    if not values:
        return '—'
    items = []
    for value in values:
        item = choice_set.get(value)
        color = STATUS_COLORS.get(item.status, 'gray') if item else 'gray'
        items.append((color, choice_set.label(value)))
    return format_html_join(' ', '<span class="badge text-bg-{}">{}</span>', items)


class ChoiceArrayColumn(tables.Column):
    """An ordered ArrayField of pre-defined values, as status-colored badges (plain labels in CSV exports)."""

    def __init__(self, choice_set, **kwargs):
        self.choice_set = choice_set
        kwargs.setdefault('orderable', False)
        super().__init__(**kwargs)

    def render(self, value):
        return choice_badges(self.choice_set, value)

    def value(self, value):
        return ', '.join(self.choice_set.label(v) for v in value or ())


class ComputedColumn(tables.Column):
    """A read-only property of the model (not orderable)."""

    def __init__(self, **kwargs):
        kwargs.setdefault('orderable', False)
        kwargs.setdefault('empty_values', ())
        super().__init__(**kwargs)

    def render(self, value):
        if value is True:
            return mark_safe('<span class="text-success"><i class="mdi mdi-check-bold"></i></span>')
        if value is False:
            return mark_safe('<span class="text-danger"><i class="mdi mdi-close-thick"></i></span>')
        return value if value not in (None, '') else '—'

    def value(self, value):
        return '' if value is None else value


class OrderedProposalsColumn(tables.Column):
    def __init__(self, **kwargs):
        kwargs.setdefault('orderable', False)
        kwargs.setdefault('empty_values', ())
        kwargs.setdefault('accessor', 'ordered_proposals')
        super().__init__(**kwargs)

    def render(self, value):
        if not value:
            return '—'
        return format_html_join(', ', '<a href="{}">{}</a>', ((p.get_absolute_url(), p.name) for p in value))

    def value(self, value):
        return ', '.join(p.name for p in value or ())


class IKEProposalTable(NetBoxTable):
    name = tables.Column(linkify=True)
    ike_version = columns.ChoiceFieldColumn(verbose_name='IKE Version')
    encryption_algorithms = ChoiceArrayColumn(EncryptionAlgorithmChoices, verbose_name='Encryption')
    integrity_algorithms = ChoiceArrayColumn(IntegrityAlgorithmChoices, verbose_name='Integrity')
    prf_algorithms = ChoiceArrayColumn(PrfAlgorithmChoices, verbose_name='PRF')
    key_exchange_methods = ChoiceArrayColumn(KeyExchangeMethodChoices, verbose_name='Key Exchange')
    addke1 = ChoiceArrayColumn(KeyExchangeMethodChoices, verbose_name='Additional KE 1')
    addke2 = ChoiceArrayColumn(KeyExchangeMethodChoices, verbose_name='Additional KE 2')
    is_post_quantum = ComputedColumn(verbose_name='Post-Quantum')
    strongswan_proposal = ComputedColumn(verbose_name='strongSwan Proposal')
    fortigate_proposal = ComputedColumn(verbose_name='FortiGate Proposal')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:ikeproposal_list')

    class Meta(NetBoxTable.Meta):
        model = IKEProposal
        fields = (
            'pk',
            'id',
            'name',
            'ike_version',
            'encryption_algorithms',
            'integrity_algorithms',
            'prf_algorithms',
            'key_exchange_methods',
            'addke1',
            'addke2',
            'lifetime_seconds',
            'rekey_jitter_seconds',
            'is_post_quantum',
            'strongswan_proposal',
            'fortigate_proposal',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = (
            'name',
            'ike_version',
            'encryption_algorithms',
            'integrity_algorithms',
            'prf_algorithms',
            'key_exchange_methods',
            'addke1',
            'is_post_quantum',
        )


class IKEPolicyTable(NetBoxTable):
    name = tables.Column(linkify=True)
    ike_version = columns.ChoiceFieldColumn(verbose_name='IKE Version')
    ike_mode = columns.ChoiceFieldColumn(verbose_name='IKEv1 Mode')
    proposals = OrderedProposalsColumn(verbose_name='IKE Proposals')
    strict_proposals = columns.BooleanColumn(verbose_name='Strict')
    peer_auth_type = columns.ChoiceFieldColumn(verbose_name='Peer Authentication')
    certificate_auth_method = columns.ChoiceFieldColumn(verbose_name='Certificate Auth Method')
    signature_scheme = columns.ChoiceFieldColumn(verbose_name='Signature Scheme')
    signature_hash = columns.ChoiceFieldColumn(verbose_name='Signature Hash')
    user_authentication = columns.ChoiceFieldColumn(verbose_name='User Authentication')
    ppk_enabled = columns.BooleanColumn(verbose_name='PPK')
    ppk_required = columns.BooleanColumn(verbose_name='PPK Required')
    is_post_quantum = ComputedColumn(verbose_name='Post-Quantum')
    requires_user_authentication = ComputedColumn(verbose_name='Requires User Auth')
    user_auth_transport = ComputedColumn(verbose_name='User Auth Transport')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:ikepolicy_list')

    class Meta(NetBoxTable.Meta):
        model = IKEPolicy
        fields = (
            'pk',
            'id',
            'name',
            'ike_version',
            'ike_mode',
            'proposals',
            'strict_proposals',
            'peer_auth_type',
            'certificate_auth_method',
            'signature_scheme',
            'signature_hash',
            'user_authentication',
            'ppk_enabled',
            'ppk_required',
            'reauth_time_seconds',
            'is_post_quantum',
            'requires_user_authentication',
            'user_auth_transport',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = (
            'name',
            'ike_version',
            'proposals',
            'peer_auth_type',
            'user_authentication',
            'ppk_enabled',
            'is_post_quantum',
        )


class IPsecProposalTable(NetBoxTable):
    name = tables.Column(linkify=True)
    protocol = columns.ChoiceFieldColumn()
    encryption_algorithms = ChoiceArrayColumn(EncryptionAlgorithmChoices, verbose_name='Encryption')
    integrity_algorithms = ChoiceArrayColumn(IntegrityAlgorithmChoices, verbose_name='Integrity')
    pfs_key_exchange_methods = ChoiceArrayColumn(KeyExchangeMethodChoices, verbose_name='PFS Key Exchange')
    addke1 = ChoiceArrayColumn(KeyExchangeMethodChoices, verbose_name='Additional KE 1')
    addke2 = ChoiceArrayColumn(KeyExchangeMethodChoices, verbose_name='Additional KE 2')
    esn = columns.ChoiceFieldColumn(verbose_name='ESN')
    is_post_quantum = ComputedColumn(verbose_name='Post-Quantum')
    strongswan_proposal = ComputedColumn(verbose_name='strongSwan Proposal')
    fortigate_proposal = ComputedColumn(verbose_name='FortiGate Proposal')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:ipsecproposal_list')

    class Meta(NetBoxTable.Meta):
        model = IPsecProposal
        fields = (
            'pk',
            'id',
            'name',
            'protocol',
            'encryption_algorithms',
            'integrity_algorithms',
            'pfs_key_exchange_methods',
            'addke1',
            'addke2',
            'esn',
            'is_post_quantum',
            'strongswan_proposal',
            'fortigate_proposal',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = (
            'name',
            'protocol',
            'encryption_algorithms',
            'integrity_algorithms',
            'pfs_key_exchange_methods',
            'addke1',
            'is_post_quantum',
        )


class IPsecPolicyTable(NetBoxTable):
    name = tables.Column(linkify=True)
    proposals = OrderedProposalsColumn(verbose_name='IPsec Proposals')
    strict_proposals = columns.BooleanColumn(verbose_name='Strict')
    is_post_quantum = ComputedColumn(verbose_name='Post-Quantum')
    tags = columns.TagColumn(url_name='plugins:netbox_vpnaas:ipsecpolicy_list')

    class Meta(NetBoxTable.Meta):
        model = IPsecPolicy
        fields = (
            'pk',
            'id',
            'name',
            'proposals',
            'strict_proposals',
            'lifetime_seconds',
            'lifetime_kilobytes',
            'lifetime_packets',
            'rekey_jitter_seconds',
            'replay_window',
            'tfc_padding',
            'is_post_quantum',
            'description',
            'comments',
            'tags',
            'created',
            'last_updated',
        )
        default_columns = ('name', 'proposals', 'lifetime_seconds', 'replay_window', 'is_post_quantum')
