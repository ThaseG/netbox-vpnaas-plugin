"""
Security section, profile part (security spec §4): compliance baselines and IPsec profiles.

A compliance baseline is a customer / contract policy over the pre-defined choices (Rule 1.2). An IPsec profile
bundles an IKE policy, an IPsec policy and optionally a baseline; it is what the VPN section references. The
profile's compliance state is stored and recalculated on save of the profile and of every linked proposal, policy
or baseline (see signals.py).
"""

from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone

from .. import crypto
from ..choices import (
    AuthenticationMethodChoices,
    ComplianceStateChoices,
    ControlChannelWrappingChoices,
    EncryptionAlgorithmChoices,
    IKEVersionChoices,
    IntegrityAlgorithmChoices,
    IPsecProtocolChoices,
    KeyExchangeMethodChoices,
    OpenVpnDataCipherChoices,
    PeerAuthTypeChoices,
    PrfAlgorithmChoices,
    ProfileStatusChoices,
    SecurityStatusChoices,
    SignatureHashChoices,
    SignatureSchemeChoices,
    TargetPlatformChoices,
    TlsGroupChoices,
    TlsVersionChoices,
    UserAuthenticationModeChoices,
    VPNProtocolChoices,
)
from .base import Validator, VPNaaSModel, empty
from .security import HiddenFieldsMixin, choice_array, ke_array

RANK = SecurityStatusChoices.RANK

IPSEC_BASELINE_FIELDS = (
    'allowed_encryption_algorithms',
    'allowed_integrity_algorithms',
    'allowed_prf_algorithms',
    'allowed_key_exchange_methods',
    'allowed_authentication_methods',
    'require_pfs',
    'allow_ikev1',
    'max_ike_lifetime',
    'max_child_lifetime',
)
OPENVPN_BASELINE_FIELDS = (
    'ovpn_min_tls_version',
    'ovpn_allowed_data_ciphers',
    'ovpn_allowed_tls_groups',
    'ovpn_required_wrapping',
    'ovpn_max_reneg_seconds',
)

WIDENING_SHOWN = 10

PLATFORM_LABELS = dict((value, label) for value, label in TargetPlatformChoices.CHOICES)


#
# Compliance Baseline
#


class ComplianceBaseline(HiddenFieldsMixin, VPNaaSModel):
    """Customer / contract security policy, shared by IPsec and OpenVPN profiles."""

    reference = models.CharField(max_length=200, blank=True, verbose_name='Reference Standard(s)')
    version = models.CharField(max_length=50, blank=True)
    applies_to = choice_array(VPNProtocolChoices, verbose_name='Applies To')
    minimum_security_status = models.CharField(
        max_length=20,
        choices=SecurityStatusChoices,
        default=SecurityStatusChoices.ACCEPTABLE,
        verbose_name='Minimum Security Status',
        help_text='Every selected choice must have this status or better',
    )
    require_post_quantum = models.BooleanField(
        default=False,
        verbose_name='Require PQ',
        help_text='IPsec: ML-KEM in the IKE SA or a required PPK. OpenVPN: only PQ TLS groups.',
    )
    allowed_peer_auth_types = choice_array(
        PeerAuthTypeChoices,
        blank=True,
        null=True,
        verbose_name='Allowed Peer Authentication Types',
        help_text='Empty = all',
    )
    require_user_authentication = models.BooleanField(
        default=False,
        verbose_name='Require User Authentication (remote access)',
    )

    # --- IPsec ---
    allowed_encryption_algorithms = choice_array(
        EncryptionAlgorithmChoices,
        blank=True,
        null=True,
        verbose_name='Allowed Encryption',
        help_text='Empty = all choices passing the minimum security status',
    )
    allowed_integrity_algorithms = choice_array(
        IntegrityAlgorithmChoices, blank=True, null=True, verbose_name='Allowed Integrity'
    )
    allowed_prf_algorithms = choice_array(PrfAlgorithmChoices, blank=True, null=True, verbose_name='Allowed PRF')
    allowed_key_exchange_methods = ke_array(blank=True, null=True, verbose_name='Allowed Key Exchange')
    allowed_authentication_methods = choice_array(
        AuthenticationMethodChoices,
        blank=True,
        null=True,
        verbose_name='Allowed Certificate Authentication Methods',
    )
    require_pfs = models.BooleanField(blank=True, null=True, verbose_name='Require PFS on Child SA')
    allow_ikev1 = models.BooleanField(blank=True, null=True, verbose_name='Allow IKEv1')
    max_ike_lifetime = models.PositiveIntegerField(blank=True, null=True, verbose_name='Max IKE SA Lifetime (s)')
    max_child_lifetime = models.PositiveIntegerField(blank=True, null=True, verbose_name='Max Child SA Lifetime (s)')

    # --- OpenVPN 2.7.x ---
    ovpn_min_tls_version = models.CharField(
        max_length=5,
        choices=TlsVersionChoices,
        blank=True,
        null=True,
        verbose_name='OpenVPN Min TLS Version',
    )
    ovpn_allowed_data_ciphers = choice_array(
        OpenVpnDataCipherChoices, blank=True, null=True, verbose_name='OpenVPN Allowed Data Ciphers'
    )
    ovpn_allowed_tls_groups = choice_array(
        TlsGroupChoices, blank=True, null=True, verbose_name='OpenVPN Allowed TLS Groups'
    )
    ovpn_required_wrapping = choice_array(
        ControlChannelWrappingChoices,
        blank=True,
        null=True,
        verbose_name='OpenVPN Accepted Control Channel Wrapping',
    )
    ovpn_max_reneg_seconds = models.PositiveIntegerField(
        blank=True,
        null=True,
        verbose_name='OpenVPN Max Renegotiation Interval (s)',
    )

    url_name = 'compliancebaseline'
    visible_defaults = {
        'require_pfs': True,
        'allow_ikev1': False,
        'ovpn_min_tls_version': TlsVersionChoices.TLS_1_2,
    }
    clone_fields = (
        'reference',
        'version',
        'applies_to',
        'minimum_security_status',
        'require_post_quantum',
        'allowed_peer_auth_types',
        'require_user_authentication',
        *IPSEC_BASELINE_FIELDS,
        *OPENVPN_BASELINE_FIELDS,
    )

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'Compliance Baseline'
        verbose_name_plural = 'Compliance Baselines'

    @classmethod
    def hidden_fields(cls, get):
        hidden = {}
        applies_to = get('applies_to') or []
        if VPNProtocolChoices.IPSEC not in applies_to:
            hidden.update(dict.fromkeys(IPSEC_BASELINE_FIELDS, '"IPsec" is not in Applies To'))
        else:
            peer_auth_types = get('allowed_peer_auth_types') or []
            if peer_auth_types and PeerAuthTypeChoices.CERTIFICATE not in peer_auth_types:
                hidden['allowed_authentication_methods'] = 'Certificate is not an allowed peer authentication type'
        if VPNProtocolChoices.OPENVPN not in applies_to:
            hidden.update(dict.fromkeys(OPENVPN_BASELINE_FIELDS, '"OpenVPN" is not in Applies To'))
        return hidden

    def clean(self):
        super().clean()
        v = Validator()
        hidden = self.apply_hidden(v)
        minimum = self.minimum_security_status

        v.require('applies_to', self.applies_to)
        if len(set(self.applies_to or [])) != len(self.applies_to or []):
            v.add('applies_to', 'A value is listed more than once.')
        if minimum == SecurityStatusChoices.FORBIDDEN:
            v.add('minimum_security_status', 'Forbidden choices are never allowed.')

        allowed_lists = (
            ('allowed_peer_auth_types', PeerAuthTypeChoices, ()),
            ('allowed_encryption_algorithms', EncryptionAlgorithmChoices, ()),
            ('allowed_integrity_algorithms', IntegrityAlgorithmChoices, ()),
            ('allowed_prf_algorithms', PrfAlgorithmChoices, ()),
            ('allowed_key_exchange_methods', KeyExchangeMethodChoices, ()),
            ('allowed_authentication_methods', AuthenticationMethodChoices, ('signature',)),
            ('ovpn_allowed_data_ciphers', OpenVpnDataCipherChoices, ()),
            ('ovpn_allowed_tls_groups', TlsGroupChoices, ()),
            ('ovpn_required_wrapping', ControlChannelWrappingChoices, ()),
        )
        for name, choice_set, flags in allowed_lists:
            if name in hidden:
                continue
            values = getattr(self, name) or []
            v.choices(name, choice_set, values, *flags, flag_reason=' (certificate signature methods only)')
            if minimum in RANK:
                for value in values:
                    item = choice_set.get(value)
                    if item and RANK[item.status] > RANK[minimum] and item.status != SecurityStatusChoices.FORBIDDEN:
                        v.add(name, f'{item.label} is below the minimum security status.')

        for name in ('max_ike_lifetime', 'max_child_lifetime', 'ovpn_max_reneg_seconds'):
            if getattr(self, name) == 0:
                v.add(name, 'Must be greater than 0 (leave empty for no limit).')

        if self.pk and not self.applies_to_openvpn() and self.openvpn_profiles.exists():
            v.add('applies_to', f'Used by OpenVPN profiles: {names(self.openvpn_profiles.all())}.')
        if self.pk:
            profiles = self.ipsec_profiles.all()
            if VPNProtocolChoices.IPSEC not in (self.applies_to or []) and profiles.exists():
                v.add('applies_to', f'Used by IPsec profiles: {names(profiles)}.')
            elif self.allow_ikev1 is False:
                ikev1 = profiles.filter(ike_policy__ike_version=IKEVersionChoices.VERSION_1)
                if ikev1.exists():
                    v.add('allow_ikev1', f'Used by IPsec profiles with an IKEv1 policy: {names(ikev1)}.')

        if v.errors:
            raise ValidationError(v.errors)

    def applies_to_ipsec(self):
        return VPNProtocolChoices.IPSEC in (self.applies_to or [])

    def applies_to_openvpn(self):
        return VPNProtocolChoices.OPENVPN in (self.applies_to or [])


def names(queryset):
    return ', '.join(sorted(str(obj) for obj in queryset))


#
# IPsec Profile
#


def platform_issues(platform, ike_policy, ipsec_policy):
    """
    Every selected value in the linked policies / proposals that `platform` ('strongswan' / 'fortigate') can't
    render (security spec §4: no keyword = rejected). Empty for 'generic'.
    """
    if platform not in (TargetPlatformChoices.STRONGSWAN, TargetPlatformChoices.FORTIGATE):
        return []
    fortigate = platform == TargetPlatformChoices.FORTIGATE
    on = f'not supported on {PLATFORM_LABELS[platform]}'
    issues = []

    def check(owner, pairs):
        issues.extend(f'{owner}: {label} is {on}.' for label in crypto.unsupported(platform, pairs))

    if ike_policy is not None:
        check(f"IKE policy '{ike_policy}'", [(AuthenticationMethodChoices, [ike_policy.effective_auth_method])])
        for proposal in ike_policy.proposals_for_validation():
            owner = f"IKE proposal '{proposal}'"
            check(
                owner,
                [
                    (EncryptionAlgorithmChoices, crypto.one(proposal.encryption_algorithm)),
                    (IntegrityAlgorithmChoices, crypto.one(proposal.integrity_algorithm)),
                    (PrfAlgorithmChoices, crypto.one(proposal.prf_algorithm)),
                    (KeyExchangeMethodChoices, crypto.one(proposal.key_exchange_method)),
                    (KeyExchangeMethodChoices, proposal.all_addke_values()),
                ],
            )
            if fortigate:
                issues.extend(primary_addke_only(owner, crypto.one(proposal.key_exchange_method), on))
    if ipsec_policy is not None:
        for proposal in ipsec_policy.proposals_for_validation():
            owner = f"IPsec proposal '{proposal}'"
            if fortigate and proposal.protocol == IPsecProtocolChoices.AH:
                issues.append(f'{owner}: AH is {on} (ESP only).')
            check(
                owner,
                [
                    (EncryptionAlgorithmChoices, crypto.one(proposal.encryption_algorithm)),
                    (IntegrityAlgorithmChoices, crypto.one(proposal.integrity_algorithm)),
                    (KeyExchangeMethodChoices, crypto.one(proposal.pfs_key_exchange_method)),
                    (KeyExchangeMethodChoices, proposal.all_addke_values()),
                ],
            )
            if fortigate:
                issues.extend(primary_addke_only(owner, crypto.one(proposal.pfs_key_exchange_method), on))
    return issues


def primary_addke_only(owner, values, on):
    """FortiGate configures ML-KEM only as an additional key exchange (addkeN), never as the primary group."""
    return [
        f'{owner}: {KeyExchangeMethodChoices.label(value)} as primary key exchange is {on} (additional KE only).'
        for value in values or ()
        if (KeyExchangeMethodChoices.get(value) and KeyExchangeMethodChoices.get(value).fortigate == 'addke')
    ]


class IPsecProfile(VPNaaSModel):
    """Reusable IPsec security profile = Phase 1 policy + Phase 2 policy + baseline. Referenced by the VPN section."""

    ike_policy = models.ForeignKey(
        to='netbox_vpnaas.IKEPolicy',
        on_delete=models.PROTECT,
        related_name='ipsec_profiles',
        verbose_name='IKE Policy',
    )
    ipsec_policy = models.ForeignKey(
        to='netbox_vpnaas.IPsecPolicy',
        on_delete=models.PROTECT,
        related_name='ipsec_profiles',
        verbose_name='IPsec Policy',
    )
    compliance_baseline = models.ForeignKey(
        to='netbox_vpnaas.ComplianceBaseline',
        on_delete=models.PROTECT,
        related_name='ipsec_profiles',
        blank=True,
        null=True,
        verbose_name='Compliance Baseline',
    )
    target_platform = models.CharField(
        max_length=20,
        choices=TargetPlatformChoices,
        default=TargetPlatformChoices.GENERIC,
        verbose_name='Target Platform',
    )
    status = models.CharField(max_length=20, choices=ProfileStatusChoices, default=ProfileStatusChoices.PLANNED)

    # --- Computed and stored (recalculated on save of the profile and of every linked object) ---
    compliance_state = models.CharField(
        max_length=20,
        choices=ComplianceStateChoices,
        default=ComplianceStateChoices.NOT_EVALUATED,
        editable=False,
        verbose_name='Compliance State',
    )
    compliance_findings = models.JSONField(default=list, editable=False, verbose_name='Compliance Findings')
    last_evaluated = models.DateTimeField(blank=True, null=True, editable=False, verbose_name='Last Evaluated')

    url_name = 'ipsecprofile'
    profile_type = 'ipsec'
    clone_fields = ('ike_policy', 'ipsec_policy', 'compliance_baseline', 'target_platform', 'status')

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'IPsec Profile'
        verbose_name_plural = 'IPsec Profiles'

    def clean(self):
        super().clean()
        v = Validator()
        ike_policy = self.ike_policy if self.ike_policy_id else None
        ipsec_policy = self.ipsec_policy if self.ipsec_policy_id else None
        baseline = self.compliance_baseline if self.compliance_baseline_id else None

        if baseline is not None:
            if not baseline.applies_to_ipsec():
                v.add('compliance_baseline', 'This baseline does not apply to IPsec.')
            elif (
                ike_policy is not None
                and ike_policy.ike_version == IKEVersionChoices.VERSION_1
                and not baseline.allow_ikev1
            ):
                v.add('ike_policy', 'The compliance baseline does not allow IKEv1.')
        for issue in platform_issues(self.target_platform, ike_policy, ipsec_policy):
            v.add('target_platform', issue)

        if self.pk:
            from .vpn import platform_mismatch

            for vpn in self.vpns.select_related('cp', 'aaa'):
                for gateway in vpn.cp.gateways.all():
                    problem = platform_mismatch(self, gateway)
                    if problem:
                        v.add('target_platform', f'VPN {vpn}: {problem}')
                if ike_policy is not None:
                    wrong = [
                        a for a in vpn.aaa.authentications.all() if a.authentication_type != ike_policy.peer_auth_type
                    ]
                    if wrong:
                        v.add('ike_policy', f'VPN {vpn} authenticates with {names(wrong)} (AAA).')

        if v.errors:
            raise ValidationError(v.errors)

    def save(self, *args, **kwargs):
        self.compliance_state, self.compliance_findings = self.evaluate_compliance()
        self.last_evaluated = timezone.now()
        super().save(*args, **kwargs)

    @classmethod
    def recalculate(cls, queryset):
        """Re-evaluate the given profiles after a linked object changed. A plain UPDATE: no change-log noise."""
        now = timezone.now()
        for profile in queryset.select_related('ike_policy', 'ipsec_policy', 'compliance_baseline').distinct():
            state, findings = profile.evaluate_compliance()
            cls.objects.filter(pk=profile.pk).update(
                compliance_state=state, compliance_findings=findings, last_evaluated=now
            )

    # --- Compliance ---

    def evaluate_compliance(self):
        """(state, findings) against the compliance baseline."""
        baseline = self.compliance_baseline if self.compliance_baseline_id else None
        if baseline is None or not self.ike_policy_id or not self.ipsec_policy_id:
            return ComplianceStateChoices.NOT_EVALUATED, []
        findings = ComplianceCheck(baseline).ipsec(self.ike_policy, self.ipsec_policy)
        state = ComplianceStateChoices.NON_COMPLIANT if findings else ComplianceStateChoices.COMPLIANT
        return state, findings

    # --- Computed (read-only): AAA contract and PQ state come from the IKE policy ---

    @property
    def is_post_quantum(self):
        return self.ike_policy.is_post_quantum

    @property
    def peer_auth_type(self):
        return self.ike_policy.peer_auth_type

    @property
    def requires_user_authentication(self):
        return self.ike_policy.requires_user_authentication

    @property
    def user_auth_transport(self):
        return self.ike_policy.user_auth_transport

    @property
    def used_by(self):
        """Number of VPNs referencing this profile (they PROTECT it from deletion)."""
        return self.vpns.count() if self.pk else 0

    @property
    def warnings(self):
        warnings = platform_issues(self.target_platform, self.ike_policy, self.ipsec_policy)
        if self.target_platform == TargetPlatformChoices.FORTIGATE:
            if self.ipsec_policy.lifetime_packets:
                warnings.append('Child SA lifetime (packets) is ignored on FortiGate.')
            for kind, policy in (('IKE', self.ike_policy), ('IPsec', self.ipsec_policy)):
                extras = policy.fortigate_widening
                if extras:
                    shown = '; '.join(extras[:WIDENING_SHOWN])
                    more = f' (and {len(extras) - WIDENING_SHOWN} more)' if len(extras) > WIDENING_SHOWN else ''
                    warnings.append(
                        f"FortiGate also accepts combinations that no proposal of {kind} policy '{policy}' lists "
                        f'(one proposal list and one group list per phase): {shown}{more}.'
                    )
        return warnings


class ComplianceCheck:
    """Evaluates the linked security objects against one baseline. Findings are readable sentences."""

    def __init__(self, baseline):
        self.baseline = baseline
        self.minimum = RANK.get(baseline.minimum_security_status, RANK[SecurityStatusChoices.ACCEPTABLE])
        self.findings = []

    def choices(self, owner, kind, choice_set, values, allowed=None):
        if values in (None, ''):
            return
        if not isinstance(values, (list, tuple)):
            values = [values]
        for value in values:
            item = choice_set.get(value)
            if item is None:
                continue
            if RANK[item.status] > self.minimum:
                self.findings.append(f'{owner} uses {item.status} {kind} {item.label}.')
            if allowed and value not in allowed:
                self.findings.append(f'{owner} uses {kind} {item.label}, which the baseline does not allow.')

    def ipsec(self, ike_policy, ipsec_policy):
        b = self.baseline
        policy = f"IKE policy '{ike_policy}'"

        # Policy level
        if ike_policy.ike_version == IKEVersionChoices.VERSION_1 and not b.allow_ikev1:
            self.findings.append(f'{policy} uses IKEv1, which the baseline does not allow.')
        if b.require_post_quantum and not ike_policy.is_post_quantum:
            self.findings.append(
                f'{policy} is not post-quantum (needs ML-KEM in every IKE proposal or a required PPK).'
            )
        if b.require_user_authentication and not ike_policy.requires_user_authentication:
            self.findings.append(f'{policy} does not require user authentication.')
        self.choices(
            policy, 'peer authentication', PeerAuthTypeChoices, ike_policy.peer_auth_type, b.allowed_peer_auth_types
        )
        self.choices(
            policy,
            'certificate authentication method',
            AuthenticationMethodChoices,
            ike_policy.certificate_auth_method,
            b.allowed_authentication_methods,
        )
        self.choices(policy, 'signature scheme', SignatureSchemeChoices, ike_policy.signature_scheme)
        self.choices(policy, 'signature hash', SignatureHashChoices, ike_policy.signature_hash)
        self.choices(policy, 'user authentication', UserAuthenticationModeChoices, ike_policy.user_authentication)

        # IKE proposals
        for proposal in ike_policy.get_ordered_proposals():
            owner = f"IKE proposal '{proposal}'"
            self.algorithms(
                owner,
                encryption=proposal.encryption_algorithm,
                integrity=proposal.integrity_algorithm,
                prf=proposal.prf_algorithm,
                key_exchange=crypto.one(proposal.key_exchange_method) + proposal.all_addke_values(),
            )
            if b.max_ike_lifetime and proposal.lifetime_seconds > b.max_ike_lifetime:
                self.findings.append(
                    f'{owner} has an IKE SA lifetime of {proposal.lifetime_seconds} s '
                    f'(baseline maximum {b.max_ike_lifetime} s).'
                )

        # IPsec policy + proposals
        if b.max_child_lifetime and ipsec_policy.lifetime_seconds > b.max_child_lifetime:
            self.findings.append(
                f"IPsec policy '{ipsec_policy}' has a Child SA lifetime of {ipsec_policy.lifetime_seconds} s "
                f'(baseline maximum {b.max_child_lifetime} s).'
            )
        for proposal in ipsec_policy.get_ordered_proposals():
            owner = f"IPsec proposal '{proposal}'"
            self.algorithms(
                owner,
                encryption=proposal.encryption_algorithm,
                integrity=proposal.integrity_algorithm,
                key_exchange=crypto.one(proposal.pfs_key_exchange_method) + proposal.all_addke_values(),
            )
            if b.require_pfs and empty(proposal.pfs_key_exchange_method):
                self.findings.append(f'{owner} has no PFS key exchange, which the baseline requires.')
        return self.findings

    def algorithms(self, owner, encryption=None, integrity=None, prf=None, key_exchange=None):
        b = self.baseline
        self.choices(owner, 'encryption', EncryptionAlgorithmChoices, encryption, b.allowed_encryption_algorithms)
        self.choices(owner, 'integrity', IntegrityAlgorithmChoices, integrity, b.allowed_integrity_algorithms)
        self.choices(owner, 'PRF', PrfAlgorithmChoices, prf, b.allowed_prf_algorithms)
        self.choices(owner, 'key exchange', KeyExchangeMethodChoices, key_exchange, b.allowed_key_exchange_methods)
