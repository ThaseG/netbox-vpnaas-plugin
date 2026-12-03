"""
Security section, OpenVPN 2.7.x part (security spec §5): TLS (control channel) profiles, data channel profiles and
OpenVPN profiles. Only options valid for OpenVPN 2.7 are modeled (Rule 2.1): no static key, no compression, no
BF-CBC default, no "--verify-client-cert none". Key material (tls-crypt keys, CA / certificates) belongs to the VPN
section; these profiles only choose types and algorithms.
"""

from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone

from ..choices import (
    CertificateTrustModelChoices,
    ClientCertificateChoices,
    ComplianceStateChoices,
    ControlChannelWrappingChoices,
    OpenVpnAuthDigestChoices,
    OpenVpnCryptoLibraryChoices,
    OpenVpnDataCipherChoices,
    OpenVPNVersionChoices,
    PeerAuthTypeChoices,
    ProfileStatusChoices,
    SecurityStatusChoices,
    SignatureSchemeChoices,
    Tls12CipherChoices,
    Tls13CipherSuiteChoices,
    TlsCertProfileChoices,
    TlsGroupChoices,
    TlsVersionChoices,
    UserAuthenticationModeChoices,
    UserAuthTransportChoices,
)
from .base import Validator, VPNaaSModel, deprecated_labels, empty
from .security import HiddenFieldsMixin, choice_array

RANK = SecurityStatusChoices.RANK
TLS_1_2 = TlsVersionChoices.TLS_1_2
TLS_1_3 = TlsVersionChoices.TLS_1_3
KEY_FROM_VPN = '<key – provided by VPN section>'


def tls_rank(version):
    return {TLS_1_2: 12, TLS_1_3: 13}.get(version, 0)


def is_ovpn_aead(value):
    item = OpenVpnDataCipherChoices.get(value)
    return bool(item and item.has('aead'))


#
# TLS (control channel) profile
#


class OpenVPNTLSProfile(HiddenFieldsMixin, VPNaaSModel):
    """Control channel: --tls-version-min/max, --tls-ciphersuites, --tls-cipher, --tls-groups, --tls-cert-profile."""

    crypto_library = models.CharField(
        max_length=20,
        choices=OpenVpnCryptoLibraryChoices,
        default='openssl-3.5',
        verbose_name='Crypto Library (minimum)',
    )
    tls_version_min = models.CharField(
        max_length=5, choices=TlsVersionChoices, default=TLS_1_3, verbose_name='TLS Version Min'
    )
    tls_version_max = models.CharField(
        max_length=5, choices=TlsVersionChoices, default=TLS_1_3, blank=True, null=True, verbose_name='TLS Version Max'
    )
    tls13_cipher_suites = choice_array(
        Tls13CipherSuiteChoices, blank=True, null=True, verbose_name='TLS 1.3 Cipher Suites'
    )
    tls12_ciphers = choice_array(Tls12CipherChoices, blank=True, null=True, verbose_name='TLS 1.2 Ciphers')
    tls_groups = choice_array(TlsGroupChoices, verbose_name='TLS Groups (key exchange)')
    tls_cert_profile = models.CharField(
        max_length=20, choices=TlsCertProfileChoices, default='preferred', verbose_name='TLS Certificate Profile'
    )
    cert_signature_schemes = choice_array(
        SignatureSchemeChoices,
        blank=True,
        null=True,
        verbose_name='Allowed Certificate Signature Schemes',
        help_text='Used for the compliance check of certificates assigned in the VPN section',
    )

    # --- Peer authentication: OpenVPN 2.7 TLS mode is always certificate based ---
    certificate_trust_model = models.CharField(
        max_length=20,
        choices=CertificateTrustModelChoices,
        default='pki-ca',
        verbose_name='Certificate Trust Model',
    )

    # --- Control channel wrapping (type only; the key reference is set in the VPN section) ---
    control_channel_wrapping = models.CharField(
        max_length=20,
        choices=ControlChannelWrappingChoices,
        default='tls-crypt-v2',
        verbose_name='Control Channel Wrapping',
    )
    tls_auth_digest = models.CharField(
        max_length=10,
        choices=OpenVpnAuthDigestChoices,
        blank=True,
        null=True,
        verbose_name='tls-auth HMAC Digest',
    )
    tls_crypt_v2_force_cookie = models.BooleanField(
        blank=True, null=True, verbose_name='tls-crypt-v2 Force Cookie (anti-DoS)'
    )

    # --- Renegotiation / handshake windows ---
    reneg_seconds = models.PositiveIntegerField(
        default=3600, blank=True, null=True, verbose_name='Renegotiation Interval (s, --reneg-sec)'
    )
    reneg_bytes = models.PositiveBigIntegerField(
        blank=True,
        null=True,
        verbose_name='Renegotiation after bytes (0 = off)',
        help_text='Only relevant for non-AEAD data ciphers (epoch keys handle AEAD limits automatically)',
    )
    hand_window_seconds = models.PositiveIntegerField(
        default=60, blank=True, null=True, verbose_name='Handshake Window (s)'
    )
    tran_window_seconds = models.PositiveIntegerField(
        default=3600, blank=True, null=True, verbose_name='Transition Window (s)'
    )

    url_name = 'openvpntlsprofile'
    visible_defaults = {'tls_crypt_v2_force_cookie': True}
    clone_fields = (
        'crypto_library',
        'tls_version_min',
        'tls_version_max',
        'tls13_cipher_suites',
        'tls12_ciphers',
        'tls_groups',
        'tls_cert_profile',
        'cert_signature_schemes',
        'certificate_trust_model',
        'control_channel_wrapping',
        'tls_auth_digest',
        'tls_crypt_v2_force_cookie',
        'reneg_seconds',
        'reneg_bytes',
        'hand_window_seconds',
        'tran_window_seconds',
    )

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'OpenVPN TLS Profile'
        verbose_name_plural = 'OpenVPN TLS Profiles'

    @classmethod
    def hidden_fields(cls, get):
        hidden = {}
        if (get('tls_version_max') or TLS_1_3) != TLS_1_3:
            hidden['tls13_cipher_suites'] = 'TLS Version Max is not 1.3'
        if get('tls_version_min') != TLS_1_2:
            hidden['tls12_ciphers'] = 'TLS Version Min is not 1.2'
        wrapping = get('control_channel_wrapping')
        if wrapping != 'tls-auth':
            hidden['tls_auth_digest'] = 'the control channel wrapping is not tls-auth'
        if wrapping != 'tls-crypt-v2':
            hidden['tls_crypt_v2_force_cookie'] = 'the control channel wrapping is not tls-crypt-v2'
        return hidden

    def clean(self):
        super().clean()
        v = Validator()
        hidden = self.apply_hidden(v)
        library = OpenVpnCryptoLibraryChoices.get(self.crypto_library)
        maximum = self.tls_version_max or TLS_1_3

        v.choices('crypto_library', OpenVpnCryptoLibraryChoices, self.crypto_library)
        if tls_rank(self.tls_version_min) > tls_rank(maximum):
            v.add('tls_version_max', 'Must not be lower than TLS Version Min.')
        if maximum == TLS_1_3 and library and not library.has('tls13'):
            v.add('tls_version_max', f'{library.label} supports TLS 1.2 only in the OpenVPN context.')

        if 'tls13_cipher_suites' not in hidden:
            v.require('tls13_cipher_suites', self.tls13_cipher_suites)
            v.choices('tls13_cipher_suites', Tls13CipherSuiteChoices, self.tls13_cipher_suites)
        if 'tls12_ciphers' not in hidden:
            v.require('tls12_ciphers', self.tls12_ciphers)
            v.choices('tls12_ciphers', Tls12CipherChoices, self.tls12_ciphers)

        v.require('tls_groups', self.tls_groups)
        v.choices('tls_groups', TlsGroupChoices, self.tls_groups)
        tls12_only = self.tls_version_min == TLS_1_2 and maximum == TLS_1_2
        for value in self.tls_groups or []:
            item = TlsGroupChoices.get(value)
            if item is None:
                continue
            if tls12_only and not item.has('tls12'):
                v.add('tls_groups', f'{item.label} is not usable with TLS 1.2 only.')
            if item.has('pq') and (maximum != TLS_1_3 or not (library and library.has('mlkem'))):
                v.add('tls_groups', f'{item.label} needs TLS 1.3 and a crypto library with ML-KEM (OpenSSL >= 3.5).')
            if item.has('lib-openssl-3.0') and not (library and library.has('tls13')):
                v.add(
                    'tls_groups', f'{item.label} is not available with {library.label if library else "this library"}.'
                )

        v.choices('tls_cert_profile', TlsCertProfileChoices, self.tls_cert_profile)
        v.choices('cert_signature_schemes', SignatureSchemeChoices, self.cert_signature_schemes, 'openvpn')
        for value in self.cert_signature_schemes or []:
            item = SignatureSchemeChoices.get(value)
            if item and item.has('ml-dsa') and not (library and library.has('mldsa')):
                v.add('cert_signature_schemes', f'{item.label} needs a crypto library with ML-DSA (OpenSSL >= 3.5).')
        v.choices('certificate_trust_model', CertificateTrustModelChoices, self.certificate_trust_model)
        v.choices('control_channel_wrapping', ControlChannelWrappingChoices, self.control_channel_wrapping)
        if 'tls_auth_digest' not in hidden:
            v.require('tls_auth_digest', self.tls_auth_digest)
            v.choices('tls_auth_digest', OpenVpnAuthDigestChoices, self.tls_auth_digest)

        if v.errors:
            raise ValidationError(v.errors)

    # --- Computed ---

    @property
    def peer_auth_type(self):
        return PeerAuthTypeChoices.CERTIFICATE

    @property
    def is_post_quantum(self):
        groups = self.tls_groups or []
        return (
            self.tls_version_min == TLS_1_3
            and bool(groups)
            and all(TlsGroupChoices.get(g) and TlsGroupChoices.get(g).has('pq') for g in groups)
        )

    @property
    def pq_preferred(self):
        groups = self.tls_groups or []
        return bool(groups) and bool(TlsGroupChoices.get(groups[0])) and TlsGroupChoices.get(groups[0]).has('pq')

    @property
    def openvpn_config(self):
        lines = [f'tls-version-min {self.tls_version_min}']
        if self.tls_version_max:
            lines.append(f'tls-version-max {self.tls_version_max}')
        if self.tls13_cipher_suites:
            lines.append(f'tls-ciphersuites {":".join(self.tls13_cipher_suites)}')
        if self.tls12_ciphers:
            lines.append(f'tls-cipher {":".join(self.tls12_ciphers)}')
            lines.append('dh none')
        if self.tls_groups:
            lines.append(f'tls-groups {":".join(self.tls_groups)}')
        lines.append(f'tls-cert-profile {self.tls_cert_profile}')
        wrapping = self.control_channel_wrapping
        if wrapping == 'tls-crypt-v2':
            lines.append(f'tls-crypt-v2 {KEY_FROM_VPN}' + (' force-cookie' if self.tls_crypt_v2_force_cookie else ''))
        elif wrapping == 'tls-crypt':
            lines.append(f'tls-crypt {KEY_FROM_VPN}')
        elif wrapping == 'tls-auth':
            lines.append(f'tls-auth {KEY_FROM_VPN}')
            lines.append(f'auth {self.tls_auth_digest}')
        if self.reneg_seconds is not None:
            lines.append(f'reneg-sec {self.reneg_seconds}')
        if self.reneg_bytes:
            lines.append(f'reneg-bytes {self.reneg_bytes}')
        if self.hand_window_seconds is not None:
            lines.append(f'hand-window {self.hand_window_seconds}')
        if self.tran_window_seconds is not None:
            lines.append(f'tran-window {self.tran_window_seconds}')
        return '\n'.join(lines)

    @property
    def warnings(self):
        warnings = [
            f'Uses deprecated {label}.'
            for label in deprecated_labels(
                [
                    (OpenVpnCryptoLibraryChoices, self.crypto_library),
                    (TlsGroupChoices, self.tls_groups),
                    (TlsCertProfileChoices, self.tls_cert_profile),
                    (ControlChannelWrappingChoices, self.control_channel_wrapping),
                    (OpenVpnAuthDigestChoices, self.tls_auth_digest),
                    (SignatureSchemeChoices, self.cert_signature_schemes),
                ]
            )
        ]
        if self.control_channel_wrapping == 'none':
            warnings.append('No control channel wrapping: the TLS handshake is exposed (no tls-crypt / tls-auth).')
        return warnings


#
# Data channel profile
#


class OpenVPNDataChannelProfile(HiddenFieldsMixin, VPNaaSModel):
    """Data channel: --data-ciphers, --data-ciphers-fallback, --auth, DCO, replay protection."""

    data_ciphers = choice_array(OpenVpnDataCipherChoices, verbose_name='Data Ciphers (negotiated)')
    data_ciphers_fallback = models.CharField(
        max_length=30,
        choices=OpenVpnDataCipherChoices,
        blank=True,
        null=True,
        verbose_name='Data Cipher Fallback (peers without cipher negotiation)',
        help_text='Recommended empty; only for legacy clients',
    )
    auth_digest = models.CharField(
        max_length=10, choices=OpenVpnAuthDigestChoices, blank=True, null=True, verbose_name='HMAC Digest (--auth)'
    )
    dco = models.BooleanField(default=True, verbose_name='Data Channel Offload (ovpn kernel module / win-dco)')
    replay_window = models.PositiveIntegerField(
        default=64, blank=True, null=True, verbose_name='Replay Window (packets)'
    )
    replay_window_seconds = models.PositiveIntegerField(
        default=15, blank=True, null=True, verbose_name='Replay Window Time (s)'
    )

    url_name = 'openvpndatachannelprofile'
    clone_fields = (
        'data_ciphers',
        'data_ciphers_fallback',
        'auth_digest',
        'dco',
        'replay_window',
        'replay_window_seconds',
    )

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'OpenVPN Data Channel Profile'
        verbose_name_plural = 'OpenVPN Data Channel Profiles'

    @classmethod
    def hidden_fields(cls, get):
        ciphers = list(get('data_ciphers') or []) + (
            [get('data_ciphers_fallback')] if get('data_ciphers_fallback') else []
        )
        if all(is_ovpn_aead(c) for c in ciphers):
            return {'auth_digest': 'every data cipher is AEAD'}
        return {}

    def clean(self):
        super().clean()
        v = Validator()
        hidden = self.apply_hidden(v)
        v.require('data_ciphers', self.data_ciphers)
        if self.dco:
            v.choices('data_ciphers', OpenVpnDataCipherChoices, self.data_ciphers, 'dco', flag_reason=' with DCO')
        else:
            v.choices('data_ciphers', OpenVpnDataCipherChoices, self.data_ciphers)
        v.choices('data_ciphers_fallback', OpenVpnDataCipherChoices, self.data_ciphers_fallback)
        if 'auth_digest' not in hidden:
            v.require('auth_digest', self.auth_digest)
            v.choices('auth_digest', OpenVpnAuthDigestChoices, self.auth_digest)
        if v.errors:
            raise ValidationError(v.errors)

    @property
    def aead_only(self):
        ciphers = list(self.data_ciphers or []) + ([self.data_ciphers_fallback] if self.data_ciphers_fallback else [])
        return bool(ciphers) and all(is_ovpn_aead(c) for c in ciphers)

    @property
    def epoch_data_keys(self):
        return bool(self.data_ciphers) and all(is_ovpn_aead(c) for c in self.data_ciphers)

    @property
    def openvpn_config(self):
        lines = [f'data-ciphers {":".join(self.data_ciphers or [])}']
        if self.data_ciphers_fallback:
            lines.append(f'data-ciphers-fallback {self.data_ciphers_fallback}')
        if self.auth_digest:
            lines.append(f'auth {self.auth_digest}')
        lines.append('allow-compression no')
        if self.replay_window is not None:
            seconds = f' {self.replay_window_seconds}' if self.replay_window_seconds is not None else ''
            lines.append(f'replay-window {self.replay_window}{seconds}')
        if not self.dco:
            lines.append('disable-dco')
        return '\n'.join(lines)

    @property
    def warnings(self):
        warnings = [
            f'Uses deprecated {label}.'
            for label in deprecated_labels(
                [
                    (OpenVpnDataCipherChoices, self.data_ciphers),
                    (OpenVpnDataCipherChoices, self.data_ciphers_fallback),
                    (OpenVpnAuthDigestChoices, self.auth_digest),
                ]
            )
        ]
        if self.data_ciphers_fallback and self.dco:
            warnings.append('A data cipher fallback is set while DCO is on (DCO supports AEAD ciphers only).')
        return warnings


#
# OpenVPN profile
#


class OpenVPNProfile(VPNaaSModel):
    """TLS profile + data channel profile + client certificate policy + user-auth requirement + baseline."""

    openvpn_version = models.CharField(
        max_length=5,
        choices=OpenVPNVersionChoices,
        default=OpenVPNVersionChoices.VERSION_2_7,
        verbose_name='OpenVPN Version',
    )
    tls_profile = models.ForeignKey(
        to='netbox_vpnaas.OpenVPNTLSProfile',
        on_delete=models.PROTECT,
        related_name='openvpn_profiles',
        verbose_name='TLS Profile',
    )
    data_channel_profile = models.ForeignKey(
        to='netbox_vpnaas.OpenVPNDataChannelProfile',
        on_delete=models.PROTECT,
        related_name='openvpn_profiles',
        verbose_name='Data Channel Profile',
    )
    client_certificate = models.CharField(
        max_length=10,
        choices=ClientCertificateChoices,
        default=ClientCertificateChoices.REQUIRED,
        verbose_name='Client Certificate (--verify-client-cert)',
    )
    user_authentication = models.CharField(
        max_length=30,
        choices=UserAuthenticationModeChoices,
        default=UserAuthenticationModeChoices.NONE,
        verbose_name='User Authentication (--auth-user-pass)',
    )
    compliance_baseline = models.ForeignKey(
        to='netbox_vpnaas.ComplianceBaseline',
        on_delete=models.PROTECT,
        related_name='openvpn_profiles',
        blank=True,
        null=True,
        verbose_name='Compliance Baseline',
    )
    status = models.CharField(max_length=20, choices=ProfileStatusChoices, default=ProfileStatusChoices.PLANNED)

    compliance_state = models.CharField(
        max_length=20,
        choices=ComplianceStateChoices,
        default=ComplianceStateChoices.NOT_EVALUATED,
        editable=False,
        verbose_name='Compliance State',
    )
    compliance_findings = models.JSONField(default=list, editable=False, verbose_name='Compliance Findings')
    last_evaluated = models.DateTimeField(blank=True, null=True, editable=False, verbose_name='Last Evaluated')

    url_name = 'openvpnprofile'
    profile_type = 'openvpn'
    clone_fields = (
        'openvpn_version',
        'tls_profile',
        'data_channel_profile',
        'client_certificate',
        'user_authentication',
        'compliance_baseline',
        'status',
    )

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'OpenVPN Profile'
        verbose_name_plural = 'OpenVPN Profiles'

    def clean(self):
        super().clean()
        v = Validator()
        baseline = self.compliance_baseline if self.compliance_baseline_id else None
        optional_cert = self.client_certificate == ClientCertificateChoices.OPTIONAL
        replaces = self.user_authentication == UserAuthenticationModeChoices.REPLACES_REMOTE

        v.choices(
            'user_authentication',
            UserAuthenticationModeChoices,
            self.user_authentication,
            'openvpn',
            flag_reason=' for OpenVPN',
        )
        if optional_cert and not replaces:
            v.add(
                'user_authentication',
                'An optional client certificate requires "User auth only on remote side": clients without a '
                'certificate must authenticate as users.',
            )
        if replaces and not optional_cert:
            v.add('client_certificate', 'Must be "Optional" when users authenticate instead of the client certificate.')

        if baseline is not None:
            if not baseline.applies_to_openvpn():
                v.add('compliance_baseline', 'This baseline does not apply to OpenVPN.')
            else:
                if optional_cert and baseline.minimum_security_status == SecurityStatusChoices.RECOMMENDED:
                    v.add(
                        'client_certificate',
                        'An optional client certificate is not allowed by a baseline with minimum status Recommended.',
                    )
                if (
                    baseline.require_user_authentication
                    and self.user_authentication == UserAuthenticationModeChoices.NONE
                ):
                    v.add('user_authentication', 'The compliance baseline requires user authentication.')

        if v.errors:
            raise ValidationError(v.errors)

    def save(self, *args, **kwargs):
        self.compliance_state, self.compliance_findings = self.evaluate_compliance()
        self.last_evaluated = timezone.now()
        super().save(*args, **kwargs)

    @classmethod
    def recalculate(cls, queryset):
        now = timezone.now()
        for profile in queryset.select_related('tls_profile', 'data_channel_profile', 'compliance_baseline').distinct():
            state, findings = profile.evaluate_compliance()
            cls.objects.filter(pk=profile.pk).update(
                compliance_state=state, compliance_findings=findings, last_evaluated=now
            )

    def evaluate_compliance(self):
        baseline = self.compliance_baseline if self.compliance_baseline_id else None
        if baseline is None or not self.tls_profile_id or not self.data_channel_profile_id:
            return ComplianceStateChoices.NOT_EVALUATED, []
        findings = openvpn_findings(baseline, self)
        return (ComplianceStateChoices.NON_COMPLIANT if findings else ComplianceStateChoices.COMPLIANT), findings

    # --- Computed (read-only) AAA contract ---

    @property
    def is_post_quantum(self):
        return self.tls_profile.is_post_quantum

    @property
    def peer_auth_type(self):
        return PeerAuthTypeChoices.CERTIFICATE

    @property
    def requires_user_authentication(self):
        return self.user_authentication != UserAuthenticationModeChoices.NONE

    @property
    def user_auth_transport(self):
        return UserAuthTransportChoices.OPENVPN_USER_PASS if self.requires_user_authentication else None

    @property
    def used_by(self):
        return self.vpns.count() if self.pk else 0

    @property
    def warnings(self):
        warnings = []
        if self.client_certificate == ClientCertificateChoices.OPTIONAL:
            warnings.append('Client certificate is optional: clients may connect with user credentials only.')
        return warnings


def openvpn_findings(baseline, profile):
    """Readable findings of an OpenVPN profile against a compliance baseline."""
    tls = profile.tls_profile
    dc = profile.data_channel_profile
    minimum = RANK.get(baseline.minimum_security_status, RANK[SecurityStatusChoices.ACCEPTABLE])
    findings = []

    def status(owner, kind, choice_set, values):
        for value in values if isinstance(values, (list, tuple)) else [values]:
            item = choice_set.get(value)
            if item is not None and RANK[item.status] > minimum:
                findings.append(f'{owner} uses {item.status} {kind} {item.label}.')

    def allowed(owner, kind, choice_set, values, allow_list):
        if not allow_list:
            return
        for value in values if isinstance(values, (list, tuple)) else [values]:
            if value not in (None, '') and value not in allow_list:
                findings.append(f'{owner} uses {kind} {choice_set.label(value)}, which the baseline does not allow.')

    tls_owner = f"TLS profile '{tls}'"
    dc_owner = f"Data channel profile '{dc}'"
    ciphers = list(dc.data_ciphers or []) + ([dc.data_ciphers_fallback] if dc.data_ciphers_fallback else [])

    status(tls_owner, 'crypto library', OpenVpnCryptoLibraryChoices, tls.crypto_library)
    status(tls_owner, 'TLS 1.3 cipher suite', Tls13CipherSuiteChoices, tls.tls13_cipher_suites or [])
    status(tls_owner, 'TLS 1.2 cipher', Tls12CipherChoices, tls.tls12_ciphers or [])
    status(tls_owner, 'TLS group', TlsGroupChoices, tls.tls_groups or [])
    status(tls_owner, 'certificate profile', TlsCertProfileChoices, tls.tls_cert_profile)
    status(tls_owner, 'signature scheme', SignatureSchemeChoices, tls.cert_signature_schemes or [])
    status(tls_owner, 'trust model', CertificateTrustModelChoices, tls.certificate_trust_model)
    status(tls_owner, 'control channel wrapping', ControlChannelWrappingChoices, tls.control_channel_wrapping)
    status(tls_owner, 'tls-auth digest', OpenVpnAuthDigestChoices, tls.tls_auth_digest)
    status(dc_owner, 'data cipher', OpenVpnDataCipherChoices, ciphers)
    status(dc_owner, 'HMAC digest', OpenVpnAuthDigestChoices, dc.auth_digest)
    status(
        f"OpenVPN profile '{profile}'",
        'user authentication',
        UserAuthenticationModeChoices,
        profile.user_authentication,
    )

    if baseline.allowed_peer_auth_types and PeerAuthTypeChoices.CERTIFICATE not in baseline.allowed_peer_auth_types:
        findings.append('OpenVPN uses certificate peer authentication, which the baseline does not allow.')
    if baseline.require_user_authentication and not profile.requires_user_authentication:
        findings.append(f"OpenVPN profile '{profile}' does not require user authentication.")
    if baseline.require_post_quantum:
        if tls.tls_version_min != TLS_1_3:
            findings.append(f'{tls_owner} allows TLS {tls.tls_version_min}, while the baseline requires PQ (TLS 1.3).')
        for group in tls.tls_groups or []:
            item = TlsGroupChoices.get(group)
            if item and not item.has('pq'):
                findings.append(f'{tls_owner} allows classical-only group {group} while the baseline requires PQ.')
    if baseline.ovpn_min_tls_version and tls_rank(tls.tls_version_min) < tls_rank(baseline.ovpn_min_tls_version):
        findings.append(
            f'{tls_owner} allows TLS {tls.tls_version_min} (baseline minimum {baseline.ovpn_min_tls_version}).'
        )
    allowed(dc_owner, 'data cipher', OpenVpnDataCipherChoices, ciphers, baseline.ovpn_allowed_data_ciphers)
    allowed(tls_owner, 'TLS group', TlsGroupChoices, tls.tls_groups or [], baseline.ovpn_allowed_tls_groups)
    allowed(
        tls_owner,
        'control channel wrapping',
        ControlChannelWrappingChoices,
        tls.control_channel_wrapping,
        baseline.ovpn_required_wrapping,
    )
    if baseline.ovpn_max_reneg_seconds and (
        empty(tls.reneg_seconds) or tls.reneg_seconds == 0 or tls.reneg_seconds > baseline.ovpn_max_reneg_seconds
    ):
        findings.append(
            f'{tls_owner} renegotiates every {tls.reneg_seconds or "∞"} s '
            f'(baseline maximum {baseline.ovpn_max_reneg_seconds} s).'
        )
    return findings
