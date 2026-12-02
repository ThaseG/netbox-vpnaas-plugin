"""
Security section, IPsec part (security spec §2 Phase 1 – IKE, §3 Phase 2 – IPsec / Child SA).

Visibility rules (Rule 1.3) live in each model's `hidden_fields()`, computed from the driving field values. The
same method serves Model.clean() (hidden fields must be empty — the API answers 400 otherwise) and the edit
forms (which clear hidden fields before validation, see forms.py).
"""

from django.contrib.postgres.fields import ArrayField
from django.core.exceptions import ValidationError
from django.db import models
from utilities.serialization import serialize_object

from .. import crypto
from ..choices import (
    AuthenticationMethodChoices,
    EncryptionAlgorithmChoices,
    ESNChoices,
    IKEModeChoices,
    IKEVersionChoices,
    IntegrityAlgorithmChoices,
    IPsecProtocolChoices,
    KeyExchangeMethodChoices,
    PeerAuthTypeChoices,
    PrfAlgorithmChoices,
    SignatureHashChoices,
    SignatureSchemeChoices,
    UserAuthenticationModeChoices,
    UserAuthTransportChoices,
)
from .base import Validator, VPNaaSModel, deprecated_labels, empty

ADDKE_FIELDS = tuple(f'addke{n}' for n in crypto.ADDKE_SLOTS)

# Signature schemes that need the RFC 7427 "digital signature" authentication method.
DIGITAL_SIGNATURE_ONLY_SCHEMES = {
    SignatureSchemeChoices.RSA_PSS,
    SignatureSchemeChoices.ED25519,
    SignatureSchemeChoices.ED448,
    'ml-dsa-44',
    'ml-dsa-65',
    'ml-dsa-87',
}
# Schemes whose signature hash must be "identity" (the algorithm hashes internally).
IDENTITY_HASH_SCHEMES = {
    SignatureSchemeChoices.ED25519,
    SignatureSchemeChoices.ED448,
    'ml-dsa-44',
    'ml-dsa-65',
    'ml-dsa-87',
}
ECDSA_METHODS = {
    AuthenticationMethodChoices.ECDSA_P256,
    AuthenticationMethodChoices.ECDSA_P384,
    AuthenticationMethodChoices.ECDSA_P521,
    AuthenticationMethodChoices.DIGITAL_SIGNATURE,
}


def choice_array(choice_set, base=models.CharField, **kwargs):
    """Ordered multi-choice of static values (order = preference)."""
    if base is models.CharField:
        base_field = models.CharField(max_length=30, choices=choice_set)
    else:
        base_field = base(choices=choice_set)
    return ArrayField(base_field=base_field, **kwargs)


def ke_array(**kwargs):
    return choice_array(KeyExchangeMethodChoices, base=models.PositiveSmallIntegerField, **kwargs)


#
# Additional key exchanges (RFC 9370) — shared by IKE and IPsec proposals
#


class AddKEMixin(models.Model):
    """addke1..addke7 (ordered lists of key exchange methods) with their "optional (offer NONE)" flags."""

    addke1 = ke_array(blank=True, null=True, verbose_name='Additional KE 1')
    addke1_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 1 optional (offer NONE)')
    addke2 = ke_array(blank=True, null=True, verbose_name='Additional KE 2')
    addke2_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 2 optional')
    addke3 = ke_array(blank=True, null=True, verbose_name='Additional KE 3')
    addke3_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 3 optional')
    addke4 = ke_array(blank=True, null=True, verbose_name='Additional KE 4')
    addke4_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 4 optional')
    addke5 = ke_array(blank=True, null=True, verbose_name='Additional KE 5')
    addke5_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 5 optional')
    addke6 = ke_array(blank=True, null=True, verbose_name='Additional KE 6')
    addke6_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 6 optional')
    addke7 = ke_array(blank=True, null=True, verbose_name='Additional KE 7')
    addke7_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 7 optional')

    class Meta:
        abstract = True

    @classmethod
    def addke_hidden(cls, get, first_slot_reason):
        """
        Visibility of the ADDKE chain: addke1 is visible only when `first_slot_reason` is None, addkeN only when
        addke(N-1) is not empty, and addkeN_optional only when addkeN is not empty.
        """
        hidden = {}
        reason = first_slot_reason
        for n in crypto.ADDKE_SLOTS:
            name = f'addke{n}'
            if reason:
                hidden[name] = reason
                value = None
            else:
                value = get(name)
            if empty(value):
                hidden[f'{name}_optional'] = f'Additional KE {n} is empty'
            reason = None if not empty(value) else f'Additional KE {n} is empty'
        return hidden

    def addke_slots(self):
        """[(values, optional), ...] for every non-empty slot, slot 1 first."""
        slots = []
        for n in crypto.ADDKE_SLOTS:
            values = getattr(self, f'addke{n}')
            if empty(values):
                break
            slots.append((list(values), bool(getattr(self, f'addke{n}_optional'))))
        return slots

    def all_addke_values(self):
        return [value for values, _optional in self.addke_slots() for value in values]

    def clean_addke(self, v, primary_field):
        """Every ADDKE value must be unique across the primary list and all slots."""
        used = set(getattr(self, primary_field) or [])
        for n in crypto.ADDKE_SLOTS:
            name = f'addke{n}'
            values = getattr(self, name) or []
            v.choices(name, KeyExchangeMethodChoices, values)
            for value in values:
                if value in used:
                    v.add(name, f'{KeyExchangeMethodChoices.label(value)} is already used in another key exchange.')
                used.add(value)


class HiddenFieldsMixin:
    """
    Applies hidden_fields(): clean() rejects values in hidden fields; normalize_fields() (run by clean() AND
    save(), because the REST API validates a separate copy of the instance) stores empty lists as null, hidden
    flags as null and visible flags as their default. `visible_defaults` holds the spec default of fields that
    are mandatory while visible but must be null while hidden (booleans default to False).
    """

    visible_defaults = {}

    def normalize_fields(self):
        hidden = self.hidden_fields(lambda name: getattr(self, name))
        for field in self._meta.concrete_fields:
            value = getattr(self, field.name)
            if isinstance(field, ArrayField) and field.null and value == []:
                setattr(self, field.name, None)
            elif isinstance(field, models.BooleanField) and field.null:
                if field.name in hidden:
                    if not value:
                        # A hidden flag carries no information: false is stored as null.
                        setattr(self, field.name, None)
                elif value is None:
                    setattr(self, field.name, self.visible_defaults.get(field.name, False))
            elif field.name in self.visible_defaults and field.name not in hidden and value in (None, ''):
                setattr(self, field.name, self.visible_defaults[field.name])
        return hidden

    def apply_hidden(self, v):
        hidden = self.normalize_fields()
        for name, reason in hidden.items():
            value = getattr(self, name)
            if isinstance(self._meta.get_field(name), models.BooleanField):
                if value:
                    v.add(name, f'Must be empty: this field is hidden because {reason}.')
                continue
            v.hidden(name, value, reason)
        return hidden

    def save(self, *args, **kwargs):
        self.normalize_fields()
        super().save(*args, **kwargs)


#
# Phase 1 – IKE
#


class IKEProposal(HiddenFieldsMixin, AddKEMixin, VPNaaSModel):
    """One IKE SA proposal with LISTS of transforms (order = preference)."""

    ike_version = models.PositiveSmallIntegerField(
        choices=IKEVersionChoices,
        default=IKEVersionChoices.VERSION_2,
        verbose_name='IKE Version',
    )
    encryption_algorithms = choice_array(EncryptionAlgorithmChoices, verbose_name='Encryption')
    integrity_algorithms = choice_array(IntegrityAlgorithmChoices, blank=True, null=True, verbose_name='Integrity')
    prf_algorithms = choice_array(PrfAlgorithmChoices, blank=True, null=True, verbose_name='PRF')
    key_exchange_methods = ke_array(verbose_name='Key Exchange (primary / DH group)')
    lifetime_seconds = models.PositiveIntegerField(default=28800, verbose_name='IKE SA Lifetime (s)')
    rekey_jitter_seconds = models.PositiveIntegerField(blank=True, null=True, verbose_name='Rekey Jitter (s)')

    url_name = 'ikeproposal'
    clone_fields = (
        'ike_version',
        'encryption_algorithms',
        'integrity_algorithms',
        'prf_algorithms',
        'key_exchange_methods',
        'lifetime_seconds',
        'rekey_jitter_seconds',
    )

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'IKE Proposal'
        verbose_name_plural = 'IKE Proposals'

    @classmethod
    def hidden_fields(cls, get):
        hidden = {}
        v1 = get('ike_version') == IKEVersionChoices.VERSION_1
        if crypto.any_aead(get('encryption_algorithms')):
            hidden['integrity_algorithms'] = 'the selected encryption is AEAD'
        if v1:
            hidden['prf_algorithms'] = 'the IKE version is IKEv1'
        hidden.update(cls.addke_hidden(get, 'the IKE version is IKEv1' if v1 else None))
        return hidden

    def clean(self):
        super().clean()
        v = Validator()
        hidden = self.apply_hidden(v)
        v1 = self.ike_version == IKEVersionChoices.VERSION_1
        enc = self.encryption_algorithms or []

        v.require('encryption_algorithms', enc)
        if v1:
            v.choices('encryption_algorithms', EncryptionAlgorithmChoices, enc, 'ike', 'ikev1', flag_reason=' (IKEv1)')
        else:
            v.choices('encryption_algorithms', EncryptionAlgorithmChoices, enc, 'ike', flag_reason=' (IKE)')
        if crypto.any_aead(enc) and not crypto.all_aead(enc):
            v.add(
                'encryption_algorithms',
                'Mix of AEAD and non-AEAD ciphers is not possible in one proposal — create two proposals.',
            )

        if 'integrity_algorithms' not in hidden:
            v.require('integrity_algorithms', self.integrity_algorithms)
            v.choices('integrity_algorithms', IntegrityAlgorithmChoices, self.integrity_algorithms, 'ike')
        if 'prf_algorithms' not in hidden:
            v.require('prf_algorithms', self.prf_algorithms)
            v.choices('prf_algorithms', PrfAlgorithmChoices, self.prf_algorithms)

        v.require('key_exchange_methods', self.key_exchange_methods)
        v.choices(
            'key_exchange_methods',
            KeyExchangeMethodChoices,
            self.key_exchange_methods,
            'primary',
            flag_reason=' as primary key exchange',
        )
        self.clean_addke(v, 'key_exchange_methods')

        if v1:
            reason = 'with IKEv1'
            v.max_items('encryption_algorithms', enc, 1, reason)
            v.max_items('integrity_algorithms', self.integrity_algorithms, 1, reason)
            v.max_items('key_exchange_methods', self.key_exchange_methods, 1, reason)
            if crypto.any_aead(enc):
                v.add('encryption_algorithms', 'AEAD ciphers are not possible with IKEv1.')

        if not self.lifetime_seconds:
            v.add('lifetime_seconds', 'Must be greater than 0.')

        if self.pk and self.ike_version is not None:
            other = self.ike_policies.exclude(ike_version=self.ike_version)
            if other.exists():
                names = ', '.join(sorted(p.name for p in other))
                v.add('ike_version', f'Used by IKE policies with another IKE version: {names}.')

        if v.errors:
            raise ValidationError(v.errors)

    @property
    def is_post_quantum(self):
        return crypto.has_pq(self.key_exchange_methods, self.all_addke_values())

    @property
    def strongswan_proposal(self):
        return crypto.strongswan_proposal(
            encryption=self.encryption_algorithms,
            integrity=self.integrity_algorithms,
            prf=self.prf_algorithms,
            key_exchange=self.key_exchange_methods,
            addke=self.addke_slots(),
        )

    @property
    def fortigate_proposal(self):
        return crypto.fortigate_proposal(
            encryption=self.encryption_algorithms,
            integrity=self.integrity_algorithms,
            prf=self.prf_algorithms,
        )

    @property
    def warnings(self):
        labels = deprecated_labels(
            [
                (EncryptionAlgorithmChoices, self.encryption_algorithms),
                (IntegrityAlgorithmChoices, self.integrity_algorithms),
                (PrfAlgorithmChoices, self.prf_algorithms),
                (KeyExchangeMethodChoices, self.key_exchange_methods),
                (KeyExchangeMethodChoices, self.all_addke_values()),
            ]
        )
        return [f'Uses deprecated {label}.' for label in labels]


class OrderedProposalsMixin:
    """
    Policy -> proposals is an ordered many-to-many (order = preference) through a model with a `position`.
    Proposals are assigned with set_proposals() — never with .set() — so the order is kept, and every add fires
    m2m_changed, which keeps NetBox's change log in sync.
    """

    def get_ordered_proposals(self):
        if not self.pk:
            return []
        assignments = self.proposal_assignments.select_related('proposal').order_by('position', 'pk')
        return [assignment.proposal for assignment in assignments]

    @property
    def ordered_proposals(self):
        return self.get_ordered_proposals()

    def set_proposals(self, proposals):
        self.proposals.clear()
        for position, proposal in enumerate(proposals):
            self.proposals.add(proposal, through_defaults={'position': position})

    def serialize_object(self, exclude=None):
        data = serialize_object(self, exclude=exclude or [])
        data['proposals'] = [p.pk for p in self.get_ordered_proposals()]
        return data

    def proposals_for_validation(self):
        """Proposals being assigned by a form / the API (`_pending_proposals`), else the stored ones."""
        pending = getattr(self, '_pending_proposals', None)
        if pending is not None:
            return list(pending)
        return self.get_ordered_proposals()

    @property
    def proposal_list(self):
        """
        Ordered proposals as the REST API reads and writes them. Assigning only stages the list (validated by
        clean(), saved by set_proposals()) — it is settable so the API serializer can pass it through
        Model(**attrs) into model validation.
        """
        return self.proposals_for_validation()

    @proposal_list.setter
    def proposal_list(self, proposals):
        self._pending_proposals = list(proposals) if proposals is not None else None


class IKEPolicy(OrderedProposalsMixin, HiddenFieldsMixin, VPNaaSModel):
    """
    IKE security policy: proposals + PEER authentication type / method (not credentials — those are in AAA) +
    user-auth requirement (Rule 1.5) + PPK requirement + reauthentication.
    """

    ike_version = models.PositiveSmallIntegerField(
        choices=IKEVersionChoices,
        default=IKEVersionChoices.VERSION_2,
        verbose_name='IKE Version',
    )
    ike_mode = models.CharField(
        max_length=20,
        choices=IKEModeChoices,
        blank=True,
        null=True,
        verbose_name='IKEv1 Mode',
    )
    proposals = models.ManyToManyField(
        to='netbox_vpnaas.IKEProposal',
        through='netbox_vpnaas.IKEPolicyProposal',
        related_name='ike_policies',
        verbose_name='IKE Proposals',
    )
    strict_proposals = models.BooleanField(default=True, verbose_name="Strict (no defaults, swanctl '!')")

    # --- Peer authentication ---
    peer_auth_type = models.CharField(
        max_length=20,
        choices=PeerAuthTypeChoices,
        default=PeerAuthTypeChoices.CERTIFICATE,
        verbose_name='Peer Authentication Type',
    )
    certificate_auth_method = models.CharField(
        max_length=30,
        choices=AuthenticationMethodChoices,
        blank=True,
        null=True,
        verbose_name='Certificate Authentication Method',
    )
    signature_scheme = models.CharField(
        max_length=20,
        choices=SignatureSchemeChoices,
        blank=True,
        null=True,
        verbose_name='Signature Scheme',
    )
    signature_hash = models.CharField(
        max_length=20,
        choices=SignatureHashChoices,
        blank=True,
        null=True,
        verbose_name='Signature Hash (RFC 7427)',
    )

    # --- User authentication requirement (details in the AAA section) ---
    user_authentication = models.CharField(
        max_length=30,
        choices=UserAuthenticationModeChoices,
        default=UserAuthenticationModeChoices.NONE,
        verbose_name='Remote User Authentication',
    )

    # --- Post-quantum preshared key (RFC 8784) – requirement only ---
    ppk_enabled = models.BooleanField(default=False, verbose_name='Use PPK')
    ppk_required = models.BooleanField(blank=True, null=True, verbose_name='PPK Required (no fallback)')

    reauth_time_seconds = models.PositiveIntegerField(
        blank=True,
        null=True,
        verbose_name='Reauthentication Time (s, 0 = off)',
    )

    url_name = 'ikepolicy'
    visible_defaults = {'ppk_required': True}
    clone_fields = (
        'ike_version',
        'ike_mode',
        'strict_proposals',
        'peer_auth_type',
        'certificate_auth_method',
        'signature_scheme',
        'signature_hash',
        'user_authentication',
        'ppk_enabled',
        'ppk_required',
        'reauth_time_seconds',
    )

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'IKE Policy'
        verbose_name_plural = 'IKE Policies'

    @classmethod
    def hidden_fields(cls, get):
        hidden = {}
        v1 = get('ike_version') == IKEVersionChoices.VERSION_1
        if not v1:
            hidden['ike_mode'] = 'the IKE version is not IKEv1'
        if get('peer_auth_type') != PeerAuthTypeChoices.CERTIFICATE:
            reason = 'the peer authentication type is not Certificate'
            hidden['certificate_auth_method'] = reason
            hidden['signature_scheme'] = reason
        if (
            'certificate_auth_method' in hidden
            or get('certificate_auth_method') != AuthenticationMethodChoices.DIGITAL_SIGNATURE
        ):
            hidden['signature_hash'] = 'the certificate authentication method is not Digital Signature'
        if v1 or not get('ppk_enabled'):
            hidden['ppk_required'] = 'PPK is not used'
        return hidden

    def clean(self):
        super().clean()
        v = Validator()
        hidden = self.apply_hidden(v)
        v1 = self.ike_version == IKEVersionChoices.VERSION_1

        if v1:
            v.require('ike_mode', self.ike_mode)
            # XAuth is not offered and PPK needs IKEv2: these fields are fixed for IKEv1.
            if self.user_authentication != UserAuthenticationModeChoices.NONE:
                v.add('user_authentication', 'Must be "none" with IKEv1 (XAuth is not offered).')
            if self.ppk_enabled:
                v.add('ppk_enabled', 'PPK requires IKEv2.')

        v.choices('peer_auth_type', PeerAuthTypeChoices, self.peer_auth_type, 'ipsec', flag_reason=' for IPsec')
        v.choices(
            'user_authentication',
            UserAuthenticationModeChoices,
            self.user_authentication,
            'ipsec',
            flag_reason=' for IPsec',
        )

        if 'certificate_auth_method' not in hidden:
            v.require('certificate_auth_method', self.certificate_auth_method)
            v.choices(
                'certificate_auth_method',
                AuthenticationMethodChoices,
                self.certificate_auth_method,
                'signature',
                'ikev1' if v1 else 'ikev2',
                flag_reason=' (signature methods of this IKE version only)',
            )
            v.require('signature_scheme', self.signature_scheme)
            v.choices('signature_scheme', SignatureSchemeChoices, self.signature_scheme)
        scheme = self.signature_scheme
        method = self.certificate_auth_method
        if (
            scheme in DIGITAL_SIGNATURE_ONLY_SCHEMES
            and method
            and method != AuthenticationMethodChoices.DIGITAL_SIGNATURE
        ):
            v.add('signature_scheme', f'{SignatureSchemeChoices.label(scheme)} requires Digital Signature (RFC 7427).')
        if scheme == SignatureSchemeChoices.ECDSA and method and method not in ECDSA_METHODS:
            v.add('signature_scheme', 'ECDSA requires an ECDSA or Digital Signature authentication method.')
        if 'signature_hash' not in hidden and self.signature_hash:
            v.choices('signature_hash', SignatureHashChoices, self.signature_hash)
            if scheme in IDENTITY_HASH_SCHEMES and self.signature_hash != 'identity':
                v.add('signature_hash', f'{SignatureSchemeChoices.label(scheme)} requires the Identity hash.')

        if (
            self.user_authentication == UserAuthenticationModeChoices.REPLACES_REMOTE
            and self.peer_auth_type != PeerAuthTypeChoices.CERTIFICATE
        ):
            v.add(
                'user_authentication',
                'EAP-only clients require peer authentication type Certificate '
                '(the gateway must prove its identity with a certificate).',
            )

        for proposal in self.proposals_for_validation():
            if proposal.ike_version != self.ike_version:
                v.add('ike_version', f'Proposal {proposal} uses another IKE version.')

        if self.pk and v1:
            blocked = self.ipsec_profiles.exclude(compliance_baseline__isnull=True).exclude(
                compliance_baseline__allow_ikev1=True
            )
            if blocked.exists():
                names = ', '.join(sorted(str(p) for p in blocked))
                v.add('ike_version', f'IKEv1 is not allowed by the compliance baseline of IPsec profiles: {names}.')

        if v.errors:
            raise ValidationError(v.errors)

    # --- Computed (read-only) ---

    @property
    def is_post_quantum(self):
        proposals = self.get_ordered_proposals()
        pq_proposals = bool(proposals) and all(p.is_post_quantum for p in proposals)
        return pq_proposals or bool(self.ppk_enabled and self.ppk_required)

    @property
    def requires_user_authentication(self):
        return self.user_authentication != UserAuthenticationModeChoices.NONE

    @property
    def user_auth_transport(self):
        return UserAuthTransportChoices.IKEV2_EAP if self.requires_user_authentication else None

    @property
    def effective_auth_method(self):
        """What a renderer uses: "preshared-keys" for PSK, else the certificate authentication method."""
        if self.peer_auth_type == PeerAuthTypeChoices.PSK:
            return AuthenticationMethodChoices.PRESHARED_KEYS
        return self.certificate_auth_method

    @property
    def warnings(self):
        warnings = []
        if self.ike_mode == IKEModeChoices.AGGRESSIVE and self.peer_auth_type == PeerAuthTypeChoices.PSK:
            warnings.append('Aggressive mode with a pre-shared key allows offline PSK cracking.')
        for label in deprecated_labels(
            [
                (AuthenticationMethodChoices, self.certificate_auth_method),
                (SignatureSchemeChoices, self.signature_scheme),
                (PeerAuthTypeChoices, self.peer_auth_type),
            ]
        ):
            warnings.append(f'Uses deprecated {label}.')
        return warnings


class IKEPolicyProposal(models.Model):
    policy = models.ForeignKey(
        to='netbox_vpnaas.IKEPolicy',
        on_delete=models.CASCADE,
        related_name='proposal_assignments',
    )
    proposal = models.ForeignKey(
        to='netbox_vpnaas.IKEProposal',
        on_delete=models.PROTECT,
        related_name='policy_assignments',
    )
    position = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ('policy', 'position', 'pk')
        constraints = (
            models.UniqueConstraint(fields=('policy', 'proposal'), name='netbox_vpnaas_ikepolicyproposal_unique'),
        )

    def __str__(self):
        return f'{self.policy} #{self.position}: {self.proposal}'


#
# Phase 2 – IPsec / Child SA
#


class IPsecProposal(HiddenFieldsMixin, AddKEMixin, VPNaaSModel):
    protocol = models.CharField(
        max_length=10,
        choices=IPsecProtocolChoices,
        default=IPsecProtocolChoices.ESP,
    )
    encryption_algorithms = choice_array(EncryptionAlgorithmChoices, blank=True, null=True, verbose_name='Encryption')
    integrity_algorithms = choice_array(IntegrityAlgorithmChoices, blank=True, null=True, verbose_name='Integrity')
    pfs_key_exchange_methods = ke_array(blank=True, null=True, verbose_name='PFS Key Exchange')
    esn = models.CharField(
        max_length=10,
        choices=ESNChoices,
        default=ESNChoices.NOESN,
        verbose_name='Extended Sequence Numbers',
    )

    url_name = 'ipsecproposal'
    clone_fields = ('protocol', 'encryption_algorithms', 'integrity_algorithms', 'pfs_key_exchange_methods', 'esn')

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'IPsec Proposal'
        verbose_name_plural = 'IPsec Proposals'

    @classmethod
    def hidden_fields(cls, get):
        hidden = {}
        ah = get('protocol') == IPsecProtocolChoices.AH
        if ah:
            hidden['encryption_algorithms'] = 'the protocol is AH'
        elif crypto.any_aead(get('encryption_algorithms')):
            hidden['integrity_algorithms'] = 'the selected encryption is AEAD'
        first = 'PFS Key Exchange is empty' if empty(get('pfs_key_exchange_methods')) else None
        hidden.update(cls.addke_hidden(get, first))
        return hidden

    def clean(self):
        super().clean()
        v = Validator()
        hidden = self.apply_hidden(v)
        enc = self.encryption_algorithms or []

        if 'encryption_algorithms' not in hidden:
            v.require('encryption_algorithms', enc)
            v.choices('encryption_algorithms', EncryptionAlgorithmChoices, enc, 'esp', flag_reason=' (ESP)')
            if crypto.any_aead(enc) and not crypto.all_aead(enc):
                v.add(
                    'encryption_algorithms',
                    'Mix of AEAD and non-AEAD ciphers is not possible in one proposal — create two proposals.',
                )
        if 'integrity_algorithms' not in hidden:
            v.require('integrity_algorithms', self.integrity_algorithms)
            v.choices('integrity_algorithms', IntegrityAlgorithmChoices, self.integrity_algorithms, 'esp')
        if EncryptionAlgorithmChoices.NULL in enc and empty(self.integrity_algorithms):
            v.add('integrity_algorithms', 'ESP-NULL without integrity is not possible.')

        v.choices(
            'pfs_key_exchange_methods',
            KeyExchangeMethodChoices,
            self.pfs_key_exchange_methods,
            'primary',
            flag_reason=' as PFS group',
        )
        self.clean_addke(v, 'pfs_key_exchange_methods')

        if self.pk and self.protocol:
            for policy in self.ipsec_policies.all():
                others = [p for p in policy.get_ordered_proposals() if p.pk != self.pk and p.protocol != self.protocol]
                if others:
                    v.add('protocol', f'IPsec policy {policy} mixes protocols with this change.')

        if v.errors:
            raise ValidationError(v.errors)

    @property
    def is_post_quantum(self):
        return crypto.has_pq(self.pfs_key_exchange_methods, self.all_addke_values())

    @property
    def has_pfs(self):
        return not empty(self.pfs_key_exchange_methods)

    @property
    def strongswan_proposal(self):
        return crypto.strongswan_proposal(
            encryption=self.encryption_algorithms,
            integrity=self.integrity_algorithms,
            key_exchange=self.pfs_key_exchange_methods,
            addke=self.addke_slots(),
            esn=self.esn,
        )

    @property
    def fortigate_proposal(self):
        if self.protocol == IPsecProtocolChoices.AH:
            return None  # FortiGate supports ESP only
        return crypto.fortigate_proposal(encryption=self.encryption_algorithms, integrity=self.integrity_algorithms)

    @property
    def warnings(self):
        labels = deprecated_labels(
            [
                (EncryptionAlgorithmChoices, self.encryption_algorithms),
                (IntegrityAlgorithmChoices, self.integrity_algorithms),
                (KeyExchangeMethodChoices, self.pfs_key_exchange_methods),
                (KeyExchangeMethodChoices, self.all_addke_values()),
            ]
        )
        warnings = [f'Uses deprecated {label}.' for label in labels]
        if not self.has_pfs:
            warnings.append('No PFS key exchange: Child SA keys are derived from the IKE SA only.')
        return warnings


class IPsecPolicy(OrderedProposalsMixin, VPNaaSModel):
    """Child SA security policy: proposals + lifetimes + anti-replay + TFC."""

    proposals = models.ManyToManyField(
        to='netbox_vpnaas.IPsecProposal',
        through='netbox_vpnaas.IPsecPolicyProposal',
        related_name='ipsec_policies',
        verbose_name='IPsec Proposals',
    )
    strict_proposals = models.BooleanField(default=True, verbose_name='Strict (no defaults)')
    lifetime_seconds = models.PositiveIntegerField(default=3600, verbose_name='Child SA Lifetime (s)')
    lifetime_kilobytes = models.PositiveBigIntegerField(
        blank=True,
        null=True,
        verbose_name='Child SA Lifetime (KB, 0 = off)',
    )
    lifetime_packets = models.PositiveBigIntegerField(
        blank=True,
        null=True,
        verbose_name='Child SA Lifetime (packets, 0 = off)',
        help_text='strongSwan only (ignored for FortiGate)',
    )
    rekey_jitter_seconds = models.PositiveIntegerField(blank=True, null=True, verbose_name='Rekey Jitter (s)')
    replay_window = models.PositiveIntegerField(
        default=32,
        blank=True,
        null=True,
        verbose_name='Replay Window (packets, 0 = off)',
    )
    tfc_padding = models.PositiveIntegerField(
        blank=True,
        null=True,
        verbose_name='TFC Padding (bytes, 0 = off)',
        help_text='Applied only when the VPN uses tunnel mode',
    )

    url_name = 'ipsecpolicy'
    clone_fields = (
        'strict_proposals',
        'lifetime_seconds',
        'lifetime_kilobytes',
        'lifetime_packets',
        'rekey_jitter_seconds',
        'replay_window',
        'tfc_padding',
    )

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'IPsec Policy'
        verbose_name_plural = 'IPsec Policies'

    def clean(self):
        super().clean()
        v = Validator()
        if not self.lifetime_seconds:
            v.add('lifetime_seconds', 'Must be greater than 0.')
        protocols = {p.protocol for p in self.proposals_for_validation()}
        if len(protocols) > 1:
            v.add('proposals', 'All proposals must use the same protocol (ESP or AH).')
        if v.errors:
            raise ValidationError(v.errors)

    @property
    def is_post_quantum(self):
        proposals = self.get_ordered_proposals()
        return bool(proposals) and all(p.is_post_quantum for p in proposals)

    @property
    def protocol(self):
        proposals = self.get_ordered_proposals()
        return proposals[0].protocol if proposals else None

    @property
    def warnings(self):
        warnings = []
        if self.replay_window == 0:
            warnings.append('Anti-replay protection is disabled (replay window 0).')
        return warnings


class IPsecPolicyProposal(models.Model):
    policy = models.ForeignKey(
        to='netbox_vpnaas.IPsecPolicy',
        on_delete=models.CASCADE,
        related_name='proposal_assignments',
    )
    proposal = models.ForeignKey(
        to='netbox_vpnaas.IPsecProposal',
        on_delete=models.PROTECT,
        related_name='policy_assignments',
    )
    position = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ('policy', 'position', 'pk')
        constraints = (
            models.UniqueConstraint(fields=('policy', 'proposal'), name='netbox_vpnaas_ipsecpolicyproposal_unique'),
        )

    def __str__(self):
        return f'{self.policy} #{self.position}: {self.proposal}'
