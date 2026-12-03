"""
Security section, IPsec part (security spec §2 Phase 1 – IKE, §3 Phase 2 – IPsec / Child SA).

One proposal = exactly ONE combination of transforms (single values). Alternatives are further proposals, ordered
in the IKE / IPsec policy (order = preference) — the same shape as NetBox core's proposals.

Visibility rules (Rule 1.3) live in each model's `hidden_fields()`, computed from the driving field values. The
same method serves Model.clean() (hidden fields must be empty — the API answers 400 otherwise) and the edit
forms (which clear hidden fields before validation, see forms.py).
"""

from django.contrib.postgres.fields import ArrayField
from django.core.exceptions import NON_FIELD_ERRORS, ValidationError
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
from .base import Validator, VPNaaSModel, deprecated_labels, empty, names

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
        base_field = models.CharField(max_length=50, choices=choice_set)
    else:
        base_field = base(choices=choice_set)
    return ArrayField(base_field=base_field, **kwargs)


def ke_array(**kwargs):
    return choice_array(KeyExchangeMethodChoices, base=models.PositiveSmallIntegerField, **kwargs)


def ke_field(verbose_name, **kwargs):
    """One key exchange method (IANA transform ID, as in core's DHGroupChoices)."""
    return models.PositiveSmallIntegerField(choices=KeyExchangeMethodChoices, verbose_name=verbose_name, **kwargs)


def choice_field(choice_set, verbose_name, **kwargs):
    return models.CharField(max_length=30, choices=choice_set, verbose_name=verbose_name, **kwargs)


#
# Additional key exchanges (RFC 9370) — shared by IKE and IPsec proposals
#


class AddKEMixin(models.Model):
    """addke1..addke7 (one key exchange method each) with their "optional (offer NONE)" flags."""

    addke1 = ke_field('Additional KE 1', blank=True, null=True)
    addke1_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 1 optional (offer NONE)')
    addke2 = ke_field('Additional KE 2', blank=True, null=True)
    addke2_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 2 optional')
    addke3 = ke_field('Additional KE 3', blank=True, null=True)
    addke3_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 3 optional')
    addke4 = ke_field('Additional KE 4', blank=True, null=True)
    addke4_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 4 optional')
    addke5 = ke_field('Additional KE 5', blank=True, null=True)
    addke5_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 5 optional')
    addke6 = ke_field('Additional KE 6', blank=True, null=True)
    addke6_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 6 optional')
    addke7 = ke_field('Additional KE 7', blank=True, null=True)
    addke7_optional = models.BooleanField(blank=True, null=True, verbose_name='ADDKE 7 optional')

    # Fields that make up "the combination" (unique per model, the name aside).
    combination_fields = ()

    class Meta:
        abstract = True

    @classmethod
    def addke_hidden(cls, get, first_slot_reason):
        """
        Visibility of the ADDKE chain: addke1 is visible only when `first_slot_reason` is None, addkeN only when
        addke(N-1) is set, and addkeN_optional only when addkeN is set.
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
        """[(value, optional), ...] for every set slot, slot 1 first."""
        slots = []
        for n in crypto.ADDKE_SLOTS:
            value = getattr(self, f'addke{n}')
            if empty(value):
                break
            slots.append((value, bool(getattr(self, f'addke{n}_optional'))))
        return slots

    def all_addke_values(self):
        return [value for value, _optional in self.addke_slots()]

    def crypto_addke(self):
        """The ADDKE slots in the (values, optional) shape of crypto.strongswan_proposal()."""
        return [([value], optional) for value, optional in self.addke_slots()]

    def clean_addke(self, v, primary_field):
        """A key exchange method is used at most once across the primary / PFS group and all ADDKE slots."""
        used = set(crypto.one(getattr(self, primary_field)))
        for n in crypto.ADDKE_SLOTS:
            name = f'addke{n}'
            value = getattr(self, name)
            if empty(value):
                continue
            v.choices(name, KeyExchangeMethodChoices, value)
            if value in used:
                v.add(name, f'{KeyExchangeMethodChoices.label(value)} is already used in another key exchange.')
            used.add(value)

    def clean_unique_combination(self, v):
        """Two proposals may not differ only by name (security spec §2 / §3)."""
        duplicates = type(self).objects.filter(**{name: getattr(self, name) for name in self.combination_fields})
        if self.pk:
            duplicates = duplicates.exclude(pk=self.pk)
        duplicate = duplicates.first()
        if duplicate is not None:
            v.add(NON_FIELD_ERRORS, f'Proposal {duplicate} already has exactly this combination.')

    def fortigate_item(self, primary):
        """This proposal for crypto.fortigate_rendering() / fortigate_widening()."""
        return {'pair': self.fortigate_proposal, 'ke': primary, 'addke': self.all_addke_values()}


ADDKE_COMBINATION_FIELDS = tuple(name for n in crypto.ADDKE_SLOTS for name in (f'addke{n}', f'addke{n}_optional'))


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
            field = self._meta.get_field(name)
            if field.many_to_many:
                continue  # checked by the model's clean() against the values being saved (M2MValuesMixin)
            value = getattr(self, name)
            if isinstance(field, models.BooleanField):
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
    """One IKE SA proposal: exactly one combination of transforms."""

    ike_version = models.PositiveSmallIntegerField(
        choices=IKEVersionChoices,
        default=IKEVersionChoices.VERSION_2,
        verbose_name='IKE Version',
    )
    encryption_algorithm = choice_field(EncryptionAlgorithmChoices, 'Encryption')
    integrity_algorithm = choice_field(IntegrityAlgorithmChoices, 'Integrity', blank=True, null=True)
    prf_algorithm = choice_field(PrfAlgorithmChoices, 'PRF', blank=True, null=True)
    key_exchange_method = ke_field('Key Exchange (primary / DH group)')
    lifetime_seconds = models.PositiveIntegerField(default=28800, verbose_name='IKE SA Lifetime (s)')
    rekey_jitter_seconds = models.PositiveIntegerField(blank=True, null=True, verbose_name='Rekey Jitter (s)')

    url_name = 'ikeproposal'
    combination_fields = (
        'ike_version',
        'encryption_algorithm',
        'integrity_algorithm',
        'prf_algorithm',
        'key_exchange_method',
        *ADDKE_COMBINATION_FIELDS,
    )
    clone_fields = (
        'ike_version',
        'encryption_algorithm',
        'integrity_algorithm',
        'prf_algorithm',
        'key_exchange_method',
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
        if crypto.is_aead(get('encryption_algorithm')):
            hidden['integrity_algorithm'] = 'the selected encryption is AEAD'
        if v1:
            hidden['prf_algorithm'] = 'the IKE version is IKEv1'
        hidden.update(cls.addke_hidden(get, 'the IKE version is IKEv1' if v1 else None))
        return hidden

    def clean(self):
        super().clean()
        v = Validator()
        hidden = self.apply_hidden(v)
        v1 = self.ike_version == IKEVersionChoices.VERSION_1

        v.require('encryption_algorithm', self.encryption_algorithm)
        if v1:
            v.choices(
                'encryption_algorithm',
                EncryptionAlgorithmChoices,
                self.encryption_algorithm,
                'ike',
                'ikev1',
                flag_reason=' (IKEv1)',
            )
        else:
            v.choices(
                'encryption_algorithm',
                EncryptionAlgorithmChoices,
                self.encryption_algorithm,
                'ike',
                flag_reason=' (IKE)',
            )
        if 'integrity_algorithm' not in hidden:
            v.require('integrity_algorithm', self.integrity_algorithm)
            v.choices('integrity_algorithm', IntegrityAlgorithmChoices, self.integrity_algorithm, 'ike')
        if 'prf_algorithm' not in hidden:
            v.require('prf_algorithm', self.prf_algorithm)
            v.choices('prf_algorithm', PrfAlgorithmChoices, self.prf_algorithm)

        v.require('key_exchange_method', self.key_exchange_method)
        v.choices(
            'key_exchange_method',
            KeyExchangeMethodChoices,
            self.key_exchange_method,
            'primary',
            flag_reason=' as primary key exchange',
        )
        self.clean_addke(v, 'key_exchange_method')

        if not self.lifetime_seconds:
            v.add('lifetime_seconds', 'Must be greater than 0.')

        if self.pk and self.ike_version is not None:
            other = self.ike_policies.exclude(ike_version=self.ike_version)
            if other.exists():
                names = ', '.join(sorted(p.name for p in other))
                v.add('ike_version', f'Used by IKE policies with another IKE version: {names}.')

        if not v.errors:
            self.clean_unique_combination(v)
        if v.errors:
            raise ValidationError(v.errors)

    @property
    def fortigate_primary(self):
        return self.key_exchange_method

    @property
    def is_post_quantum(self):
        return crypto.has_pq(crypto.one(self.key_exchange_method), self.all_addke_values())

    @property
    def strongswan_proposal(self):
        return crypto.strongswan_proposal(
            encryption=crypto.one(self.encryption_algorithm),
            integrity=crypto.one(self.integrity_algorithm),
            prf=crypto.one(self.prf_algorithm),
            key_exchange=crypto.one(self.key_exchange_method),
            addke=self.crypto_addke(),
        )

    @property
    def fortigate_proposal(self):
        return crypto.fortigate_proposal(
            encryption=crypto.one(self.encryption_algorithm),
            integrity=crypto.one(self.integrity_algorithm),
            prf=crypto.one(self.prf_algorithm),
        )

    @property
    def warnings(self):
        labels = deprecated_labels(
            [
                (EncryptionAlgorithmChoices, self.encryption_algorithm),
                (IntegrityAlgorithmChoices, self.integrity_algorithm),
                (PrfAlgorithmChoices, self.prf_algorithm),
                (KeyExchangeMethodChoices, self.key_exchange_method),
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

    # --- Renderings over the ordered proposals ---

    fortigate_phase2 = False

    @property
    def strongswan_proposals(self):
        """The proposals' strongSwan strings in preference order (None when one isn't supported there)."""
        rendered = [p.strongswan_proposal for p in self.get_ordered_proposals()]
        return ','.join(rendered) if rendered and None not in rendered else None

    def fortigate_items(self):
        """None when a proposal can't be rendered on FortiGate (the profile's platform check names it)."""
        items = [p.fortigate_item(p.fortigate_primary) for p in self.get_ordered_proposals()]
        if not items or any(item['pair'] is None for item in items):
            return None
        return items

    @property
    def fortigate_rendering(self):
        items = self.fortigate_items()
        return crypto.fortigate_rendering(items, phase2=self.fortigate_phase2) if items else None

    @property
    def fortigate_widening(self):
        items = self.fortigate_items()
        return crypto.fortigate_widening(items, phase2=self.fortigate_phase2) if items else []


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

        if self.pk and self.peer_auth_type:
            from .vpn import VPN

            for vpn in VPN.objects.filter(ipsec_profile__ike_policy=self).select_related('aaa').distinct():
                wrong = [a for a in vpn.aaa.authentications.all() if a.authentication_type != self.peer_auth_type]
                if wrong:
                    v.add('peer_auth_type', f'VPN {vpn} authenticates with {names(wrong)} (AAA).')

        if self.pk and v1:
            blocked = self.ipsec_profiles.exclude(compliance_baseline__isnull=True).exclude(
                compliance_baseline__allow_ikev1=True
            )
            if blocked.exists():
                v.add(
                    'ike_version',
                    f'IKEv1 is not allowed by the compliance baseline of IPsec profiles: {names(blocked)}.',
                )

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
    """One Child SA proposal: exactly one combination of transforms."""

    protocol = models.CharField(
        max_length=10,
        choices=IPsecProtocolChoices,
        default=IPsecProtocolChoices.ESP,
    )
    encryption_algorithm = choice_field(EncryptionAlgorithmChoices, 'Encryption', blank=True, null=True)
    integrity_algorithm = choice_field(IntegrityAlgorithmChoices, 'Integrity', blank=True, null=True)
    pfs_key_exchange_method = ke_field('PFS Key Exchange', blank=True, null=True)
    esn = models.CharField(
        max_length=10,
        choices=ESNChoices,
        default=ESNChoices.NOESN,
        verbose_name='Extended Sequence Numbers',
    )

    url_name = 'ipsecproposal'
    combination_fields = (
        'protocol',
        'encryption_algorithm',
        'integrity_algorithm',
        'pfs_key_exchange_method',
        *ADDKE_COMBINATION_FIELDS,
        'esn',
    )
    clone_fields = ('protocol', 'encryption_algorithm', 'integrity_algorithm', 'pfs_key_exchange_method', 'esn')

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'IPsec Proposal'
        verbose_name_plural = 'IPsec Proposals'

    @classmethod
    def hidden_fields(cls, get):
        hidden = {}
        if get('protocol') == IPsecProtocolChoices.AH:
            hidden['encryption_algorithm'] = 'the protocol is AH'
        elif crypto.is_aead(get('encryption_algorithm')):
            hidden['integrity_algorithm'] = 'the selected encryption is AEAD'
        first = 'PFS Key Exchange is empty' if empty(get('pfs_key_exchange_method')) else None
        hidden.update(cls.addke_hidden(get, first))
        return hidden

    def clean(self):
        super().clean()
        v = Validator()
        hidden = self.apply_hidden(v)

        if 'encryption_algorithm' not in hidden:
            v.require('encryption_algorithm', self.encryption_algorithm)
            v.choices(
                'encryption_algorithm',
                EncryptionAlgorithmChoices,
                self.encryption_algorithm,
                'esp',
                flag_reason=' (ESP)',
            )
        if 'integrity_algorithm' not in hidden:
            v.require('integrity_algorithm', self.integrity_algorithm)
            v.choices('integrity_algorithm', IntegrityAlgorithmChoices, self.integrity_algorithm, 'esp')

        v.choices(
            'pfs_key_exchange_method',
            KeyExchangeMethodChoices,
            self.pfs_key_exchange_method,
            'primary',
            flag_reason=' as PFS group',
        )
        self.clean_addke(v, 'pfs_key_exchange_method')

        if self.pk and self.protocol:
            for policy in self.ipsec_policies.all():
                others = [p for p in policy.get_ordered_proposals() if p.pk != self.pk and p.protocol != self.protocol]
                if others:
                    v.add('protocol', f'IPsec policy {policy} mixes protocols with this change.')

        if not v.errors:
            self.clean_unique_combination(v)
        if v.errors:
            raise ValidationError(v.errors)

    @property
    def fortigate_primary(self):
        return self.pfs_key_exchange_method

    @property
    def is_post_quantum(self):
        return crypto.has_pq(crypto.one(self.pfs_key_exchange_method), self.all_addke_values())

    @property
    def has_pfs(self):
        return not empty(self.pfs_key_exchange_method)

    @property
    def strongswan_proposal(self):
        return crypto.strongswan_proposal(
            encryption=crypto.one(self.encryption_algorithm),
            integrity=crypto.one(self.integrity_algorithm),
            key_exchange=crypto.one(self.pfs_key_exchange_method),
            addke=self.crypto_addke(),
            esn=self.esn,
        )

    @property
    def fortigate_proposal(self):
        if self.protocol == IPsecProtocolChoices.AH:
            return None  # FortiGate supports ESP only
        return crypto.fortigate_proposal(
            encryption=crypto.one(self.encryption_algorithm), integrity=crypto.one(self.integrity_algorithm)
        )

    @property
    def warnings(self):
        labels = deprecated_labels(
            [
                (EncryptionAlgorithmChoices, self.encryption_algorithm),
                (IntegrityAlgorithmChoices, self.integrity_algorithm),
                (KeyExchangeMethodChoices, self.pfs_key_exchange_method),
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
    fortigate_phase2 = True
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
