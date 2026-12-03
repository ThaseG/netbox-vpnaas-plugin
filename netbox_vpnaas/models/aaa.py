"""
AAA section (AAA spec): authentication objects (the exact credentials for the peer authentication TYPE chosen in
the security profile — settled decision), authorization rules, accounting and AAA profiles.

No secrets in NetBox (Rule 1): a PSK is a Vault URL. Certificates / CAs are objects of netbox-certificate-plugin
when it is installed (stored as plain IDs, so this plugin never imports it at load time), otherwise strings.
"""

import re

from django.apps import apps
from django.core.exceptions import ValidationError
from django.db import models

from ..choices import AAATypeChoices, AuthenticationTypeChoices
from .base import M2MValuesMixin, Validator, VPNaaSModel, names
from .security import HiddenFieldsMixin

PKI_APP = 'netbox_pki'


def pki_installed():
    return apps.is_installed(PKI_APP)


def pki_model(name):
    """netbox_pki.Certificate / CertificateAuthority, or None when the plugin is not installed."""
    return apps.get_model(PKI_APP, name) if pki_installed() else None


class Authentication(HiddenFieldsMixin, VPNaaSModel):
    authentication_type = models.CharField(
        max_length=20,
        choices=AuthenticationTypeChoices,
        default=AuthenticationTypeChoices.CERTIFICATE,
        verbose_name='Authentication Type',
    )
    psk_ref = models.CharField(
        max_length=500,
        blank=True,
        null=True,
        verbose_name='Pre-Shared Key URL to Vault',
        help_text='A reference only (e.g. https://vault.example.com/v1/vpn/psk) — never the key itself',
    )
    # netbox-certificate-plugin installed: object IDs (validated against its models at runtime).
    pki_certificate_id = models.PositiveBigIntegerField(blank=True, null=True, verbose_name='Certificate')
    pki_ca_id = models.PositiveBigIntegerField(blank=True, null=True, verbose_name='CA')
    # Not installed: plain strings.
    certificate_ref = models.CharField(max_length=500, blank=True, null=True, verbose_name='Certificate')
    ca_ref = models.CharField(max_length=500, blank=True, null=True, verbose_name='CA')

    url_name = 'authentication'
    clone_fields = ('authentication_type',)

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'Authentication'
        verbose_name_plural = 'Authentication'

    @classmethod
    def hidden_fields(cls, get):
        hidden = {}
        certificate = get('authentication_type') == AuthenticationTypeChoices.CERTIFICATE
        if certificate:
            hidden['psk_ref'] = 'the authentication type is not PSK'
        reason = 'the authentication type is not Certificate'
        pki_reason = 'netbox-certificate-plugin is installed' if pki_installed() else None
        ref_reason = None if pki_installed() else 'netbox-certificate-plugin is not installed'
        for field, plugin in (
            ('pki_certificate_id', True),
            ('pki_ca_id', True),
            ('certificate_ref', False),
            ('ca_ref', False),
        ):
            if not certificate:
                hidden[field] = reason
            elif plugin and ref_reason:
                hidden[field] = ref_reason
            elif not plugin and pki_reason:
                hidden[field] = pki_reason
        return hidden

    def clean(self):
        super().clean()
        v = Validator()
        hidden = self.apply_hidden(v)
        if 'psk_ref' not in hidden:
            v.require('psk_ref', self.psk_ref)
            if self.psk_ref and '://' not in self.psk_ref:
                v.add('psk_ref', 'Must be a URL to the secret in Vault (e.g. https://vault.example.com/v1/vpn/psk).')
        for field, model_name in (('pki_certificate_id', 'Certificate'), ('pki_ca_id', 'CertificateAuthority')):
            if field in hidden:
                continue
            value = getattr(self, field)
            v.require(field, value)
            if value and not pki_model(model_name).objects.filter(pk=value).exists():
                v.add(field, f'No {pki_model(model_name)._meta.verbose_name} with ID {value}.')
        for field in ('certificate_ref', 'ca_ref'):
            if field not in hidden:
                v.require(field, getattr(self, field))

        if self.pk:
            from .vpn import VPN

            for vpn in VPN.objects.filter(aaa__authentications=self).distinct():
                expected = vpn.security_profile.peer_auth_type if vpn.security_profile else None
                if expected and self.authentication_type != expected:
                    v.add('authentication_type', f'VPN {vpn} needs {expected} authentication (security profile).')

        if v.errors:
            raise ValidationError(v.errors)

    # --- Resolved certificate-plugin objects (None when not installed / not set) ---

    def _pki_object(self, model_name, pk):
        model = pki_model(model_name)
        return model.objects.filter(pk=pk).first() if model and pk else None

    @property
    def certificate(self):
        return self._pki_object('Certificate', self.pki_certificate_id) or self.certificate_ref

    @property
    def ca(self):
        return self._pki_object('CertificateAuthority', self.pki_ca_id) or self.ca_ref


class Authorization(VPNaaSModel):
    cert_dn = models.CharField(
        max_length=500,
        blank=True,
        verbose_name='Certificate Distinguished Name REGEX',
        help_text='e.g. C=DE, O=Example, OU=VPN, CN=.*',
    )
    ocsp = models.BooleanField(default=False, verbose_name='OCSP')
    per_tunnel_rules = models.BooleanField(default=False, verbose_name='Per Tunnel RADIUS rules')
    mobike = models.BooleanField(default=False, verbose_name='MOBIKE')

    url_name = 'authorization'
    clone_fields = ('cert_dn', 'ocsp', 'per_tunnel_rules', 'mobike')

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'Authorization'
        verbose_name_plural = 'Authorization'

    def clean(self):
        super().clean()
        if self.cert_dn:
            try:
                re.compile(self.cert_dn)
            except re.error as e:
                raise ValidationError({'cert_dn': f'Not a valid regular expression: {e}.'}) from e


class Accounting(VPNaaSModel):
    rules = models.TextField(
        blank=True,
        verbose_name='List of accounting rules',
        help_text='Template syntax, as in NetBox config templates (Jinja2)',
    )
    config_context = models.ForeignKey(
        to='extras.ConfigContext',
        on_delete=models.SET_NULL,
        related_name='+',
        blank=True,
        null=True,
        verbose_name='Config Context',
    )
    config_template = models.ForeignKey(
        to='extras.ConfigTemplate',
        on_delete=models.SET_NULL,
        related_name='+',
        blank=True,
        null=True,
        verbose_name='Config Template',
    )

    url_name = 'accounting'
    clone_fields = ('rules', 'config_context', 'config_template')

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'Accounting'
        verbose_name_plural = 'Accounting'


class AAAProfile(M2MValuesMixin, VPNaaSModel):
    aaa_type = models.CharField(max_length=10, choices=AAATypeChoices, verbose_name='AAA Type')
    authentications = models.ManyToManyField(
        to='netbox_vpnaas.Authentication', related_name='aaa_profiles', verbose_name='Authentication'
    )
    authorizations = models.ManyToManyField(
        to='netbox_vpnaas.Authorization', related_name='aaa_profiles', blank=True, verbose_name='Authorization'
    )
    accounting = models.ForeignKey(
        to='netbox_vpnaas.Accounting',
        on_delete=models.PROTECT,
        related_name='aaa_profiles',
        blank=True,
        null=True,
        verbose_name='Accounting',
    )

    url_name = 'aaaprofile'
    clone_fields = ('aaa_type', 'accounting')

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'AAA Profile'
        verbose_name_plural = 'AAA Profiles'

    def clean(self):
        super().clean()
        v = Validator()
        authentications = self.m2m_value('authentications')
        pending = 'authentications' in (getattr(self, '_m2m_values', None) or {})
        if pending and not authentications:
            v.add('authentications', 'This field is required.')
        if self.pk and pending:
            for vpn in self.vpns.all():
                expected = vpn.security_profile.peer_auth_type if vpn.security_profile else None
                wrong = [a for a in authentications if expected and a.authentication_type != expected]
                if wrong:
                    v.add('authentications', f'VPN {vpn} needs {expected} authentication: {names(wrong)}.')
        if v.errors:
            raise ValidationError(v.errors)

    @property
    def authentication_types(self):
        return sorted({a.authentication_type for a in self.authentications.all()}) if self.pk else []
