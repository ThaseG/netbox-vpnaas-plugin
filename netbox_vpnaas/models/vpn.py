"""
VPN section (VPN spec): a VPN maps a connection profile, an AAA profile and exactly one security profile (IPsec or
OpenVPN); a VPN service groups VPNs and triggers automation (ReDeploy / ReApply / Stop / OS Patch / SW Upgrade) for
selected gateways through NetBox event rules.
"""

from django.core.exceptions import ValidationError
from django.db import models

from ..choices import ProfileStatusChoices, TargetPlatformChoices
from .base import Validator, VPNaaSModel, names

PLATFORM_LABELS = dict(TargetPlatformChoices.CHOICES)


def platform_mismatch(ipsec_profile, gateway):
    """
    One VPN = one target platform: with a platform-specific IPsec profile, the gateway's NetBox Platform (of its
    Device / VM) must have the profile's target platform as slug. Returns the problem, or None.
    """
    if ipsec_profile is None or ipsec_profile.target_platform == TargetPlatformChoices.GENERIC:
        return None
    target = ipsec_profile.target_platform
    platform = gateway.platform
    if platform is None:
        return f'gateway {gateway} ({gateway.endpoint}) has no NetBox Platform; {PLATFORM_LABELS[target]} required.'
    if platform.slug != target:
        return f'gateway {gateway} runs {platform}, but the IPsec profile targets {PLATFORM_LABELS[target]}.'
    return None


class VPN(VPNaaSModel):
    cp = models.ForeignKey(
        to='netbox_vpnaas.ConnectionProfile',
        on_delete=models.PROTECT,
        related_name='vpns',
        verbose_name='VPN Connection Profile',
    )
    aaa = models.ForeignKey(
        to='netbox_vpnaas.AAAProfile', on_delete=models.PROTECT, related_name='vpns', verbose_name='VPN AAA Profile'
    )
    # "Security Profile": exactly one of the two (check constraint), shown as one field in the UI and API.
    ipsec_profile = models.ForeignKey(
        to='netbox_vpnaas.IPsecProfile',
        on_delete=models.PROTECT,
        related_name='vpns',
        blank=True,
        null=True,
        verbose_name='Security Profile (IPsec)',
    )
    openvpn_profile = models.ForeignKey(
        to='netbox_vpnaas.OpenVPNProfile',
        on_delete=models.PROTECT,
        related_name='vpns',
        blank=True,
        null=True,
        verbose_name='Security Profile (OpenVPN)',
    )

    url_name = 'vpn'
    clone_fields = ('cp', 'aaa', 'ipsec_profile', 'openvpn_profile')

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'VPN'
        verbose_name_plural = 'VPNs'
        constraints = (
            models.CheckConstraint(
                condition=(
                    models.Q(ipsec_profile__isnull=False, openvpn_profile__isnull=True)
                    | models.Q(ipsec_profile__isnull=True, openvpn_profile__isnull=False)
                ),
                name='netbox_vpnaas_vpn_exactly_one_security_profile',
                violation_error_message='Exactly one security profile (IPsec or OpenVPN) must be set.',
            ),
        )

    @property
    def security_profile(self):
        if self.ipsec_profile_id:
            return self.ipsec_profile
        if self.openvpn_profile_id:
            return self.openvpn_profile
        return None

    @security_profile.setter
    def security_profile(self, profile):
        from .openvpn import OpenVPNProfile

        self.ipsec_profile = None
        self.openvpn_profile = None
        if isinstance(profile, OpenVPNProfile):
            self.openvpn_profile = profile
        elif profile is not None:
            self.ipsec_profile = profile

    def _stored_security(self):
        if not self.pk:
            return None
        return type(self).objects.filter(pk=self.pk).values_list('ipsec_profile_id', 'openvpn_profile_id').first()

    def clean(self):
        super().clean()
        v = Validator()
        profile = self.security_profile
        if (self.ipsec_profile_id is None) == (self.openvpn_profile_id is None):
            v.add('security_profile', 'Exactly one security profile (IPsec or OpenVPN) must be set.')
            raise ValidationError(v.errors)

        if self.cp_id and profile.profile_type != self.cp.protocol:
            v.add(
                'security_profile',
                f'The connection profile uses {self.cp.get_protocol_display()}: choose a matching security profile.',
            )
        if profile.status in ProfileStatusChoices.NOT_REFERENCEABLE and self._stored_security() != (
            self.ipsec_profile_id,
            self.openvpn_profile_id,
        ):
            v.add('security_profile', f"{profile} is {profile.get_status_display().lower()} and can't be newly used.")
        if self.cp_id and self.ipsec_profile_id:
            for gateway in self.cp.gateways.all():
                problem = platform_mismatch(self.ipsec_profile, gateway)
                if problem:
                    v.add('security_profile', problem[0].upper() + problem[1:])
        if self.aaa_id:
            wrong = [a for a in self.aaa.authentications.all() if a.authentication_type != profile.peer_auth_type]
            if wrong:
                v.add(
                    'aaa',
                    f'The security profile authenticates peers by {profile.peer_auth_type}; these AAA '
                    f"authentications don't match: {names(wrong)}.",
                )

        if v.errors:
            raise ValidationError(v.errors)

    @property
    def gateways(self):
        return list(self.cp.gateways.all()) if self.cp_id else []

    @property
    def warnings(self):
        warnings = []
        profile = self.security_profile
        if profile is not None and profile.status in ProfileStatusChoices.NOT_REFERENCEABLE:
            warnings.append(f'The security profile {profile} is {profile.get_status_display().lower()}.')
        if self.cp_id and not self.cp.gateways.exists():
            warnings.append('The connection profile has no VPN gateways yet.')
        return warnings


class VPNService(VPNaaSModel):
    vpns = models.ManyToManyField(to='netbox_vpnaas.VPN', related_name='services', verbose_name='VPNs')
    config_context = models.ForeignKey(
        to='extras.ConfigContext',
        on_delete=models.SET_NULL,
        related_name='+',
        blank=True,
        null=True,
        verbose_name='Assigned config context',
    )
    config_template = models.ForeignKey(
        to='extras.ConfigTemplate',
        on_delete=models.SET_NULL,
        related_name='+',
        blank=True,
        null=True,
        verbose_name='Assigned config template',
    )

    url_name = 'vpnservice'
    clone_fields = ('config_context', 'config_template')

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'VPN Service'
        verbose_name_plural = 'VPN Services'

    def gateway_rows(self):
        """(VPN, gateway) for every gateway of every VPN — the rows a service action can be run on."""
        rows = []
        for vpn in self.vpns.select_related('cp').order_by('name'):
            for gateway in vpn.cp.gateways.prefetch_related('vpn_subnets').order_by('name'):
                rows.append((vpn, gateway))
        return rows
