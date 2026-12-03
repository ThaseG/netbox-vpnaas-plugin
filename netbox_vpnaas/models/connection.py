"""
Connection Profile section (CP spec): connection profiles (remote access / site-to-site, protocol, remote gateways,
routing, remote networks) and the VPN gateways bound to them (a NetBox Device or Virtual Machine, its interface and
IP, and the prefixes behind it).
"""

from django.core.exceptions import ValidationError
from django.db import models
from netaddr import IPNetwork

from ..choices import ConnectionProtocolChoices, ConnectionTypeChoices, EndpointTypeChoices, RoutingChoices
from .base import M2MValuesMixin, Validator, VPNaaSModel, names
from .security import HiddenFieldsMixin

HOST_MASKS = {4: 32, 6: 128}


class ConnectionProfile(M2MValuesMixin, HiddenFieldsMixin, VPNaaSModel):
    connection_type = models.CharField(
        max_length=20, choices=ConnectionTypeChoices, verbose_name='Connection Profile Type'
    )
    protocol = models.CharField(max_length=10, choices=ConnectionProtocolChoices, verbose_name='Protocol')
    remote_gateways = models.ManyToManyField(
        to='ipam.IPAddress',
        related_name='+',
        blank=True,
        verbose_name='Remote Gateway IPs',
        help_text='Public IPs of Remote Gateways (host addresses: /32 or /128)',
    )
    routing = models.CharField(
        max_length=10, choices=RoutingChoices, blank=True, null=True, verbose_name='VPN Tunnel Routing'
    )
    remote_networks = models.ManyToManyField(to='ipam.Prefix', related_name='+', verbose_name='Remote Networks')

    url_name = 'connectionprofile'
    clone_fields = ('connection_type', 'protocol', 'routing')

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'Connection Profile'
        verbose_name_plural = 'Connection Profiles'

    @classmethod
    def hidden_fields(cls, get):
        if get('connection_type') != ConnectionTypeChoices.SITE_TO_SITE:
            reason = 'the connection type is not Site-to-Site'
            return {'remote_gateways': reason, 'routing': reason}
        return {}

    def clean(self):
        super().clean()
        v = Validator()
        hidden = self.apply_hidden(v)
        s2s = self.connection_type == ConnectionTypeChoices.SITE_TO_SITE
        pending = getattr(self, '_m2m_values', None) or {}

        if s2s and self.protocol and self.protocol != ConnectionProtocolChoices.IPSEC:
            v.add('protocol', 'Site-to-Site supports IPsec only.')
        if 'routing' not in hidden:
            v.require('routing', self.routing)
        gateways = self.m2m_value('remote_gateways')
        if 'remote_gateways' in hidden:
            if 'remote_gateways' in pending and gateways:
                v.add('remote_gateways', f'Must be empty: this field is hidden because {hidden["remote_gateways"]}.')
        elif 'remote_gateways' in pending or not self.pk:
            v.require('remote_gateways', gateways)
            for ip in gateways:
                address = IPNetwork(str(ip.address))
                if address.prefixlen != HOST_MASKS[address.version]:
                    v.add('remote_gateways', f'{ip} is not a host address (/32 or /128).')

        networks = self.m2m_value('remote_networks')
        if 'remote_networks' in pending or not self.pk:
            v.require('remote_networks', networks)
        if self.pk and 'remote_networks' in pending:
            kept = {n.pk for n in networks}
            for gateway in self.gateways.prefetch_related('vpn_subnets'):
                lost = [s for s in gateway.vpn_subnets.all() if s.pk not in kept]
                if lost:
                    v.add('remote_networks', f'Gateway {gateway} still uses {names(lost)}.')

        if self.pk and self.protocol:
            for vpn in self.vpns.all():
                if vpn.security_profile and vpn.security_profile.profile_type != self.protocol:
                    v.add('protocol', f'VPN {vpn} uses a {vpn.security_profile._meta.verbose_name}.')

        if v.errors:
            raise ValidationError(v.errors)

    @property
    def gateway_count(self):
        return self.gateways.count() if self.pk else 0


class VPNGateway(M2MValuesMixin, HiddenFieldsMixin, VPNaaSModel):
    profile = models.ForeignKey(
        to='netbox_vpnaas.ConnectionProfile',
        on_delete=models.PROTECT,
        related_name='gateways',
        verbose_name='Connection Profile',
    )
    endpoint_type = models.CharField(
        max_length=20, choices=EndpointTypeChoices, default=EndpointTypeChoices.DEVICE, verbose_name='Gateway Type'
    )
    device = models.ForeignKey(
        to='dcim.Device', on_delete=models.PROTECT, related_name='+', blank=True, null=True, verbose_name='VPN Gateway'
    )
    virtual_machine = models.ForeignKey(
        to='virtualization.VirtualMachine',
        on_delete=models.PROTECT,
        related_name='+',
        blank=True,
        null=True,
        verbose_name='VPN Gateway',
    )
    interface = models.ForeignKey(
        to='dcim.Interface',
        on_delete=models.SET_NULL,
        related_name='+',
        blank=True,
        null=True,
        verbose_name='Interface on Gateway',
    )
    vm_interface = models.ForeignKey(
        to='virtualization.VMInterface',
        on_delete=models.SET_NULL,
        related_name='+',
        blank=True,
        null=True,
        verbose_name='Interface on Gateway',
    )
    ip_address = models.ForeignKey(
        to='ipam.IPAddress',
        on_delete=models.SET_NULL,
        related_name='+',
        blank=True,
        null=True,
        verbose_name='IP address',
    )
    vpn_subnets = models.ManyToManyField(
        to='ipam.Prefix',
        related_name='+',
        verbose_name='Subnet behind gateway',
        help_text="Remote Access: client IP pools. Site-to-Site: peer networks behind the VPN. From the profile's "
        'Remote Networks.',
    )

    url_name = 'vpngateway'
    clone_fields = ('profile', 'endpoint_type')

    class Meta(VPNaaSModel.Meta):
        verbose_name = 'VPN Gateway'
        verbose_name_plural = 'VPN Gateways'

    @classmethod
    def hidden_fields(cls, get):
        if get('endpoint_type') == EndpointTypeChoices.VIRTUAL_MACHINE:
            reason = 'the gateway type is Virtual Machine'
            return {'device': reason, 'interface': reason}
        reason = 'the gateway type is Device'
        return {'virtual_machine': reason, 'vm_interface': reason}

    @property
    def endpoint(self):
        return self.virtual_machine if self.endpoint_type == EndpointTypeChoices.VIRTUAL_MACHINE else self.device

    @property
    def endpoint_interface(self):
        return self.vm_interface if self.endpoint_type == EndpointTypeChoices.VIRTUAL_MACHINE else self.interface

    @property
    def platform(self):
        endpoint = self.endpoint
        return endpoint.platform if endpoint else None

    def endpoint_ips(self):
        """IP addresses assigned to the chosen interface, or to any interface of the endpoint."""
        from ipam.models import IPAddress

        interface = self.endpoint_interface
        if interface is not None:
            return IPAddress.objects.filter(
                assigned_object_type__model=interface._meta.model_name, assigned_object_id=interface.pk
            )
        endpoint = self.endpoint
        if endpoint is None:
            return IPAddress.objects.none()
        interfaces = endpoint.interfaces
        model = 'vminterface' if self.endpoint_type == EndpointTypeChoices.VIRTUAL_MACHINE else 'interface'
        return IPAddress.objects.filter(
            assigned_object_type__model=model, assigned_object_id__in=interfaces.values_list('pk', flat=True)
        )

    def clean(self):
        super().clean()
        v = Validator()
        self.apply_hidden(v)
        vm = self.endpoint_type == EndpointTypeChoices.VIRTUAL_MACHINE
        endpoint_field = 'virtual_machine' if vm else 'device'
        interface_field = 'vm_interface' if vm else 'interface'
        endpoint = self.endpoint
        interface = self.endpoint_interface

        v.require(endpoint_field, endpoint)
        if endpoint is not None and interface is not None:
            owner = interface.virtual_machine if vm else interface.device
            if owner != endpoint:
                v.add(interface_field, f'{interface} does not belong to {endpoint}.')
        if endpoint is not None and not v.errors:
            self.preselect_ip()
            ips = self.endpoint_ips()
            if self.ip_address_id is not None and not ips.filter(pk=self.ip_address_id).exists():
                where = interface or endpoint
                v.add('ip_address', f'{self.ip_address} is not assigned to {where}.')

        pending = getattr(self, '_m2m_values', None) or {}
        subnets = self.m2m_value('vpn_subnets')
        if 'vpn_subnets' in pending or not self.pk:
            v.require('vpn_subnets', subnets)
        if self.profile_id and ('vpn_subnets' in pending or not self.pk):
            allowed = {p.pk for p in self.profile.m2m_value('remote_networks')}
            outside = [s for s in subnets if s.pk not in allowed]
            if outside:
                v.add('vpn_subnets', f'Not a Remote Network of {self.profile}: {names(outside)}.')

        if self.profile_id and endpoint is not None:
            from .vpn import platform_mismatch

            for vpn in self.profile.vpns.select_related('ipsec_profile'):
                problem = platform_mismatch(vpn.ipsec_profile, self)
                if problem:
                    v.add(endpoint_field, f'VPN {vpn}: {problem}')

        if v.errors:
            raise ValidationError(v.errors)

    def preselect_ip(self):
        """With an interface but no IP address chosen, the interface's only IP address is used."""
        if self.ip_address_id is None and self.endpoint_interface is not None:
            ips = self.endpoint_ips()
            if ips.count() == 1:
                self.ip_address = ips.first()

    def save(self, *args, **kwargs):
        # Also here: the REST API validates a separate copy of the instance (see HiddenFieldsMixin.save).
        self.preselect_ip()
        super().save(*args, **kwargs)

    @property
    def warnings(self):
        if self.endpoint is not None and self.platform is None:
            return [f'{self.endpoint} has no NetBox Platform (needed for VPNs with a platform-specific profile).']
        return []
