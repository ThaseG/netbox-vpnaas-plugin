"""Connection profiles, VPN gateways, VPNs and VPN services (CP / VPN specs), including cross-object validation."""

from unittest import mock

from django.db.models import ProtectedError
from django.test import RequestFactory, TestCase
from extras.models import JournalEntry
from users.models import User

from netbox_vpnaas.events import event_name, trigger_action
from netbox_vpnaas.models import VPN, ConnectionProfile, VPNGateway

from .helpers import (
    make_aaa_profile,
    make_authentication,
    make_connection_profile,
    make_device,
    make_gateway,
    make_ike_policy,
    make_ike_proposal,
    make_ip,
    make_ipsec_profile,
    make_openvpn_profile,
    make_prefix,
    make_vm,
    make_vpn,
    make_vpn_service,
)
from .test_models import ValidationAssertions


class ConnectionProfileTestCase(ValidationAssertions, TestCase):
    def cp(self, connection_type='site-to-site', protocol='ipsec', **m2m):
        profile = ConnectionProfile(name='cp', connection_type=connection_type, protocol=protocol, routing='static')
        profile._m2m_values = {'remote_networks': [make_prefix('10.1.0.0/24')], **m2m}
        return profile

    def test_site_to_site(self):
        profile = make_connection_profile('s2s', 'site-to-site')
        self.assertEqual(profile.routing, 'static')
        self.assertEqual([str(ip) for ip in profile.remote_gateways.all()], ['203.0.113.10/32'])

    def test_site_to_site_ipsec_only(self):
        self.assertInvalid(self.cp(protocol='openvpn', remote_gateways=[make_ip('203.0.113.1/32')]), 'protocol')

    def test_site_to_site_requires_gateways_and_routing(self):
        self.assertInvalid(self.cp(remote_gateways=[]), 'remote_gateways')
        profile = self.cp(remote_gateways=[make_ip('203.0.113.1/32')])
        profile.routing = None
        self.assertInvalid(profile, 'routing')

    def test_remote_gateways_are_host_addresses(self):
        self.assertInvalid(self.cp(remote_gateways=[make_ip('203.0.113.0/24')]), 'remote_gateways')
        self.cp(remote_gateways=[make_ip('2001:db8::1/128')]).full_clean()

    def test_remote_access_hides_site_to_site_fields(self):
        profile = self.cp('remote-access', remote_gateways=[make_ip('203.0.113.1/32')])
        profile.routing = None
        self.assertInvalid(profile, 'remote_gateways')
        profile = self.cp('remote-access', 'openvpn')
        self.assertInvalid(profile, 'routing')  # hidden for remote access
        profile.routing = None
        profile.full_clean()

    def test_remote_networks_required(self):
        self.assertInvalid(self.cp('remote-access', remote_networks=[]), 'remote_networks')

    def test_cannot_drop_network_used_by_gateway(self):
        gateway = make_gateway()
        profile = gateway.profile
        profile._m2m_values = {'remote_networks': [make_prefix('10.9.0.0/24')]}
        self.assertInvalid(profile, 'remote_networks')

    def test_protocol_change_rejected_while_vpn_uses_profile(self):
        vpn = make_vpn()
        vpn.cp.protocol = 'openvpn'
        self.assertInvalid(vpn.cp, 'protocol')


class VPNGatewayTestCase(ValidationAssertions, TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.profile = make_connection_profile(networks=[make_prefix('10.10.0.0/24'), make_prefix('10.11.0.0/24')])
        cls.device = make_device('gw-dev', platform='strongswan', interfaces=('eth0', 'eth1'))
        cls.eth0 = cls.device.interfaces.get(name='eth0')
        cls.ip = make_ip('198.51.100.1/32', assigned_to=cls.eth0)

    def gateway(self, subnets=None, **kwargs):
        gateway = VPNGateway(name='gw', profile=self.profile, **kwargs)
        gateway._m2m_values = {'vpn_subnets': subnets if subnets is not None else [make_prefix('10.10.0.0/24')]}
        return gateway

    def test_device_interface_ip(self):
        gateway = self.gateway(device=self.device, interface=self.eth0)
        gateway.full_clean()
        self.assertEqual(gateway.ip_address, self.ip)  # the interface's only IP is pre-selected
        self.assertEqual(gateway.platform.slug, 'strongswan')

    def test_endpoint_required(self):
        self.assertInvalid(self.gateway(), 'device')
        self.assertInvalid(self.gateway(endpoint_type='virtual-machine'), 'virtual_machine')

    def test_interface_must_belong_to_endpoint(self):
        other = make_device('other', interfaces=('eth0',))
        self.assertInvalid(self.gateway(device=self.device, interface=other.interfaces.get()), 'interface')

    def test_ip_must_be_on_interface(self):
        eth1 = self.device.interfaces.get(name='eth1')
        self.assertInvalid(self.gateway(device=self.device, interface=eth1, ip_address=self.ip), 'ip_address')
        self.gateway(device=self.device, ip_address=self.ip).full_clean()  # any interface of the device
        self.assertInvalid(self.gateway(device=self.device, ip_address=make_ip('198.51.100.9/32')), 'ip_address')

    def test_virtual_machine(self):
        vm = make_vm('gw-vm', platform='fortigate')
        gateway = self.gateway(endpoint_type='virtual-machine', virtual_machine=vm, vm_interface=vm.interfaces.get())
        gateway.full_clean()
        self.assertEqual(gateway.endpoint, vm)
        self.assertInvalid(
            self.gateway(endpoint_type='virtual-machine', virtual_machine=vm, device=self.device), 'device'
        )

    def test_subnets_from_profile_remote_networks(self):
        self.assertInvalid(self.gateway(device=self.device, subnets=[]), 'vpn_subnets')
        self.assertInvalid(self.gateway(device=self.device, subnets=[make_prefix('192.168.0.0/24')]), 'vpn_subnets')

    def test_no_platform_warning(self):
        gateway = make_gateway('bare', profile=self.profile, device=make_device('bare-dev'))
        self.assertTrue(gateway.warnings)

    def test_platform_checked_against_vpns(self):
        fortigate_policy = make_ike_policy(
            'fg-ike', proposals=[make_ike_proposal('fg-p', key_exchange_method=20)], peer_auth_type='psk'
        )
        profile = make_ipsec_profile('fg', ike_policy=fortigate_policy, target_platform='fortigate')
        make_vpn(cp=self.profile, security_profile=profile)
        # A strongSwan gateway can't join a FortiGate VPN's connection profile.
        self.assertInvalid(self.gateway(device=self.device), 'device')
        self.gateway(device=make_device('fg-dev', platform='fortigate')).full_clean()


class VPNTestCase(ValidationAssertions, TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.cp = make_connection_profile()
        cls.aaa = make_aaa_profile(authentications=[make_authentication('psk')])
        psk_policy = make_ike_policy('psk-ike', proposals=[make_ike_proposal('psk-p')], peer_auth_type='psk')
        cls.ipsec = make_ipsec_profile('IPSEC-PSK', ike_policy=psk_policy)

    def vpn(self, security_profile=None, **kwargs):
        vpn = VPN(name='v', cp=kwargs.pop('cp', self.cp), aaa=kwargs.pop('aaa', self.aaa))
        vpn.security_profile = security_profile or self.ipsec
        return vpn

    def test_valid(self):
        vpn = make_vpn('VPN1', cp=self.cp, aaa=self.aaa, security_profile=self.ipsec)
        self.assertEqual(vpn.security_profile, self.ipsec)
        self.assertEqual(self.ipsec.used_by, 1)
        with self.assertRaises(ProtectedError):
            self.ipsec.delete()
        with self.assertRaises(ProtectedError):
            self.cp.delete()

    def test_exactly_one_security_profile(self):
        vpn = VPN(name='v', cp=self.cp, aaa=self.aaa)
        self.assertInvalid(vpn, 'security_profile')
        vpn.ipsec_profile = self.ipsec
        vpn.openvpn_profile = make_openvpn_profile()
        self.assertInvalid(vpn, 'security_profile')

    def test_type_must_match_protocol(self):
        self.assertInvalid(self.vpn(make_openvpn_profile()), 'security_profile')

    def test_deprecated_profile_not_newly_referenced(self):
        self.ipsec.status = 'deprecated'
        self.ipsec.save()
        self.assertInvalid(self.vpn(), 'security_profile')

    def test_existing_vpn_keeps_deprecated_profile_with_warning(self):
        vpn = make_vpn('VPN1', cp=self.cp, aaa=self.aaa, security_profile=self.ipsec)
        self.ipsec.status = 'retired'
        self.ipsec.save()
        vpn.refresh_from_db()
        vpn.description = 'still valid'
        vpn.full_clean()
        self.assertTrue(any('retired' in w for w in vpn.warnings))

    def test_platform(self):
        make_gateway('gw-ss', profile=self.cp, device=make_device('ss', platform='strongswan'))
        profile = make_ipsec_profile('fg', ike_policy=self.ipsec.ike_policy, target_platform='fortigate')
        errors = self.assertInvalid(self.vpn(profile), 'security_profile')
        self.assertIn('gw-ss', errors['security_profile'][0])
        profile.target_platform = 'strongswan'
        profile.save()
        self.vpn(profile).full_clean()

    def test_gateway_without_platform_rejected(self):
        make_gateway('gw-bare', profile=self.cp, device=make_device('bare'))
        profile = make_ipsec_profile('ss', ike_policy=self.ipsec.ike_policy, target_platform='strongswan')
        errors = self.assertInvalid(self.vpn(profile), 'security_profile')
        self.assertIn('has no NetBox Platform', errors['security_profile'][0])

    def test_aaa_must_match_peer_auth(self):
        cert_aaa = make_aaa_profile('cert', authentications=[make_authentication('c', 'certificate')])
        self.assertInvalid(self.vpn(aaa=cert_aaa), 'aaa')

    def test_revalidated_when_profile_changes(self):
        vpn = make_vpn('VPN1', cp=self.cp, aaa=self.aaa, security_profile=self.ipsec)
        make_gateway('gw-ss', profile=self.cp, device=make_device('ss', platform='strongswan'))
        # IPsec profile: platform change that the VPN's gateways don't run.
        self.ipsec.target_platform = 'fortigate'
        self.assertInvalid(self.ipsec, 'target_platform')
        self.ipsec.target_platform = 'generic'
        # IKE policy: peer auth change that the VPN's AAA doesn't provide.
        policy = vpn.ipsec_profile.ike_policy
        policy.peer_auth_type = 'certificate'
        policy.certificate_auth_method = 'digital-signature'
        policy.signature_scheme = 'rsa-pss'
        self.assertInvalid(policy, 'peer_auth_type')


class VPNServiceTestCase(TestCase):
    def test_gateway_rows_and_action_event(self):
        vpn = make_vpn('VPN1')
        gateway = make_gateway('gw-1', profile=vpn.cp, device=make_device('d1', platform='strongswan'))
        service = make_vpn_service(vpns=[vpn], description='Customer A')
        self.assertEqual(service.gateway_rows(), [(vpn, gateway)])

        user = User.objects.create_superuser(username='ops', password='x')
        request = RequestFactory().post('/')
        request.user = user
        request.id = 'req-1'
        with mock.patch('extras.events.process_event_rules') as process:
            payload = trigger_action(service, 'redeploy', service.gateway_rows(), request)
        process.assert_called_once()
        event = process.call_args.kwargs['event']
        self.assertEqual(event['event_type'], event_name('redeploy'))
        self.assertEqual(event['data'], payload)
        # ALL fields of the service, plus the selected gateways (not just the action).
        self.assertEqual(payload['name'], 'VPN Service1')
        self.assertEqual(payload['description'], 'Customer A')
        self.assertEqual(payload['action'], 'redeploy')
        self.assertEqual(payload['vpns'][0]['name'], 'VPN1')
        self.assertEqual(payload['selected_gateways'][0]['gateway']['name'], 'gw-1')
        self.assertEqual(payload['selected_gateways'][0]['vpn']['name'], 'VPN1')
        self.assertTrue(JournalEntry.objects.filter(comments__contains='ReDeploy').exists())

    def test_event_types_registered(self):
        from netbox.events import get_event_type

        for action in ('redeploy', 'reapply', 'stop', 'os-patch', 'sw-upgrade'):
            self.assertIsNotNone(get_event_type(event_name(action)), action)
