"""Shared test fixtures: factories for the Security objects (always fully validated, like the UI / API)."""

from netbox_vpnaas.choices import IKEVersionChoices, IPsecProtocolChoices, PeerAuthTypeChoices
from netbox_vpnaas.models import ComplianceBaseline, IKEPolicy, IKEProposal, IPsecPolicy, IPsecProfile, IPsecProposal


def make_ike_proposal(name='ike-aes256gcm-prfsha384-x25519', **kwargs):
    """IKEv2 AEAD proposal by default (AES-256-GCM, PRF-SHA384, X25519): exactly one combination."""
    kwargs.setdefault('ike_version', IKEVersionChoices.VERSION_2)
    kwargs.setdefault('encryption_algorithm', 'aes-256-gcm')
    if kwargs['ike_version'] == IKEVersionChoices.VERSION_2:
        kwargs.setdefault('prf_algorithm', 'prf-hmac-sha384')
    kwargs.setdefault('key_exchange_method', 31)
    proposal = IKEProposal(name=name, **kwargs)
    proposal.full_clean()
    proposal.save()
    return proposal


def make_ike_policy(name='ikev2-cert', proposals=(), **kwargs):
    kwargs.setdefault('peer_auth_type', PeerAuthTypeChoices.CERTIFICATE)
    if kwargs['peer_auth_type'] == PeerAuthTypeChoices.CERTIFICATE:
        kwargs.setdefault('certificate_auth_method', 'digital-signature')
        kwargs.setdefault('signature_scheme', 'rsa-pss')
    policy = IKEPolicy(name=name, **kwargs)
    policy._pending_proposals = list(proposals)
    policy.full_clean()
    policy.save()
    policy.set_proposals(proposals)
    policy._pending_proposals = None
    return policy


def make_ipsec_proposal(name='esp-aes256gcm16-x25519', **kwargs):
    kwargs.setdefault('protocol', IPsecProtocolChoices.ESP)
    if kwargs['protocol'] == IPsecProtocolChoices.ESP:
        kwargs.setdefault('encryption_algorithm', 'aes-256-gcm')
    kwargs.setdefault('pfs_key_exchange_method', 31)
    proposal = IPsecProposal(name=name, **kwargs)
    proposal.full_clean()
    proposal.save()
    return proposal


def make_ipsec_policy(name='child-aead-1h', proposals=(), **kwargs):
    policy = IPsecPolicy(name=name, **kwargs)
    policy._pending_proposals = list(proposals)
    policy.full_clean()
    policy.save()
    policy.set_proposals(proposals)
    policy._pending_proposals = None
    return policy


def existing(model, **kwargs):
    """The proposal with the factory's default combination (+ kwargs), if a test already created it: proposals are
    unique per combination, so the profile factory reuses it instead of creating a duplicate."""
    defaults = (
        {'encryption_algorithm': 'aes-256-gcm', 'prf_algorithm': 'prf-hmac-sha384', 'key_exchange_method': 31}
        if model is IKEProposal
        else {'protocol': 'esp', 'encryption_algorithm': 'aes-256-gcm', 'pfs_key_exchange_method': 31}
    )
    filters = {**defaults, 'addke1': None, 'addke2': None, **kwargs}
    if 'addke1' in kwargs:
        filters['addke1_optional'] = False
    return model.objects.filter(**filters).first()


def make_baseline(name='Compliance-PQ-2026', **kwargs):
    kwargs.setdefault('applies_to', ['ipsec'])
    return validated(ComplianceBaseline(name=name, **kwargs))


def make_ipsec_profile(name='IPSEC-PQ-CERT-EAP', ike_policy=None, ipsec_policy=None, **kwargs):
    """A profile over the given policies (a default PQ certificate policy + AEAD child policy otherwise)."""
    if ike_policy is None:
        ike = existing(IKEProposal, addke1=36) or make_ike_proposal(f'{name}-ike-p', addke1=36)
        ike_policy = make_ike_policy(f'{name}-ike', proposals=[ike])
    if ipsec_policy is None:
        esp = existing(IPsecProposal) or make_ipsec_proposal(f'{name}-esp')
        ipsec_policy = make_ipsec_policy(f'{name}-child', proposals=[esp])
    profile = IPsecProfile(name=name, ike_policy=ike_policy, ipsec_policy=ipsec_policy, **kwargs)
    profile.full_clean()
    profile.save()
    return profile


#
# NetBox core objects
#


def make_platform(slug):
    from dcim.models import Platform

    names = {'strongswan': 'strongSwan', 'fortigate': 'FortiGate'}
    return Platform.objects.get_or_create(slug=slug, defaults={'name': names.get(slug, slug)})[0]


def make_device(name, platform=None, interfaces=('eth0',)):
    from dcim.models import Device, DeviceRole, DeviceType, Interface, Manufacturer, Site

    site = Site.objects.get_or_create(slug='vpn-site', defaults={'name': 'VPN Site'})[0]
    manufacturer = Manufacturer.objects.get_or_create(slug='vpn-vendor', defaults={'name': 'VPN Vendor'})[0]
    device_type = DeviceType.objects.get_or_create(
        slug='vpn-box', defaults={'model': 'VPN Box', 'manufacturer': manufacturer}
    )[0]
    role = DeviceRole.objects.get_or_create(slug='vpn-gateway', defaults={'name': 'VPN Gateway'})[0]
    device = Device.objects.create(
        name=name,
        site=site,
        device_type=device_type,
        role=role,
        platform=make_platform(platform) if platform else None,
    )
    for interface in interfaces:
        Interface.objects.create(device=device, name=interface, type='1000base-t')
    return device


def make_vm(name, platform=None, interfaces=('eth0',)):
    from virtualization.models import Cluster, ClusterType, VirtualMachine, VMInterface

    cluster_type = ClusterType.objects.get_or_create(slug='vpn-cloud', defaults={'name': 'VPN Cloud'})[0]
    cluster = Cluster.objects.get_or_create(name='vpn-cluster', defaults={'type': cluster_type})[0]
    vm = VirtualMachine.objects.create(
        name=name, cluster=cluster, platform=make_platform(platform) if platform else None
    )
    for interface in interfaces:
        VMInterface.objects.create(virtual_machine=vm, name=interface)
    return vm


def make_ip(address, assigned_to=None):
    from ipam.models import IPAddress

    ip = IPAddress(address=address)
    if assigned_to is not None:
        ip.assigned_object = assigned_to
    ip.save()
    return ip


def make_prefix(prefix):
    from ipam.models import Prefix

    return Prefix.objects.get_or_create(prefix=prefix)[0]


#
# netbox-certificate-plugin objects (installed in CI and the local test setup)
#


def make_pki_certificate(cn='gw.example.com'):
    from netbox_pki.choices import ProtocolTypeChoices
    from netbox_pki.models import Certificate, CertificateAuthority, Protocol

    protocol = Protocol.objects.get_or_create(
        name='vpnaas-scep',
        defaults={
            'type': ProtocolTypeChoices.TYPE_SCEP,
            'scep_url': 'https://scep.example.com',
            'scep_ca_fingerprint': 'ab:cd:ef',
            'scep_challenge_secret_ref': 'vault://scep/secret',
            'scep_encryption_algorithm': 'aes256',
            'scep_digest_algorithm': 'sha256',
            'scep_renewal_mode': 'renewal',
        },
    )[0]
    ca = CertificateAuthority.objects.get_or_create(
        name='vpnaas-ca', defaults={'protocol': protocol, 'expiration': '1_year'}
    )[0]
    certificate = Certificate.objects.create(cn=cn, ca=ca, certificate='-----BEGIN', private_key='vault://k')
    return certificate, ca


#
# OpenVPN
#


def make_tls_profile(name='ovpn-tls13-pq', **kwargs):
    from netbox_vpnaas.models import OpenVPNTLSProfile

    kwargs.setdefault('tls13_cipher_suites', ['TLS_AES_256_GCM_SHA384'])
    kwargs.setdefault('tls_groups', ['X25519MLKEM768', 'SecP384r1MLKEM1024'])
    return validated(OpenVPNTLSProfile(name=name, **kwargs))


def make_data_channel_profile(name='ovpn-dc-aead', **kwargs):
    from netbox_vpnaas.models import OpenVPNDataChannelProfile

    kwargs.setdefault('data_ciphers', ['AES-256-GCM', 'CHACHA20-POLY1305'])
    return validated(OpenVPNDataChannelProfile(name=name, **kwargs))


def make_openvpn_profile(name='OVPN-PQ-CERT', tls_profile=None, data_channel_profile=None, **kwargs):
    from netbox_vpnaas.models import OpenVPNProfile

    tls_profile = tls_profile or make_tls_profile(f'{name}-tls')
    data_channel_profile = data_channel_profile or make_data_channel_profile(f'{name}-dc')
    return validated(
        OpenVPNProfile(name=name, tls_profile=tls_profile, data_channel_profile=data_channel_profile, **kwargs)
    )


#
# AAA / Connection Profile / VPN
#


def validated(instance, **m2m):
    """full_clean() with the many-to-many values (as the API / forms pass them), save, then assign them."""
    instance._m2m_values = m2m
    instance.full_clean()
    instance.save()
    for name, values in m2m.items():
        getattr(instance, name).set(values)
    instance._m2m_values = {}
    return instance


def make_authentication(name='auth-psk', authentication_type='psk', **kwargs):
    from netbox_vpnaas.models import Authentication

    if authentication_type == 'psk':
        kwargs.setdefault('psk_ref', f'https://vault.example.com/v1/vpn/{name}')
    else:
        certificate, ca = make_pki_certificate(f'{name}.example.com')
        kwargs.setdefault('pki_certificate_id', certificate.pk)
        kwargs.setdefault('pki_ca_id', ca.pk)
    return validated(Authentication(name=name, authentication_type=authentication_type, **kwargs))


def make_aaa_profile(name='aaa-local', authentications=None, aaa_type='local', authorizations=(), **kwargs):
    from netbox_vpnaas.models import AAAProfile

    authentications = authentications if authentications is not None else [make_authentication(f'{name}-auth')]
    return validated(
        AAAProfile(name=name, aaa_type=aaa_type, **kwargs),
        authentications=authentications,
        authorizations=list(authorizations),
    )


def make_connection_profile(name='cp-ra', connection_type='remote-access', protocol='ipsec', networks=None, **kwargs):
    from netbox_vpnaas.models import ConnectionProfile

    networks = networks if networks is not None else [make_prefix('10.200.0.0/24')]
    m2m = {'remote_networks': networks}
    if connection_type == 'site-to-site':
        kwargs.setdefault('routing', 'static')
        m2m['remote_gateways'] = kwargs.pop('remote_gateways', None) or [make_ip('203.0.113.10/32')]
    return validated(ConnectionProfile(name=name, connection_type=connection_type, protocol=protocol, **kwargs), **m2m)


def make_gateway(name='gw-1', profile=None, device=None, subnets=None, **kwargs):
    from netbox_vpnaas.models import VPNGateway

    profile = profile or make_connection_profile(f'{name}-cp')
    if 'virtual_machine' not in kwargs:
        kwargs['device'] = device or make_device(f'{name}-dev', platform='strongswan')
    else:
        kwargs['endpoint_type'] = 'virtual-machine'
    subnets = subnets if subnets is not None else list(profile.remote_networks.all())
    return validated(VPNGateway(name=name, profile=profile, **kwargs), vpn_subnets=subnets)


def make_vpn(name='VPN1', cp=None, aaa=None, security_profile=None):
    from netbox_vpnaas.models import VPN

    cp = cp or make_connection_profile(f'{name}-cp')
    if security_profile is None:
        psk_policy = make_ike_policy(
            f'{name}-ike', proposals=[existing(IKEProposal) or make_ike_proposal(f'{name}-ike-p')], peer_auth_type='psk'
        )
        security_profile = make_ipsec_profile(f'{name}-ipsec', ike_policy=psk_policy)
    aaa = aaa or make_aaa_profile(f'{name}-aaa', authentications=[make_authentication(f'{name}-psk')])
    vpn = VPN(name=name, cp=cp, aaa=aaa)
    vpn.security_profile = security_profile
    return validated(vpn)


def make_vpn_service(name='VPN Service1', vpns=(), **kwargs):
    from netbox_vpnaas.models import VPNService

    return validated(VPNService(name=name, **kwargs), vpns=list(vpns))
