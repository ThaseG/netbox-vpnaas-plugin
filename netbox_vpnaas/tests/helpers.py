"""Shared test fixtures: factories for the Security objects (always fully validated, like the UI / API)."""

from netbox_vpnaas.choices import IKEVersionChoices, IPsecProtocolChoices, PeerAuthTypeChoices
from netbox_vpnaas.models import IKEPolicy, IKEProposal, IPsecPolicy, IPsecProposal


def make_ike_proposal(name='ike-aes256gcm-prfsha384-x25519', **kwargs):
    """IKEv2 AEAD proposal by default (AES-256-GCM, PRF-SHA384, X25519)."""
    kwargs.setdefault('ike_version', IKEVersionChoices.VERSION_2)
    kwargs.setdefault('encryption_algorithms', ['aes-256-gcm'])
    if kwargs['ike_version'] == IKEVersionChoices.VERSION_2:
        kwargs.setdefault('prf_algorithms', ['prf-hmac-sha384'])
    kwargs.setdefault('key_exchange_methods', [31])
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
        kwargs.setdefault('encryption_algorithms', ['aes-256-gcm'])
    kwargs.setdefault('pfs_key_exchange_methods', [31])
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
