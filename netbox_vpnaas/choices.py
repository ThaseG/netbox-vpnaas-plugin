"""
Pre-defined choice sets (security spec §7, Rule 1.2).

Every crypto choice carries static metadata (IANA ID, strongSwan / FortiGate keyword, security status and
flags) in one place — `Choice` below. Filtering (forms / API), validation (models), compliance and config
rendering all read it from here; it is never duplicated elsewhere.

Values that already exist in NetBox core (vpn/choices.py) are kept 1:1 and marked `core=True`.
"""

from dataclasses import dataclass, field

from utilities.choices import ChoiceSet

#
# Security status
#


class SecurityStatusChoices(ChoiceSet):
    RECOMMENDED = 'recommended'
    ACCEPTABLE = 'acceptable'
    DEPRECATED = 'deprecated'
    FORBIDDEN = 'forbidden'

    CHOICES = [
        (RECOMMENDED, 'Recommended', 'green'),
        (ACCEPTABLE, 'Acceptable', 'yellow'),
        (DEPRECATED, 'Deprecated', 'orange'),
        (FORBIDDEN, 'Forbidden', 'red'),
    ]

    # Lower rank = stronger. "Status X or better" means rank <= rank(X).
    RANK = {RECOMMENDED: 10, ACCEPTABLE: 20, DEPRECATED: 30, FORBIDDEN: 40}


STATUS_COLORS = {value: color for value, _label, color in SecurityStatusChoices.CHOICES}


@dataclass(frozen=True)
class Choice:
    """One pre-defined choice and its static metadata."""

    value: object
    label: str
    status: str
    iana: int | None = None
    strongswan: str | None = None  # None = not supported on strongSwan
    fortigate: str | None = None  # None = not supported on FortiGate
    flags: frozenset = field(default_factory=frozenset)
    core: bool = False
    note: str = ''

    def has(self, flag):
        return flag in self.flags


def _c(value, label, status, iana=None, strongswan=None, fortigate=None, flags=(), core=False, note=''):
    return Choice(value, label, status, iana, strongswan, fortigate, frozenset(flags), core, note)


class MetaChoiceSet(ChoiceSet):
    """A ChoiceSet whose CHOICES are generated from ITEMS (a tuple of `Choice`)."""

    ITEMS = ()
    CHOICES = []
    META = {}

    @classmethod
    def get(cls, value):
        """The `Choice` for value, or None for an unknown value."""
        return cls.META.get(value)

    @classmethod
    def offered(cls, *flags):
        """(value, label) pairs a form / API may offer: never forbidden ones (Rule 1.2), optionally only those
        carrying every flag in `flags`."""
        return [
            (item.value, item.label)
            for item in cls.ITEMS
            if item.status != SecurityStatusChoices.FORBIDDEN and all(item.has(f) for f in flags)
        ]

    @classmethod
    def values_with(cls, *flags):
        return {item.value for item in cls.ITEMS if all(item.has(f) for f in flags)}

    @classmethod
    def label(cls, value):
        item = cls.META.get(value)
        return item.label if item else str(value)


def _choices(items):
    return [(item.value, item.label, STATUS_COLORS[item.status]) for item in items]


def _meta(items):
    return {item.value: item for item in items}


R = SecurityStatusChoices.RECOMMENDED
A = SecurityStatusChoices.ACCEPTABLE
D = SecurityStatusChoices.DEPRECATED
F = SecurityStatusChoices.FORBIDDEN

#
# Shared by all VPN types
#


class PeerAuthTypeChoices(MetaChoiceSet):
    """How the VPN peers authenticate each other (Rule 1.5). Flags: ipsec, openvpn."""

    CERTIFICATE = 'certificate'
    PSK = 'psk'

    ITEMS = (
        _c(CERTIFICATE, 'Certificate (X.509)', R, flags=('ipsec', 'openvpn')),
        _c(PSK, 'Pre-Shared Key', A, flags=('ipsec',)),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class UserAuthenticationModeChoices(MetaChoiceSet):
    """Whether users authenticate in addition to / instead of the remote peer (details: AAA section)."""

    NONE = 'none'
    IN_ADDITION = 'in-addition-to-peer-auth'
    REPLACES_REMOTE = 'replaces-remote-peer-auth'

    ITEMS = (
        _c(NONE, 'No user authentication (site-to-site / device only)', R, flags=('ipsec', 'openvpn')),
        _c(
            IN_ADDITION,
            'Peer auth + user auth (IKEv2 RFC 4739 / OpenVPN cert + user-pass)',
            R,
            flags=('ipsec', 'openvpn'),
        ),
        _c(
            REPLACES_REMOTE,
            'User auth only on remote side (IKEv2 EAP-only / OpenVPN no client cert)',
            A,
            flags=('ipsec', 'openvpn'),
        ),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class UserAuthTransportChoices(ChoiceSet):
    """Read-only AAA contract value exposed by every security profile."""

    IKEV2_EAP = 'ikev2-eap'
    OPENVPN_USER_PASS = 'openvpn-user-pass'

    CHOICES = [
        (IKEV2_EAP, 'IKEv2 EAP'),
        (OPENVPN_USER_PASS, 'OpenVPN user/password'),
    ]


class VPNProtocolChoices(ChoiceSet):
    """Which VPN technology a compliance baseline applies to (WireGuard is out of scope)."""

    IPSEC = 'ipsec'
    OPENVPN = 'openvpn'

    CHOICES = [
        (IPSEC, 'IPsec'),
        (OPENVPN, 'OpenVPN'),
    ]


class ProfileStatusChoices(ChoiceSet):
    """Life cycle of a security profile. Deprecated / retired profiles can't be newly referenced by a VPN."""

    PLANNED = 'planned'
    ACTIVE = 'active'
    DEPRECATED = 'deprecated'
    RETIRED = 'retired'

    CHOICES = [
        (PLANNED, 'Planned', 'cyan'),
        (ACTIVE, 'Active', 'green'),
        (DEPRECATED, 'Deprecated', 'orange'),
        (RETIRED, 'Retired', 'red'),
    ]

    NOT_REFERENCEABLE = (DEPRECATED, RETIRED)


class ComplianceStateChoices(ChoiceSet):
    """Read-only result of evaluating a profile against its compliance baseline."""

    COMPLIANT = 'compliant'
    NON_COMPLIANT = 'non-compliant'
    NOT_EVALUATED = 'not-evaluated'

    CHOICES = [
        (COMPLIANT, 'Compliant', 'green'),
        (NON_COMPLIANT, 'Non-compliant', 'red'),
        (NOT_EVALUATED, 'Not evaluated', 'gray'),
    ]


#
# IPsec – generic
#


class IKEVersionChoices(ChoiceSet):
    """Values kept 1:1 with NetBox core (integers)."""

    VERSION_1 = 1
    VERSION_2 = 2

    CHOICES = [
        (VERSION_1, 'IKEv1'),
        (VERSION_2, 'IKEv2'),
    ]


class IKEModeChoices(ChoiceSet):
    MAIN = 'main'
    AGGRESSIVE = 'aggressive'

    CHOICES = [
        (MAIN, 'Main'),
        (AGGRESSIVE, 'Aggressive'),
    ]


class IPsecProtocolChoices(ChoiceSet):
    ESP = 'esp'
    AH = 'ah'

    CHOICES = [
        (ESP, 'ESP'),
        (AH, 'AH'),
    ]


class ESNChoices(ChoiceSet):
    ESN = 'esn'
    NOESN = 'noesn'
    BOTH = 'both'

    CHOICES = [
        (ESN, 'ESN'),
        (NOESN, 'No ESN'),
        (BOTH, 'Both (ESN + no ESN)'),
    ]


class TargetPlatformChoices(ChoiceSet):
    STRONGSWAN = 'strongswan'
    FORTIGATE = 'fortigate'
    GENERIC = 'generic'

    CHOICES = [
        (STRONGSWAN, 'strongSwan'),
        (FORTIGATE, 'FortiGate'),
        (GENERIC, 'Generic'),
    ]


#
# IPsec – algorithms (security spec §7.1)
#


class EncryptionAlgorithmChoices(MetaChoiceSet):
    """Flags: aead, icv16 / icv12 / icv8, ike, ikev1, esp, integrity-only."""

    ITEMS = (
        _c('aes-128-cbc', 'AES-128-CBC', A, 12, 'aes128', 'aes128', ('ike', 'ikev1', 'esp'), core=True),
        _c('aes-192-cbc', 'AES-192-CBC', A, 12, 'aes192', 'aes192', ('ike', 'ikev1', 'esp'), core=True),
        _c('aes-256-cbc', 'AES-256-CBC', A, 12, 'aes256', 'aes256', ('ike', 'ikev1', 'esp'), core=True),
        _c('aes-128-ctr', 'AES-128-CTR', A, 13, 'aes128ctr', None, ('ike', 'esp')),
        _c('aes-256-ctr', 'AES-256-CTR', A, 13, 'aes256ctr', None, ('ike', 'esp')),
        _c('aes-128-ccm-16', 'AES-128-CCM-16', A, 16, 'aes128ccm16', None, ('aead', 'icv16', 'ike', 'esp')),
        _c('aes-256-ccm-16', 'AES-256-CCM-16', A, 16, 'aes256ccm16', None, ('aead', 'icv16', 'ike', 'esp')),
        _c('aes-128-gcm', 'AES-128-GCM-16', R, 20, 'aes128gcm16', 'aes128gcm', ('aead', 'icv16', 'ike', 'esp'), True),
        _c('aes-192-gcm', 'AES-192-GCM-16', A, 20, 'aes192gcm16', None, ('aead', 'icv16', 'ike', 'esp'), core=True),
        _c('aes-256-gcm', 'AES-256-GCM-16', R, 20, 'aes256gcm16', 'aes256gcm', ('aead', 'icv16', 'ike', 'esp'), True),
        _c('aes-256-gcm-12', 'AES-256-GCM-12', A, 19, 'aes256gcm12', None, ('aead', 'icv12', 'ike', 'esp')),
        _c('aes-256-gcm-8', 'AES-256-GCM-8', D, 18, 'aes256gcm8', None, ('aead', 'icv8', 'ike', 'esp')),
        _c(
            'aes-256-gmac',
            'AES-256-GMAC',
            A,
            21,
            'aes256gmac',
            None,
            ('aead', 'esp', 'integrity-only'),
            note='Integrity only, no confidentiality',
        ),
        _c(
            'chacha20-poly1305',
            'ChaCha20-Poly1305',
            R,
            28,
            'chacha20poly1305',
            'chacha20poly1305',
            ('aead', 'icv16', 'ike', 'esp'),
        ),
        _c('camellia-256-cbc', 'Camellia-256-CBC', A, 23, 'camellia256', None, ('ike', 'esp')),
        _c('aria-256', 'ARIA-256', A, None, None, 'aria256', ('ike', 'ikev1', 'esp')),
        _c('seed', 'SEED', D, None, None, 'seed', ('ike', 'ikev1', 'esp')),
        _c('3des-cbc', '3DES-CBC', F, 3, '3des', '3des', ('ike', 'ikev1', 'esp'), core=True),
        _c('des-cbc', 'DES-CBC', F, 2, 'des', 'des', ('ike', 'ikev1', 'esp'), core=True),
        _c('null', 'NULL', F, 11, 'null', 'null', ('esp',), note='Lab use only'),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)

    NULL = 'null'


class IntegrityAlgorithmChoices(MetaChoiceSet):
    """NetBox core name: AuthenticationAlgorithmChoices (existing values kept). Flags: ike, esp."""

    ITEMS = (
        _c('hmac-sha256', 'HMAC-SHA2-256-128', R, 12, 'sha256', 'sha256', ('ike', 'esp'), core=True),
        _c('hmac-sha384', 'HMAC-SHA2-384-192', R, 13, 'sha384', 'sha384', ('ike', 'esp'), core=True),
        _c('hmac-sha512', 'HMAC-SHA2-512-256', R, 14, 'sha512', 'sha512', ('ike', 'esp'), core=True),
        _c(
            'hmac-sha256-96',
            'HMAC-SHA2-256-96',
            D,
            None,
            'sha256_96',
            None,
            ('esp',),
            note='Legacy Linux draft truncation',
        ),
        _c('aes-xcbc-96', 'AES-XCBC-96', A, 5, 'aesxcbc', None, ('ike', 'esp')),
        _c('aes-cmac-96', 'AES-CMAC-96', A, 8, 'aescmac', None, ('ike', 'esp')),
        _c('hmac-sha1', 'HMAC-SHA1-96', D, 2, 'sha1', 'sha1', ('ike', 'esp'), core=True),
        _c('hmac-md5', 'HMAC-MD5-96', F, 1, 'md5', 'md5', ('ike', 'esp'), core=True),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class PrfAlgorithmChoices(MetaChoiceSet):
    ITEMS = (
        _c('prf-hmac-sha256', 'PRF-HMAC-SHA2-256', R, 5, 'prfsha256', 'prfsha256'),
        _c('prf-hmac-sha384', 'PRF-HMAC-SHA2-384', R, 6, 'prfsha384', 'prfsha384'),
        _c('prf-hmac-sha512', 'PRF-HMAC-SHA2-512', R, 7, 'prfsha512', 'prfsha512'),
        _c('prf-aes128-xcbc', 'PRF-AES128-XCBC', A, 4, 'prfaesxcbc', None),
        _c('prf-aes128-cmac', 'PRF-AES128-CMAC', A, 8, 'prfaescmac', None),
        _c('prf-hmac-sha1', 'PRF-HMAC-SHA1', D, 2, 'prfsha1', 'prfsha1'),
        _c('prf-hmac-md5', 'PRF-HMAC-MD5', F, 1, 'prfmd5', None),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


# FortiGate configures ML-KEM only as an additional key exchange (addkeN), never as the primary DH group.
_ADDKE = 'addke'


class KeyExchangeMethodChoices(MetaChoiceSet):
    """
    NetBox core name: DHGroupChoices — existing integer values 1–34 kept, ML-KEM added as 35–37 (same IANA
    Transform Type 4 registry). Flags: family (modp / ecp / ...), primary (allowed in IKE_SA_INIT / as PFS
    group), pq (post-quantum).
    """

    ITEMS = (
        _c(1, 'Group 1 (MODP-768)', F, 1, 'modp768', '1', ('modp', 'primary'), core=True),
        _c(2, 'Group 2 (MODP-1024)', F, 2, 'modp1024', '2', ('modp', 'primary'), core=True),
        _c(5, 'Group 5 (MODP-1536)', F, 5, 'modp1536', '5', ('modp', 'primary'), core=True),
        _c(14, 'Group 14 (MODP-2048)', D, 14, 'modp2048', '14', ('modp', 'primary'), core=True),
        _c(15, 'Group 15 (MODP-3072)', A, 15, 'modp3072', '15', ('modp', 'primary'), core=True),
        _c(16, 'Group 16 (MODP-4096)', A, 16, 'modp4096', '16', ('modp', 'primary'), core=True),
        _c(17, 'Group 17 (MODP-6144)', A, 17, 'modp6144', '17', ('modp', 'primary'), core=True),
        _c(18, 'Group 18 (MODP-8192)', A, 18, 'modp8192', '18', ('modp', 'primary'), core=True),
        _c(19, 'Group 19 (ECP-256)', A, 19, 'ecp256', '19', ('ecp', 'primary'), core=True),
        _c(20, 'Group 20 (ECP-384)', R, 20, 'ecp384', '20', ('ecp', 'primary'), core=True),
        _c(21, 'Group 21 (ECP-521)', R, 21, 'ecp521', '21', ('ecp', 'primary'), core=True),
        _c(22, 'Group 22 (MODP-1024-S160)', F, 22, 'modp1024s160', None, ('modp-subgroup', 'primary'), core=True),
        _c(23, 'Group 23 (MODP-2048-S224)', F, 23, 'modp2048s224', None, ('modp-subgroup', 'primary'), core=True),
        _c(24, 'Group 24 (MODP-2048-S256)', D, 24, 'modp2048s256', None, ('modp-subgroup', 'primary'), core=True),
        _c(25, 'Group 25 (ECP-192)', F, 25, 'ecp192', None, ('ecp', 'primary'), core=True),
        _c(26, 'Group 26 (ECP-224)', D, 26, 'ecp224', None, ('ecp', 'primary'), core=True),
        _c(27, 'Group 27 (BP-224)', D, 27, 'ecp224bp', '27', ('ecp-brainpool', 'primary'), core=True),
        _c(28, 'Group 28 (BP-256)', A, 28, 'ecp256bp', '28', ('ecp-brainpool', 'primary'), core=True),
        _c(29, 'Group 29 (BP-384)', R, 29, 'ecp384bp', '29', ('ecp-brainpool', 'primary'), core=True),
        _c(30, 'Group 30 (BP-512)', R, 30, 'ecp512bp', '30', ('ecp-brainpool', 'primary'), core=True),
        _c(31, 'Group 31 (Curve25519)', R, 31, 'x25519', '31', ('ecx', 'primary'), core=True),
        _c(32, 'Group 32 (Curve448)', R, 32, 'x448', '32', ('ecx', 'primary'), core=True),
        _c(33, 'Group 33 (GOST-256)', F, 33, None, None, ('other', 'primary'), core=True),
        _c(34, 'Group 34 (GOST-512)', F, 34, None, None, ('other', 'primary'), core=True),
        _c(35, 'ML-KEM-512', A, 35, 'mlkem512', _ADDKE, ('ml-kem', 'primary', 'pq'), note='NIST cat. 1'),
        _c(36, 'ML-KEM-768', R, 36, 'mlkem768', _ADDKE, ('ml-kem', 'primary', 'pq'), note='NIST cat. 3'),
        _c(
            37,
            'ML-KEM-1024',
            R,
            37,
            'mlkem1024',
            _ADDKE,
            ('ml-kem', 'pq'),
            note='NIST cat. 5 – not primary (IKE_SA_INIT size, no fragmentation)',
        ),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class AuthenticationMethodChoices(MetaChoiceSet):
    """
    IKE PEER authentication methods only (Rule 1.5); EAP / XAuth belong to the AAA section.
    "preshared-keys" is used internally when peer_auth_type == psk; "signature" methods are selectable when
    peer_auth_type == certificate. Flags: psk / signature / null (category), ikev1, ikev2.
    """

    PRESHARED_KEYS = 'preshared-keys'
    DIGITAL_SIGNATURE = 'digital-signature'
    ECDSA_P256 = 'ecdsa-p256'
    ECDSA_P384 = 'ecdsa-p384'
    ECDSA_P521 = 'ecdsa-p521'

    ITEMS = (
        _c(PRESHARED_KEYS, 'Pre-Shared Key', A, 2, 'psk', 'psk', ('psk', 'ikev1', 'ikev2'), core=True),
        _c(
            'certificates',
            'Certificate (generic)',
            A,
            None,
            'pubkey',
            'signature',
            ('signature', 'ikev1', 'ikev2'),
            core=True,
            note='Kept for core compatibility',
        ),
        _c(
            'rsa-signatures',
            'RSA Signature (PKCS#1 v1.5)',
            D,
            1,
            'rsa',
            'signature',
            ('signature', 'ikev1', 'ikev2'),
            core=True,
        ),
        _c('dsa-signatures', 'DSS Signature', F, 3, None, None, ('signature', 'ikev1', 'ikev2'), core=True),
        _c(ECDSA_P256, 'ECDSA SHA-256 P-256', A, 9, 'ecdsa-256', 'signature', ('signature', 'ikev2')),
        _c(ECDSA_P384, 'ECDSA SHA-384 P-384', R, 10, 'ecdsa-384', 'signature', ('signature', 'ikev2')),
        _c(ECDSA_P521, 'ECDSA SHA-512 P-521', R, 11, 'ecdsa-521', 'signature', ('signature', 'ikev2')),
        _c(
            DIGITAL_SIGNATURE,
            'Digital Signature (RFC 7427)',
            R,
            14,
            'pubkey',
            'signature',
            ('signature', 'ikev2'),
            note='RSA-PSS, Ed25519/448, ML-DSA',
        ),
        _c('null', 'NULL Authentication', F, 13, 'null', None, ('null', 'ikev2'), note='Never offered'),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class SignatureSchemeChoices(MetaChoiceSet):
    """Shared by IPsec (IKE auth) and OpenVPN (certificate policy). Flags: openvpn, ml-dsa."""

    RSA_PKCS1 = 'rsa-pkcs1'
    RSA_PSS = 'rsa-pss'
    ECDSA = 'ecdsa'
    ED25519 = 'ed25519'
    ED448 = 'ed448'

    ITEMS = (
        _c(RSA_PKCS1, 'RSA-PKCS1v1.5', D, flags=('openvpn',)),
        _c(RSA_PSS, 'RSA-PSS', R, flags=('openvpn',)),
        _c(ECDSA, 'ECDSA', R, flags=('openvpn',)),
        _c(ED25519, 'Ed25519', R, flags=('openvpn',)),
        _c(ED448, 'Ed448', R, flags=('openvpn',)),
        _c('ml-dsa-44', 'ML-DSA-44', A, flags=('openvpn', 'ml-dsa'), note='OpenSSL >= 3.5'),
        _c('ml-dsa-65', 'ML-DSA-65', R, flags=('openvpn', 'ml-dsa'), note='OpenSSL >= 3.5'),
        _c('ml-dsa-87', 'ML-DSA-87', R, flags=('openvpn', 'ml-dsa'), note='OpenSSL >= 3.5'),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class SignatureHashChoices(MetaChoiceSet):
    ITEMS = (
        _c('sha2-256', 'SHA2-256', R),
        _c('sha2-384', 'SHA2-384', R),
        _c('sha2-512', 'SHA2-512', R),
        _c('identity', 'Identity', R, note='Required for Ed25519/Ed448 and ML-DSA'),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


#
# OpenVPN 2.7.x (security spec §7.2) — the sets the compliance baseline already references. The OpenVPN profiles
# that use them (and the remaining OpenVPN sets) follow with the OpenVPN section.
#


class TlsVersionChoices(ChoiceSet):
    TLS_1_2 = '1.2'
    TLS_1_3 = '1.3'

    CHOICES = [
        (TLS_1_2, 'TLS 1.2'),
        (TLS_1_3, 'TLS 1.3'),
    ]


class OpenVpnDataCipherChoices(MetaChoiceSet):
    """Flags: aead, dco (usable with Data Channel Offload)."""

    ITEMS = (
        _c('AES-256-GCM', 'AES-256-GCM', R, flags=('aead', 'dco')),
        _c('AES-128-GCM', 'AES-128-GCM', R, flags=('aead', 'dco')),
        _c('CHACHA20-POLY1305', 'ChaCha20-Poly1305', R, flags=('aead', 'dco')),
        _c('AES-192-GCM', 'AES-192-GCM', A, flags=('aead', 'dco')),
        _c('AES-256-CBC', 'AES-256-CBC', D, note='Requires an auth digest, no DCO, no epoch keys'),
        _c('AES-128-CBC', 'AES-128-CBC', D, note='Requires an auth digest, no DCO, no epoch keys'),
        _c('BF-CBC', 'Blowfish-CBC', F, note='Only listed to audit legacy configs, never rendered'),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class TlsGroupChoices(MetaChoiceSet):
    """
    Value = OpenSSL group name (--tls-groups). Flags: pq, hybrid, tls12 (usable with TLS 1.2) and the minimum crypto
    library as "lib-<library>".
    """

    ITEMS = (
        _c('X25519MLKEM768', 'X25519 + ML-KEM-768 (hybrid)', R, flags=('pq', 'hybrid', 'lib-openssl-3.5')),
        _c('SecP256r1MLKEM768', 'P-256 + ML-KEM-768 (hybrid)', R, flags=('pq', 'hybrid', 'lib-openssl-3.5')),
        _c(
            'SecP384r1MLKEM1024',
            'P-384 + ML-KEM-1024 (hybrid)',
            R,
            flags=('pq', 'hybrid', 'lib-openssl-3.5'),
            note='CNSA 2.0 transition',
        ),
        _c('MLKEM768', 'ML-KEM-768 (pure)', A, flags=('pq', 'lib-openssl-3.5')),
        _c('MLKEM1024', 'ML-KEM-1024 (pure)', A, flags=('pq', 'lib-openssl-3.5')),
        _c('MLKEM512', 'ML-KEM-512 (pure)', A, flags=('pq', 'lib-openssl-3.5')),
        _c('X25519', 'X25519', R, flags=('tls12',)),
        _c('X448', 'X448', R, flags=('tls12',)),
        _c('secp384r1', 'NIST P-384', R, flags=('tls12',)),
        _c('secp521r1', 'NIST P-521', R, flags=('tls12',)),
        _c('secp256r1', 'NIST P-256', A, flags=('tls12',)),
        _c('brainpoolP384r1tls13', 'Brainpool P-384 (TLS 1.3)', A, flags=('lib-openssl-3.0',)),
        _c('brainpoolP256r1tls13', 'Brainpool P-256 (TLS 1.3)', A, flags=('lib-openssl-3.0',)),
        _c('ffdhe4096', 'FFDHE 4096', A),
        _c('ffdhe3072', 'FFDHE 3072', A),
        _c('ffdhe2048', 'FFDHE 2048', D),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class ControlChannelWrappingChoices(MetaChoiceSet):
    ITEMS = (
        _c('tls-crypt-v2', 'tls-crypt-v2 (per-client key, encrypt + auth)', R),
        _c('tls-crypt', 'tls-crypt (shared key, encrypt + auth)', R),
        _c('tls-auth', 'tls-auth (shared key, HMAC only)', A),
        _c('none', 'None', D),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class OpenVpnCryptoLibraryChoices(MetaChoiceSet):
    """Flags: tls13, mlkem (PQ TLS groups), mldsa (PQ certificates)."""

    ITEMS = (
        _c('openssl-3.5', 'OpenSSL 3.5+', R, flags=('tls13', 'mlkem', 'mldsa')),
        _c('openssl-3.0', 'OpenSSL 3.0 – 3.4', A, flags=('tls13',)),
        _c('aws-lc', 'AWS-LC', A, flags=('tls13', 'mlkem')),
        _c('mbedtls-4', 'mbedTLS 4.x', A, flags=('tls13',), note='PQ support'),
        _c('mbedtls-3', 'mbedTLS 3.x', D, note='TLS 1.2 only in OpenVPN context'),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class OpenVpnAuthDigestChoices(MetaChoiceSet):
    ITEMS = (
        _c('SHA256', 'HMAC-SHA256', R),
        _c('SHA384', 'HMAC-SHA384', R),
        _c('SHA512', 'HMAC-SHA512', R),
        _c('SHA1', 'HMAC-SHA1', D),
        _c('MD5', 'HMAC-MD5', F),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class Tls13CipherSuiteChoices(MetaChoiceSet):
    ITEMS = (
        _c('TLS_AES_256_GCM_SHA384', 'TLS_AES_256_GCM_SHA384', R),
        _c('TLS_CHACHA20_POLY1305_SHA256', 'TLS_CHACHA20_POLY1305_SHA256', R),
        _c('TLS_AES_128_GCM_SHA256', 'TLS_AES_128_GCM_SHA256', R),
        _c('TLS_AES_128_CCM_SHA256', 'TLS_AES_128_CCM_SHA256', A),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class Tls12CipherChoices(MetaChoiceSet):
    """Only ECDHE + AEAD suites are offered (Rule 2.1)."""

    ITEMS = (
        _c('TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384', 'ECDHE-ECDSA AES-256-GCM', R),
        _c('TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384', 'ECDHE-RSA AES-256-GCM', R),
        _c('TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256', 'ECDHE-ECDSA ChaCha20-Poly1305', R),
        _c('TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256', 'ECDHE-RSA ChaCha20-Poly1305', R),
        _c('TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256', 'ECDHE-ECDSA AES-128-GCM', A),
        _c('TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256', 'ECDHE-RSA AES-128-GCM', A),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class TlsCertProfileChoices(MetaChoiceSet):
    ITEMS = (
        _c('suiteb', 'Suite B (ECDSA P-256/P-384 only)', R),
        _c('preferred', 'Preferred (RSA >= 2048, no SHA1)', R),
        _c('legacy', 'Legacy (allows SHA1, RSA 1024)', D),
        _c('insecure', 'Insecure (anything)', F),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class CertificateTrustModelChoices(MetaChoiceSet):
    """OpenVPN; the CA / fingerprint data itself is set in the VPN section."""

    ITEMS = (
        _c('pki-ca', 'PKI – CA chain + CRL', R),
        _c('peer-fingerprint', 'Pinned peer fingerprints (SHA-256)', A, note='Small / static deployments only'),
    )
    CHOICES = _choices(ITEMS)
    META = _meta(ITEMS)


class OpenVPNVersionChoices(ChoiceSet):
    VERSION_2_7 = '2.7'

    CHOICES = [(VERSION_2_7, 'OpenVPN 2.7')]


class ClientCertificateChoices(ChoiceSet):
    """--verify-client-cert (none is not modeled, Rule 2.1)."""

    REQUIRED = 'required'
    OPTIONAL = 'optional'

    CHOICES = [
        (REQUIRED, 'Required'),
        (OPTIONAL, 'Optional'),
    ]


#
# AAA
#


class AuthenticationTypeChoices(ChoiceSet):
    """Values match PeerAuthTypeChoices, so a VPN can compare them directly (AAA contract)."""

    PSK = 'psk'
    CERTIFICATE = 'certificate'

    CHOICES = [
        (PSK, 'PSK'),
        (CERTIFICATE, 'Certificate'),
    ]


class AAATypeChoices(ChoiceSet):
    LOCAL = 'local'
    RADIUS = 'radius'

    CHOICES = [
        (LOCAL, 'Local'),
        (RADIUS, 'RADIUS'),
    ]


#
# Connection Profile / Gateway
#


class ConnectionTypeChoices(ChoiceSet):
    REMOTE_ACCESS = 'remote-access'
    SITE_TO_SITE = 'site-to-site'

    CHOICES = [
        (REMOTE_ACCESS, 'Remote Access', 'blue'),
        (SITE_TO_SITE, 'Site-to-Site', 'purple'),
    ]


class ConnectionProtocolChoices(ChoiceSet):
    """Remote access: IPsec or OpenVPN. Site-to-site: IPsec only."""

    IPSEC = 'ipsec'
    OPENVPN = 'openvpn'

    CHOICES = [
        (IPSEC, 'IPsec'),
        (OPENVPN, 'OpenVPN'),
    ]


class RoutingChoices(ChoiceSet):
    STATIC = 'static'
    DYNAMIC = 'dynamic'

    CHOICES = [
        (STATIC, 'Static'),
        (DYNAMIC, 'Dynamic'),
    ]


class EndpointTypeChoices(ChoiceSet):
    DEVICE = 'device'
    VIRTUAL_MACHINE = 'virtual-machine'

    CHOICES = [
        (DEVICE, 'Device'),
        (VIRTUAL_MACHINE, 'Virtual Machine'),
    ]


#
# VPN Service actions (security spec: "VPN Service action buttons send a webhook")
#


class VPNServiceActionChoices(ChoiceSet):
    REDEPLOY = 'redeploy'
    REAPPLY = 'reapply'
    STOP = 'stop'
    OS_PATCH = 'os-patch'
    SW_UPGRADE = 'sw-upgrade'

    CHOICES = [
        (REDEPLOY, 'ReDeploy', 'blue'),
        (REAPPLY, 'ReApply', 'cyan'),
        (STOP, 'Stop', 'red'),
        (OS_PATCH, 'OS Patch', 'orange'),
        (SW_UPGRADE, 'SW Upgrade', 'purple'),
    ]
