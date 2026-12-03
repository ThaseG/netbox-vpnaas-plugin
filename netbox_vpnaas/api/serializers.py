from dcim.api.serializers import DeviceSerializer, InterfaceSerializer, PlatformSerializer
from extras.api.serializers import ConfigContextSerializer, ConfigTemplateSerializer
from ipam.api.serializers import IPAddressSerializer, PrefixSerializer
from ipam.models import IPAddress, Prefix
from netbox.api.fields import ChoiceField, SerializedPKRelatedField
from netbox.api.serializers import NetBoxModelSerializer
from rest_framework import serializers
from virtualization.api.serializers import VirtualMachineSerializer, VMInterfaceSerializer

from .. import crypto
from ..choices import (
    AAATypeChoices,
    AuthenticationMethodChoices,
    AuthenticationTypeChoices,
    CertificateTrustModelChoices,
    ClientCertificateChoices,
    ComplianceStateChoices,
    ConnectionProtocolChoices,
    ConnectionTypeChoices,
    ControlChannelWrappingChoices,
    EncryptionAlgorithmChoices,
    EndpointTypeChoices,
    ESNChoices,
    IKEModeChoices,
    IKEVersionChoices,
    IntegrityAlgorithmChoices,
    IPsecProtocolChoices,
    KeyExchangeMethodChoices,
    OpenVpnAuthDigestChoices,
    OpenVpnCryptoLibraryChoices,
    OpenVpnDataCipherChoices,
    OpenVPNVersionChoices,
    PeerAuthTypeChoices,
    PrfAlgorithmChoices,
    ProfileStatusChoices,
    RoutingChoices,
    SecurityStatusChoices,
    SignatureHashChoices,
    SignatureSchemeChoices,
    TargetPlatformChoices,
    TlsCertProfileChoices,
    TlsVersionChoices,
    UserAuthenticationModeChoices,
)
from ..models import (
    VPN,
    AAAProfile,
    Accounting,
    Authentication,
    Authorization,
    ComplianceBaseline,
    ConnectionProfile,
    IKEPolicy,
    IKEProposal,
    IPsecPolicy,
    IPsecProfile,
    IPsecProposal,
    OpenVPNDataChannelProfile,
    OpenVPNProfile,
    OpenVPNTLSProfile,
    VPNGateway,
    VPNService,
)

ADDKE_FIELDS = tuple(name for n in crypto.ADDKE_SLOTS for name in (f'addke{n}', f'addke{n}_optional'))
COMMON_TAIL = ('optional', 'description', 'comments', 'tags', 'custom_fields', 'created', 'last_updated')
HEAD = ('id', 'url', 'display_url', 'display', 'name')
BRIEF = ('id', 'url', 'display', 'name', 'description')


class ReadOnlyBool(serializers.BooleanField):
    def __init__(self, **kwargs):
        super().__init__(read_only=True, **kwargs)


class ReadOnlyString(serializers.CharField):
    def __init__(self, **kwargs):
        super().__init__(read_only=True, allow_null=True, **kwargs)


class OrderedProposalsSerializerMixin:
    """
    `proposals` is an ordered list (order = preference) of proposal ids / objects. It is read and written through
    the model's `proposal_list` property, so the model's clean() validates the new list, and saved afterwards with
    set_proposals() to keep the order.
    """

    def create(self, validated_data):
        proposals = validated_data.pop('proposal_list', None)
        instance = super().create(validated_data)
        instance.set_proposals(proposals or [])
        return instance

    def update(self, instance, validated_data):
        proposals = validated_data.pop('proposal_list', None)
        instance = super().update(instance, validated_data)
        if proposals is not None:
            instance.set_proposals(proposals)
        instance._pending_proposals = None
        return instance


#
# IKE Proposal
#


def addke_field():
    return ChoiceField(choices=KeyExchangeMethodChoices, required=False, allow_null=True)


class AddKEFieldsMixin(serializers.Serializer):
    """addke1..addke7: one key exchange method each, as {value, label} like every other choice."""

    addke1 = addke_field()
    addke2 = addke_field()
    addke3 = addke_field()
    addke4 = addke_field()
    addke5 = addke_field()
    addke6 = addke_field()
    addke7 = addke_field()


class IKEProposalSerializer(AddKEFieldsMixin, NetBoxModelSerializer):
    ike_version = ChoiceField(choices=IKEVersionChoices, required=False)
    encryption_algorithm = ChoiceField(choices=EncryptionAlgorithmChoices)
    integrity_algorithm = ChoiceField(choices=IntegrityAlgorithmChoices, required=False, allow_null=True)
    prf_algorithm = ChoiceField(choices=PrfAlgorithmChoices, required=False, allow_null=True)
    key_exchange_method = ChoiceField(choices=KeyExchangeMethodChoices)
    is_post_quantum = ReadOnlyBool()
    strongswan_proposal = ReadOnlyString()
    fortigate_proposal = ReadOnlyString()
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = IKEProposal
        fields = (
            *HEAD,
            'ike_version',
            'encryption_algorithm',
            'integrity_algorithm',
            'prf_algorithm',
            'key_exchange_method',
            *ADDKE_FIELDS,
            'lifetime_seconds',
            'rekey_jitter_seconds',
            'is_post_quantum',
            'strongswan_proposal',
            'fortigate_proposal',
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


#
# IKE Policy
#


class IKEPolicySerializer(OrderedProposalsSerializerMixin, NetBoxModelSerializer):
    ike_version = ChoiceField(choices=IKEVersionChoices, required=False)
    ike_mode = ChoiceField(choices=IKEModeChoices, required=False, allow_null=True)
    proposals = IKEProposalSerializer(nested=True, many=True, source='proposal_list')
    peer_auth_type = ChoiceField(choices=PeerAuthTypeChoices, required=False)
    certificate_auth_method = ChoiceField(choices=AuthenticationMethodChoices, required=False, allow_null=True)
    signature_scheme = ChoiceField(choices=SignatureSchemeChoices, required=False, allow_null=True)
    signature_hash = ChoiceField(choices=SignatureHashChoices, required=False, allow_null=True)
    user_authentication = ChoiceField(choices=UserAuthenticationModeChoices, required=False)
    is_post_quantum = ReadOnlyBool()
    requires_user_authentication = ReadOnlyBool()
    user_auth_transport = ReadOnlyString()
    strongswan_proposals = ReadOnlyString()
    fortigate_rendering = ReadOnlyString()
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = IKEPolicy
        fields = (
            *HEAD,
            'ike_version',
            'ike_mode',
            'proposals',
            'strict_proposals',
            'peer_auth_type',
            'certificate_auth_method',
            'signature_scheme',
            'signature_hash',
            'user_authentication',
            'ppk_enabled',
            'ppk_required',
            'reauth_time_seconds',
            'is_post_quantum',
            'requires_user_authentication',
            'user_auth_transport',
            'strongswan_proposals',
            'fortigate_rendering',
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


#
# IPsec Proposal
#


class IPsecProposalSerializer(AddKEFieldsMixin, NetBoxModelSerializer):
    protocol = ChoiceField(choices=IPsecProtocolChoices, required=False)
    encryption_algorithm = ChoiceField(choices=EncryptionAlgorithmChoices, required=False, allow_null=True)
    integrity_algorithm = ChoiceField(choices=IntegrityAlgorithmChoices, required=False, allow_null=True)
    pfs_key_exchange_method = ChoiceField(choices=KeyExchangeMethodChoices, required=False, allow_null=True)
    esn = ChoiceField(choices=ESNChoices, required=False)
    is_post_quantum = ReadOnlyBool()
    strongswan_proposal = ReadOnlyString()
    fortigate_proposal = ReadOnlyString()
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = IPsecProposal
        fields = (
            *HEAD,
            'protocol',
            'encryption_algorithm',
            'integrity_algorithm',
            'pfs_key_exchange_method',
            *ADDKE_FIELDS,
            'esn',
            'is_post_quantum',
            'strongswan_proposal',
            'fortigate_proposal',
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


#
# IPsec Policy
#


class IPsecPolicySerializer(OrderedProposalsSerializerMixin, NetBoxModelSerializer):
    proposals = IPsecProposalSerializer(nested=True, many=True, source='proposal_list')
    is_post_quantum = ReadOnlyBool()
    strongswan_proposals = ReadOnlyString()
    fortigate_rendering = ReadOnlyString()
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = IPsecPolicy
        fields = (
            *HEAD,
            'proposals',
            'strict_proposals',
            'lifetime_seconds',
            'lifetime_kilobytes',
            'lifetime_packets',
            'rekey_jitter_seconds',
            'replay_window',
            'tfc_padding',
            'is_post_quantum',
            'strongswan_proposals',
            'fortigate_rendering',
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


#
# Compliance Baseline
#


class ComplianceBaselineSerializer(NetBoxModelSerializer):
    minimum_security_status = ChoiceField(choices=SecurityStatusChoices, required=False)
    ovpn_min_tls_version = ChoiceField(choices=TlsVersionChoices, required=False, allow_null=True)

    class Meta:
        model = ComplianceBaseline
        fields = (
            *HEAD,
            'reference',
            'version',
            'applies_to',
            'minimum_security_status',
            'require_post_quantum',
            'allowed_peer_auth_types',
            'require_user_authentication',
            'allowed_encryption_algorithms',
            'allowed_integrity_algorithms',
            'allowed_prf_algorithms',
            'allowed_key_exchange_methods',
            'allowed_authentication_methods',
            'require_pfs',
            'allow_ikev1',
            'max_ike_lifetime',
            'max_child_lifetime',
            'ovpn_min_tls_version',
            'ovpn_allowed_data_ciphers',
            'ovpn_allowed_tls_groups',
            'ovpn_required_wrapping',
            'ovpn_max_reneg_seconds',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


#
# IPsec Profile
#


class IPsecProfileSerializer(NetBoxModelSerializer):
    ike_policy = IKEPolicySerializer(nested=True)
    ipsec_policy = IPsecPolicySerializer(nested=True)
    compliance_baseline = ComplianceBaselineSerializer(nested=True, required=False, allow_null=True)
    target_platform = ChoiceField(choices=TargetPlatformChoices, required=False)
    status = ChoiceField(choices=ProfileStatusChoices, required=False)
    is_post_quantum = ReadOnlyBool()
    peer_auth_type = ReadOnlyString()
    requires_user_authentication = ReadOnlyBool()
    user_auth_transport = ReadOnlyString()
    compliance_state = ChoiceField(choices=ComplianceStateChoices, read_only=True)
    compliance_findings = serializers.ListField(child=serializers.CharField(), read_only=True)
    last_evaluated = serializers.DateTimeField(read_only=True)
    used_by = serializers.IntegerField(read_only=True)
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = IPsecProfile
        fields = (
            *HEAD,
            'ike_policy',
            'ipsec_policy',
            'compliance_baseline',
            'target_platform',
            'status',
            'is_post_quantum',
            'peer_auth_type',
            'requires_user_authentication',
            'user_auth_transport',
            'compliance_state',
            'compliance_findings',
            'last_evaluated',
            'used_by',
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = (*BRIEF, 'status')


#
# OpenVPN
#


class OpenVPNTLSProfileSerializer(NetBoxModelSerializer):
    crypto_library = ChoiceField(choices=OpenVpnCryptoLibraryChoices, required=False)
    tls_version_min = ChoiceField(choices=TlsVersionChoices, required=False)
    tls_version_max = ChoiceField(choices=TlsVersionChoices, required=False, allow_null=True)
    tls_cert_profile = ChoiceField(choices=TlsCertProfileChoices, required=False)
    certificate_trust_model = ChoiceField(choices=CertificateTrustModelChoices, required=False)
    control_channel_wrapping = ChoiceField(choices=ControlChannelWrappingChoices, required=False)
    tls_auth_digest = ChoiceField(choices=OpenVpnAuthDigestChoices, required=False, allow_null=True)
    peer_auth_type = ReadOnlyString()
    is_post_quantum = ReadOnlyBool()
    pq_preferred = ReadOnlyBool()
    openvpn_config = ReadOnlyString()
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = OpenVPNTLSProfile
        fields = (
            *HEAD,
            'crypto_library',
            'tls_version_min',
            'tls_version_max',
            'tls13_cipher_suites',
            'tls12_ciphers',
            'tls_groups',
            'tls_cert_profile',
            'cert_signature_schemes',
            'peer_auth_type',
            'certificate_trust_model',
            'control_channel_wrapping',
            'tls_auth_digest',
            'tls_crypt_v2_force_cookie',
            'reneg_seconds',
            'reneg_bytes',
            'hand_window_seconds',
            'tran_window_seconds',
            'is_post_quantum',
            'pq_preferred',
            'openvpn_config',
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


class OpenVPNDataChannelProfileSerializer(NetBoxModelSerializer):
    data_ciphers_fallback = ChoiceField(choices=OpenVpnDataCipherChoices, required=False, allow_null=True)
    auth_digest = ChoiceField(choices=OpenVpnAuthDigestChoices, required=False, allow_null=True)
    aead_only = ReadOnlyBool()
    epoch_data_keys = ReadOnlyBool()
    openvpn_config = ReadOnlyString()
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = OpenVPNDataChannelProfile
        fields = (
            *HEAD,
            'data_ciphers',
            'data_ciphers_fallback',
            'auth_digest',
            'dco',
            'replay_window',
            'replay_window_seconds',
            'aead_only',
            'epoch_data_keys',
            'openvpn_config',
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


class OpenVPNProfileSerializer(NetBoxModelSerializer):
    openvpn_version = ChoiceField(choices=OpenVPNVersionChoices, required=False)
    tls_profile = OpenVPNTLSProfileSerializer(nested=True)
    data_channel_profile = OpenVPNDataChannelProfileSerializer(nested=True)
    client_certificate = ChoiceField(choices=ClientCertificateChoices, required=False)
    user_authentication = ChoiceField(choices=UserAuthenticationModeChoices, required=False)
    compliance_baseline = ComplianceBaselineSerializer(nested=True, required=False, allow_null=True)
    status = ChoiceField(choices=ProfileStatusChoices, required=False)
    is_post_quantum = ReadOnlyBool()
    peer_auth_type = ReadOnlyString()
    requires_user_authentication = ReadOnlyBool()
    user_auth_transport = ReadOnlyString()
    compliance_state = ChoiceField(choices=ComplianceStateChoices, read_only=True)
    compliance_findings = serializers.ListField(child=serializers.CharField(), read_only=True)
    last_evaluated = serializers.DateTimeField(read_only=True)
    used_by = serializers.IntegerField(read_only=True)
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = OpenVPNProfile
        fields = (
            *HEAD,
            'openvpn_version',
            'tls_profile',
            'data_channel_profile',
            'client_certificate',
            'user_authentication',
            'compliance_baseline',
            'status',
            'is_post_quantum',
            'peer_auth_type',
            'requires_user_authentication',
            'user_auth_transport',
            'compliance_state',
            'compliance_findings',
            'last_evaluated',
            'used_by',
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = (*BRIEF, 'status')


#
# AAA
#


def pki_reference(value):
    """A netbox-certificate-plugin object as {id, display, url}, or the plain string reference."""
    if value is None or isinstance(value, str):
        return value
    return {'id': value.pk, 'display': str(value), 'url': value.get_absolute_url()}


class AuthenticationSerializer(NetBoxModelSerializer):
    authentication_type = ChoiceField(choices=AuthenticationTypeChoices, required=False)
    certificate = serializers.SerializerMethodField(read_only=True)
    ca = serializers.SerializerMethodField(read_only=True)

    class Meta:
        model = Authentication
        fields = (
            *HEAD,
            'authentication_type',
            'psk_ref',
            'pki_certificate_id',
            'pki_ca_id',
            'certificate_ref',
            'ca_ref',
            'certificate',
            'ca',
            *COMMON_TAIL,
        )
        brief_fields = (*BRIEF, 'authentication_type')

    def get_certificate(self, obj):
        return pki_reference(obj.certificate)

    def get_ca(self, obj):
        return pki_reference(obj.ca)


class AuthorizationSerializer(NetBoxModelSerializer):
    class Meta:
        model = Authorization
        fields = (*HEAD, 'cert_dn', 'ocsp', 'per_tunnel_rules', 'mobike', *COMMON_TAIL)
        brief_fields = BRIEF


class AccountingSerializer(NetBoxModelSerializer):
    config_context = ConfigContextSerializer(nested=True, required=False, allow_null=True)
    config_template = ConfigTemplateSerializer(nested=True, required=False, allow_null=True)

    class Meta:
        model = Accounting
        fields = (*HEAD, 'rules', 'config_context', 'config_template', *COMMON_TAIL)
        brief_fields = BRIEF


class AAAProfileSerializer(NetBoxModelSerializer):
    aaa_type = ChoiceField(choices=AAATypeChoices)
    authentications = SerializedPKRelatedField(
        queryset=Authentication.objects.all(), serializer=AuthenticationSerializer, nested=True, many=True
    )
    authorizations = SerializedPKRelatedField(
        queryset=Authorization.objects.all(), serializer=AuthorizationSerializer, nested=True, many=True, required=False
    )
    accounting = AccountingSerializer(nested=True, required=False, allow_null=True)

    class Meta:
        model = AAAProfile
        fields = (*HEAD, 'aaa_type', 'authentications', 'authorizations', 'accounting', *COMMON_TAIL)
        brief_fields = BRIEF


#
# Connection Profile / Gateway
#


class ConnectionProfileSerializer(NetBoxModelSerializer):
    connection_type = ChoiceField(choices=ConnectionTypeChoices)
    protocol = ChoiceField(choices=ConnectionProtocolChoices)
    remote_gateways = SerializedPKRelatedField(
        queryset=IPAddress.objects.all(), serializer=IPAddressSerializer, nested=True, many=True, required=False
    )
    routing = ChoiceField(choices=RoutingChoices, required=False, allow_null=True)
    remote_networks = SerializedPKRelatedField(
        queryset=Prefix.objects.all(), serializer=PrefixSerializer, nested=True, many=True
    )
    gateway_count = serializers.IntegerField(read_only=True)

    class Meta:
        model = ConnectionProfile
        fields = (
            *HEAD,
            'connection_type',
            'protocol',
            'remote_gateways',
            'routing',
            'remote_networks',
            'gateway_count',
            *COMMON_TAIL,
        )
        brief_fields = (*BRIEF, 'connection_type', 'protocol')


class VPNGatewaySerializer(NetBoxModelSerializer):
    profile = ConnectionProfileSerializer(nested=True)
    endpoint_type = ChoiceField(choices=EndpointTypeChoices, required=False)
    device = DeviceSerializer(nested=True, required=False, allow_null=True)
    virtual_machine = VirtualMachineSerializer(nested=True, required=False, allow_null=True)
    interface = InterfaceSerializer(nested=True, required=False, allow_null=True)
    vm_interface = VMInterfaceSerializer(nested=True, required=False, allow_null=True)
    ip_address = IPAddressSerializer(nested=True, required=False, allow_null=True)
    vpn_subnets = SerializedPKRelatedField(
        queryset=Prefix.objects.all(), serializer=PrefixSerializer, nested=True, many=True
    )
    platform = PlatformSerializer(nested=True, read_only=True)
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = VPNGateway
        fields = (
            *HEAD,
            'profile',
            'endpoint_type',
            'device',
            'virtual_machine',
            'interface',
            'vm_interface',
            'ip_address',
            'vpn_subnets',
            'platform',
            'warnings',
            *COMMON_TAIL,
        )
        brief_fields = BRIEF


#
# VPN / VPN Service
#


class SecurityProfileField(serializers.Field):
    """
    The VPN's one "Security Profile". Read: the nested IPsec / OpenVPN profile plus its `type`. Write: a profile ID
    (its type follows the connection profile's protocol) or {"type": "ipsec" | "openvpn", "id": <id>}.
    """

    def __init__(self, **kwargs):
        super().__init__(source='*', **kwargs)

    def to_representation(self, vpn):
        profile = vpn.security_profile
        if profile is None:
            return None
        serializer = IPsecProfileSerializer if profile.profile_type == 'ipsec' else OpenVPNProfileSerializer
        return {**serializer(profile, nested=True, context=self.context).data, 'type': profile.profile_type}

    def to_internal_value(self, data):
        if isinstance(data, dict):
            kind, pk = data.get('type'), data.get('id')
        else:
            kind, pk = None, data
        try:
            pk = int(pk)
        except (TypeError, ValueError) as e:
            raise serializers.ValidationError('Expected a profile ID or {"type": ..., "id": ...}.') from e
        if kind not in (None, 'ipsec', 'openvpn'):
            raise serializers.ValidationError('Type must be "ipsec" or "openvpn".')
        return {'_security_profile': (kind, pk)}


class VPNSerializer(NetBoxModelSerializer):
    cp = ConnectionProfileSerializer(nested=True)
    aaa = AAAProfileSerializer(nested=True)
    security_profile = SecurityProfileField()
    warnings = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = VPN
        fields = (*HEAD, 'cp', 'aaa', 'security_profile', 'warnings', *COMMON_TAIL)
        brief_fields = BRIEF

    def validate(self, data):
        requested = data.pop('_security_profile', None)
        if requested is not None:
            kind, pk = requested
            if kind is None:
                cp = data.get('cp') or (self.instance.cp if self.instance else None)
                kind = cp.protocol if cp else 'ipsec'
            model = IPsecProfile if kind == 'ipsec' else OpenVPNProfile
            profile = model.objects.filter(pk=pk).first()
            if profile is None:
                raise serializers.ValidationError({'security_profile': f'No {model._meta.verbose_name} with ID {pk}.'})
            data['ipsec_profile'] = profile if kind == 'ipsec' else None
            data['openvpn_profile'] = profile if kind == 'openvpn' else None
        elif self.instance is None and not self.nested:
            raise serializers.ValidationError({'security_profile': 'This field is required.'})
        return super().validate(data)


class VPNServiceSerializer(NetBoxModelSerializer):
    vpns = SerializedPKRelatedField(queryset=VPN.objects.all(), serializer=VPNSerializer, nested=True, many=True)
    config_context = ConfigContextSerializer(nested=True, required=False, allow_null=True)
    config_template = ConfigTemplateSerializer(nested=True, required=False, allow_null=True)

    class Meta:
        model = VPNService
        fields = (*HEAD, 'vpns', 'config_context', 'config_template', *COMMON_TAIL)
        brief_fields = BRIEF
