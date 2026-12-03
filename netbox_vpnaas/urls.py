from django.urls import include, path
from utilities.urls import get_model_urls

from . import views  # noqa: F401 — registers the model views used by get_model_urls()

app_name = 'netbox_vpnaas'


def model_urls(prefix, model_name):
    """List / add / bulk routes plus every registered detail view (detail, edit, delete, changelog, journal)."""
    return [
        path(f'{prefix}/', include(get_model_urls('netbox_vpnaas', model_name, detail=False))),
        path(f'{prefix}/<int:pk>/', include(get_model_urls('netbox_vpnaas', model_name))),
    ]


urlpatterns = (
    # Security – IPsec (URL slugs from the security spec)
    *model_urls('ike-proposals', 'ikeproposal'),
    *model_urls('ike-policies', 'ikepolicy'),
    *model_urls('ipsec-proposals', 'ipsecproposal'),
    *model_urls('ipsec-policies', 'ipsecpolicy'),
    *model_urls('compliance-baselines', 'compliancebaseline'),
    *model_urls('ipsec-profiles', 'ipsecprofile'),
    *model_urls('openvpn-tls-profiles', 'openvpntlsprofile'),
    *model_urls('openvpn-data-channel-profiles', 'openvpndatachannelprofile'),
    *model_urls('openvpn-profiles', 'openvpnprofile'),
    # AAA
    *model_urls('authentication', 'authentication'),
    *model_urls('authorization', 'authorization'),
    *model_urls('accounting', 'accounting'),
    *model_urls('profiles', 'aaaprofile'),
    # Connection Profile
    *model_urls('connection-profiles', 'connectionprofile'),
    *model_urls('gateways', 'vpngateway'),
    # VPN
    *model_urls('vpns', 'vpn'),
    *model_urls('vpn-services', 'vpnservice'),
)
