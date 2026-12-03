from netbox.api.routers import NetBoxRouter

from . import views

app_name = 'netbox_vpnaas-api'

router = NetBoxRouter()
router.register('ike-proposals', views.IKEProposalViewSet)
router.register('ike-policies', views.IKEPolicyViewSet)
router.register('ipsec-proposals', views.IPsecProposalViewSet)
router.register('ipsec-policies', views.IPsecPolicyViewSet)
router.register('compliance-baselines', views.ComplianceBaselineViewSet)
router.register('ipsec-profiles', views.IPsecProfileViewSet)
router.register('openvpn-tls-profiles', views.OpenVPNTLSProfileViewSet)
router.register('openvpn-data-channel-profiles', views.OpenVPNDataChannelProfileViewSet)
router.register('openvpn-profiles', views.OpenVPNProfileViewSet)
router.register('authentication', views.AuthenticationViewSet)
router.register('authorization', views.AuthorizationViewSet)
router.register('accounting', views.AccountingViewSet)
router.register('profiles', views.AAAProfileViewSet)
router.register('connection-profiles', views.ConnectionProfileViewSet)
router.register('gateways', views.VPNGatewayViewSet)
router.register('vpns', views.VPNViewSet)
router.register('vpn-services', views.VPNServiceViewSet)

urlpatterns = router.urls
