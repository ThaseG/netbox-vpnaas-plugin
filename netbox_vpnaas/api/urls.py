from netbox.api.routers import NetBoxRouter

from . import views

app_name = 'netbox_vpnaas-api'

router = NetBoxRouter()
router.register('ike-proposals', views.IKEProposalViewSet)
router.register('ike-policies', views.IKEPolicyViewSet)
router.register('ipsec-proposals', views.IPsecProposalViewSet)
router.register('ipsec-policies', views.IPsecPolicyViewSet)

urlpatterns = router.urls
