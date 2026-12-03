from netbox.plugins import PluginConfig


class NetBoxVPNaaSConfig(PluginConfig):
    name = 'netbox_vpnaas'
    verbose_name = 'VPNaaS'
    description = 'VPN as a Service: reusable IPsec / OpenVPN security profiles, AAA, connection profiles and VPNs.'
    version = '0.4.0'
    author = 'ThaseG'
    author_email = ''
    base_url = 'vpnaas'
    min_version = '4.6.0'
    max_version = '4.99'
    default_settings = {}

    def ready(self):
        super().ready()
        from . import signals  # noqa: F401 — connects the compliance recalculation receivers
        from .events import register_event_types

        register_event_types()


config = NetBoxVPNaaSConfig
