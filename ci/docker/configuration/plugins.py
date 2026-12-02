import os

PLUGINS = [
    # Sibling plugins deployed on the same instance (ci/docker/plugin_requirements.txt).
    'netbox_cve',
    'netbox_pki',
    'netbox_vpnaas',
]

PLUGINS_CONFIG = {
    'netbox_cve': {
        # Base URL used for links in netbox_cve's Notify rule e-mails.
        'netbox_url': f'https://{os.environ["NETBOX_DOMAIN"]}' if os.environ.get('NETBOX_DOMAIN') else '',
    },
    'netbox_pki': {},
    'netbox_vpnaas': {},
}
