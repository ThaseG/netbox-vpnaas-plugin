from netbox.plugins import PluginMenu, PluginMenuButton, PluginMenuItem


def item(model_name, link_text):
    return PluginMenuItem(
        link=f'plugins:netbox_vpnaas:{model_name}_list',
        link_text=link_text,
        permissions=[f'netbox_vpnaas.view_{model_name}'],
        buttons=(
            PluginMenuButton(
                f'plugins:netbox_vpnaas:{model_name}_add',
                'Add',
                'mdi mdi-plus-thick',
                permissions=[f'netbox_vpnaas.add_{model_name}'],
            ),
        ),
    )


# Menu groups mirror the spec sections: Security, AAA, Connection Profiles, VPN.
security_items = (
    item('ikeproposal', 'IKE Proposals'),
    item('ikepolicy', 'IKE Policies'),
    item('ipsecproposal', 'IPsec Proposals'),
    item('ipsecpolicy', 'IPsec Policies'),
    item('compliancebaseline', 'Compliance Baselines'),
    item('ipsecprofile', 'IPsec Profiles'),
)

menu = PluginMenu(
    label='VPNaaS',
    groups=(('Security', security_items),),
    icon_class='mdi mdi-vpn',
)
