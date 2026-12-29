from django.conf import settings

from wafinstaller.helper.server_conf import ApacheConfManager, NginxConfManager


def server_state(request):
    """Expose which web servers are installed so the sidebar can show their config pages."""
    if not getattr(request, "user", None) or not request.user.is_authenticated:
        return {}
    return {
        "nginx_installed": NginxConfManager.is_installed(),
        "apache_installed": ApacheConfManager.is_installed(),
    }


def app_info(request):
    return {"app_version": settings.APP_VERSION}


# Heading shown in the top bar of each page (URL name -> heading).
PAGE_HEADINGS = {
    "dashboard": "Dashboard",
    "waf_attacks": "All Attacks",
    "critical_attacks": "Critical Attacks",
    "top-attacker": "Top Attackers",
    "reports": "Reports", "report_add": "New Report", "report_edit": "Edit Report",
    "crs_rules": "Rules", "categorized_files": "Rules Viewer", "rules_by_file": "Rules Viewer",
    "crs_version": "CRS Version Switcher", "crs_settings": "CRS Settings",
    "custom_rules": "Custom Rules", "add_custom_rule": "New Custom Rule", "edit_custom_rule": "Edit Custom Rule",
    "sites": "Sites", "site_add": "New Site", "site_edit": "Edit Site", "site_traffic": "Site Traffic",
    "ip_lists": "IP Lists", "ip_list_add": "New IP List", "ip_list_edit": "Edit IP List",
    "app_settings": "OWC Settings", "mail_settings": "Mail Settings", "syslog_config": "Syslog",
    "users": "Users Management", "user_add": "New User", "user_edit": "Edit User",
    "admin_profile": "User Settings",
    "install_waf_page": "Install WAF",
}


def page_heading(request):
    match = getattr(request, "resolver_match", None)
    name = match.url_name if match else ""
    if name == "server_conf":
        heading = f"{match.kwargs.get('server', '').capitalize()} Config"
    else:
        heading = PAGE_HEADINGS.get(name, "Dashboard")
    return {"page_heading": heading}
