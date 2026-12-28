import os

from django import forms

from wafinstaller.models import AppSetting, IpList, Site
from wafinstaller.sites import validators
from wafinstaller.sites.acme import EMAIL_SETTING, LetsEncryptClient
from wafinstaller.sites.service import SiteInventory

LETSENCRYPT_LIVE = "/etc/letsencrypt/live"


class SiteForm(forms.ModelForm):
    class Meta:
        model = Site
        fields = [
            "name", "domains", "site_type", "enabled",
            "backends", "lb_method", "preserve_host", "websocket", "proxy_timeout",
            "health_check", "health_path", "health_status", "health_interval", "health_timeout",
            "health_fails", "health_passes",
            "static_root", "redirect_to", "redirect_keep_path",
            "tls_mode", "certificate_path", "certificate_key_path", "force_https",
            "waf_mode", "ip_lists", "client_ip_header", "trusted_proxies", "max_body_mb", "custom_snippet",
        ]
        labels = {
            "site_type": "Site type", "enabled": "Enabled",
            "backends": "Backend servers", "lb_method": "Load balancing", "preserve_host": "Send the visitor's Host header to the backend",
            "websocket": "Allow WebSocket connections", "proxy_timeout": "Backend timeout (seconds)",
            "static_root": "Folder to serve", "redirect_to": "Redirect to",
            "redirect_keep_path": "Keep the path and query (/page?x=1)",
            "tls_mode": "HTTPS certificate",
            "certificate_path": "Certificate file (full chain)", "certificate_key_path": "Private key file",
            "force_https": "Redirect HTTP to HTTPS",
            "waf_mode": "WAF mode", "ip_lists": "IP and Geo lists", "max_body_mb": "Max upload size (MB)",
            "custom_snippet": "Custom nginx directives",
            "client_ip_header": "Client IP header", "trusted_proxies": "Trusted proxies",
            "health_check": "Health check", "health_path": "Path", "health_status": "Healthy status codes",
            "health_interval": "Every (seconds)", "health_timeout": "Timeout (seconds)",
            "health_fails": "Down after failures", "health_passes": "Up after successes",
        }
        help_texts = {
            "name": "Used in the config file name (wafc-site-&lt;name&gt;.conf). Lowercase letters, digits and '-'.",
            "domains": "One per line. The first is the primary domain. <code>*.example.com</code> matches subdomains.",
            "backends": "The group of servers that answer for this site. Weight sends a server more requests; "
                        "after <em>max fails</em> errors within the <em>fail timeout</em> a server is skipped for that "
                        "long. A <em>backup</em> server only gets requests when every active server is down.",
            "lb_method": "How requests are spread over the active servers.",
            "health_check": "Optional. WafControl probes each server; one that fails is taken out of the group "
                            "(written as <em>down</em>) until it answers again. If every server fails, none is "
                            "taken out.",
            "health_path": "Requested with the site's primary domain as Host, e.g. <code>/health</code>.",
            "health_status": "Codes or ranges, e.g. <code>200-399</code> or <code>200, 204</code>.",
            "certificate_path": "Leave both empty to use certbot's files for the primary domain "
                                "(<code>/etc/letsencrypt/live/&lt;domain&gt;/</code>).",
            "ip_lists": "Deny lists block their IPs; with an allow list, only its IPs can reach the site.",
            "max_body_mb": "0 means no limit.",
            "client_ip_header": "When the site is behind a CDN or load balancer, the header that carries the visitor's "
                                "real IP. IP lists, Geo lists, the WAF and the attack log then use that IP.",
            "trusted_proxies": "IPs or CIDR ranges of the proxies that send the header, one per line. The header is "
                               "ignored from any other address, so visitors cannot fake their IP.",
            "custom_snippet": "Optional. Placed inside the <code>server { }</code> block. "
                              "<code>include</code>, <code>load_module</code> and Lua/Perl/JS directives are not allowed.",
        }
        widgets = {
            "domains": forms.Textarea(attrs={"rows": 3, "spellcheck": "false", "placeholder": "example.com\nwww.example.com"}),
            "backends": forms.Textarea(attrs={"rows": 3, "spellcheck": "false", "placeholder": "http://127.0.0.1:8080",
                                              "style": "font-family: monospace;"}),
            "custom_snippet": forms.Textarea(attrs={
                "rows": 6, "spellcheck": "false", "style": "font-family: monospace;",
                "placeholder": "add_header X-Frame-Options SAMEORIGIN always;\nmodsecurity_rules 'SecRuleRemoveById 942100';",
            }),
            "ip_lists": forms.CheckboxSelectMultiple,
            "trusted_proxies": forms.Textarea(attrs={"rows": 3, "spellcheck": "false", "style": "font-family: monospace;",
                                                     "placeholder": "10.0.0.0/8\n192.0.2.10"}),
        }

    listen_ports = forms.CharField(
        label="Ports", initial="80", widget=forms.Textarea(attrs={"rows": 3, "spellcheck": "false"}),
        help_text="Tick SSL for the ports that use HTTPS. The first SSL port is the one HTTP redirects to.")

    acme_email = forms.EmailField(
        required=False, label="Email for Let's Encrypt (optional)",
        help_text="Let's Encrypt writes here before a certificate expires. Shared by all sites.")

    def __init__(self, *args, inventory=None, acme=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.inventory = inventory or SiteInventory()
        self.acme = acme or LetsEncryptClient()
        self.fields["acme_email"].initial = (
            AppSetting.objects.filter(key=EMAIL_SETTING).values_list("value", flat=True).first() or "")
        self.fields["lb_method"].required = False  # empty = round robin
        for name in self.HEALTH_LIMITS:  # only needed when the health check is on; empty = default
            self.fields[name].required = False
            self.fields[name].widget.attrs.update(min=self.HEALTH_LIMITS[name][0], max=self.HEALTH_LIMITS[name][1])
        self.fields["ip_lists"].queryset = IpList.objects.order_by("kind", "name")
        self.fields["ip_lists"].label_from_instance = self._list_label
        for name, field in self.fields.items():
            if isinstance(field.widget, forms.CheckboxInput):
                field.widget.attrs["class"] = "form-check-input"
            elif isinstance(field.widget, forms.CheckboxSelectMultiple):
                field.widget.attrs["class"] = "form-check-input"
            else:
                field.widget.attrs["class"] = "form-control"
        self.fields["listen_ports"].initial = self.instance.listen_ports_text  # "80" for a new site
        if self.instance.pk:
            # The name is the config file name: keep it stable.
            self.fields["name"].disabled = True
            self.fields["name"].help_text = "The name cannot be changed: it is the config file name."

    @staticmethod
    def _list_label(ip_list):
        kind = "Geo" if ip_list.is_geo else "IP"
        return f"{ip_list.name} ({kind}, {ip_list.get_action_display().lower()})"

    # ---------- fields ----------

    def clean_name(self):
        if self.instance.pk:
            return self.instance.name
        return self._run(validators.validate_site_name, self.cleaned_data.get("name"))

    def clean_domains(self):
        return "\n".join(self._run(validators.validate_domains, self.cleaned_data.get("domains")))

    def clean_custom_snippet(self):
        return self._run(validators.validate_snippet, self.cleaned_data.get("custom_snippet"))

    def clean_lb_method(self):
        return self.cleaned_data.get("lb_method") or validators.LB_ROUND_ROBIN

    def clean_proxy_timeout(self):
        value = self.cleaned_data.get("proxy_timeout")
        if value is not None and not 1 <= value <= 3600:
            raise forms.ValidationError("Use 1 to 3600 seconds.")
        return value

    def _clean_client_ip(self, data):
        try:
            proxies = validators.validate_client_ip(data.get("client_ip_header"), data.get("trusted_proxies"))
        except forms.ValidationError as e:
            self.add_error("trusted_proxies" if data.get("client_ip_header") else "client_ip_header", e)
            return
        # Store the cleaned list; without a header the proxies are kept as typed for later use.
        if proxies:
            data["trusted_proxies"] = "\n".join(proxies)

    def clean_max_body_mb(self):
        value = self.cleaned_data.get("max_body_mb")
        if value is not None and value > 2048:
            raise forms.ValidationError("At most 2048 MB.")
        return value

    # ---------- whole form ----------

    def clean(self):
        data = super().clean()
        site_type = data.get("site_type")
        if site_type == Site.TYPE_PROXY:
            method = data.get("lb_method") or validators.LB_ROUND_ROBIN
            self._field("backends", lambda v: "\n".join(validators.validate_backends(v, method)))
        elif site_type == Site.TYPE_STATIC:
            self._field("static_root", validators.validate_static_root, required="Enter the folder to serve.")
        elif site_type == Site.TYPE_REDIRECT:
            self._field("redirect_to", validators.validate_redirect_url, required="Enter the URL to redirect to.")

        tls_mode = data.get("tls_mode")
        if tls_mode == Site.TLS_FILES:
            self._clean_certificates(data)
        elif tls_mode == Site.TLS_LETSENCRYPT:
            self._clean_letsencrypt(data)
        self._clean_ports(data, tls=tls_mode != Site.TLS_NONE)

        self._clean_domain_conflicts(data.get("domains") or "")
        self._clean_lists(data.get("ip_lists") or [])
        self._clean_client_ip(data)
        self._clean_health(data)
        return data

    HEALTH_LIMITS = {"health_interval": (5, 3600), "health_timeout": (1, 60),
                     "health_fails": (1, 20), "health_passes": (1, 20)}

    def _clean_health(self, data):
        for name in self.HEALTH_LIMITS:
            if data.get(name) is None:
                data[name] = Site._meta.get_field(name).default
        data["health_path"] = data.get("health_path") or "/"
        data["health_status"] = data.get("health_status") or "200-399"
        if not data.get("health_check") or data.get("site_type") != Site.TYPE_PROXY:
            return
        for name, (low, high) in self.HEALTH_LIMITS.items():
            value = data.get(name)
            if value is None or not low <= value <= high:
                self.add_error(name, f"From {low} to {high}.")
        if data.get("health_check") == Site.HEALTH_HTTP:
            self._field("health_path", validators.validate_health_path)
            try:
                validators.parse_status_ranges(data.get("health_status") or "")
            except forms.ValidationError as e:
                self.add_error("health_status", e)
        interval, timeout = data.get("health_interval"), data.get("health_timeout")
        if interval and timeout and timeout >= interval and "health_timeout" not in self.errors:
            self.add_error("health_timeout", "Keep the timeout shorter than the interval.")

    def _clean_certificates(self, data):
        cert, key = (data.get("certificate_path") or "").strip(), (data.get("certificate_key_path") or "").strip()
        if not cert and not key:
            primary = (data.get("domains") or "").split("\n")[0].replace("*.", "")
            if not primary:
                return
            cert = f"{LETSENCRYPT_LIVE}/{primary}/fullchain.pem"
            key = f"{LETSENCRYPT_LIVE}/{primary}/privkey.pem"
        for field, value, label in (("certificate_path", cert, "Certificate"),
                                    ("certificate_key_path", key, "Private key")):
            try:
                path = validators.validate_safe_path(value, label)
            except forms.ValidationError as e:
                self.add_error(field, e)
                continue
            if not os.path.isfile(path):
                self.add_error(field, f"{label} file not found: {path}. Create it first "
                                      f"(e.g. certbot certonly --webroot) or enter another path.")
            data[field] = path

    def _clean_ports(self, data, tls: bool):
        """Split the port rows into the site's HTTP and SSL ports."""
        try:
            http, ssl = validators.parse_listen_ports(data.get("listen_ports"))
        except forms.ValidationError as e:
            self.add_error("listen_ports", e)
            return
        if ssl and not tls:
            self.add_error("listen_ports", f"Port {', '.join(map(str, ssl))} uses SSL: choose a certificate above, "
                                           f"or untick SSL.")
            return
        if tls and not ssl:
            self.add_error("listen_ports", "Tick SSL on at least one port (usually 443).")
            return
        if data.get("tls_mode") == Site.TLS_LETSENCRYPT and 80 not in http:
            self.add_error("listen_ports", "Let's Encrypt checks the domain on port 80: keep port 80 without SSL.")
            return
        site = self.instance
        site.http_port, site.extra_http_ports = (http[0] if http else 0), ", ".join(map(str, http[1:]))
        site.https_port, site.extra_https_ports = (ssl[0] if ssl else 443), ", ".join(map(str, ssl[1:]))

    def _clean_letsencrypt(self, data):
        if not self.acme.is_available():
            self.add_error("tls_mode", "certbot is not installed on this server (e.g. apt install certbot). "
                                       "Install it, or use your own certificate files.")
        wildcards = [d for d in (data.get("domains") or "").split() if d.startswith("*.")]
        if wildcards:
            self.add_error("domains", f"Let's Encrypt cannot validate {', '.join(wildcards)} over HTTP "
                                      f"(wildcards need DNS validation). Use your own certificate files.")

    def save(self, commit=True):
        site = super().save(commit=commit)
        email = self.cleaned_data.get("acme_email") or ""
        if commit and site.uses_letsencrypt and email != self.fields["acme_email"].initial:
            AppSetting.objects.update_or_create(key=EMAIL_SETTING, defaults={"value": email})
        return site

    def _clean_domain_conflicts(self, domains_text):
        domains = set(domains_text.split())
        if not domains:
            return
        panel = domains & set(self.inventory.panel_server_names())
        if panel:
            self.add_error("domains", f"{', '.join(sorted(panel))} is the panel's own address.")
        for other in Site.objects.exclude(pk=self.instance.pk):
            taken = domains & set(other.domain_list)
            if taken:
                self.add_error("domains", f"{', '.join(sorted(taken))} already belongs to site '{other.name}'.")

    def _clean_lists(self, ip_lists):
        geo_allow = [l.name for l in ip_lists if l.is_geo and l.is_allow]
        if len(geo_allow) > 1:
            # Each allow geo list adds a check that must pass: two would only let in their intersection.
            self.add_error("ip_lists", "Choose at most one allow Geo list (combine the countries in one list).")

    # ---------- helpers ----------

    def _field(self, name, check, required=None):
        value = (self.cleaned_data.get(name) or "").strip()
        if not value and required:
            self.add_error(name, required)
            return
        try:
            self.cleaned_data[name] = check(value)
        except forms.ValidationError as e:
            self.add_error(name, e)

    @staticmethod
    def _run(check, value, *args):
        return check(value, *args) if value is not None else value
