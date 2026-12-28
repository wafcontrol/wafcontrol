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
            "static_root", "redirect_to", "redirect_keep_path",
            "http_port", "extra_http_ports", "tls_mode", "https_port", "extra_https_ports", "certificate_path", "certificate_key_path", "force_https",
            "waf_mode", "ip_lists", "client_ip_header", "trusted_proxies", "max_body_mb", "custom_snippet",
        ]
        labels = {
            "site_type": "Site type", "enabled": "Enabled",
            "backends": "Backend servers", "lb_method": "Load balancing", "preserve_host": "Send the visitor's Host header to the backend",
            "websocket": "Allow WebSocket connections", "proxy_timeout": "Backend timeout (seconds)",
            "static_root": "Folder to serve", "redirect_to": "Redirect to",
            "redirect_keep_path": "Keep the path and query (/page?x=1)",
            "http_port": "HTTP port", "tls_mode": "HTTPS", "https_port": "HTTPS port",
            "extra_http_ports": "More HTTP ports", "extra_https_ports": "More HTTPS ports",
            "certificate_path": "Certificate file (full chain)", "certificate_key_path": "Private key file",
            "force_https": "Redirect HTTP to HTTPS",
            "waf_mode": "WAF mode", "ip_lists": "IP and Geo lists", "max_body_mb": "Max upload size (MB)",
            "custom_snippet": "Custom nginx directives",
            "client_ip_header": "Client IP header", "trusted_proxies": "Trusted proxies",
        }
        help_texts = {
            "name": "Used in the config file name (wafc-site-&lt;name&gt;.conf). Lowercase letters, digits and '-'.",
            "domains": "One per line. The first is the primary domain. <code>*.example.com</code> matches subdomains.",
            "backends": "The group of servers that answer for this site. Weight sends a server more requests; "
                        "after <em>max fails</em> errors within the <em>fail timeout</em> a server is skipped for that "
                        "long. A <em>backup</em> server only gets requests when every active server is down.",
            "lb_method": "How requests are spread over the active servers.",
            "extra_http_ports": "Optional, e.g. <code>8080, 8000</code>.",
            "extra_https_ports": "Optional, e.g. <code>8443</code>.",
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
            "extra_http_ports": forms.TextInput(attrs={"placeholder": "8080, 8000"}),
            "extra_https_ports": forms.TextInput(attrs={"placeholder": "8443"}),
            "custom_snippet": forms.Textarea(attrs={
                "rows": 6, "spellcheck": "false", "style": "font-family: monospace;",
                "placeholder": "add_header X-Frame-Options SAMEORIGIN always;\nmodsecurity_rules 'SecRuleRemoveById 942100';",
            }),
            "ip_lists": forms.CheckboxSelectMultiple,
            "trusted_proxies": forms.Textarea(attrs={"rows": 3, "spellcheck": "false", "style": "font-family: monospace;",
                                                     "placeholder": "10.0.0.0/8\n192.0.2.10"}),
        }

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
        self.fields["ip_lists"].queryset = IpList.objects.order_by("kind", "name")
        self.fields["ip_lists"].label_from_instance = self._list_label
        for name, field in self.fields.items():
            if isinstance(field.widget, forms.CheckboxInput):
                field.widget.attrs["class"] = "form-check-input"
            elif isinstance(field.widget, forms.CheckboxSelectMultiple):
                field.widget.attrs["class"] = "form-check-input"
            else:
                field.widget.attrs["class"] = "form-control"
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

    def clean_http_port(self):
        return self._run(validators.validate_port, self.cleaned_data.get("http_port"), "HTTP port")

    def clean_https_port(self):
        return self._run(validators.validate_port, self.cleaned_data.get("https_port"), "HTTPS port")

    def clean_lb_method(self):
        return self.cleaned_data.get("lb_method") or validators.LB_ROUND_ROBIN

    def clean_extra_http_ports(self):
        return ", ".join(map(str, self._run(validators.validate_ports, self.cleaned_data.get("extra_http_ports"),
                                            "More HTTP ports")))

    def clean_extra_https_ports(self):
        return ", ".join(map(str, self._run(validators.validate_ports, self.cleaned_data.get("extra_https_ports"),
                                            "More HTTPS ports")))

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
        self._clean_port_conflicts(data, tls=tls_mode != Site.TLS_NONE)

        self._clean_domain_conflicts(data.get("domains") or "")
        self._clean_lists(data.get("ip_lists") or [])
        self._clean_client_ip(data)
        return data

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

    def _clean_port_conflicts(self, data, tls: bool):
        """A port can be HTTP or HTTPS, not both: nginx would refuse the config."""
        if self.errors.get("http_port") or self.errors.get("extra_http_ports"):
            return
        http = [data.get("http_port")] + self._ports(data.get("extra_http_ports"))
        if data.get("http_port") in http[1:]:
            self.add_error("extra_http_ports", f"Port {data['http_port']} is already the main HTTP port.")
            return
        if tls and data.get("https_port") in self._ports(data.get("extra_https_ports")):
            self.add_error("extra_https_ports", f"Port {data['https_port']} is already the main HTTPS port.")
            return
        if tls and not (self.errors.get("https_port") or self.errors.get("extra_https_ports")):
            https = [data.get("https_port")] + self._ports(data.get("extra_https_ports"))
            both = sorted(set(http) & set(https))
            if both:
                self.add_error("https_port", f"Port {', '.join(map(str, both))} is used for both HTTP and HTTPS.")

    @staticmethod
    def _ports(text):
        return [int(p) for p in (text or "").replace(",", " ").split() if p.isdigit()]

    def _clean_letsencrypt(self, data):
        if not self.acme.is_available():
            self.add_error("tls_mode", "certbot is not installed on this server (e.g. apt install certbot). "
                                       "Install it, or use your own certificate files.")
        wildcards = [d for d in (data.get("domains") or "").split() if d.startswith("*.")]
        if wildcards:
            self.add_error("domains", f"Let's Encrypt cannot validate {', '.join(wildcards)} over HTTP "
                                      f"(wildcards need DNS validation). Use your own certificate files.")
        if data.get("http_port") and data["http_port"] != 80:
            self.add_error("http_port", "Let's Encrypt checks the domain on port 80: keep the HTTP port at 80.")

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
