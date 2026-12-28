"""Turn a Site into web server config text.

Every value rendered here was validated by `validators` (the form runs them); the
renderer re-checks the few that would be dangerous if a bad value reached it anyway.
"""
from typing import Iterable, List
from urllib.parse import urlsplit

from wafinstaller.helper.ip_lists import NginxIpListWriter
from wafinstaller.sites import validators

MARKER = "# Managed by OWASP WafControl - site"
CUSTOM_BEGIN = "# BEGIN custom (from the site's Advanced tab)"
CUSTOM_END = "# END custom"
INDENT = "    "


class SiteRenderError(Exception):
    """A site value cannot be rendered safely."""


class SiteRenderer:
    """Base class: one subclass per web server."""

    key = ""
    label = ""

    def render(self, site, ip_lists: Iterable) -> str:
        raise NotImplementedError

    @staticmethod
    def header(site) -> List[str]:
        ref = f"id {site.pk}" if site.pk else "new"
        return [
            f"{MARKER} '{site.name}' ({ref}). Do not edit by hand: changes are overwritten.",
            "# Edit this site in the WafControl panel: Protection > Sites.",
        ]


class NginxSiteRenderer(SiteRenderer):
    key = "nginx"
    label = "Nginx"
    MODSEC_RULES = "/etc/nginx/modsec/main.conf"

    def render(self, site, ip_lists: Iterable) -> str:
        ip_lists = list(ip_lists)
        self._check(site)
        out = self.header(site)
        ident = site.name.replace("-", "_")
        if site.site_type == site.TYPE_PROXY:
            out += [""] + self._upstream(site, ident)
            if site.websocket:
                out += [""] + self._connection_map(ident)

        if site.has_tls and site.force_https:
            out += [""] + self._block("server", [
                f"listen {site.http_port};",
                f"server_name {' '.join(site.domain_list)};",
                "",
                *self._waf(site),
                f"return 301 https://$host{self._https_port(site)}$request_uri;",
            ])
            listens = [f"listen {site.https_port} ssl;"]
        elif site.has_tls:
            listens = [f"listen {site.http_port};", f"listen {site.https_port} ssl;"]
        else:
            listens = [f"listen {site.http_port};"]

        body = listens + [f"server_name {' '.join(site.domain_list)};"]
        if site.has_tls:
            body += [
                f"ssl_certificate {site.certificate_path};",
                f"ssl_certificate_key {site.certificate_key_path};",
                "ssl_protocols TLSv1.2 TLSv1.3;",
            ]
        body += [""] + self._waf(site)
        access = self._access(ip_lists)
        if access:
            body += [""] + access
        body += ["", f"client_max_body_size {site.max_body_mb}m;"]
        if site.custom_snippet.strip():
            body += ["", CUSTOM_BEGIN, *site.custom_snippet.strip().splitlines(), CUSTOM_END]
        body += [""] + self._content(site, ident)
        out += [""] + self._block("server", body)
        return "\n".join(out) + "\n"

    # ---------- parts ----------

    @staticmethod
    def _block(name: str, lines: List[str], depth: int = 0) -> List[str]:
        pad = INDENT * depth
        inner = [f"{pad}{INDENT}{line}" if line else "" for line in lines]
        return [f"{pad}{name} {{", *inner, f"{pad}}}"]

    @staticmethod
    def _https_port(site) -> str:
        return "" if site.https_port == 443 else f":{site.https_port}"

    @staticmethod
    def _upstream(site, ident: str) -> List[str]:
        servers = []
        for url in site.backend_list:
            parts = urlsplit(url)
            servers.append(f"server {parts.netloc};")
        return NginxSiteRenderer._block(f"upstream wafc_site_{ident}", servers + ["keepalive 16;"])

    @staticmethod
    def _connection_map(ident: str) -> List[str]:
        return NginxSiteRenderer._block(f"map $http_upgrade $wafc_site_{ident}_connection", [
            "default upgrade;", "'' '';",
        ])

    def _waf(self, site) -> List[str]:
        if site.waf_mode == site.WAF_OFF:
            return ["# WAF: off", "modsecurity off;"]
        lines = [f"# WAF: {site.get_waf_mode_display()}", "modsecurity on;"]
        if site.waf_mode == site.WAF_DETECTION:
            lines.append("modsecurity_rules 'SecRuleEngine DetectionOnly';")
        return lines

    @staticmethod
    def _access(ip_lists) -> List[str]:
        """Deny lists first, then allow lists and `deny all`: nginx stops at the first match."""
        ip_deny = sorted((l for l in ip_lists if not l.is_geo and not l.is_allow), key=lambda l: l.name)
        ip_allow = sorted((l for l in ip_lists if not l.is_geo and l.is_allow), key=lambda l: l.name)
        geo = sorted((l for l in ip_lists if l.is_geo), key=lambda l: l.name)
        lines = []
        if ip_deny or ip_allow:
            lines.append("# IP lists")
            lines += [f"include {NginxIpListWriter.path_for(l)};" for l in ip_deny + ip_allow]
            if ip_allow:
                lines.append("deny all;")
        if geo:
            lines.append("# Geo lists")
            for l in geo:
                test = f"${l.nginx_variable} = 0" if l.is_allow else f"${l.nginx_variable}"
                lines.append(f"if ({test}) {{ return 403; }}")
        return lines

    def _content(self, site, ident: str) -> List[str]:
        if site.site_type == site.TYPE_STATIC:
            return [
                f"root {site.static_root};",
                "index index.html index.htm;",
                "",
                *self._block("location /", ["try_files $uri $uri/ =404;"]),
            ]
        if site.site_type == site.TYPE_REDIRECT:
            target = site.redirect_to.rstrip("/") + "$request_uri" if site.redirect_keep_path else site.redirect_to
            return self._block("location /", [f"return 301 {target};"])

        backends = site.backend_list
        first = urlsplit(backends[0])
        proxy = [
            f"proxy_pass {first.scheme}://wafc_site_{ident};",
            "proxy_http_version 1.1;",
            f"proxy_set_header Host {'$host' if site.preserve_host else first.netloc};",
            "proxy_set_header X-Real-IP $remote_addr;",
            "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
            "proxy_set_header X-Forwarded-Proto $scheme;",
        ]
        if site.websocket:
            proxy += [
                "proxy_set_header Upgrade $http_upgrade;",
                f"proxy_set_header Connection $wafc_site_{ident}_connection;",
            ]
        else:
            proxy.append('proxy_set_header Connection "";')
        if first.scheme == "https":
            proxy += ["proxy_ssl_server_name on;", f"proxy_ssl_name {first.hostname};"]
        proxy += [
            f"proxy_connect_timeout {min(site.proxy_timeout, 75)}s;",
            f"proxy_send_timeout {site.proxy_timeout}s;",
            f"proxy_read_timeout {site.proxy_timeout}s;",
        ]
        return self._block("location /", proxy)

    # ---------- safety net ----------

    @staticmethod
    def _check(site) -> None:
        """Re-validate what the form validated, in case a bad value was saved another way."""
        try:
            validators.validate_site_name(site.name)
            validators.validate_domains(site.domains)
            if site.site_type == site.TYPE_PROXY:
                validators.validate_backends(site.backends)
            elif site.site_type == site.TYPE_STATIC:
                validators.validate_static_root(site.static_root)
            elif site.site_type == site.TYPE_REDIRECT:
                validators.validate_redirect_url(site.redirect_to)
            if site.has_tls:
                validators.validate_safe_path(site.certificate_path, "Certificate")
                validators.validate_safe_path(site.certificate_key_path, "Certificate key")
            validators.validate_port(site.http_port, "HTTP port")
            validators.validate_port(site.https_port, "HTTPS port")
            validators.validate_snippet(site.custom_snippet)
        except validators.ValidationError as e:
            raise SiteRenderError(f"Site '{site.name}' has an invalid value: {' '.join(e.messages)}") from e
