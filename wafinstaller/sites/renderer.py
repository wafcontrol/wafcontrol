"""Turn a Site into web server config text.

Every value rendered here was validated by `validators` (the form runs them); the
renderer re-checks the few that would be dangerous if a bad value reached it anyway.
"""
import dataclasses
from typing import Iterable, List
from urllib.parse import urlsplit

from wafinstaller.helper.ip_lists import NginxIpListWriter
from wafinstaller.sites import validators
from wafinstaller.sites.health import BackendHealth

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

    def render(self, site, ip_lists: Iterable, bootstrap: bool = False) -> str:
        """`bootstrap`: HTTP only, used to answer the Let's Encrypt challenge before the certificate exists."""
        ip_lists = list(ip_lists)
        self._check(site)
        out = self.header(site)
        ident = site.name.replace("-", "_")
        tls = site.has_tls and not bootstrap
        acme = site.uses_letsencrypt
        if site.site_type == site.TYPE_PROXY:
            out += [""] + self._upstream(site, ident)
            if site.websocket:
                out += [""] + self._connection_map(ident)

        if tls and site.force_https and site.http_ports:
            redirect = f"return 301 https://$host{self._https_port(site)}$request_uri;"
            lines = [*self._listens(site.http_ports), f"server_name {' '.join(site.domain_list)};", ""]
            if acme:
                # A server-level `return` runs before locations: keep it in `location /` so the
                # challenge can still be answered on the HTTP port.
                lines += [*self._acme_location(), "", *self._block("location /", [redirect])]
            else:
                lines += [*self._waf(site), redirect]
            out += [""] + self._block("server", lines)
            listens = self._listens(site.https_ports, ssl=True)
            serves_acme = False
        elif tls:
            listens = self._listens(site.http_ports) + self._listens(site.https_ports, ssl=True)
            serves_acme = acme
        else:
            listens = self._listens(site.http_ports)
            serves_acme = acme

        body = listens + [f"server_name {' '.join(site.domain_list)};"]
        if tls:
            cert, key = self.certificate_paths(site)
            body += [
                f"ssl_certificate {cert};",
                f"ssl_certificate_key {key};",
                "ssl_protocols TLSv1.2 TLSv1.3;",
            ]
        real_ip = self._real_ip(site)
        if real_ip:
            body += [""] + real_ip
        body += [""] + self._waf(site)
        access = self._access(ip_lists, acme_exempt=serves_acme)
        if access:
            body += [""] + access
        body += ["", f"client_max_body_size {site.max_body_mb}m;"]
        if site.custom_snippet.strip():
            body += ["", CUSTOM_BEGIN, *site.custom_snippet.strip().splitlines(), CUSTOM_END]
        if serves_acme:
            body += [""] + self._acme_location()
        body += [""] + self._content(site, ident)
        out += [""] + self._block("server", body)
        return "\n".join(out) + "\n"

    @staticmethod
    def certificate_paths(site):
        if site.uses_letsencrypt:
            from wafinstaller.sites.acme import LetsEncryptClient
            return LetsEncryptClient().paths(site)
        return site.certificate_path, site.certificate_key_path

    def _acme_location(self) -> List[str]:
        """Let's Encrypt validation files: always reachable, not checked by the WAF or the lists."""
        from wafinstaller.sites.acme import ACME_ROOT
        return self._block("location ^~ /.well-known/acme-challenge/", [
            f"root {ACME_ROOT};",
            "default_type text/plain;",
            "allow all;",
            "modsecurity off;",
        ])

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
    def _listens(ports, ssl: bool = False) -> List[str]:
        return [f"listen {port}{' ssl' if ssl else ''};" for port in ports]

    # The balancing directive must come before `keepalive` in the upstream block.
    LB_DIRECTIVES = {
        validators.LB_ROUND_ROBIN: None,
        validators.LB_LEAST_CONN: "least_conn;",
        validators.LB_IP_HASH: "ip_hash;",
        validators.LB_HASH_URI: "hash $request_uri consistent;",
        validators.LB_RANDOM: "random two least_conn;",
    }

    @classmethod
    def _upstream(cls, site, ident: str) -> List[str]:
        method = cls.LB_DIRECTIVES.get(site.lb_method)
        lines = [method] if method else []
        down = BackendHealth(site).down_urls()  # failed the health check: nginx skips them
        for b in validators.parse_backends(site.backends):
            if b.url in down:
                b = dataclasses.replace(b, role=validators.ROLE_DOWN)
            lines.append(b.nginx_server())
        return cls._block(f"upstream wafc_site_{ident}", lines + ["keepalive 16;"])

    @staticmethod
    def _connection_map(ident: str) -> List[str]:
        return NginxSiteRenderer._block(f"map $http_upgrade $wafc_site_{ident}_connection", [
            "default upgrade;", "'' '';",
        ])

    @staticmethod
    def _real_ip(site) -> List[str]:
        """Take the visitor's IP from a header set by trusted proxies (before IP lists, Geo lists and the WAF)."""
        proxies = validators.validate_client_ip(site.client_ip_header, site.trusted_proxies)
        if not proxies:
            return []
        return ([f"# Client IP: {site.client_ip_header}, trusted only from these proxies"]
                + [f"set_real_ip_from {p};" for p in proxies]
                + [f"real_ip_header {site.client_ip_header};", "real_ip_recursive on;"])

    def _waf(self, site) -> List[str]:
        if site.waf_mode == site.WAF_OFF:
            return ["# WAF: off", "modsecurity off;"]
        lines = [f"# WAF: {site.get_waf_mode_display()}", "modsecurity on;"]
        if site.waf_mode == site.WAF_DETECTION:
            lines.append("modsecurity_rules 'SecRuleEngine DetectionOnly';")
        return lines

    @staticmethod
    def _access(ip_lists, acme_exempt: bool = False) -> List[str]:
        """Deny lists first, then allow lists and `deny all`: nginx stops at the first match.

        IP lists are access rules, which the challenge location overrides with `allow all`.
        Geo checks are server-level `if`s that run before locations, so with `acme_exempt`
        each check is combined with a flag set for challenge requests.
        """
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
            if acme_exempt:
                lines += ["set $wafc_acme 0;",
                          'if ($uri ~ "^/\\.well-known/acme-challenge/") { set $wafc_acme 1; }']
            for l in geo:
                if acme_exempt:
                    # "<in list><challenge>": block "10" for a deny list, "00" for an allow list.
                    lines.append(f"set $wafc_geo_check ${{{l.nginx_variable}}}$wafc_acme;")
                    lines.append(f"if ($wafc_geo_check = {'00' if l.is_allow else '10'}) {{ return 403; }}")
                else:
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
                validators.validate_backends(site.backends, site.lb_method)
                if site.lb_method not in NginxSiteRenderer.LB_DIRECTIVES:
                    raise validators.ValidationError("Unknown load balancing method.")
            elif site.site_type == site.TYPE_STATIC:
                validators.validate_static_root(site.static_root)
            elif site.site_type == site.TYPE_REDIRECT:
                validators.validate_redirect_url(site.redirect_to)
            if site.tls_mode == site.TLS_FILES:
                validators.validate_safe_path(site.certificate_path, "Certificate")
                validators.validate_safe_path(site.certificate_key_path, "Certificate key")
            if site.http_port:  # 0: SSL ports only
                validators.validate_port(site.http_port, "HTTP port")
            validators.validate_port(site.https_port, "HTTPS port")
            validators.validate_ports(site.extra_http_ports, "Extra HTTP ports")
            validators.validate_ports(site.extra_https_ports, "Extra HTTPS ports")
            if not site.http_ports and not (site.has_tls and site.https_ports):
                raise validators.ValidationError("The site has no port to listen on.")
            if set(site.http_ports) & set(site.https_ports if site.has_tls else []):
                raise validators.ValidationError("A port cannot be both HTTP and SSL.")
            validators.validate_snippet(site.custom_snippet)
            validators.validate_client_ip(site.client_ip_header, site.trusted_proxies)
        except validators.ValidationError as e:
            raise SiteRenderError(f"Site '{site.name}' has an invalid value: {' '.join(e.messages)}") from e
