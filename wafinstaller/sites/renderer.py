"""Turn a Site into web server config text.

Every value rendered here was validated by `validators` (the form runs them); the
renderer re-checks the few that would be dangerous if a bad value reached it anyway.
"""
import dataclasses
import re
import subprocess
from functools import lru_cache
from typing import Iterable, List, Tuple
from urllib.parse import urlsplit

from wafinstaller.helper.ip_lists import NginxIpListWriter
from wafinstaller.sites import validators
from wafinstaller.sites.assets import SiteAssets
from wafinstaller.sites.health import BackendHealth

MARKER = "# Managed by OWASP WafControl - site"
CUSTOM_BEGIN = "# BEGIN custom (from the site's Advanced tab)"
CUSTOM_END = "# END custom"
INDENT = "    "


@lru_cache(maxsize=1)
def nginx_version() -> Tuple[int, ...]:
    """Installed nginx version, e.g. (1, 24, 0); (0,) when nginx is missing."""
    try:
        out = subprocess.run(["nginx", "-v"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return (0,)
    match = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", out.stderr + out.stdout)
    return tuple(int(x) for x in match.groups()) if match else (0,)


def nginx_has_http2_directive() -> bool:
    return nginx_version() >= (1, 25, 1)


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
        out += [""] + self._http_level(site, ident)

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
            listens = self._listens(site.https_ports, ssl=True, http2=site.http2)
            serves_acme = False
        elif tls:
            listens = self._listens(site.http_ports) + self._listens(site.https_ports, ssl=True, http2=site.http2)
            serves_acme = acme
        else:
            listens = self._listens(site.http_ports)
            serves_acme = acme

        body = listens + [f"server_name {' '.join(site.domain_list)};"]
        if tls:
            cert, key = self.certificate_paths(site)
            body += [f"ssl_certificate {cert};", f"ssl_certificate_key {key};", *self._tls(site)]
            if site.http2 and nginx_has_http2_directive():
                body.append("http2 on;")
        body += ["", f"access_log {SiteAssets.log_path(site)} wafc_site_{ident};"]
        if site.hide_server_version:
            body.append("server_tokens off;")
        real_ip = self._real_ip(site)
        if real_ip:
            body += [""] + real_ip
        body += [""] + self._waf(site)
        access = self._bans(site) + self._access(ip_lists, acme_exempt=serves_acme)
        if access:
            body += [""] + access
        for part in (self._limits(site, ident), self._headers(site, tls), self._cors(site, ident),
                     self._mtls_check(site, ident), [] if bootstrap else self._antibot(site, ident)):
            if part:
                body += [""] + part
        body += ["", f"client_max_body_size {site.max_body_mb}m;"]
        if site.default_type and site.site_type != site.TYPE_REDIRECT:
            body.append(f'default_type "{site.default_type}";  # files nginx has no type for')
        if site.custom_snippet.strip():
            body += ["", CUSTOM_BEGIN, *site.custom_snippet.strip().splitlines(), CUSTOM_END]
        if serves_acme:
            body += [""] + self._acme_location()
        for part in (self._error_pages(site), self._text_files(site)):
            if part:
                body += [""] + part
        if bootstrap and site.mtls:
            # While the certificate is requested the site runs over plain HTTP: keep it closed.
            body += [""] + self._block("location /", ["return 503;"])
        else:
            body += [""] + self._content(site, ident)
        out += [""] + self._block("server", body)
        return "\n".join(out) + "\n"

    @staticmethod
    def certificate_paths(site):
        if site.tls_mode == site.TLS_SELFSIGNED:
            return SiteAssets.selfsigned_paths(site)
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
    def _listens(ports, ssl: bool = False, http2: bool = False) -> List[str]:
        """Before nginx 1.25.1 HTTP/2 is a `listen` option; later it is the `http2 on;` directive."""
        flag = " http2" if ssl and http2 and not nginx_has_http2_directive() else ""
        return [f"listen {port}{' ssl' if ssl else ''}{flag};" for port in ports]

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
        lines = [f"# WAF: {site.get_waf_mode_display()}", "modsecurity on;",
                 'modsecurity_transaction_id "$request_id";']  # the request ID on error pages finds the attack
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

    # ---------- http-level declarations (log format, rate limit zones, maps) ----------

    LOG_FORMAT = "$msec\\t$remote_addr\\t$status\\t$body_bytes_sent\\t$request_time\\t$request_method\\t$request_uri\\t$request_id"

    def _http_level(self, site, ident: str) -> List[str]:
        lines = [f"log_format wafc_site_{ident} '{self.LOG_FORMAT}';"]
        if site.rate_limit:
            lines.append(f"limit_req_zone $binary_remote_addr zone=wafc_site_{ident}:10m rate={site.rate_limit}r/s;")
        if site.conn_limit:
            lines.append(f"limit_conn_zone $binary_remote_addr zone=wafc_site_{ident}_conn:10m;")
        for i, rule in enumerate(validators.parse_rate_rules(site.rate_rules)):
            # Only requests under the path get a key; requests with an empty key are not counted.
            lines += self._block(f"map $uri $wafc_site_{ident}_rk{i}", [
                f'"~{validators.path_regex(rule.path)}" $binary_remote_addr;', 'default "";'])
            lines.append(f"limit_req_zone $wafc_site_{ident}_rk{i} zone=wafc_site_{ident}_r{i}:10m "
                         f"rate={rule.nginx_rate};")
        origins = validators.parse_cors_origins(site.cors_origins)
        if origins:
            entries = ['default "*";'] if origins == ["*"] else (
                ['default "";'] + [f'"{validators.origin_regex(o)}" $http_origin;' for o in origins])
            lines += self._block(f"map $http_origin $wafc_site_{ident}_cors", entries)
            lines += self._block(f'map "$request_method:$wafc_site_{ident}_cors" $wafc_site_{ident}_preflight',
                                 ['"~^OPTIONS:." 1;', "default 0;"])
        if site.mtls and site.mtls_path:
            lines += self._block(f"map $uri $wafc_site_{ident}_mtls", [
                f'"~{validators.path_regex(site.mtls_path)}" 1;', "default 0;"])
        if site.antibot_enabled:
            lines += self._antibot_maps(site, ident)
        return lines

    @staticmethod
    def _antibot_maps(site, ident: str) -> List[str]:
        """$wafc_site_<id>_ab is 1 when the request must see the bot challenge."""
        protected = [validators.validate_url_path(p, "Challenge path") for p in validators.text_lines(site.antibot_paths)]
        exempt = [validators.validate_url_path(p, "Exempt path") for p in validators.text_lines(site.antibot_exempt_paths)]
        scope = ['"~^/__wafc_" 0;', '"~^/\\.well-known/" 0;', '"/robots.txt" 0;', '"/favicon.ico" 0;']
        scope += [f'"~{validators.path_regex(p)}" 0;' for p in exempt]
        scope += [f'"~{validators.path_regex(p)}" 1;' for p in protected]
        scope.append(f"default {0 if protected else 1};")
        lines = NginxSiteRenderer._block(f"map $uri $wafc_site_{ident}_ab_scope", scope)
        nets = validators.parse_networks(site.antibot_exempt_ips, "Exempt IPs")
        ip_var = "0"
        if nets:
            ip_var = f"$wafc_site_{ident}_ab_ip"
            lines += NginxSiteRenderer._block(f"geo {ip_var}", ["default 0;"] + [f"{n} 1;" for n in nets])
        # $secure_link: "1" valid pass, "0" expired, "" missing or wrong.
        lines += NginxSiteRenderer._block(f'map "$wafc_site_{ident}_ab_scope:{ip_var}:$secure_link" $wafc_site_{ident}_ab', [
            '"~^1:0:(0)?$" 1;', "default 0;"])
        return lines

    # ---------- server-level parts ----------

    TLS_PROFILES = {
        "intermediate": ["ssl_protocols TLSv1.2 TLSv1.3;",
                         "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                         "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
                         "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;",
                         "ssl_prefer_server_ciphers off;"],
        "modern": ["ssl_protocols TLSv1.3;"],
    }

    def _tls(self, site) -> List[str]:
        lines = list(self.TLS_PROFILES.get(site.tls_profile, self.TLS_PROFILES["intermediate"]))
        lines += ["ssl_session_timeout 1d;", "ssl_session_tickets off;"]
        if site.mtls:
            lines += [f"# Client certificates (mTLS){' for ' + site.mtls_path if site.mtls_path else ''}",
                      f"ssl_client_certificate {SiteAssets.path(site, 'mtls-ca.pem')};",
                      f"ssl_verify_client {'optional' if site.mtls_path else 'on'};",
                      "ssl_verify_depth 3;"]
        return lines

    @staticmethod
    def _bans(site) -> List[str]:
        if not site.bad_behavior:
            return []
        return ["# IPs banned by the bad behavior check", f"include {SiteAssets.path(site, 'bans.conf')};"]

    def _limits(self, site, ident: str) -> List[str]:
        rules = validators.parse_rate_rules(site.rate_rules)
        if not (site.rate_limit or site.conn_limit or rules):
            return []
        lines = ["# Rate limits per visitor IP"]
        if site.rate_limit:
            lines.append(f"limit_req zone=wafc_site_{ident} burst={site.rate_burst} nodelay;")
        for i, rule in enumerate(rules):
            lines.append(f"limit_req zone=wafc_site_{ident}_r{i}" + (f" burst={rule.burst}" if rule.burst else "")
                         + " nodelay;  # " + rule.path)
        if site.conn_limit:
            lines.append(f"limit_conn wafc_site_{ident}_conn {site.conn_limit};")
        return lines + ["limit_req_status 429;", "limit_conn_status 429;"]

    def _headers(self, site, tls: bool) -> List[str]:
        headers = []
        if site.hsts and tls:
            age, _, extra = site.hsts.partition("-")
            value = f"max-age={age}" + ("; includeSubDomains" if "sub" in extra else "") + \
                    ("; preload" if "preload" in extra else "")
            headers.append(("Strict-Transport-Security", value))
        if site.frame_options:
            headers.append(("X-Frame-Options", site.frame_options))
        if site.nosniff:
            headers.append(("X-Content-Type-Options", "nosniff"))
        if site.referrer_policy:
            headers.append(("Referrer-Policy", site.referrer_policy))
        if site.csp.strip():
            headers.append(("Content-Security-Policy", validators.validate_header_value(site.csp, "CSP")))
        if site.permissions_policy.strip():
            headers.append(("Permissions-Policy",
                            validators.validate_header_value(site.permissions_policy, "Permissions-Policy")))
        if not headers:
            return []
        return ["# Security headers"] + [f'add_header {name} "{value}" always;' for name, value in headers]

    CORS_HEADERS = ("Access-Control-Allow-Origin", "Access-Control-Allow-Methods", "Access-Control-Allow-Headers",
                    "Access-Control-Allow-Credentials", "Access-Control-Max-Age")

    def _cors(self, site, ident: str) -> List[str]:
        if not validators.parse_cors_origins(site.cors_origins):
            return []
        lines = ["# CORS: allowed origins get the headers; preflight requests are answered here",
                 f"add_header Access-Control-Allow-Origin $wafc_site_{ident}_cors always;",
                 "add_header Vary Origin always;"]
        methods = validators.validate_token_list(site.cors_methods, "CORS methods")
        headers = validators.validate_token_list(site.cors_headers, "CORS headers")
        if methods:
            lines.append(f'add_header Access-Control-Allow-Methods "{methods}" always;')
        if headers:
            lines.append(f'add_header Access-Control-Allow-Headers "{headers}" always;')
        if site.cors_credentials:
            lines.append("add_header Access-Control-Allow-Credentials true always;")
        lines += ["add_header Access-Control-Max-Age 600 always;",
                  f"if ($wafc_site_{ident}_preflight) {{ return 204; }}"]
        return lines

    @staticmethod
    def _mtls_check(site, ident: str) -> List[str]:
        if not (site.mtls and site.mtls_path):
            return []
        return [f"# Client certificate required under {site.mtls_path}",
                f'set $wafc_mtls "$wafc_site_{ident}_mtls:$ssl_client_verify";',
                'if ($wafc_mtls ~ "^1:(?!SUCCESS$)") { return 403; }']

    def _antibot(self, site, ident: str) -> List[str]:
        if not site.antibot_enabled:
            return []
        from django.conf import settings
        from wafinstaller.sites.antibot import AntibotPass, PREFIX
        secret = site.antibot_secret
        hosts = [h for h in settings.ALLOWED_HOSTS if h and h != "*" and not h.startswith(".")]
        lines = [f"# Bot challenge ({site.get_antibot_display().split(' (')[0]}): the pass cookie is checked here",
                 "secure_link $cookie_wafc_ab,$cookie_wafc_ab_exp;",
                 f"secure_link_md5 {AntibotPass.nginx_expression(secret)};",
                 f"if ($wafc_site_{ident}_ab) {{ rewrite ^ {PREFIX}challenge last; }}", ""]
        lines += self._block(f"location ^~ {PREFIX}", [
            f"proxy_pass {settings.WAFCONTROL_ANTIBOT_UPSTREAM};",
            f"proxy_set_header Host {hosts[0] if hosts else 'localhost'};",
            f"proxy_set_header X-WafC-Site {site.name};",
            f"proxy_set_header X-WafC-Antibot {secret};",
            "proxy_set_header X-WafC-Client-IP $remote_addr;",
            "proxy_set_header X-WafC-URI $request_uri;",
            "proxy_set_header X-Forwarded-Proto $scheme;",
            'proxy_set_header X-Forwarded-For "";',
            'proxy_set_header X-Forwarded-Host "";',  # the panel may trust it (USE_X_FORWARDED_HOST)
            'proxy_set_header Cookie "";',
            "proxy_hide_header Server;",
            "client_max_body_size 16k;",
        ])
        return lines

    def _error_pages(self, site) -> List[str]:
        if not site.error_pages:
            return []
        from wafinstaller.sites.assets import ERROR_CODES
        lines = ["# Error pages with the request ID"]
        lines += [f"error_page {code} /__wafc_error/{code}.html;" for code in ERROR_CODES]
        lines += ["error_page 495 496 /__wafc_error/400.html;"]
        lines += self._block("location ^~ /__wafc_error/", [
            # No `modsecurity off` here: it would stop the blocked request from reaching the audit log.
            "internal;", f"alias {SiteAssets.errors_dir(site)};", "ssi on;", "allow all;"])
        return lines

    def _text_files(self, site) -> List[str]:
        lines = []
        for uri, name, text in (("/robots.txt", "robots.txt", site.robots_txt),
                                ("/.well-known/security.txt", "security.txt", site.security_txt)):
            if text.strip():
                lines += self._block(f"location = {uri}", [f"alias {SiteAssets.path(site, name)};",
                                                           "default_type text/plain;"])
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
        if site.hide_server_version:
            proxy.append("proxy_hide_header X-Powered-By;")
        if validators.parse_cors_origins(site.cors_origins):  # the site's CORS headers replace the backend's
            proxy += [f"proxy_hide_header {h};" for h in self.CORS_HEADERS]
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
            validators.validate_mime_type(site.default_type)
            validators.validate_client_ip(site.client_ip_header, site.trusted_proxies)
            validators.parse_rate_rules(site.rate_rules)
            validators.parse_cors_origins(site.cors_origins)
            validators.validate_token_list(site.cors_methods, "CORS methods")
            validators.validate_token_list(site.cors_headers, "CORS headers")
            if site.mtls:
                if not site.has_tls:
                    raise validators.ValidationError("Client certificates need HTTPS.")
                validators.validate_ca_pem(site.mtls_ca)
                if site.mtls_path:
                    validators.validate_url_path(site.mtls_path, "Client certificate path")
            if site.antibot:
                validators.validate_antibot(site)
            if site.hsts and site.hsts not in dict(site.HSTS_CHOICES):
                raise validators.ValidationError("Unknown HSTS value.")
            for value, choices in ((site.frame_options, site.FRAME_CHOICES), (site.referrer_policy, site.REFERRER_CHOICES)):
                if value not in dict(choices):
                    raise validators.ValidationError(f"Unknown header value '{value}'.")
        except validators.ValidationError as e:
            raise SiteRenderError(f"Site '{site.name}' has an invalid value: {' '.join(e.messages)}") from e
