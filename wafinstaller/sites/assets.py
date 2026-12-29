"""Files a site's nginx config points to, kept next to it in /etc/nginx/wafcontrol/sites/<name>/.

- errors/<code>.html   branded error pages (with the request ID, via SSI)
- robots.txt, security.txt
- mtls-ca.pem          CA that signs the client certificates (mTLS)
- selfsigned.crt/.key  self-signed certificate (generated, renewed before it expires)
- bans.conf            `deny <ip>;` of the IPs banned by the bad behavior check

They are written before the config test, so `nginx -t` sees what the new config needs.
"""
import html
import ipaddress
import os
import shutil
from datetime import datetime, timedelta, timezone as dt_timezone
from typing import Iterable, List, Tuple

ERROR_CODES = {
    400: ("Bad request", "The server could not understand this request."),
    403: ("Access denied", "This request was blocked by the website's security rules."),
    404: ("Page not found", "The page you are looking for does not exist."),
    429: ("Too many requests", "You sent too many requests in a short time. Please wait a moment and try again."),
    500: ("Server error", "Something went wrong on our side."),
    502: ("Service unavailable", "The website is not answering right now. Please try again in a few minutes."),
    503: ("Service unavailable", "The website is temporarily unavailable. Please try again in a few minutes."),
    504: ("Gateway timeout", "The website took too long to answer. Please try again."),
}

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{code} {title}</title>
<style>
  body {{ margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
         font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
         background: linear-gradient(135deg, #0f2747, #1f5ea8); color: #0f2747; }}
  .box {{ background: #fff; border-radius: 12px; padding: 40px 48px; max-width: 520px; margin: 24px;
          box-shadow: 0 10px 40px rgba(0, 0, 0, .25); text-align: center; }}
  .code {{ font-size: 64px; font-weight: 700; color: #1f5ea8; line-height: 1; }}
  h1 {{ font-size: 22px; margin: 12px 0 8px; }}
  p {{ color: #445; line-height: 1.5; margin: 8px 0; }}
  .id {{ margin-top: 20px; font-size: 13px; color: #667; }}
  code {{ background: #eef3fa; padding: 2px 6px; border-radius: 4px; color: #0f2747; }}
</style>
</head>
<body>
<div class="box">
  <div class="code">{code}</div>
  <h1>{title}</h1>
  <p>{message}</p>
  {contact}
  <p class="id">Request ID: <code><!--# echo var="request_id" default="-" --></code></p>
</div>
</body>
</html>
"""


class SiteAssets:
    BASE_DIR = "/etc/nginx/wafcontrol/sites"
    LOG_DIR = "/var/log/nginx"
    SELFSIGNED_DAYS = 365
    RENEW_BEFORE = timedelta(days=30)

    # ---------- paths ----------

    @classmethod
    def folder(cls, site) -> str:
        return os.path.join(cls.BASE_DIR, site.name)

    @classmethod
    def path(cls, site, name: str) -> str:
        return os.path.join(cls.folder(site), name)

    @classmethod
    def errors_dir(cls, site) -> str:
        return cls.path(site, "errors") + "/"

    @classmethod
    def log_path(cls, site) -> str:
        return os.path.join(cls.LOG_DIR, f"wafc-site-{site.name}.access.log")

    @classmethod
    def selfsigned_paths(cls, site) -> Tuple[str, str]:
        return cls.path(site, "selfsigned.crt"), cls.path(site, "selfsigned.key")

    # ---------- write ----------

    def write(self, site) -> List[str]:
        """Write every file the site's config needs; returns notes for the user."""
        os.makedirs(self.folder(site), exist_ok=True)
        notes = []
        if site.error_pages:
            self._error_pages(site)
        self._text(site, "robots.txt", site.robots_txt)
        self._text(site, "security.txt", site.security_txt)
        self._text(site, "mtls-ca.pem", site.mtls_ca if site.mtls else "")
        if not os.path.exists(self.path(site, "bans.conf")):
            self.write_bans(site, [])
        if site.tls_mode == site.TLS_SELFSIGNED and self._selfsigned_due(site):
            self._selfsigned(site)
            notes.append("A self-signed certificate was created (browsers will warn about it).")
        return notes

    def remove(self, site) -> None:
        shutil.rmtree(self.folder(site), ignore_errors=True)

    def write_bans(self, site, ips: Iterable[str]) -> str:
        lines = ["# Managed by OWASP WafControl - IPs banned by the bad behavior check. Do not edit."]
        for ip in sorted(set(ips)):
            lines.append(f"deny {ipaddress.ip_address(ip)};")  # re-parsed: only a valid address is written
        path = self.path(site, "bans.conf")
        os.makedirs(self.folder(site), exist_ok=True)
        self._atomic(path, "\n".join(lines) + "\n", mode=0o644)
        return path

    # ---------- parts ----------

    def _error_pages(self, site) -> None:
        folder = self.errors_dir(site)
        os.makedirs(folder, exist_ok=True)
        contact = ""
        if site.error_contact.strip():
            contact = f"<p>Need help? Contact {html.escape(site.error_contact.strip())} and give the request ID.</p>"
        for code, (title, message) in ERROR_CODES.items():
            page = PAGE.format(code=code, title=html.escape(title), message=html.escape(message), contact=contact)
            self._atomic(os.path.join(folder, f"{code}.html"), page, mode=0o644)

    def _text(self, site, name: str, content: str) -> None:
        path = self.path(site, name)
        content = (content or "").strip()
        if content:
            self._atomic(path, content.replace("\r\n", "\n") + "\n", mode=0o644)
        elif os.path.exists(path):
            os.remove(path)

    def _selfsigned_due(self, site) -> bool:
        cert_path, key_path = self.selfsigned_paths(site)
        if not (os.path.isfile(cert_path) and os.path.isfile(key_path)):
            return True
        try:
            from cryptography import x509
            with open(cert_path, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())
            names = set(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                        .get_values_for_type(x509.DNSName))
        except Exception:
            return True
        expires = cert.not_valid_after_utc
        return names != set(site.domain_list) or expires - datetime.now(dt_timezone.utc) < self.RENEW_BEFORE

    def _selfsigned(self, site) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, site.primary_domain[:64]),
                          x509.NameAttribute(NameOID.ORGANIZATION_NAME, "WafControl self-signed")])
        now = datetime.now(dt_timezone.utc)
        cert = (x509.CertificateBuilder()
                .subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5))
                .not_valid_after(now + timedelta(days=self.SELFSIGNED_DAYS))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(d) for d in site.domain_list]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(key, hashes.SHA256()))
        cert_path, key_path = self.selfsigned_paths(site)
        self._atomic(key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()).decode(), mode=0o600)
        self._atomic(cert_path, cert.public_bytes(serialization.Encoding.PEM).decode(), mode=0o644)

    @staticmethod
    def _atomic(path: str, content: str, mode: int) -> None:
        tmp = f"{path}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w") as f:
            f.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
