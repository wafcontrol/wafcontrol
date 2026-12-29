"""Let's Encrypt certificates for managed sites, through certbot in webroot mode.

certbot only writes the challenge file into ACME_ROOT and the certificate into its
own folder: it never edits nginx files, so the generated site config stays the only
source of the site's nginx settings.
"""
import os
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

from django.conf import settings

ACME_ROOT = "/var/lib/wafcontrol/acme"
RENEW_BEFORE = timedelta(days=30)
EMAIL_SETTING = "LetsEncryptEmail"


class AcmeError(Exception):
    """A certificate could not be obtained or renewed."""


class LetsEncryptClient:
    """Thin wrapper around the certbot command line."""

    def __init__(self, certbot: Optional[str] = None, server: Optional[str] = None,
                 config_dir: Optional[str] = None, timeout: int = 90):
        self.certbot = certbot or getattr(settings, "WAFCONTROL_CERTBOT", "") or shutil.which("certbot") or ""
        # Empty = Let's Encrypt production. A test server (staging, Pebble) can be set in settings.
        self.server = server if server is not None else getattr(settings, "WAFCONTROL_ACME_SERVER", "")
        self.config_dir = config_dir or getattr(settings, "WAFCONTROL_CERTBOT_DIR", "") or "/etc/letsencrypt"
        self.timeout = timeout

    # ---------- state ----------

    def is_available(self) -> bool:
        return bool(self.certbot) and os.access(self.certbot, os.X_OK)

    @staticmethod
    def cert_name(site) -> str:
        return f"wafc-{site.name}"

    def paths(self, site) -> Tuple[str, str]:
        live = os.path.join(self.config_dir, "live", self.cert_name(site))
        return os.path.join(live, "fullchain.pem"), os.path.join(live, "privkey.pem")

    def certificate(self, site):
        """The site's certificate as a cryptography x509 object, or None."""
        from cryptography import x509
        fullchain, key = self.paths(site)
        if not (os.path.isfile(fullchain) and os.path.isfile(key)):
            return None
        try:
            with open(fullchain, "rb") as f:
                return x509.load_pem_x509_certificate(f.read())
        except (OSError, ValueError):
            return None

    def expires_at(self, site) -> Optional[datetime]:
        cert = self.certificate(site)
        return cert.not_valid_after_utc if cert else None

    def names(self, site) -> List[str]:
        from cryptography import x509
        cert = self.certificate(site)
        if cert is None:
            return []
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            return [n.lower() for n in san.get_values_for_type(x509.DNSName)]
        except x509.ExtensionNotFound:
            return []

    def covers(self, site) -> bool:
        """True when the certificate exists, names every domain and is not due for renewal."""
        expires = self.expires_at(site)
        if expires is None or expires - datetime.now(timezone.utc) < RENEW_BEFORE:
            return False
        return set(site.domain_list) <= set(self.names(site))

    # ---------- actions ----------

    def obtain(self, site, email: str = "") -> str:
        """Request (or replace) the site's certificate. The challenge must already be served."""
        if not self.is_available():
            raise AcmeError("certbot is not installed. Install it first, e.g. apt install certbot.")
        os.makedirs(os.path.join(ACME_ROOT, ".well-known", "acme-challenge"), exist_ok=True)
        cmd = [
            self.certbot, "certonly", "--webroot", "-w", ACME_ROOT,
            "--cert-name", self.cert_name(site), "--non-interactive", "--agree-tos",
            "--config-dir", self.config_dir,
            "--deploy-hook", "nginx -s reload",
        ]
        cmd += ["-m", email] if email else ["--register-unsafely-without-email"]
        if self.server:
            cmd += ["--server", self.server]
        for domain in site.domain_list:
            cmd += ["-d", domain]
        output = self._run(cmd)
        if self.certificate(site) is None:
            raise AcmeError(f"certbot finished but no certificate was found.\n{output}")
        return "Let's Encrypt certificate issued."

    def renew(self) -> str:
        """Renew every certificate that is due (run daily; certbot skips the others)."""
        if not self.is_available():
            return "certbot is not installed."
        cmd = [self.certbot, "renew", "--non-interactive", "--quiet", "--config-dir", self.config_dir,
               "--deploy-hook", "nginx -s reload"]
        if self.server:
            cmd += ["--server", self.server]
        return self._run(cmd) or "Certificates checked."

    def _run(self, cmd) -> str:
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                  timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired:
            raise AcmeError(f"certbot did not finish within {self.timeout} seconds.")
        except OSError as e:
            raise AcmeError(f"certbot could not be started: {e}")
        output = (proc.stdout or "").strip()
        if proc.returncode != 0:
            raise AcmeError(self.explain(output))
        return output

    @staticmethod
    def explain(output: str) -> str:
        """Keep the lines of certbot's output that say why validation failed."""
        lines = output.splitlines()
        keep = []
        for i, line in enumerate(lines):
            if re.match(r"\s*(Domain|Type|Detail|Hint|Error)", line):
                keep.append(line.strip())
            elif line.strip().startswith("An unexpected error occurred"):
                # certbot prints the cause on the next line
                keep += [l.strip() for l in lines[i:i + 2] if l.strip()]
        hint = ("Check that every domain points to this server and that port 80 is reachable "
                "from the internet.")
        text = "\n".join(keep) if keep else "\n".join(output.splitlines()[-6:])
        return f"Let's Encrypt could not issue the certificate:\n{text}\n{hint}"
