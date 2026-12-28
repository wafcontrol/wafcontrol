"""Write a site's generated config safely: write, test, reload, or restore the old file."""
import difflib
import fcntl
import hashlib
import os
import re
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterable, List, Optional

from django.utils import timezone

from wafinstaller.helper.server_conf import NginxConfManager, ServerConfManager
from wafinstaller.sites.renderer import NginxSiteRenderer, SiteRenderer, SiteRenderError

FILE_PREFIX = "wafc-site-"
MANAGED_PREFIX = "# Managed by OWASP WafControl"
PANEL_VHOST = "wafcontrol.conf"
LOCK_PATH = os.path.join(tempfile.gettempdir(), "wafcontrol-site-config.lock")


class SiteConfigError(Exception):
    """A site config could not be applied; nothing was changed on disk."""


class SiteDriftError(SiteConfigError):
    """The file on disk was edited outside the panel since WafControl last wrote it."""


@dataclass
class Preview:
    content: str
    current: Optional[str]
    diff: str
    drifted: bool

    @property
    def changed(self) -> bool:
        return self.content != (self.current or "")


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def is_managed(content: Optional[str]) -> bool:
    return bool(content) and content.lstrip().startswith(MANAGED_PREFIX)


@contextmanager
def config_lock(path: str = LOCK_PATH):
    """One config change at a time, so two admins cannot interleave write/test/restore."""
    with open(path, "a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


class SiteConfigService:
    """Applies Sites to one web server (nginx for now)."""

    def __init__(self, manager: Optional[ServerConfManager] = None, renderer: Optional[SiteRenderer] = None,
                 lock_path: str = LOCK_PATH):
        self.manager = manager or NginxConfManager()
        self.renderer = renderer or NginxSiteRenderer()
        self.lock_path = lock_path

    # ---------- read ----------

    def path_for(self, site) -> str:
        return os.path.join(self.manager.conf_dir, f"{FILE_PREFIX}{site.name}.conf")

    def current(self, site) -> Optional[str]:
        path = self.path_for(site)
        if not os.path.isfile(path):
            return None
        with open(path) as f:
            return f.read()

    def render(self, site, ip_lists: Optional[Iterable] = None) -> str:
        if ip_lists is None:
            ip_lists = site.ip_lists.all() if site.pk else []
        try:
            return self.renderer.render(site, ip_lists)
        except SiteRenderError as e:
            raise SiteConfigError(str(e)) from e

    def is_drifted(self, site, current: Optional[str] = None) -> bool:
        """True when the file exists but is not what WafControl last wrote."""
        current = self.current(site) if current is None else current
        if current is None:
            return False
        if not is_managed(current):
            return True
        return bool(site.applied_hash) and sha256(current) != site.applied_hash

    def preview(self, site, ip_lists: Optional[Iterable] = None) -> Preview:
        content = self.render(site, ip_lists) if site.enabled else ""
        current = self.current(site)
        name = os.path.basename(self.path_for(site))
        diff = "".join(difflib.unified_diff(
            (current or "").splitlines(keepends=True), content.splitlines(keepends=True),
            fromfile=f"{name} (on disk)" if current is not None else "(no file yet)",
            tofile=f"{name} (new)" if content else "(file removed: site disabled)",
        ))
        return Preview(content=content, current=current, diff=diff,
                       drifted=bool(site.pk) and self.is_drifted(site, current))

    # ---------- write ----------

    def apply(self, site, force: bool = False) -> str:
        """Write the site's file (or remove it when disabled), test, reload.

        On a failed test the previous file is restored and SiteConfigError is raised.
        Saves the hash of what was written on the site.
        """
        if not self.manager.is_installed():
            raise SiteConfigError(f"{self.manager.label} is not installed on this server.")
        content = self.render(site) if site.enabled else None
        with config_lock(self.lock_path):
            current = self.current(site)
            if current is not None and not is_managed(current):
                raise SiteConfigError(
                    f"{os.path.basename(self.path_for(site))} exists and was not created by WafControl. "
                    f"Rename or remove it in Nginx Config first.")
            if not force and self.is_drifted(site, current):
                raise SiteDriftError(
                    "The file on disk was edited outside the panel since WafControl last wrote it. "
                    "Review the difference and tick 'Overwrite manual changes' to replace it.")
            if content == current:
                message = "No change to the config file."
            else:
                self._write(site, content)
                ok, output = self.manager.test_config()
                if not ok:
                    self._write(site, current)
                    raise SiteConfigError(f"{self.manager.label} config test failed, nothing was changed:\n"
                                          f"{self._trim(output)}")
                message = self.manager.reload()
        site.applied_hash = sha256(content) if content else ""
        site.applied_at = timezone.now()
        if site.pk:
            type(site).objects.filter(pk=site.pk).update(applied_hash=site.applied_hash, applied_at=site.applied_at)
        return message

    def remove(self, site) -> str:
        """Delete the site's file (if WafControl owns it), test and reload."""
        with config_lock(self.lock_path):
            current = self.current(site)
            if current is None:
                return "No config file to remove."
            if not is_managed(current):
                raise SiteConfigError("The config file was not created by WafControl; it was left in place.")
            self._write(site, None)
            ok, output = self.manager.test_config()
            if not ok:
                self._write(site, current)
                raise SiteConfigError(f"{self.manager.label} config test failed, the file was kept:\n"
                                      f"{self._trim(output)}")
            return self.manager.reload()

    # ---------- internals ----------

    def _write(self, site, content: Optional[str]) -> None:
        path = self.path_for(site)
        try:
            if content is None:
                if os.path.isfile(path):
                    os.remove(path)
                return
            tmp = f"{path}.tmp"
            with open(tmp, "w") as f:
                f.write(content)
            os.replace(tmp, path)
        except OSError as e:
            raise SiteConfigError(f"Cannot write {path}: {e}") from e

    @staticmethod
    def _trim(output: str, limit: int = 2000) -> str:
        return output if len(output) <= limit else output[:limit] + "\n..."


# -------------------------
# Files that are not managed sites
# -------------------------

class SiteInventory:
    """What else lives in the server's config folder."""

    SERVER_NAME_RE = re.compile(r"^\s*server_name\s+([^;]+);", re.M)

    def __init__(self, manager: Optional[ServerConfManager] = None):
        self.manager = manager or NginxConfManager()

    def _read(self, name: str) -> str:
        try:
            with open(os.path.join(self.manager.conf_dir, name)) as f:
                return f.read()
        except OSError:
            return ""

    def managed_names(self) -> List[str]:
        """Files WafControl generates (sites, geo lists): shown read-only in the text editor."""
        if not self.manager.dir_exists():
            return []
        return [f.name for f in self.manager.list_files() if is_managed(self._read(f.name)[:200])]

    def unmanaged_files(self):
        """Hand-written files, without the panel's own vhost."""
        if not self.manager.dir_exists():
            return []
        managed = set(self.managed_names())
        return [f for f in self.manager.list_files() if f.name not in managed and f.name != PANEL_VHOST]

    def panel_server_names(self) -> List[str]:
        """Host names the panel answers on: no site may claim them."""
        text = self._read(PANEL_VHOST)
        names = []
        for match in self.SERVER_NAME_RE.finditer(text):
            names += [n.lower() for n in match.group(1).split() if n not in ("_", "localhost")]
        return names
