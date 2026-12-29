"""Active health checks of a site's backend servers.

Open-source nginx only checks passively (max_fails / fail_timeout on real requests). When a site turns the
health check on, WafControl probes every backend on an interval (TCP connect, or an HTTP request with an
expected status). After `health_fails` failed probes in a row a server is written as `down` in the site's
upstream and nginx is reloaded; after `health_passes` good probes in a row it comes back.

If every server would be down, none is marked: nginx then still tries them, which is better than a
certain 502.
"""
import logging
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import timedelta
from typing import Dict, List, Optional, Set

from django.utils import timezone
from django.utils.dateparse import parse_datetime

from wafinstaller.sites import validators

logger = logging.getLogger(__name__)

STATE_AT = "_at"


@dataclass
class ProbeResult:
    ok: bool
    detail: str


class BackendProbe:
    """One probe of one backend server, by the site's health check settings."""

    def __init__(self, site):
        self.site = site

    def run(self, backend: "validators.Backend") -> ProbeResult:
        try:
            if self.site.health_check == self.site.HEALTH_HTTP:
                return self._http(backend)
            return self._tcp(backend)
        except Exception as e:  # never let one server break the run
            return ProbeResult(False, f"{e.__class__.__name__}: {e}"[:200])

    def _tcp(self, backend) -> ProbeResult:
        host, port = self._host_port(backend)
        try:
            with socket.create_connection((host, port), timeout=self.site.health_timeout):
                return ProbeResult(True, f"port {port} open")
        except OSError as e:
            return ProbeResult(False, f"port {port}: {e.strerror or e.__class__.__name__}")

    def _http(self, backend) -> ProbeResult:
        import requests
        url = backend.url.rstrip("/") + (self.site.health_path or "/")
        headers = {"User-Agent": "WafControl-HealthCheck/1.0"}
        if self.site.primary_domain and not self.site.primary_domain.startswith("*"):
            headers["Host"] = self.site.primary_domain
        try:
            response = requests.get(url, headers=headers, timeout=self.site.health_timeout,
                                    allow_redirects=False, verify=False, stream=True,
                                    proxies={"http": None, "https": None})
            response.close()
        except requests.RequestException as e:
            return ProbeResult(False, e.__class__.__name__)
        ok = response.status_code in validators.parse_status_ranges(self.site.health_status)
        return ProbeResult(ok, f"HTTP {response.status_code}")

    @staticmethod
    def _host_port(backend):
        from urllib.parse import urlsplit
        parts = urlsplit(backend.url)
        return parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


class BackendHealth:
    """Keeps a site's health state and decides which servers nginx should skip."""

    def __init__(self, site):
        self.site = site

    def down_urls(self) -> Set[str]:
        """Servers to write as `down`: failed by the health check, unless that would leave none."""
        if not self.site.health_enabled:
            return set()
        state = self.site.health_state or {}
        backends = validators.parse_backends(self.site.backends)
        down = {b.url for b in backends if (state.get(b.url) or {}).get("up") is False}
        usable = [b for b in backends if b.role != validators.ROLE_DOWN]
        if usable and all(b.url in down for b in usable):
            return set()  # all failing: let nginx keep trying instead of a sure 502
        return down

    def is_due(self, now=None) -> bool:
        if not self.site.health_enabled or not self.site.enabled:
            return False
        last = parse_datetime((self.site.health_state or {}).get(STATE_AT) or "")
        now = now or timezone.now()
        return last is None or now - last >= timedelta(seconds=max(self.site.health_interval, 5) - 1)

    def probe(self) -> Dict[str, ProbeResult]:
        backends = [b for b in validators.parse_backends(self.site.backends) if b.role != validators.ROLE_DOWN]
        if not backends:
            return {}
        probe = BackendProbe(self.site)
        with ThreadPoolExecutor(max_workers=min(8, len(backends))) as pool:
            results = list(pool.map(probe.run, backends))
        return {b.url: r for b, r in zip(backends, results)}

    def record(self, results: Dict[str, ProbeResult], now=None) -> Dict[str, dict]:
        """Fold the results into the state (fails/passes in a row) and return the new state."""
        now = (now or timezone.now()).isoformat()
        old = self.site.health_state or {}
        state = {STATE_AT: now}
        for url, result in results.items():
            entry = dict(old.get(url) or {"up": None, "fails": 0, "passes": 0})
            if result.ok:
                entry["passes"], entry["fails"] = entry.get("passes", 0) + 1, 0
                if entry.get("up") is not True and (entry.get("up") is None or entry["passes"] >= self.site.health_passes):
                    entry["up"] = True
            else:
                entry["fails"], entry["passes"] = entry.get("fails", 0) + 1, 0
                if entry.get("up") is not False and entry["fails"] >= self.site.health_fails:
                    entry["up"] = False
            entry.update(detail=result.detail, at=now)
            state[url] = entry
        return state

    def check(self, apply=True) -> Optional[str]:
        """Probe now, save the state, and rewrite the site's file when the set of down servers changed.

        Returns a message when the file was rewritten (or could not be), else None.
        """
        before = self.down_urls()
        self.site.health_state = self.record(self.probe())
        type(self.site).objects.filter(pk=self.site.pk).update(health_state=self.site.health_state)
        after = self.down_urls()
        if not apply or before == after:
            return None
        from wafinstaller.sites.service import SiteConfigError, SiteConfigService
        went_down, came_back = sorted(after - before), sorted(before - after)
        change = "; ".join(filter(None, [f"down: {', '.join(went_down)}" if went_down else "",
                                         f"back: {', '.join(came_back)}" if came_back else ""]))
        try:
            SiteConfigService().apply(self.site)
        except SiteConfigError as e:
            logger.warning("Health check of %s: %s, but the file was not updated: %s", self.site.name, change, e)
            return f"{self.site.name}: {change}; not applied: {e}"
        logger.info("Health check of %s: %s", self.site.name, change)
        return f"{self.site.name}: {change}"


def check_due_sites(now=None) -> List[str]:
    """Run the health check of every site whose interval has passed."""
    from wafinstaller.models import Site
    done = []
    for site in Site.objects.filter(enabled=True, site_type=Site.TYPE_PROXY).exclude(health_check=Site.HEALTH_OFF):
        health = BackendHealth(site)
        if health.is_due(now):
            message = health.check()
            if message:
                done.append(message)
    return done
