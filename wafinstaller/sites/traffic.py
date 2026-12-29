"""Read each site's access log: per-minute traffic statistics and the bad behavior (auto ban) check.

The site's nginx config writes one tab-separated line per request (see NginxSiteRenderer.LOG_FORMAT):
    msec  ip  status  bytes  request_time  method  request_uri  request_id
($request_uri: the path the visitor asked for, also when an error page answered; the query is dropped.)
The reader remembers where it stopped (inode and offset) in `Site.log_state`, and starts over when the
log is rotated.
"""
import ipaddress
import logging
import os
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone as dt_timezone
from typing import Dict, List, Optional

from django.db import transaction
from django.db.models import F
from django.utils import timezone

from wafinstaller.sites import validators
from wafinstaller.sites.assets import SiteAssets

logger = logging.getLogger(__name__)

BLOCKED_STATUSES = {403, 429, 444}
TOP_KEEP = 20


@dataclass
class LogEntry:
    ts: float
    ip: str
    status: int
    bytes_sent: int
    request_time: float
    method: str
    uri: str
    request_id: str

    @classmethod
    def parse(cls, line: str) -> Optional["LogEntry"]:
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 8:
            return None
        try:
            return cls(float(parts[0]), parts[1], int(parts[2]), int(parts[3] or 0),
                       float(parts[4] or 0), parts[5][:16], parts[6].split("?", 1)[0][:512], parts[7][:64])
        except ValueError:
            return None


class AccessLogReader:
    """New lines of a site's access log since the last read."""

    MAX_BYTES = 32 * 1024 * 1024  # per run; the rest is read next time

    def read(self, site) -> List[LogEntry]:
        path = SiteAssets.log_path(site)
        state = dict(site.log_state or {})
        try:
            st = os.stat(path)
        except OSError:
            return []
        offset = state.get("offset", 0)
        if state.get("inode") != st.st_ino or st.st_size < offset:
            offset = 0  # new or rotated file
        entries = []
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read(self.MAX_BYTES)
        end = data.rfind(b"\n")
        if end < 0:
            data = b""
        else:
            data = data[:end + 1]
        for line in data.decode("utf-8", "replace").splitlines():
            entry = LogEntry.parse(line)
            if entry:
                entries.append(entry)
        state.update(inode=st.st_ino, offset=offset + len(data))
        site.log_state = state
        return entries


class TrafficRecorder:
    """Adds entries to the per-minute SiteTraffic rows."""

    def record(self, site, entries: List[LogEntry]) -> int:
        from wafinstaller.models import SiteTraffic
        buckets: Dict[datetime, dict] = defaultdict(lambda: {
            "requests": 0, "status_2xx": 0, "status_3xx": 0, "status_4xx": 0, "status_5xx": 0,
            "blocked": 0, "bytes_sent": 0, "time_total": 0.0, "ips": Counter(), "paths": Counter()})
        for e in entries:
            minute = datetime.fromtimestamp(int(e.ts) // 60 * 60, tz=dt_timezone.utc)
            b = buckets[minute]
            b["requests"] += 1
            klass = e.status // 100
            if 2 <= klass <= 5:
                b[f"status_{klass}xx"] += 1
            if e.status in BLOCKED_STATUSES:
                b["blocked"] += 1
            b["bytes_sent"] += e.bytes_sent
            b["time_total"] += e.request_time
            b["ips"][e.ip] += 1
            b["paths"][e.uri] += 1
        for minute, b in buckets.items():
            ips, paths = b.pop("ips"), b.pop("paths")
            with transaction.atomic():
                row, created = SiteTraffic.objects.select_for_update().get_or_create(
                    site=site, minute=minute, defaults={**b, "top_ips": dict(ips.most_common(TOP_KEEP)),
                                                        "top_paths": dict(paths.most_common(TOP_KEEP))})
                if not created:
                    SiteTraffic.objects.filter(pk=row.pk).update(**{k: F(k) + v for k, v in b.items()})
                    row.top_ips = dict((Counter(row.top_ips) + ips).most_common(TOP_KEEP))
                    row.top_paths = dict((Counter(row.top_paths) + paths).most_common(TOP_KEEP))
                    row.save(update_fields=["top_ips", "top_paths"])
        return len(entries)


class BadBehaviorGuard:
    """Bans an IP that gets too many of the chosen error statuses within the period."""

    def __init__(self, site):
        self.site = site
        self.statuses = set(validators.parse_status_list(site.bb_statuses or "400"))
        self.exempt = [ipaddress.ip_network(n) for n in validators.parse_networks(site.bb_exempt, "Exempt")]

    def is_exempt(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return any(addr in net for net in self.exempt)

    def process(self, entries: List[LogEntry], now: Optional[datetime] = None) -> List[str]:
        """Count bad responses per IP (fixed window); returns the IPs banned now."""
        from wafinstaller.models import BannedIp
        now = now or timezone.now()
        state = dict(self.site.log_state or {})
        counters = {ip: v for ip, v in (state.get("bb") or {}).items() if v[0] > now.timestamp() - self.site.bb_period}
        banned_now = set(BannedIp.objects.filter(site=self.site, until__gt=now).values_list("ip", flat=True))
        new = []
        for e in entries:
            if e.status not in self.statuses or e.ip in banned_now or self.is_exempt(e.ip):
                continue
            start, count = counters.get(e.ip, (e.ts, 0))
            if e.ts - start > self.site.bb_period:
                start, count = e.ts, 0
            count += 1
            counters[e.ip] = [start, count]
            if count >= self.site.bb_threshold:
                BannedIp.objects.update_or_create(site=self.site, ip=e.ip, defaults={
                    "until": now + timedelta(seconds=self.site.bb_ban_time),
                    "reason": f"{count} responses with status {', '.join(map(str, sorted(self.statuses)))[:80]} "
                              f"in {self.site.bb_period} s"})
                banned_now.add(e.ip)
                counters.pop(e.ip, None)
                new.append(e.ip)
        state["bb"] = counters
        self.site.log_state = state
        return new


class BanList:
    """Keeps the site's bans.conf in step with the active bans; tests and reloads nginx on change."""

    def __init__(self, service=None):
        from wafinstaller.sites.service import SiteConfigService
        self.service = service or SiteConfigService()

    def expire(self, now=None) -> List[int]:
        from wafinstaller.models import BannedIp
        expired = BannedIp.objects.filter(until__lte=now or timezone.now())
        site_ids = sorted(set(expired.values_list("site_id", flat=True)))
        expired.delete()
        return site_ids

    def sync(self, site) -> Optional[str]:
        from wafinstaller.models import BannedIp
        from wafinstaller.sites.service import SiteConfigError, config_lock
        ips = list(BannedIp.objects.filter(site=site, until__gt=timezone.now()).values_list("ip", flat=True)) \
            if site.bad_behavior else []
        path = SiteAssets.path(site, "bans.conf")
        with config_lock(self.service.lock_path):
            try:
                with open(path) as f:
                    previous = f.read()
            except OSError:
                previous = None
            SiteAssets().write_bans(site, ips)
            with open(path) as f:
                if f.read() == previous:
                    return None
            ok, output = self.service.manager.test_config()
            if not ok:
                if previous is not None:
                    with open(path, "w") as f:
                        f.write(previous)
                raise SiteConfigError(f"Ban list rejected by the config test: {output[:500]}")
            self.service.manager.reload()
        return f"{site.name}: {len(ips)} banned IP(s)"


def process_all_sites(now=None) -> List[str]:
    """Read every site's new log lines: statistics, bans, ban expiry."""
    from wafinstaller.models import Site
    from wafinstaller.sites.service import SiteConfigError
    now = now or timezone.now()
    reader, recorder, bans = AccessLogReader(), TrafficRecorder(), BanList()
    to_sync = set(bans.expire(now))
    done = []
    for site in Site.objects.filter(enabled=True):
        entries = reader.read(site)
        if entries:
            recorder.record(site, entries)
        if site.bad_behavior and entries:
            new = BadBehaviorGuard(site).process(entries, now)
            if new:
                to_sync.add(site.pk)
                done.append(f"{site.name}: banned {', '.join(new)}")
        Site.objects.filter(pk=site.pk).update(log_state=site.log_state)
    for site in Site.objects.filter(pk__in=to_sync):
        try:
            message = bans.sync(site)
        except SiteConfigError as e:
            logger.warning("%s", e)
            message = str(e)
        if message:
            done.append(message)
    return done
