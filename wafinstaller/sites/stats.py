"""Traffic report of one site from its per-minute SiteTraffic rows (for the Traffic page)."""
from collections import Counter
from datetime import datetime, timezone as dt_timezone
from typing import Dict, List


def human_bytes(value: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value} B"


class TrafficReport:
    TOP = 10

    def __init__(self, site, since: datetime, step_seconds: int):
        from wafinstaller.models import SiteTraffic
        self.site = site
        self.since = since
        self.step = step_seconds
        self.rows = list(SiteTraffic.objects.filter(site=site, minute__gte=since).order_by("minute"))

    def summary(self) -> Dict:
        total = sum(r.requests for r in self.rows)
        blocked = sum(r.blocked for r in self.rows)
        s4 = sum(r.status_4xx for r in self.rows)
        s5 = sum(r.status_5xx for r in self.rows)
        sent = sum(r.bytes_sent for r in self.rows)
        time_total = sum(r.time_total for r in self.rows)
        ips, paths = Counter(), Counter()
        for r in self.rows:
            ips.update(r.top_ips or {})
            paths.update(r.top_paths or {})
        pct = (lambda n: round(100.0 * n / total, 1) if total else 0)
        return {
            "requests": total, "blocked": blocked, "blocked_pct": pct(blocked),
            "status_4xx": s4, "status_5xx": s5, "errors_pct": pct(s4 + s5), "server_errors_pct": pct(s5),
            "bandwidth": human_bytes(sent), "avg_ms": round(1000 * time_total / total) if total else 0,
            "top_ips": ips.most_common(self.TOP), "top_paths": paths.most_common(self.TOP),
            "has_data": bool(self.rows),
        }

    def series(self) -> Dict[str, List]:
        """Values per step for the chart, with empty steps filled with zero."""
        start = int(self.since.timestamp()) // self.step * self.step
        end = int(datetime.now(dt_timezone.utc).timestamp()) // self.step * self.step
        keys = list(range(start, end + 1, self.step))
        index = {k: i for i, k in enumerate(keys)}
        names = ("status_2xx", "status_3xx", "status_4xx", "status_5xx", "blocked")
        data = {n: [0] * len(keys) for n in names}
        times, counts = [0.0] * len(keys), [0] * len(keys)
        for r in self.rows:
            i = index.get(int(r.minute.timestamp()) // self.step * self.step)
            if i is None:
                continue
            for n in names:
                data[n][i] += getattr(r, n)
            times[i] += r.time_total
            counts[i] += r.requests
        data["avg_ms"] = [round(1000 * t / c) if c else None for t, c in zip(times, counts)]  # gap, not 0 ms
        data["x"] = [k * 1000 for k in keys]  # milliseconds for the chart
        return data
