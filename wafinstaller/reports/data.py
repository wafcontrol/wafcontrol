from dataclasses import dataclass, field
from datetime import timedelta
from typing import List, Tuple

from django.db.models import Count, Q
from django.db.models.functions import TruncDay, TruncHour

from wafinstaller.models import Attack
from wafinstaller.reports.period import ReportPeriod

SEVERITY_LABELS = {0: "Info", 1: "Low", 2: "Medium", 3: "High"}
STATUS_ORDER = ["Blocked", "Critical", "High", "Medium", "Low"]

Row = Tuple[str, int]


@dataclass
class ReportData:
    """Everything a report shows, computed from the Attack table for one period."""
    period: ReportPeriod
    total: int = 0
    unique_ips: int = 0
    countries: int = 0
    blocked: int = 0
    by_status: List[Row] = field(default_factory=list)
    by_severity: List[Row] = field(default_factory=list)
    timeline: List[Tuple[object, int]] = field(default_factory=list)   # (local datetime, count)
    timeline_hourly: bool = False
    top_ips: List[Tuple[str, str, int]] = field(default_factory=list)  # (ip, country, count)
    top_countries: List[Row] = field(default_factory=list)
    top_rules: List[Tuple[str, str, int]] = field(default_factory=list)  # (rule_id, message, count)
    top_hosts: List[Row] = field(default_factory=list)
    top_uris: List[Row] = field(default_factory=list)
    latest_serious: list = field(default_factory=list)  # Attack rows (Critical / High / Blocked)


class ReportDataCollector:
    TOP = 10
    LATEST = 25

    def __init__(self, period: ReportPeriod):
        self.period = period
        self.qs = Attack.objects.filter(timestamp__gte=period.start, timestamp__lt=period.end)

    def collect(self) -> ReportData:
        qs, top = self.qs, self.TOP
        data = ReportData(period=self.period)
        data.total = qs.count()
        if not data.total:
            return data
        data.unique_ips = qs.exclude(ip__isnull=True).values("ip").distinct().count()
        data.countries = qs.exclude(country__in=["", "-"]).values("country").distinct().count()
        data.blocked = qs.filter(status="Blocked").count()

        status = dict(qs.values_list("status").annotate(n=Count("id")))
        data.by_status = [(s, status.pop(s)) for s in STATUS_ORDER if s in status] + sorted(status.items())
        data.by_severity = [(SEVERITY_LABELS.get(s, str(s)), n) for s, n in
                            qs.values_list("severity").annotate(n=Count("id")).order_by("-severity")]

        data.timeline_hourly = self.period.span <= timedelta(days=2)
        trunc = (TruncHour if data.timeline_hourly else TruncDay)("timestamp", tzinfo=self.period.tz)
        data.timeline = list(qs.annotate(t=trunc).values_list("t").annotate(n=Count("id")).order_by("t"))

        data.top_ips = [(str(ip), country or "-", n) for ip, country, n in
                        qs.exclude(ip__isnull=True).values_list("ip", "country")
                        .annotate(n=Count("id")).order_by("-n")[:top]]
        data.top_countries = list(qs.exclude(country__in=["", "-"]).values_list("country")
                                  .annotate(n=Count("id")).order_by("-n")[:top])
        data.top_rules = []
        for rule_id, n in qs.values_list("rule_id").annotate(n=Count("id")).order_by("-n")[:top]:
            message = qs.filter(rule_id=rule_id).values_list("message", flat=True).first() or ""
            data.top_rules.append((rule_id, message, n))
        data.top_hosts = list(qs.exclude(host__isnull=True).exclude(host="").values_list("host")
                              .annotate(n=Count("id")).order_by("-n")[:top])
        data.top_uris = list(qs.values_list("uri").annotate(n=Count("id")).order_by("-n")[:top])
        data.latest_serious = list(qs.filter(Q(status__in=["Critical", "Blocked"]) | Q(severity__gte=3))
                                   .order_by("-timestamp")[:self.LATEST])
        return data
