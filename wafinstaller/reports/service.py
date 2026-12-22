import logging
import re
from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from wafinstaller.helper.mail import MailError, MailService
from wafinstaller.models import ReportSchedule
from wafinstaller.reports.data import ReportData, ReportDataCollector
from wafinstaller.reports.pdf import PdfReportRenderer
from wafinstaller.reports.period import ReportPeriod, next_run_after

logger = logging.getLogger(__name__)


@dataclass
class BuiltReport:
    filename: str
    pdf: bytes
    data: ReportData


class ReportService:
    """Builds report PDFs and emails them on each schedule's interval."""

    # ---------- build ----------

    @staticmethod
    def period_for(schedule: ReportSchedule, end: Optional[datetime] = None) -> ReportPeriod:
        return ReportPeriod.ending_at(end or timezone.now(), schedule.interval_value,
                                      schedule.interval_unit, schedule.timezone)

    @classmethod
    def build(cls, schedule: ReportSchedule, end: Optional[datetime] = None) -> BuiltReport:
        period = cls.period_for(schedule, end)
        data = ReportDataCollector(period).collect()
        pdf = PdfReportRenderer(data, schedule.name, getattr(settings, "APP_VERSION", "")).render()
        slug = re.sub(r"[^A-Za-z0-9_-]+", "-", schedule.name).strip("-") or "report"
        stamp = period.local(period.end).strftime("%Y%m%d-%H%M")
        return BuiltReport(f"wafcontrol-{slug}-{stamp}.pdf", pdf, data)

    # ---------- send ----------

    @staticmethod
    def _body(schedule: ReportSchedule, data: ReportData) -> str:
        lines = [
            f"WafControl attack report: {schedule.name}",
            f"Period: {data.period.label()}",
            "",
            f"Attacks:    {data.total:,}",
            f"Blocked:    {data.blocked:,}",
            f"Unique IPs: {data.unique_ips:,}",
            f"Countries:  {data.countries:,}",
        ]
        if data.top_ips:
            ip, country, n = data.top_ips[0]
            lines.append(f"Top source: {ip} ({country}), {n:,} attacks")
        lines += ["", "The full report is attached (PDF).", "",
                  f"Sent every {schedule.interval_label} by OWASP WafControl."]
        return "\n".join(lines)

    @classmethod
    def send(cls, schedule: ReportSchedule, end: Optional[datetime] = None,
             recipients: Optional[List[str]] = None) -> BuiltReport:
        """Build and email the report; records the outcome on the schedule. Raises MailError."""
        report = cls.build(schedule, end)
        period = report.data.period
        subject = (f"[WafControl] {schedule.name}: {report.data.total:,} attacks, "
                   f"{period.local(period.start):%Y-%m-%d} to {period.local(period.end):%Y-%m-%d}")
        try:
            MailService.send(subject, cls._body(schedule, report.data), recipients or schedule.recipient_list,
                             attachments=[(report.filename, report.pdf, "application/pdf")])
        except MailError as e:
            cls._record(schedule, ReportSchedule.STATUS_FAILED, str(e))
            raise
        cls._record(schedule, ReportSchedule.STATUS_SENT, "")
        return report

    @staticmethod
    def _record(schedule: ReportSchedule, status: str, error: str) -> None:
        schedule.last_run = timezone.now()
        schedule.last_status = status
        schedule.last_error = error
        ReportSchedule.objects.filter(pk=schedule.pk).update(
            last_run=schedule.last_run, last_status=status, last_error=error)

    # ---------- scheduler ----------

    @classmethod
    def run_due(cls, now: Optional[datetime] = None) -> str:
        """Send every enabled report whose next_run has passed (called by Celery beat)."""
        now = now or timezone.now()
        sent = failed = 0
        for pk in ReportSchedule.objects.filter(enabled=True, next_run__lte=now).values_list("pk", flat=True):
            schedule = cls._claim(pk, now)
            if schedule is None:
                continue  # another worker took it, or it was changed meanwhile
            try:
                # The report covers the interval ending at its scheduled time, even if it runs late.
                cls.send(schedule, end=schedule._due)
                sent += 1
            except MailError as e:
                failed += 1
                logger.warning("Report %r not sent: %s", schedule.name, e)
            except Exception:
                failed += 1
                logger.exception("Report %r failed", schedule.name)
                cls._record(schedule, ReportSchedule.STATUS_FAILED, "Internal error while building the report.")
        return f"reports sent: {sent}, failed: {failed}"

    @staticmethod
    def _claim(pk: int, now: datetime) -> Optional[ReportSchedule]:
        """Move next_run forward before sending, so a report is never sent twice for one period."""
        with transaction.atomic():
            schedule = (ReportSchedule.objects.select_for_update(skip_locked=True)
                        .filter(pk=pk, enabled=True, next_run__lte=now).first())
            if schedule is None:
                return None
            schedule._due = schedule.next_run
            schedule.next_run = next_run_after(schedule.start_at, schedule.interval_value,
                                               schedule.interval_unit, schedule.timezone, now)
            schedule.save(update_fields=["next_run"])
        return schedule
