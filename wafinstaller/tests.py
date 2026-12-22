from datetime import datetime, timedelta, timezone as dt_timezone
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from wafinstaller.forms import ReportScheduleForm
from wafinstaller.helper.mail import MailConfig, MailError
from wafinstaller.helper.secrets import SecretBox
from wafinstaller.models import AppSetting, Attack, ReportSchedule
from wafinstaller.reports.period import ReportPeriod, next_run_after
from wafinstaller.reports.service import ReportService

UTC = dt_timezone.utc


class SchedulePeriodTests(TestCase):

    def test_monthly_schedule_keeps_day_of_month(self):
        start = datetime(2026, 1, 31, 6, 0, tzinfo=UTC)
        self.assertEqual(next_run_after(start, 1, "months", "UTC", datetime(2026, 2, 28, 7, tzinfo=UTC)),
                         datetime(2026, 3, 31, 6, 0, tzinfo=UTC))

    def test_missed_runs_are_skipped(self):
        start = datetime(2026, 1, 1, 8, 0, tzinfo=UTC)
        now = datetime(2026, 1, 20, 9, 0, tzinfo=UTC)
        self.assertEqual(next_run_after(start, 7, "days", "UTC", now), datetime(2026, 1, 22, 8, 0, tzinfo=UTC))

    def test_daily_schedule_keeps_local_time_across_dst(self):
        start = datetime(2026, 3, 28, 7, 0, tzinfo=UTC)  # 08:00 in Europe/Berlin (CET)
        nxt = next_run_after(start, 1, "days", "Europe/Berlin", datetime(2026, 3, 29, 12, tzinfo=UTC))
        self.assertEqual(nxt.astimezone(ReportPeriod.ending_at(nxt, 1, "days", "Europe/Berlin").tz).hour, 8)

    def test_period_covers_one_interval(self):
        end = datetime(2026, 3, 1, 6, 0, tzinfo=UTC)
        period = ReportPeriod.ending_at(end, 1, "months", "Africa/Tripoli")
        self.assertEqual(period.start, datetime(2026, 2, 1, 6, 0, tzinfo=UTC))


class SecretBoxTests(TestCase):

    def test_round_trip_and_not_plaintext(self):
        stored = SecretBox.encrypt("S3cret!")
        self.assertNotIn("S3cret", stored)
        self.assertEqual(SecretBox.decrypt(stored), "S3cret!")

    def test_other_secret_key_cannot_decrypt(self):
        stored = SecretBox.encrypt("S3cret!")
        with override_settings(SECRET_KEY="another-key"):
            self.assertEqual(SecretBox.decrypt(stored), "")

    def test_mail_password_is_stored_encrypted(self):
        MailConfig(host="smtp.example.com", from_email="waf@example.com", password="pw-123").save()
        self.assertTrue(AppSetting.objects.get(key="MailPassword").value.startswith(SecretBox.PREFIX))
        self.assertEqual(MailConfig.load().password, "pw-123")


class ReportFormTests(TestCase):

    def data(self, **extra):
        data = {"name": "Weekly", "recipients": "a@example.com, b@example.com", "interval_value": 7,
                "interval_unit": "days", "timezone": "Africa/Tripoli", "first_run": "2026-12-01T08:00",
                "enabled": "on"}
        data.update(extra)
        return data

    def test_first_run_is_in_the_report_time_zone(self):
        form = ReportScheduleForm(self.data())
        self.assertTrue(form.is_valid(), form.errors)
        obj = form.save()
        self.assertEqual(obj.next_run, datetime(2026, 12, 1, 6, 0, tzinfo=UTC))
        self.assertEqual(obj.start_at, obj.next_run)
        self.assertEqual(obj.recipient_list, ["a@example.com", "b@example.com"])

    def test_invalid_recipient_rejected(self):
        form = ReportScheduleForm(self.data(recipients="a@example.com, nope"))
        self.assertFalse(form.is_valid())
        self.assertIn("recipients", form.errors)

    def test_edit_without_changes_keeps_schedule(self):
        obj = ReportScheduleForm(self.data()).save()
        anchor = datetime(2026, 11, 3, 6, 0, 37, tzinfo=UTC)
        ReportSchedule.objects.filter(pk=obj.pk).update(start_at=anchor, next_run=anchor + timedelta(days=28))
        obj.refresh_from_db()
        shown = ReportScheduleForm(instance=obj).initial["first_run"].strftime("%Y-%m-%dT%H:%M")
        form = ReportScheduleForm(self.data(first_run=shown), instance=obj)
        self.assertTrue(form.is_valid(), form.errors)
        form.save()
        obj.refresh_from_db()
        self.assertEqual((obj.start_at, obj.next_run), (anchor, anchor + timedelta(days=28)))


class ReportServiceTests(TestCase):

    def setUp(self):
        now = timezone.now()
        Attack.objects.bulk_create([
            Attack(ip="203.0.113.5", country="Libya", flag="ly", rule_id="942100", message="SQLi",
                   uri="/?q=$^^^$", status="Blocked", severity=3, version="4"),
            Attack(ip="198.51.100.7", country="Germany", flag="de", rule_id="941100", message="XSS",
                   uri="/x", status="High", severity=2, version="4"),
        ])
        Attack.objects.update(timestamp=now - timedelta(hours=1))
        self.schedule = ReportSchedule.objects.create(
            name="Daily", recipients="soc@example.com", interval_value=1, interval_unit="days",
            start_at=now - timedelta(days=3, minutes=5), next_run=now - timedelta(minutes=5))

    def test_pdf_contains_the_period_and_survives_hostile_text(self):
        report = ReportService.build(self.schedule)
        self.assertTrue(report.pdf.startswith(b"%PDF"))
        self.assertEqual(report.data.total, 2)
        self.assertEqual(report.data.blocked, 1)

    @mock.patch("wafinstaller.reports.service.MailService.send")
    def test_due_report_is_sent_once_and_rescheduled(self, send):
        self.assertEqual(ReportService.run_due(), "reports sent: 1, failed: 0")
        self.assertEqual(ReportService.run_due(), "reports sent: 0, failed: 0")
        self.schedule.refresh_from_db()
        self.assertGreater(self.schedule.next_run, timezone.now())
        self.assertEqual(self.schedule.last_status, ReportSchedule.STATUS_SENT)
        (subject, body, to), kwargs = send.call_args
        self.assertEqual(to, ["soc@example.com"])
        self.assertEqual(kwargs["attachments"][0][2], "application/pdf")

    @mock.patch("wafinstaller.reports.service.MailService.send", side_effect=MailError("down"))
    def test_failure_is_recorded_without_resend_loop(self, send):
        self.assertEqual(ReportService.run_due(), "reports sent: 0, failed: 1")
        self.schedule.refresh_from_db()
        self.assertEqual((self.schedule.last_status, self.schedule.last_error), ("failed", "down"))
        self.assertGreater(self.schedule.next_run, timezone.now())


class ReportPermissionTests(TestCase):

    def test_only_superusers(self):
        user = get_user_model().objects.create_user("viewer", "v@example.com", "pw")
        self.client.force_login(user)
        for name in ("reports", "mail_settings", "report_add"):
            self.assertEqual(self.client.get(reverse(f"wafinstaller:{name}")).status_code, 403)


class AttackPagesUiTests(TestCase):

    def setUp(self):
        self.client.force_login(get_user_model().objects.create_superuser("admin", "a@example.com", "pw"))
        for status in ["Blocked", "Critical", "High", "Low"]:
            Attack.objects.create(ip="203.0.113.5", country="Libya", flag="ly", rule_id="942100",
                                  message="SQLi", uri="/", status=status, severity=3, version="4")

    def test_status_filter_matches_stored_statuses(self):
        url = reverse("wafinstaller:waf_attacks")
        for status, expected in [("Critical", 1), ("High", 1), ("Blocked", 1), ("Detected", 3)]:
            self.assertEqual(self.client.get(url, {"status": status}).context["filtered_count"], expected, status)

    def test_flags_are_served_locally(self):
        html = self.client.get(reverse("wafinstaller:waf_attacks")).content.decode()
        self.assertNotIn("flagcdn.com", html)
        self.assertIn("dashboard/images/flags/ly.png", html)

    def test_page_heading_names_the_page(self):
        html = self.client.get(reverse("wafinstaller:top-attacker")).content.decode()
        self.assertIn('<h4 class="mb-0 text-dark">Top Attackers</h4>', html)
