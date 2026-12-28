from collections import Counter
from datetime import datetime, timedelta, timezone as dt_timezone
from unittest import mock

from django.conf import settings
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


# -------------------------
# Managed sites
# -------------------------

import os
import shutil
import tempfile

from django.core.exceptions import ValidationError

from wafinstaller.helper.server_conf import NginxConfManager
from wafinstaller.models import IpList, Site
from wafinstaller.sites import validators
from wafinstaller.sites.forms import SiteForm
from wafinstaller.sites.assets import SiteAssets
from wafinstaller.sites.renderer import NginxSiteRenderer
from wafinstaller.sites.service import SiteConfigError, SiteConfigService, SiteDriftError

SITE_FORM = dict(name="shop", domains="shop.example.com", site_type="proxy", enabled="on",
                 backends="http://127.0.0.1:8080", preserve_host="on", proxy_timeout=60,
                 listen_ports="80", tls_mode="none", waf_mode="on", max_body_mb=10)


class SiteValidatorTests(TestCase):

    def test_domains_are_normalized_and_injection_is_rejected(self):
        self.assertEqual(validators.validate_domains("Shop.Example.com.\n*.example.com\nshop.example.com"),
                         ["shop.example.com", "*.example.com"])
        for bad in ["a.com;", "a.com}", "a b;c", "$host", "a.com\nhttp{", "1.2.3.4"]:
            with self.assertRaises(ValidationError, msg=bad):
                validators.validate_domains(bad)

    def test_backends_are_normalized(self):
        self.assertEqual(validators.validate_backends("127.0.0.1:8080\nhttp://[::1]:9000\napp.local"),
                         ["http://127.0.0.1:8080", "http://[::1]:9000", "http://app.local:80"])
        for bad in ["http://a.com/path", "ftp://a.com", "http://a.com:8080;x", "http://u:p@a.com",
                    "http://a.com\nhttps://b.com"]:
            with self.assertRaises(ValidationError, msg=bad):
                validators.validate_backends(bad)

    def test_snippet_cannot_leave_the_server_block(self):
        self.assertEqual(validators.validate_snippet("add_header X 1 always;\nlocation /a { return 204; }"),
                         "add_header X 1 always;\nlocation /a { return 204; }")
        for bad in ["}\nserver { listen 81; }", "include /etc/passwd;", "load_module x.so;",
                    "content_by_lua_block { }", "add_header X a#}\nlisten 82;", "return 200", "a { b { c { d; } } }",
                    "add_header X 'open;"]:
            with self.assertRaises(ValidationError, msg=bad):
                validators.validate_snippet(bad)
        # Escaped and variable braces are literal for nginx too.
        validators.validate_snippet("set $x a\\};\nset $y ${host}z;")

    def test_static_root_refuses_system_folders(self):
        self.assertEqual(validators.validate_static_root("/srv/www/"), "/srv/www")
        for bad in ["/", "/etc", "/etc/nginx", "/root/x", "/srv/../etc", "srv/www", "/srv/w w"]:
            with self.assertRaises(ValidationError, msg=bad):
                validators.validate_static_root(bad)


class SiteRendererTests(TestCase):

    def site(self, **kw):
        values = dict(name="shop", domains="shop.example.com\nwww.example.com", site_type=Site.TYPE_PROXY,
                      backends="http://127.0.0.1:8080")
        values.update(kw)
        return Site.objects.create(**values)

    def test_https_with_redirect_and_detection_mode(self):
        text = NginxSiteRenderer().render(self.site(tls_mode=Site.TLS_FILES, certificate_path="/c.pem",
                                                    certificate_key_path="/k.pem", waf_mode=Site.WAF_DETECTION), [])
        self.assertTrue(text.startswith("# Managed by OWASP WafControl - site 'shop'"))
        self.assertIn("upstream wafc_site_shop {\n    server 127.0.0.1:8080;", text)
        self.assertIn("return 301 https://$host$request_uri;", text)
        self.assertIn("listen 443 ssl;", text)
        self.assertIn("modsecurity_rules 'SecRuleEngine DetectionOnly';", text)
        self.assertEqual(text.count("{"), text.count("}"))

    def test_lists_deny_before_allow(self):
        deny = IpList.objects.create(name="bad", action="deny")
        allow = IpList.objects.create(name="office", action="allow")
        geo = IpList.objects.create(name="ly-only", kind="geo", action="allow", countries="LY")
        text = NginxSiteRenderer().render(self.site(), [allow, geo, deny])
        self.assertLess(text.index("iplists/bad.conf"), text.index("iplists/office.conf"))
        self.assertLess(text.index("iplists/office.conf"), text.index("deny all;"))
        self.assertIn("if ($wafc_geo_ly_only = 0) { return 403; }", text)

    def test_waf_off_and_redirect_site(self):
        text = NginxSiteRenderer().render(self.site(site_type=Site.TYPE_REDIRECT, backends="",
                                                    redirect_to="https://new.example.com/", waf_mode=Site.WAF_OFF), [])
        self.assertIn("modsecurity off;", text)
        self.assertIn("return 301 https://new.example.com$request_uri;", text)
        self.assertNotIn("upstream", text)


class _TempNginxMixin:
    """Point the nginx manager at a temp folder and fake `nginx -t` / reload."""

    def setUp(self):
        super().setUp()
        self.conf_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.conf_dir, True)
        self.nginx_ok = True
        patches = [
            mock.patch.object(NginxConfManager, "CONF_DIR", self.conf_dir),
            mock.patch.object(NginxConfManager, "is_installed", staticmethod(lambda: True)),
            mock.patch.object(NginxConfManager, "test_config",
                              lambda _self: (self.nginx_ok, "" if self.nginx_ok else "nginx: [emerg] bad")),
            mock.patch.object(NginxConfManager, "reload", lambda _self: "Saved and Nginx reloaded."),
            mock.patch("wafinstaller.sites.service.LOCK_PATH", os.path.join(self.conf_dir, ".lock")),
            mock.patch.object(SiteAssets, "BASE_DIR", os.path.join(self.conf_dir, "sites")),
            mock.patch.object(SiteAssets, "LOG_DIR", os.path.join(self.conf_dir, "log")),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def service(self):
        return SiteConfigService(lock_path=os.path.join(self.conf_dir, ".lock"))

    def path(self, name="shop"):
        return os.path.join(self.conf_dir, f"wafc-site-{name}.conf")


class BackendHealthTests(TestCase):

    def make(self, **extra):
        values = dict(name="api", domains="api.example.com", health_check=Site.HEALTH_TCP, health_fails=2,
                      health_passes=2, backends="http://10.0.0.1:8080\nhttp://10.0.0.2:8080\nhttp://10.0.0.3:8080 backup")
        values.update(extra)
        return Site.objects.create(**values)

    def run_probe(self, site, results):
        from wafinstaller.sites.health import BackendHealth, ProbeResult
        health = BackendHealth(site)
        site.health_state = health.record({u: ProbeResult(ok, "x") for u, ok in results.items()})
        return health.down_urls()

    def test_down_after_fails_and_back_after_passes(self):
        site = self.make()
        a, b = "http://10.0.0.1:8080", "http://10.0.0.2:8080"
        self.assertEqual(self.run_probe(site, {a: True, b: False}), set())       # 1 failure: still in
        self.assertEqual(self.run_probe(site, {a: True, b: False}), {b})         # 2 in a row: down
        self.assertEqual(self.run_probe(site, {a: True, b: True}), {b})          # 1 success: still down
        self.assertEqual(self.run_probe(site, {a: True, b: True}), set())        # 2 in a row: back

    def test_never_all_down_and_rendered(self):
        site = self.make()
        a, b, c = "http://10.0.0.1:8080", "http://10.0.0.2:8080", "http://10.0.0.3:8080"
        for _ in range(2):
            down = self.run_probe(site, {a: False, b: True, c: True})
        self.assertEqual(down, {a})
        conf = NginxSiteRenderer().render(site, [])
        self.assertIn("server 10.0.0.1:8080 down;", conf)
        self.assertIn("server 10.0.0.2:8080;", conf)
        for _ in range(2):
            down = self.run_probe(site, {a: False, b: False, c: False})
        self.assertEqual(down, set())  # every server failing: none taken out
        site.health_check = Site.HEALTH_OFF
        self.assertEqual(self.run_probe(site, {a: False}), set())

    def test_real_probes(self):
        import socket
        from wafinstaller.sites.health import BackendProbe
        from wafinstaller.sites.validators import parse_backend
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        site = self.make(health_timeout=1)
        self.assertTrue(BackendProbe(site).run(parse_backend(f"http://127.0.0.1:{port}")).ok)
        listener.close()
        self.assertFalse(BackendProbe(site).run(parse_backend(f"http://127.0.0.1:{port}")).ok)

    def test_status_ranges_and_form(self):
        self.assertEqual(validators.parse_status_ranges("200, 204-205"), {200, 204, 205})
        for bad in ["", "abc", "99", "300-200", "200-700"]:
            with self.assertRaises(ValidationError, msg=bad):
                validators.parse_status_ranges(bad)
        form = SiteForm(data=dict(SITE_FORM, health_check="http", health_path="no-slash", health_status="2xx",
                                  health_interval=5, health_timeout=5, health_fails=3, health_passes=2))
        self.assertFalse(form.is_valid())
        self.assertEqual(set(form.errors), {"health_path", "health_status", "health_timeout"})
        form = SiteForm(data=dict(SITE_FORM))  # health check off: fields not needed
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.cleaned_data["health_interval"], 10)

    def test_due(self):
        from datetime import timedelta
        from django.utils import timezone
        from wafinstaller.sites.health import BackendHealth
        site = self.make(health_interval=30)
        now = timezone.now()
        self.assertTrue(BackendHealth(site).is_due(now))
        site.health_state = {"_at": now.isoformat()}
        self.assertFalse(BackendHealth(site).is_due(now + timedelta(seconds=10)))
        self.assertTrue(BackendHealth(site).is_due(now + timedelta(seconds=30)))


def make_ca_pem():
    from datetime import datetime as _dt, timedelta as _td, timezone as _tz
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    now = _dt.now(_tz.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + _td(days=1)).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class SiteProtectionTests(_TempNginxMixin, TestCase):
    """Rate limits, bans, headers, TLS, error pages, robots/security.txt, CORS, self-signed, mTLS."""

    def full_site(self, **extra):
        values = dict(name="feat", domains="feat.example.com", backends="http://127.0.0.1:8093",
                      tls_mode=Site.TLS_SELFSIGNED, force_https=True, rate_limit=5, rate_burst=5, conn_limit=20,
                      rate_rules="/login 3r/m\n/api/ 20r/s burst=10", bad_behavior=True,
                      hsts="31536000-sub-preload", frame_options="DENY", nosniff=True,
                      referrer_policy="no-referrer", csp="default-src 'self'", error_pages=True,
                      error_contact="help@example.com", robots_txt="User-agent: *", security_txt="Contact: x",
                      cors_origins="https://app.example.com\nhttps://*.example.org", cors_credentials=True,
                      mtls=True, mtls_ca=make_ca_pem(), mtls_path="/admin")
        values.update(extra)
        return Site.objects.create(**values)

    def test_render_every_feature(self):
        site = self.full_site()
        conf = NginxSiteRenderer().render(site, [])
        for expected in [
            "log_format wafc_site_feat '$msec\\t",
            "limit_req_zone $binary_remote_addr zone=wafc_site_feat:10m rate=5r/s;",
            '"~^/login" $binary_remote_addr;', "zone=wafc_site_feat_r1:10m rate=20r/s;",
            "limit_req zone=wafc_site_feat_r1 burst=10 nodelay;", "limit_conn wafc_site_feat_conn 20;",
            f"include {SiteAssets.path(site, 'bans.conf')};",
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
            'add_header Content-Security-Policy "default-src \'self\'" always;', "server_tokens off;",
            '"~*^https://[a-z0-9.-]+\\.example\\.org$" $http_origin;', "if ($wafc_site_feat_preflight) { return 204; }",
            "ssl_verify_client optional;", 'if ($wafc_mtls ~ "^1:(?!SUCCESS$)") { return 403; }',
            "error_page 429 /__wafc_error/429.html;", "ssi on;", "location = /robots.txt {",
            f"ssl_certificate {SiteAssets.selfsigned_paths(site)[0]};", 'modsecurity_transaction_id "$request_id";',
            "proxy_hide_header Access-Control-Allow-Origin;", "proxy_hide_header X-Powered-By;",
        ]:
            self.assertIn(expected, conf)
        bootstrap = NginxSiteRenderer().render(site, [], bootstrap=True)
        self.assertIn("return 503;", bootstrap)  # mTLS site stays closed while served over plain HTTP

    def test_apply_writes_site_files(self):
        site = self.full_site()
        self.service().apply(site)
        page = open(os.path.join(SiteAssets.errors_dir(site), "403.html")).read()
        self.assertIn('<!--# echo var="request_id"', page)
        self.assertIn("help@example.com", page)
        from cryptography import x509
        cert = x509.load_pem_x509_certificate(open(SiteAssets.selfsigned_paths(site)[0], "rb").read())
        self.assertEqual(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                         .get_values_for_type(x509.DNSName), ["feat.example.com"])
        self.assertTrue(os.path.isfile(SiteAssets.path(site, "mtls-ca.pem")))
        self.assertIn("Managed by OWASP WafControl", open(SiteAssets.path(site, "bans.conf")).read())
        site.robots_txt = ""
        self.service().apply(site)
        self.assertFalse(os.path.exists(SiteAssets.path(site, "robots.txt")))
        self.service().remove(site)
        self.assertFalse(os.path.exists(SiteAssets.folder(site)))

    def test_validators(self):
        rules = validators.parse_rate_rules("/login  5r/m burst=3\n\n/api/ 20r/s")
        self.assertEqual([r.line() for r in rules], ["/login 5r/m burst=3", "/api/ 20r/s"])
        for bad in ["/login", "/ 5r/s", "login 5r/s", "/x 5r/h", "/x 5r/s nope=1", "/a 1r/s\n/a 2r/s",
                    "/__wafc/x 1r/s", "/a;b 1r/s", '/a" 1r/s']:
            with self.assertRaises(ValidationError, msg=bad):
                validators.parse_rate_rules(bad)
        self.assertEqual(validators.parse_cors_origins("https://A.example.com/"), ["https://a.example.com"])
        for bad in ["javascript:alert(1)", "https://a.com/path", "*\nhttps://a.com", "https://a.com\"x"]:
            with self.assertRaises(ValidationError, msg=bad):
                validators.parse_cors_origins(bad)
        for bad in ['a"b', "a\\b", "$host", "a{b"]:
            with self.assertRaises(ValidationError, msg=bad):
                validators.validate_header_value(bad, "X")
        with self.assertRaises(ValidationError):
            validators.validate_ca_pem("not a cert")
        self.assertTrue(validators.validate_ca_pem(make_ca_pem()).startswith("-----BEGIN CERTIFICATE-----"))

    def test_form_rules(self):
        form = SiteForm(data=dict(SITE_FORM, hsts="31536000", cors_origins="*", cors_credentials="on",
                                  mtls="on", mtls_ca=make_ca_pem(), rate_rules="/login 5r/m"))
        self.assertFalse(form.is_valid())
        self.assertEqual(set(form.errors), {"hsts", "cors_credentials", "mtls"})
        form = SiteForm(data=dict(SITE_FORM, tls_mode="selfsigned", listen_ports="80\n443 ssl", force_https="",
                                  mtls="on", mtls_ca=make_ca_pem()))
        self.assertFalse(form.is_valid())
        self.assertIn("plain HTTP", str(form.errors["mtls"]))  # whole-site mTLS needs the HTTPS redirect
        form = SiteForm(data=dict(SITE_FORM, tls_mode="selfsigned", listen_ports="80\n443 ssl", force_https="on",
                                  mtls="on", mtls_ca=make_ca_pem(), rate_rules="/login  5r/m", bad_behavior="on",
                                  bb_statuses="404,  403", bb_exempt="10.0.0.5\n10.1.0.0/16"))
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual((form.cleaned_data["rate_rules"], form.cleaned_data["bb_statuses"]),
                         ("/login 5r/m", "403 404"))
        self.assertEqual(form.cleaned_data["bb_ban_time"], 3600)


class SiteTrafficTests(_TempNginxMixin, TestCase):

    def setUp(self):
        super().setUp()
        os.makedirs(SiteAssets.LOG_DIR, exist_ok=True)
        self.site = Site.objects.create(name="feat", domains="feat.example.com", backends="http://127.0.0.1:8093",
                                        bad_behavior=True, bb_statuses="404", bb_threshold=3, bb_period=60,
                                        bb_ban_time=600, bb_exempt="10.9.0.0/16")

    def log(self, *lines):
        with open(SiteAssets.log_path(self.site), "a") as f:
            for ts, ip, status, uri in lines:
                f.write(f"{ts}\t{ip}\t{status}\t100\t0.010\tGET\t{uri}?x=1\tid{ts}\n")

    def test_reader_stats_and_ban(self):
        from wafinstaller.models import BannedIp, SiteTraffic
        from wafinstaller.sites.traffic import process_all_sites
        t = int(timezone.now().timestamp())
        self.log((t, "192.0.2.1", 200, "/"), (t, "192.0.2.1", 404, "/a"), (t + 1, "192.0.2.1", 404, "/b"),
                 (t + 1, "10.9.1.1", 404, "/x"), (t + 1, "10.9.1.1", 404, "/x"), (t + 1, "10.9.1.1", 404, "/x"))
        process_all_sites()
        self.assertFalse(BannedIp.objects.exists())  # 2 of 3; the other IP is exempt
        self.log((t + 2, "192.0.2.1", 404, "/c"))
        self.assertEqual(process_all_sites()[0], "feat: banned 192.0.2.1")
        self.assertIn("deny 192.0.2.1;", open(SiteAssets.path(self.site, "bans.conf")).read())
        rows = SiteTraffic.objects.filter(site=self.site)
        self.assertEqual(sum(r.requests for r in rows), 7)
        self.assertEqual(sum(r.status_4xx for r in rows), 6)
        merged = Counter()
        for r in rows:
            merged.update(r.top_paths)
        self.assertEqual(merged["/x"], 3)  # query string dropped
        process_all_sites()  # nothing new: nothing read twice
        self.assertEqual(sum(SiteTraffic.objects.filter(site=self.site).values_list("requests", flat=True)), 7)
        BannedIp.objects.update(until=timezone.now() - timedelta(seconds=1))
        process_all_sites()
        self.assertNotIn("deny", open(SiteAssets.path(self.site, "bans.conf")).read().split("\n", 1)[1])

    def test_rotation_and_partial_line(self):
        from wafinstaller.sites.traffic import AccessLogReader
        path = SiteAssets.log_path(self.site)
        self.log((1, "192.0.2.1", 200, "/"))
        with open(path, "a") as f:
            f.write("2\t192.0.2.1\t200")  # line still being written
        reader = AccessLogReader()
        self.assertEqual(len(reader.read(self.site)), 1)
        with open(path, "a") as f:
            f.write("\t5\t0.1\tGET\t/\tid\n")
        self.assertEqual(len(reader.read(self.site)), 1)
        os.remove(path)
        self.log((3, "192.0.2.1", 200, "/"))  # rotated: new file
        self.assertEqual(len(reader.read(self.site)), 1)

    def test_pages(self):
        from wafinstaller.models import BannedIp
        get_user_model().objects.create_superuser("root", "r@example.com", "pw")
        self.client.login(username="root", password="pw")
        BannedIp.objects.create(site=self.site, ip="192.0.2.7", until=timezone.now() + timedelta(hours=1))
        self.assertContains(self.client.get(reverse("wafinstaller:site_edit", args=[self.site.pk])), "192.0.2.7")
        self.client.post(reverse("wafinstaller:site_unban", args=[self.site.pk]), {"ip": "192.0.2.7"})
        self.assertFalse(BannedIp.objects.exists())
        self.assertContains(self.client.get(reverse("wafinstaller:site_traffic", args=[self.site.pk]) + "?range=7d"),
                            "Requests by status")


class SiteServiceTests(_TempNginxMixin, TestCase):

    def setUp(self):
        super().setUp()
        self.site = Site.objects.create(name="shop", domains="shop.example.com", backends="http://127.0.0.1:8080")

    def test_apply_writes_file_and_remembers_it(self):
        self.service().apply(self.site)
        self.site.refresh_from_db()
        self.assertTrue(os.path.isfile(self.path()))
        self.assertEqual(len(self.site.applied_hash), 64)
        self.assertFalse(self.service().is_drifted(self.site))

    def test_failed_test_restores_previous_file(self):
        self.service().apply(self.site)
        before = open(self.path()).read()
        self.site.domains = "other.example.com"
        self.nginx_ok = False
        with self.assertRaises(SiteConfigError):
            self.service().apply(self.site)
        self.assertEqual(open(self.path()).read(), before)

    def test_hand_edit_needs_force(self):
        self.service().apply(self.site)
        self.site.refresh_from_db()
        with open(self.path(), "a") as f:
            f.write("# edited\n")
        with self.assertRaises(SiteDriftError):
            self.service().apply(self.site)
        self.service().apply(self.site, force=True)
        self.assertNotIn("# edited", open(self.path()).read())

    def test_unmanaged_file_is_never_overwritten_and_disable_removes(self):
        with open(self.path(), "w") as f:
            f.write("server { listen 80; }\n")
        with self.assertRaises(SiteConfigError):
            self.service().apply(self.site, force=True)
        os.remove(self.path())
        self.service().apply(self.site)
        self.site.enabled = False
        self.service().apply(self.site)
        self.assertFalse(os.path.exists(self.path()))


class SiteViewTests(_TempNginxMixin, TestCase):

    def setUp(self):
        super().setUp()
        self.admin = get_user_model().objects.create_superuser("admin", "a@example.com", "pw")
        self.client.force_login(self.admin)

    def test_only_superusers(self):
        staff = get_user_model().objects.create_user("staff", "s@example.com", "pw")
        self.client.force_login(staff)
        self.assertEqual(self.client.get(reverse("wafinstaller:sites")).status_code, 403)

    def test_preview_writes_nothing(self):
        resp = self.client.post(reverse("wafinstaller:site_add"), dict(SITE_FORM, action="preview"))
        self.assertEqual(resp.status_code, 200)
        self.assertIn("proxy_pass http://wafc_site_shop;", resp.context["preview"].content)
        self.assertFalse(Site.objects.exists())
        self.assertFalse(os.path.exists(self.path()))

    def test_apply_creates_site_and_file(self):
        resp = self.client.post(reverse("wafinstaller:site_add"), dict(SITE_FORM, action="apply"))
        site = Site.objects.get(name="shop")
        self.assertRedirects(resp, reverse("wafinstaller:site_edit", args=[site.pk]))
        self.assertIn("server_name shop.example.com;", open(self.path()).read())

    def test_failed_nginx_test_saves_nothing(self):
        self.nginx_ok = False
        resp = self.client.post(reverse("wafinstaller:site_add"), dict(SITE_FORM, action="apply"))
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(Site.objects.exists())
        self.assertFalse(os.path.exists(self.path()))
        self.assertContains(resp, "config test failed")

    def test_quick_waf_mode_switch(self):
        self.client.post(reverse("wafinstaller:site_add"), dict(SITE_FORM, action="apply"))
        site = Site.objects.get(name="shop")
        self.client.post(reverse("wafinstaller:site_quick", args=[site.pk]), {"action": "waf", "waf_mode": "detection"})
        self.assertIn("SecRuleEngine DetectionOnly", open(self.path()).read())

    def test_domain_belongs_to_one_site(self):
        self.client.post(reverse("wafinstaller:site_add"), dict(SITE_FORM, action="apply"))
        form = SiteForm(dict(SITE_FORM, name="copy"))
        self.assertFalse(form.is_valid())
        self.assertIn("already belongs to site 'shop'", form.errors["domains"][0])

    def test_ip_list_in_use_cannot_be_deleted(self):
        ip_list = IpList.objects.create(name="office", action="allow", entries="10.0.0.1")
        site = Site.objects.create(name="shop", domains="shop.example.com", backends="http://127.0.0.1:8080")
        site.ip_lists.add(ip_list)
        self.client.post(reverse("wafinstaller:ip_list_delete", args=[ip_list.pk]))
        self.assertTrue(IpList.objects.filter(pk=ip_list.pk).exists())

    def test_generated_file_is_read_only_in_text_editor(self):
        self.client.post(reverse("wafinstaller:site_add"), dict(SITE_FORM, action="apply"))
        resp = self.client.post(reverse("wafinstaller:server_conf_save", args=["nginx", "wafc-site-shop.conf"]),
                                data='{"content": "server {}"}', content_type="application/json")
        self.assertFalse(resp.json()["success"])
        self.assertIn("generated by WafControl", resp.json()["error"])


class FakeAcme:
    """Stands in for LetsEncryptClient: records calls instead of running certbot."""

    def __init__(self, conf_dir, fail=False):
        self.conf_dir, self.fail, self.calls, self.has_cert, self.seen = conf_dir, fail, [], False, None

    def is_available(self):
        return True

    def paths(self, site):
        return f"/etc/letsencrypt/live/wafc-{site.name}/fullchain.pem", f"/etc/letsencrypt/live/wafc-{site.name}/privkey.pem"

    def covers(self, site):
        return self.has_cert

    def obtain(self, site, email=""):
        from wafinstaller.sites.acme import AcmeError
        self.calls.append(site.name)
        with open(os.path.join(self.conf_dir, f"wafc-site-{site.name}.conf")) as f:
            self.seen = f.read()  # the config nginx serves while Let's Encrypt validates
        if self.fail:
            raise AcmeError("Let's Encrypt could not issue the certificate:\nDetail: no route to host")
        self.has_cert = True
        return "Let's Encrypt certificate issued."

    def expires_at(self, site):
        return None

    def names(self, site):
        return []


class LetsEncryptTests(_TempNginxMixin, TestCase):

    def setUp(self):
        super().setUp()
        self.geo = IpList.objects.create(name="ly-only", kind="geo", action="allow", countries="LY")
        self.office = IpList.objects.create(name="office", action="allow", entries="10.0.0.1")
        self.site = Site.objects.create(name="shop", domains="shop.example.com", backends="http://127.0.0.1:8080",
                                        tls_mode=Site.TLS_LETSENCRYPT)
        self.site.ip_lists.add(self.geo, self.office)
        self.acme = FakeAcme(self.conf_dir)
        mock.patch("wafinstaller.sites.renderer.NginxSiteRenderer.certificate_paths",
                   staticmethod(lambda site: self.acme.paths(site))).start()
        self.addCleanup(mock.patch.stopall)

    def service(self):
        service = SiteConfigService(lock_path=os.path.join(self.conf_dir, ".lock"), acme=self.acme)
        service.RELOAD_WAIT = 0
        return service

    def test_challenge_is_served_before_the_certificate_exists(self):
        message = self.service().apply(self.site)
        self.assertIn("certificate issued", message)
        # While validating: HTTP only, challenge location, lists still on but the challenge exempt.
        self.assertNotIn("ssl_certificate", self.acme.seen)
        self.assertIn("location ^~ /.well-known/acme-challenge/", self.acme.seen)
        self.assertIn("set $wafc_geo_check ${wafc_geo_ly_only}$wafc_acme;", self.acme.seen)
        self.assertIn("if ($wafc_geo_check = 00) { return 403; }", self.acme.seen)
        # Afterwards: HTTPS with the certificate, HTTP redirect that still answers challenges.
        final = open(self.path()).read()
        self.assertIn("ssl_certificate /etc/letsencrypt/live/wafc-shop/fullchain.pem;", final)
        redirect_server = final.split("listen 443 ssl;")[0]
        self.assertIn("location ^~ /.well-known/acme-challenge/", redirect_server)
        self.assertIn("location / {\n        return 301 https://$host$request_uri;", redirect_server)

    def test_no_new_certificate_when_it_still_covers_the_site(self):
        self.service().apply(self.site)
        self.service().apply(self.site)
        self.assertEqual(self.acme.calls, ["shop"])

    def test_failed_validation_restores_the_previous_file(self):
        self.site.tls_mode = Site.TLS_NONE
        self.service().apply(self.site)
        before = open(self.path()).read()
        self.site.tls_mode = Site.TLS_LETSENCRYPT
        self.acme.fail = True
        with self.assertRaises(SiteConfigError) as ctx:
            self.service().apply(self.site)
        self.assertIn("no route to host", str(ctx.exception))
        self.assertEqual(open(self.path()).read(), before)

    def test_form_rules_for_lets_encrypt(self):
        data = dict(SITE_FORM, name="le", domains="*.example.com", tls_mode="letsencrypt", listen_ports="8080\n443 ssl")
        form = SiteForm(data, acme=self.acme)
        self.assertFalse(form.is_valid())
        self.assertIn("wildcards need DNS validation", form.errors["domains"][0])
        self.assertIn("keep port 80 without SSL", form.errors["listen_ports"][0])
        missing = FakeAcme(self.conf_dir)
        missing.is_available = lambda: False
        form = SiteForm(dict(SITE_FORM, name="le", domains="le.example.com", tls_mode="letsencrypt"), acme=missing)
        self.assertFalse(form.is_valid())
        self.assertIn("certbot is not installed", form.errors["tls_mode"][0])

    def test_reload_after_reissue_even_when_the_file_is_unchanged(self):
        self.service().apply(self.site)
        self.acme.has_cert = False  # e.g. the certificate is due for renewal
        with mock.patch.object(NginxConfManager, "reload", return_value="Nginx reloaded.") as reload:
            message = self.service().apply(self.site)
        self.assertIn("certificate issued", message)
        self.assertEqual(reload.call_count, 2)  # bootstrap config, then the HTTPS config again


class BackendGroupTests(TestCase):

    def site(self, **kw):
        values = dict(name="shop", domains="shop.example.com", site_type=Site.TYPE_PROXY,
                      backends="http://10.0.0.1:8080")
        values.update(kw)
        return Site.objects.create(**values)

    def test_server_options_are_normalized(self):
        lines = validators.validate_backends(
            "10.0.0.1:8080 weight=3 max_fails=2 fail_timeout=30s\n"
            "http://10.0.0.2:8080 weight=1 fail_timeout=10\n"
            "http://10.0.0.3:8080 backup", validators.LB_LEAST_CONN)
        self.assertEqual(lines, ["http://10.0.0.1:8080 weight=3 max_fails=2 fail_timeout=30s",
                                 "http://10.0.0.2:8080", "http://10.0.0.3:8080 backup"])

    def test_bad_options_and_groups_are_rejected(self):
        cases = {
            "http://10.0.0.1:8080 weight=0": "weight must be",
            "http://10.0.0.1:8080 weight=3;": "weight must be",
            "http://10.0.0.1:8080 resolve": "unknown option",
            "http://10.0.0.1:8080 down": "At least one server must be active",
            "http://10.0.0.1:8080\nhttp://10.0.0.1:8080 weight=2": "listed twice",
        }
        for text, message in cases.items():
            with self.assertRaises(ValidationError, msg=text) as ctx:
                validators.validate_backends(text)
            self.assertIn(message, " ".join(ctx.exception.messages))
        with self.assertRaises(ValidationError) as ctx:
            validators.validate_backends("http://10.0.0.1:80\nhttp://10.0.0.2:80 backup", validators.LB_IP_HASH)
        self.assertIn("Backup servers only work", ctx.exception.messages[0])

    def test_upstream_has_method_and_server_options(self):
        site = self.site(lb_method="least_conn", backends="http://10.0.0.1:8080 weight=3 max_fails=2 fail_timeout=30s\n"
                                                          "http://10.0.0.2:8080 backup")
        out = NginxSiteRenderer().render(site, [])
        self.assertIn("upstream wafc_site_shop {\n    least_conn;\n"
                      "    server 10.0.0.1:8080 weight=3 max_fails=2 fail_timeout=30s;\n"
                      "    server 10.0.0.2:8080 backup;\n    keepalive 16;\n}", out)
        self.assertIn("hash $request_uri consistent;",
                      NginxSiteRenderer().render(self.site(name="b", lb_method="hash_uri"), []))
        self.assertNotIn("least_conn", NginxSiteRenderer().render(self.site(name="c"), []))

    def test_extra_ports_are_listened_on(self):
        site = self.site(extra_http_ports="8080, 8000", tls_mode=Site.TLS_FILES, certificate_path="/c.pem",
                         certificate_key_path="/k.pem", extra_https_ports="8443", force_https=True)
        out = NginxSiteRenderer().render(site, [])
        redirect, main = out.split("listen 443 ssl;")
        for port in ("80", "8080", "8000"):
            self.assertIn(f"listen {port};", redirect)
        self.assertIn("listen 8443 ssl;", main)

    def files_form(self, ports, **kw):
        return SiteForm(dict(SITE_FORM, listen_ports=ports, tls_mode=kw.pop("tls_mode", "files"),
                             certificate_path=__file__, certificate_key_path=__file__, **kw))

    def test_ports_with_ssl_flag(self):
        form = self.files_form("80\n8080\n443 ssl\n8443 SSL", force_https="on")
        self.assertTrue(form.is_valid(), form.errors)
        site = form.save(commit=False)
        self.assertEqual((site.http_ports, site.https_ports), ([80, 8080], [443, 8443]))
        self.assertEqual(site.listen_ports_text, "80\n8080\n443 ssl\n8443 ssl")
        self.assertEqual(SiteForm(instance=site).fields["listen_ports"].initial, site.listen_ports_text)

    def test_ssl_only_site(self):
        form = self.files_form("443 ssl", force_https="on")
        self.assertTrue(form.is_valid(), form.errors)
        site = form.save(commit=False)
        self.assertEqual((site.http_port, site.http_ports, site.https_ports), (0, [], [443]))
        out = NginxSiteRenderer().render(site, [])
        self.assertEqual(out.count("server {"), 1)
        self.assertIn("listen 443 ssl;", out)
        self.assertNotIn("listen 80", out)

    def test_port_errors(self):
        form = SiteForm(dict(SITE_FORM, listen_ports="80\n443 ssl"))
        self.assertIn("443 uses SSL: choose a certificate", form.errors["listen_ports"][0])
        self.assertIn("Tick SSL on at least one port", self.files_form("80").errors["listen_ports"][0])
        self.assertIn("listed twice", self.files_form("80\n80 ssl").errors["listen_ports"][0])
        for bad in ["", "80 tls", "x", "70000", "80;listen 1", "80 ssl extra"]:
            self.assertIn("listen_ports", SiteForm(dict(SITE_FORM, listen_ports=bad)).errors, bad)

    def test_lb_with_several_http_ports(self):
        form = SiteForm(dict(SITE_FORM, lb_method="ip_hash", listen_ports="80, 8080\n8000",
                             backends="http://10.0.0.1:80 weight=2\nhttp://10.0.0.2:80"))
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.save(commit=False).http_ports, [80, 8080, 8000])


# ---------------------------------------------------------------- IP lists, feeds, GeoIP


from django.core.files.uploadedfile import SimpleUploadedFile

from wafinstaller.forms import IpListForm
from wafinstaller.helper.geo_database import GeoDatabaseError, GeoInstaller, Ip2LocationSource, MaxMindSource
from wafinstaller.helper.ip_feeds import IpFeed, IpFeedError
from wafinstaller.helper.ip_lists import IpListError, IpListService, IpLookup, drop_covered


class IpEntryTests(TestCase):

    def test_drop_covered_keeps_widest(self):
        kept, dropped = drop_covered([("10.0.0.5", ""), ("10.0.0.0/8", "vpn"), ("192.0.2.1", ""),
                                      ("2001:db8::1", ""), ("2001:db8::/32", "")])
        self.assertEqual([ip for ip, _ in kept], ["10.0.0.0/8", "192.0.2.1", "2001:db8::/32"])
        self.assertEqual(dict(dropped), {"10.0.0.5": "10.0.0.0/8", "2001:db8::1": "2001:db8::/32"})

    def form(self, data, files=None):
        base = {"name": "office", "kind": "ip", "action": "deny", "description": "", "entries": "", "source_url": ""}
        base.update(data)
        return IpListForm(base, files or {}, country_names={})

    def test_form_drops_covered_and_imports_file(self):
        upload = SimpleUploadedFile("bad.txt", b"203.0.113.7 ; scanner\n198.51.100.0/24\n198.51.100.9\n")
        form = self.form({"entries": "192.0.2.0/24\n192.0.2.10 # inside"}, {"import_file": upload})
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.cleaned_data["entries"], "192.0.2.0/24\n203.0.113.7  # scanner\n198.51.100.0/24")
        self.assertTrue(any("Removed 2 entries already covered" in n for n in form.notes))

    def test_form_rejects_bad_feed_url(self):
        form = self.form({"source_url": "ftp://example.com/list.txt"})
        self.assertFalse(form.is_valid())
        self.assertIn("source_url", form.errors)


class IpFeedTests(TestCase):

    def test_parse_formats(self):
        text = "# FireHOL\n1.2.3.4\n5.6.7.0/24 ; SBL123\n10.1.2.3/8\nnot-an-ip\n1.2.3.4\n2001:db8::/32 # v6\n"
        result = IpFeed.parse(text)
        self.assertEqual(result.entries, ["1.2.3.4", "5.6.7.0/24", "10.0.0.0/8", "2001:db8::/32"])
        self.assertEqual(result.skipped, 1)

    def test_empty_feed_is_an_error(self):
        with self.assertRaises(IpFeedError):
            IpFeed.parse("# nothing here\n")

    def test_link_local_target_refused(self):
        with mock.patch("socket.getaddrinfo", return_value=[(0, 0, 0, "", ("169.254.169.254", 0))]):
            with self.assertRaises(IpFeedError):
                IpFeed("http://metadata.example/").fetch()

    def test_redirect_not_followed(self):
        response = mock.MagicMock(is_redirect=True, headers={"Location": "http://169.254.169.254/"})
        response.__enter__.return_value = response
        with mock.patch("socket.getaddrinfo", return_value=[(0, 0, 0, "", ("93.184.216.34", 0))]), \
                mock.patch("requests.get", return_value=response):
            with self.assertRaisesRegex(IpFeedError, "redirects to http://169.254.169.254/"):
                IpFeed("https://feeds.example/list.txt").fetch()

    def test_refresh_keeps_old_entries_on_failure(self):
        l = IpList.objects.create(name="feed", kind="ip", action="deny", source_url="https://feeds.example/x.txt",
                                  source_entries="203.0.113.0/24")
        with mock.patch.object(IpFeed, "fetch", side_effect=IpFeedError("HTTP 500")):
            with self.assertRaises(IpListError):
                IpListService(writers=[]).refresh_feed(l)
        l.refresh_from_db()
        self.assertEqual(l.source_entries, "203.0.113.0/24")
        self.assertEqual(l.source_error, "HTTP 500")

    def test_refresh_merges_with_manual_entries(self):
        from wafinstaller.helper.ip_feeds import FeedResult
        l = IpList.objects.create(name="feed", kind="ip", action="deny", entries="198.51.100.0/24  # office",
                                  source_url="https://feeds.example/x.txt")
        with mock.patch.object(IpFeed, "fetch", return_value=FeedResult(["198.51.100.7", "203.0.113.5"])):
            msg = IpListService(writers=[]).refresh_feed(l)
        self.assertIn("2 entries", msg)
        l.refresh_from_db()
        self.assertIsNotNone(l.source_updated_at)
        self.assertEqual([ip for ip, _ in IpListService.entries_of(l)], ["198.51.100.0/24", "203.0.113.5"])


class IpLookupTests(TestCase):

    def setUp(self):
        self.deny = IpList.objects.create(name="bad", kind="ip", action="deny", entries="203.0.113.0/24")
        self.office = IpList.objects.create(name="office", kind="ip", action="allow", entries="198.51.100.0/24")
        self.geo = IpList.objects.create(name="only-ly", kind="geo", action="allow", countries="LY")
        self.public = Site.objects.create(name="shop", domains="shop.example.com", backends="http://127.0.0.1:8080")
        self.public.ip_lists.set([self.deny])
        self.admin = Site.objects.create(name="admin", domains="admin.example.com", backends="http://127.0.0.1:8081")
        self.admin.ip_lists.set([self.office])
        self.local = Site.objects.create(name="local", domains="ly.example.com", backends="http://127.0.0.1:8082")
        self.local.ip_lists.set([self.geo])

    def run_lookup(self, ip, country="DE"):
        with mock.patch.object(IpLookup, "country", return_value={"name": "X", "code": country}):
            return IpLookup(ip).run(IpList.objects.all(), Site.objects.prefetch_related("ip_lists"))

    def verdicts(self, result):
        return {row["site"].name: row["verdict"] for row in result["sites"]}

    def test_denied_ip(self):
        r = self.run_lookup("203.0.113.9")
        self.assertEqual([row["list"].name for row in r["lists"]], ["bad"])
        v = self.verdicts(r)
        self.assertEqual(v["shop"], "blocked by bad")
        self.assertTrue(v["admin"].startswith("blocked: not in office"))
        self.assertTrue(v["local"].startswith("blocked: not in only-ly"))

    def test_allowed_ip_by_country(self):
        v = self.verdicts(self.run_lookup("198.51.100.20", country="LY"))
        self.assertEqual(v, {"shop": "allowed", "admin": "allowed", "local": "allowed"})

    def test_invalid_ip(self):
        with self.assertRaises(IpListError):
            IpLookup("not-an-ip")

    def test_page_shows_lookup_and_used_by(self):
        user = get_user_model().objects.create_superuser("root", "r@example.com", "pw")
        self.client.force_login(user)
        with mock.patch.object(IpLookup, "country", return_value={"name": "Germany", "code": "DE"}):
            resp = self.client.get(reverse("wafinstaller:ip_lists") + "?ip=203.0.113.9")
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "blocked by bad")
        self.assertEqual([s.name for s in next(l for l in resp.context["ip_lists"] if l.name == "bad").used_by], ["shop"])


def make_ip2location_bin(path, rows, tail=0xFFFFFFFF):
    """A minimal IP2Location DB1 (IPv4) file: rows of (first address, country code, country name)."""
    import struct
    strings, pointers = b"", {}
    data_start = 32
    row_width = 8  # ip_from + country pointer
    strings_start = data_start + len(rows) * row_width + 4
    for _, code, name in rows:
        if code not in pointers:
            pointers[code] = strings_start + len(strings)
            strings += bytes([len(code)]) + code.encode() + bytes([len(name)]) + name.encode()
    body = b"".join(struct.pack("<II", int(ipaddress.IPv4Address(ip)), pointers[code]) for ip, code, _ in rows)
    header = struct.pack("<BBBBBIIIIIIBBB", 1, 2, 26, 1, 15, len(rows), data_start + 1, 0, 0, 0, 0, 1, 0, 0)
    header += b"\0" * (32 - len(header))
    with open(path, "wb") as f:
        f.write(header + body + struct.pack("<I", tail) + strings)


import ipaddress  # noqa: E402

BIN_ROWS = [("0.0.0.0", "-", "-"), ("1.0.0.0", "US", "United States of America"),
            ("1.0.1.0", "US", "United States of America"), ("2.0.0.0", "LY", "Libya"),
            ("3.0.0.0", "-", "-"), ("8.0.0.0", "US", "United States of America"), ("9.0.0.0", "-", "-")]


class GeoReaderTests(TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.bin = os.path.join(self.dir, "db1.bin")
        make_ip2location_bin(self.bin, BIN_ROWS)

    def test_ip2location_ranges_and_lookup(self):
        from wafinstaller.helper.geo_readers import GeoReader
        with GeoReader.open(self.bin) as reader:
            self.assertEqual(reader.kind, "ip2location")
            nets = [(iso, str(ipaddress.ip_network((addr, prefix)))) for iso, _, _, addr, prefix in reader.country_networks()]
            self.assertEqual(nets, [("US", "1.0.0.0/8"), ("LY", "2.0.0.0/8"), ("US", "8.0.0.0/8")])
            loc = reader.lookup("2.3.4.5")
            self.assertEqual((loc.country_code, loc.country, loc.continent), ("LY", "Libya", "AF"))
            self.assertFalse(reader.lookup("3.1.1.1").found)
            info = reader.validate()
            self.assertEqual((info.database_type, info.has_city, str(info.built_at.date())), ("IP2Location DB1", False, "2026-01-15"))

    def test_maxmind_bundled_database(self):
        from wafinstaller.helper.geo_readers import GeoReader
        path = os.path.join(settings.BASE_DIR, "geo", "GeoLite2-Country.mmdb")
        if not os.path.isfile(path):
            self.skipTest("no bundled GeoLite2-Country")
        with GeoReader.open(path) as reader:
            self.assertEqual(reader.kind, "maxmind")
            self.assertFalse(reader.validate().has_city)
            self.assertEqual(reader.lookup("8.8.8.8").country_code, "US")

    def test_garbage_is_refused(self):
        from wafinstaller.helper.geo_readers import GeoReader, GeoReaderError
        junk = os.path.join(self.dir, "junk")
        with open(junk, "wb") as f:
            f.write(os.urandom(4096))
        with self.assertRaises(GeoReaderError):
            GeoReader.open(junk)


class GeoStoreTests(TestCase):

    def setUp(self):
        from wafinstaller.helper import geo_database
        from wafinstaller.helper.geo_store import GeoLocator, GeoStore
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        for p in (mock.patch.object(GeoStore, "folder", staticmethod(lambda: __import__("pathlib").Path(self.dir))),
                  mock.patch.object(geo_database, "rebuild_geo_lists_async", lambda: None)):
            p.start()
            self.addCleanup(p.stop)
        GeoLocator.reset()
        self.addCleanup(GeoLocator.reset)
        self.src = os.path.join(self.dir, "upload.bin")
        make_ip2location_bin(self.src, BIN_ROWS)

    def leftovers(self):
        return [f for f in os.listdir(self.dir) if f.startswith(".incoming-")]

    def test_install_activates_and_locates(self):
        from wafinstaller.helper.geo_store import GeoStore
        from wafinstaller.helper.utils import get_country_info
        with open(self.src, "rb") as f:
            key = GeoInstaller.install(GeoInstaller.save_chunks([f.read()]))
        self.assertEqual(key, "ip2location")
        self.assertEqual(GeoStore.active_key(), "ip2location")
        self.assertEqual(get_country_info("8.8.8.8")["iso_code"], "us")
        self.assertEqual(get_country_info("3.3.3.3")["iso_code"], "xx")
        self.assertEqual(self.leftovers(), [])

    def test_zip_from_ip2location(self):
        import zipfile
        archive = os.path.join(self.dir, "DB1.zip")
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("LICENSE_LITE.TXT", "license")
            zf.write(self.src, "IP2LOCATION-LITE-DB1.BIN")
        with open(archive, "rb") as f:
            self.assertEqual(GeoInstaller.install(GeoInstaller.save_chunks([f.read()])), "ip2location")
        self.assertEqual(self.leftovers(), [])

    def test_bad_upload_installs_nothing(self):
        from wafinstaller.helper.geo_store import GeoStore
        with self.assertRaises(GeoDatabaseError):
            GeoInstaller.install(GeoInstaller.save_chunks([b"not a database" * 100]))
        self.assertEqual((GeoStore.installed_keys(), self.leftovers()), ([], []))

    def test_choose_active(self):
        from wafinstaller.helper.geo_store import GeoStore
        country = os.path.join(settings.BASE_DIR, "geo", "GeoLite2-Country.mmdb")
        if not os.path.isfile(country):
            self.skipTest("no bundled GeoLite2-Country")
        shutil.copy(country, os.path.join(self.dir, "GeoLite2-Country.mmdb"))
        self.assertEqual(GeoStore.active_key(), "maxmind-country")
        with open(self.src, "rb") as f:
            GeoInstaller.install(GeoInstaller.save_chunks([f.read()]), activate=False)
        self.assertEqual(GeoStore.active_key(), "ip2location")  # nothing chosen: most detailed installed
        GeoStore.set_active("maxmind-country")
        self.assertEqual(GeoStore.active_key(), "maxmind-country")
        self.assertEqual([d.active for d in GeoStore.installed()], [False, True])


class GeoSourceTests(TestCase):

    def test_secrets_stored_encrypted(self):
        mm = MaxMindSource()
        mm.save("123456", "secret-key", "GeoLite2-City")
        self.assertNotIn("secret-key", AppSetting.objects.get(key=MaxMindSource.KEY).value)
        mm.save("123456", None, "nonsense")  # empty field keeps the key; unknown edition ignored
        self.assertEqual((mm.license_key(), mm.edition(), mm.target_kind()), ("secret-key", "GeoLite2-City", "maxmind-city"))
        ip2 = Ip2LocationSource()
        ip2.save("tok-123", "DB5LITEBINIPV6")
        self.assertNotIn("tok-123", AppSetting.objects.get(key="ip2location.token").value)
        self.assertIn("token=tok-123&file=DB5LITEBINIPV6", ip2.url())

    def test_ip2location_error_page(self):
        response = mock.MagicMock(status_code=200, headers={"Content-Type": "text/html", "Content-Length": "13"},
                                  text="NO PERMISSION")
        with self.assertRaisesRegex(GeoDatabaseError, "NO PERMISSION"):
            Ip2LocationSource().check_response(response)


class ClientIpHeaderTests(TestCase):

    def site(self, **kw):
        base = dict(name="shop", domains="shop.example.com", backends="http://127.0.0.1:8080")
        base.update(kw)
        return Site(**base)

    def test_rendered_before_lists_and_waf(self):
        conf = NginxSiteRenderer().render(self.site(client_ip_header="CF-Connecting-IP",
                                                    trusted_proxies="173.245.48.0/20\n2400:cb00::/32\n10.0.0.1/32"), [])
        self.assertIn("set_real_ip_from 173.245.48.0/20;", conf)
        self.assertIn("set_real_ip_from 10.0.0.1;", conf)
        self.assertIn("real_ip_header CF-Connecting-IP;", conf)
        self.assertLess(conf.index("real_ip_header"), conf.index("modsecurity on;"))

    def test_no_header_renders_nothing(self):
        self.assertNotIn("real_ip", NginxSiteRenderer().render(self.site(trusted_proxies="10.0.0.0/8"), []))

    def test_header_needs_trusted_proxies(self):
        for header, proxies in [("X-Forwarded-For", ""), ("X-Forwarded-For", "0.0.0.0/0"),
                                ("X-Forwarded-For", "::/0"), ("X-Evil; include /etc", "10.0.0.0/8"),
                                ("X-Real-IP", "10.0.0.0/8;deny all")]:
            with self.assertRaises(ValidationError, msg=(header, proxies)):
                validators.validate_client_ip(header, proxies)

    def test_form_cleans_proxies(self):
        data = dict(SITE_FORM, client_ip_header="X-Forwarded-For", trusted_proxies="10.0.0.0/8, 192.0.2.7\n10.0.0.0/8")
        form = SiteForm(data)
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.cleaned_data["trusted_proxies"], "10.0.0.0/8\n192.0.2.7")
        form = SiteForm(dict(SITE_FORM, client_ip_header="X-Forwarded-For", trusted_proxies=""))
        self.assertFalse(form.is_valid())
        self.assertIn("trusted_proxies", form.errors)


class AntibotTests(_TempNginxMixin, TestCase):
    """Bot challenge: pass cookie, proof-of-work, captcha, panel views, nginx config; HTTP/2."""

    def setUp(self):
        super().setUp()
        self.site = Site.objects.create(name="bot", domains="bot.example.com", backends="http://127.0.0.1:8094",
                                        antibot="javascript", antibot_difficulty=8, antibot_ttl=3600,
                                        antibot_exempt_paths="/api/", antibot_exempt_ips="10.0.0.0/8")

    def nginx_headers(self, ip="203.0.113.7", uri="/shop/?a=1&b=2", secret=None):
        return {"HTTP_X_WAFC_SITE": "bot", "HTTP_X_WAFC_ANTIBOT": secret or self.site.antibot_secret,
                "HTTP_X_WAFC_CLIENT_IP": ip, "HTTP_X_WAFC_URI": uri, "HTTP_X_FORWARDED_PROTO": "https"}

    @staticmethod
    def solve(token, bits):
        import hashlib
        from wafinstaller.sites.antibot import leading_zero_bits
        n = 0
        while leading_zero_bits(hashlib.sha256(f"{token}:{n}".encode()).digest()) < bits:
            n += 1
        return str(n)

    def test_secret_created_on_save(self):
        self.assertRegex(self.site.antibot_secret, r"^[0-9a-f]{64}$")

    def test_pass_matches_nginx_secure_link(self):
        import base64
        import hashlib
        from wafinstaller.sites.antibot import AntibotPass
        value = AntibotPass.make("s3cret", "198.51.100.1", 2000000000)
        expected = base64.urlsafe_b64encode(hashlib.md5(b"2000000000198.51.100.1 s3cret").digest()).decode().rstrip("=")
        self.assertEqual(value, expected)
        self.assertTrue(AntibotPass.is_valid("s3cret", "198.51.100.1", value, "2000000000"))
        self.assertFalse(AntibotPass.is_valid("s3cret", "198.51.100.2", value, "2000000000"))
        self.assertFalse(AntibotPass.is_valid("s3cret", "198.51.100.1", value, "1000"))
        self.assertEqual(AntibotPass.nginx_expression("s3cret"), '"$secure_link_expires$remote_addr s3cret"')

    def test_proof_of_work(self):
        from wafinstaller.sites.antibot import ProofOfWork, Visitor
        visitor = Visitor(self.site, "203.0.113.7", "/", True)
        data = ProofOfWork().issue(visitor)
        self.assertEqual(data["bits"], 8)
        answer = self.solve(data["token"], 8)
        self.assertTrue(ProofOfWork().verify(visitor, data["token"], answer))
        self.assertFalse(ProofOfWork().verify(Visitor(self.site, "203.0.113.8", "/", True), data["token"], answer))
        self.assertFalse(ProofOfWork().verify(visitor, data["token"] + "x", answer))
        self.assertFalse(ProofOfWork().verify(visitor, data["token"], "abc"))

    def test_captcha(self):
        from wafinstaller.sites.antibot import ImageCaptcha, Visitor
        self.site.antibot = "captcha"
        visitor = Visitor(self.site, "203.0.113.7", "/", True)
        token = ImageCaptcha().issue(visitor)["token"]
        answer = ImageCaptcha()._open(visitor, token)["a"]
        self.assertTrue(ImageCaptcha().verify(visitor, token, answer.lower()))
        self.assertFalse(ImageCaptcha().verify(visitor, token, "WRONG"))
        self.assertFalse(ImageCaptcha().verify(Visitor(self.site, "203.0.113.9", "/", True), token, answer))
        self.assertNotIn(answer, token)  # encrypted, not just signed
        self.assertTrue(ImageCaptcha().image(visitor, token).startswith(b"\x89PNG"))

    def test_views_need_nginx_secret(self):
        url = "/__wafc_antibot/challenge"
        self.assertEqual(self.client.get(url).status_code, 404)
        self.assertEqual(self.client.get(url, **self.nginx_headers(secret="0" * 64)).status_code, 404)
        page = self.client.get(url, **self.nginx_headers())
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, "Checking your browser")
        self.assertIn("no-store", page["Cache-Control"])

    def test_solving_sets_the_pass_and_returns(self):
        from wafinstaller.sites.antibot import AntibotPass
        page = self.client.get("/__wafc_antibot/challenge", **self.nginx_headers())
        token, bits = page.context["data"]["token"], page.context["data"]["bits"]
        self.assertEqual(page.context["next"], "/shop/?a=1&b=2")
        resp = self.client.post("/__wafc_antibot/verify", {"token": token, "answer": self.solve(token, bits),
                                                           "next": "/shop/?a=1&b=2"}, **self.nginx_headers())
        self.assertEqual(resp.status_code, 303)
        self.assertEqual(resp["Location"], "/shop/?a=1&b=2")
        value, expires = resp.cookies["wafc_ab"].value, resp.cookies["wafc_ab_exp"].value
        self.assertTrue(resp.cookies["wafc_ab"]["httponly"] and resp.cookies["wafc_ab"]["secure"])
        self.assertTrue(AntibotPass.is_valid(self.site.antibot_secret, "203.0.113.7", value, expires))
        bad = self.client.post("/__wafc_antibot/verify", {"token": token, "answer": "1", "next": "/"},
                               **self.nginx_headers())
        self.assertEqual(bad.status_code, 403)

    def test_next_stays_on_the_site(self):
        from wafinstaller.sites.antibot import safe_next
        for bad in ("//evil.example/", "https://evil.example/", "/\\evil.example", "/__wafc_antibot/verify", "", None):
            self.assertEqual(safe_next(bad), "/")
        self.assertEqual(safe_next("/a?b=1"), "/a?b=1")

    def test_render(self):
        conf = NginxSiteRenderer().render(self.site, [])
        secret = self.site.antibot_secret
        for expected in [
            "secure_link $cookie_wafc_ab,$cookie_wafc_ab_exp;",
            f'secure_link_md5 "$secure_link_expires$remote_addr {secret}";',
            "if ($wafc_site_bot_ab) { rewrite ^ /__wafc_antibot/challenge last; }",
            "location ^~ /__wafc_antibot/ {", f"proxy_set_header X-WafC-Antibot {secret};",
            "proxy_set_header X-WafC-Client-IP $remote_addr;", '"~^/api/" 0;', "geo $wafc_site_bot_ab_ip {",
            "10.0.0.0/8 1;", 'map "$wafc_site_bot_ab_scope:$wafc_site_bot_ab_ip:$secure_link" $wafc_site_bot_ab {',
            '"~^1:0:(0)?$" 1;', "default 1;",
        ]:
            self.assertIn(expected, conf)
        self.site.antibot_paths = "/login"
        conf = NginxSiteRenderer().render(self.site, [])
        self.assertIn('"~^/login" 1;', conf)
        self.assertIn("default 0;", conf.split("ab_scope {")[1].split("}")[0])
        self.site.antibot = ""
        self.assertNotIn("secure_link", NginxSiteRenderer().render(self.site, []))

    def test_bad_secret_never_rendered(self):
        from wafinstaller.sites.renderer import SiteRenderError
        self.site.antibot_secret = 'x"; return 200; #'
        with self.assertRaises(SiteRenderError):
            NginxSiteRenderer().render(self.site, [])

    def test_form(self):
        form = SiteForm(data=dict(SITE_FORM, antibot="javascript", antibot_difficulty="30",
                                  antibot_exempt_paths="api/", antibot_exempt_ips="not-an-ip"))
        self.assertFalse(form.is_valid())
        for field in ("antibot_difficulty", "antibot_exempt_paths", "antibot_exempt_ips"):
            self.assertIn(field, form.errors)
        form = SiteForm(data=dict(SITE_FORM, name="bot2", domains="bot2.example.com", antibot="captcha",
                                  antibot_exempt_paths="/api/\n/hooks/"))
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.cleaned_data["antibot_difficulty"], 16)

    def test_http2(self):
        from wafinstaller.sites import renderer
        self.site.antibot = ""
        self.site.tls_mode, self.site.http2 = Site.TLS_SELFSIGNED, True
        with mock.patch.object(renderer, "nginx_version", return_value=(1, 24, 0)):
            conf = NginxSiteRenderer().render(self.site, [])
        self.assertIn("listen 443 ssl http2;", conf)
        self.assertIn("listen 80;", conf)
        self.assertNotIn("http2 on;", conf)
        with mock.patch.object(renderer, "nginx_version", return_value=(1, 26, 3)):
            conf = NginxSiteRenderer().render(self.site, [])
        self.assertIn("listen 443 ssl;", conf)
        self.assertIn("http2 on;", conf)
        self.site.http2 = False
        self.assertNotIn("http2", NginxSiteRenderer().render(self.site, []))


class DefaultTypeTests(TestCase):
    """Per-site default_type for files nginx has no type for."""

    def test_validator(self):
        self.assertEqual(validators.validate_mime_type(" Text/HTML "), "text/html")
        self.assertEqual(validators.validate_mime_type("text/plain;charset=UTF-8"), "text/plain; charset=utf-8")
        self.assertEqual(validators.validate_mime_type(""), "")
        for bad in ("html", 'text/html"; return 200', "text/html; evil", "a b/c", "text/plain; charset=utf-8; x=1"):
            with self.assertRaises(validators.ValidationError):
                validators.validate_mime_type(bad)

    def test_render(self):
        site = Site(name="files", domains="files.example.com", site_type=Site.TYPE_STATIC, static_root="/srv/www",
                    default_type="text/plain; charset=utf-8")
        conf = NginxSiteRenderer().render(site, [])
        self.assertIn('default_type "text/plain; charset=utf-8";', conf)
        site.default_type = ""
        self.assertNotIn("default_type", NginxSiteRenderer().render(site, []))

    def test_form(self):
        form = SiteForm(data=dict(SITE_FORM, default_type="not a type"))
        self.assertFalse(form.is_valid())
        self.assertIn("default_type", form.errors)
        form = SiteForm(data=dict(SITE_FORM, default_type="Application/JSON"))
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.cleaned_data["default_type"], "application/json")
