"""Panel pages for managed sites (Protection > Sites)."""
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.db import connection, transaction
from django.db.models import Count
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views import View

from wafinstaller.models import Attack, Site
from wafinstaller.sites.acme import RENEW_BEFORE
from wafinstaller.sites import validators
from wafinstaller.sites.forms import SiteForm
from wafinstaller.sites.service import SiteConfigError, SiteConfigService, SiteInventory


class SiteMixin(LoginRequiredMixin, UserPassesTestMixin):
    login_url = "wafinstaller:login"

    def test_func(self):
        return self.request.user.is_superuser

    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated and request.user.is_superuser and not self.table_ready():
            return render(request, "dashboard/panel/sites.html", {"missing_table": True})
        return super().dispatch(request, *args, **kwargs)

    @staticmethod
    def table_ready():
        """Site is a newer model: its tables exist only after `migrate` ran on update."""
        try:
            tables = connection.introspection.table_names()
            return Site._meta.db_table in tables and Site.ip_lists.through._meta.db_table in tables
        except Exception:
            return False

    def get_site(self, site_id):
        site = Site.objects.filter(pk=site_id).first()
        if site is None:
            raise Http404("Site not found")
        return site

    @staticmethod
    def apply(request, site, force=False, success=None):
        """Apply inside the caller's transaction: on failure the database change is rolled back too."""
        try:
            result = SiteConfigService().apply(site, force=force)
        except SiteConfigError as e:
            transaction.set_rollback(True)
            messages.error(request, str(e))
            return False
        messages.success(request, f"{success or f'Site {site.name} saved.'} {result}")
        return True


class SiteListView(SiteMixin, View):
    template_name = "dashboard/panel/sites.html"

    def get(self, request):
        service, inventory = SiteConfigService(), SiteInventory()
        sites = list(Site.objects.prefetch_related("ip_lists"))
        counts = self._attack_counts(sites)
        requests, bans = self._traffic_and_bans()
        rows = []
        for site in sites:
            expires = service.acme.expires_at(site) if site.uses_letsencrypt else None
            rows.append({
                "site": site,
                "cert_expires": expires,
                "cert_days": (expires - timezone.now()).days if expires else None,
                "cert_due": bool(expires) and expires - timezone.now() < RENEW_BEFORE,
                "attacks": sum(counts.get(d, 0) for d in site.domain_list),
                "requests": requests.get(site.pk, 0),
                "bans": bans.get(site.pk, 0),
                "features": self._features(site),
                "drifted": site.enabled and service.is_drifted(site),
                "missing": site.enabled and site.applied_hash and service.current(site) is None,
            })
        totals = {
            "sites": len(sites), "enabled": sum(1 for s in sites if s.enabled),
            "https": sum(1 for s in sites if s.has_tls), "attacks": sum(r["attacks"] for r in rows),
            "requests": sum(r["requests"] for r in rows), "bans": sum(r["bans"] for r in rows),
            "attention": sum(1 for r in rows if r["drifted"] or r["missing"] or r["cert_due"]),
        }
        try:
            unmanaged = inventory.unmanaged_files()
        except OSError:
            unmanaged = []
        return render(request, self.template_name, {
            "rows": rows, "unmanaged": unmanaged, "totals": totals,
            "nginx_installed": service.manager.is_installed(),
            "conf_dir": service.manager.conf_dir,
        })

    @staticmethod
    def _traffic_and_bans():
        """Requests in the last 24 h and active bans, per site id (empty before `migrate`)."""
        from django.db.models import Sum
        from wafinstaller.models import BannedIp, SiteTraffic
        try:
            since = timezone.now() - timedelta(hours=24)
            requests = {r["site"]: r["n"] for r in SiteTraffic.objects.filter(minute__gte=since)
                        .values("site").annotate(n=Sum("requests"))}
            bans = {r["site"]: r["n"] for r in BannedIp.objects.filter(until__gt=timezone.now())
                    .values("site").annotate(n=Count("id"))}
            return requests, bans
        except Exception:
            return {}, {}

    @staticmethod
    def _features(site):
        """Short labels of the protections a site uses, for the list."""
        features = []
        if site.ip_lists.all():
            features.append(("Lists", ", ".join(l.name for l in site.ip_lists.all())))
        if site.rate_limit or site.conn_limit or site.rate_rules.strip():
            features.append(("Rate limit", "Requests are limited per IP"))
        if site.antibot_enabled:
            features.append(("Bot check", site.get_antibot_display().split(" (")[0]))
        if site.bad_behavior:
            features.append(("Auto ban", "IPs causing many errors are banned"))
        if site.health_enabled:
            features.append(("Health check", f"{site.get_health_check_display()}, every {site.health_interval} s"))
        if site.mtls:
            features.append(("mTLS", f"Client certificate required{' under ' + site.mtls_path if site.mtls_path else ''}"))
        if site.cors_origins.strip():
            features.append(("CORS", site.cors_origins.replace("\n", ", ")))
        if site.hsts or site.csp or site.frame_options:
            features.append(("Headers", "Security headers"))
        if site.client_ip_header:
            features.append(("Real IP", f"From {site.client_ip_header}"))
        return features

    @staticmethod
    def _attack_counts(sites):
        domains = {d for s in sites for d in s.domain_list if not d.startswith("*.")}
        if not domains:
            return {}
        since = timezone.now() - timedelta(hours=24)
        rows = (Attack.objects.filter(timestamp__gte=since, host__in=domains)
                .values("host").annotate(n=Count("id")))
        return {r["host"]: r["n"] for r in rows}


class SiteFormView(SiteMixin, View):
    """Create (no site_id) or edit a site. 'Preview' shows the generated file; 'Apply' writes it."""
    template_name = "dashboard/panel/site_form.html"

    def get(self, request, site_id=None):
        site = self.get_site(site_id) if site_id else None
        form = SiteForm(instance=site)
        return self._render(request, form, site, preview=self._preview(site) if site else None)

    def post(self, request, site_id=None):
        site = self.get_site(site_id) if site_id else None
        form = SiteForm(request.POST, instance=site)
        if not form.is_valid():
            return self._render(request, form, site)
        if request.POST.get("action") == "preview":
            draft = form.save(commit=False)
            return self._render(request, form, site, preview=self._preview(draft, form.cleaned_data["ip_lists"]))
        force = request.POST.get("force") == "on"
        with transaction.atomic():
            saved = form.save()
            ok = self.apply(request, saved, force=force,
                            success=f"Site {saved.name} {'created' if site is None else 'saved'}.")
        if ok:
            return redirect("wafinstaller:site_edit", site_id=saved.pk)
        # Nothing was saved: show the form again with what the user typed and the reason.
        if site is None:
            form.instance.pk = None
        draft = form.save(commit=False)
        return self._render(request, form, site, preview=self._preview(draft, form.cleaned_data["ip_lists"]))

    def _preview(self, site, ip_lists=None):
        try:
            return SiteConfigService().preview(site, ip_lists)
        except (SiteConfigError, OSError) as e:
            return {"error": str(e)}

    def _render(self, request, form, site, preview=None):
        service = SiteConfigService()
        has_cert = site is not None and site.pk and site.uses_letsencrypt
        return render(request, self.template_name, {
            "form": form, "site": site, "is_new": site is None, "preview": preview,
            "cert_expires": service.acme.expires_at(site) if has_cert else None,
            "cert_names": service.acme.names(site) if has_cert else [],
            "file_path": service.path_for(site) if site else "",
            "nginx_installed": service.manager.is_installed(),
            "cloudflare_ranges": list(validators.CLOUDFLARE_RANGES),
            "active_bans": self._active_bans(site),
        })

    @staticmethod
    def _active_bans(site):
        from wafinstaller.models import BannedIp
        if site is None or not site.pk:
            return None
        try:
            return list(BannedIp.objects.filter(site=site, until__gt=timezone.now())[:200])
        except Exception:  # table missing before migrate
            return None


class SiteDeleteView(SiteMixin, View):

    def post(self, request, site_id):
        site = self.get_site(site_id)
        try:
            result = SiteConfigService().remove(site)
        except SiteConfigError as e:
            messages.error(request, f"Cannot delete '{site.name}': {e}")
            return redirect("wafinstaller:site_edit", site_id=site.pk)
        name = site.name
        site.delete()
        messages.success(request, f"Site {name} deleted. {result}")
        return redirect("wafinstaller:sites")


class SiteQuickView(SiteMixin, View):
    """Quick actions from the list: enable/disable, change the WAF mode."""

    def post(self, request, site_id):
        site = self.get_site(site_id)
        action = request.POST.get("action")
        if action == "toggle":
            site.enabled = not site.enabled
            success = f"Site {site.name} {'enabled' if site.enabled else 'disabled'}."
        elif action == "waf" and request.POST.get("waf_mode") in dict(Site.WAF_CHOICES):
            site.waf_mode = request.POST["waf_mode"]
            success = f"Site {site.name}: WAF {site.get_waf_mode_display().lower()}."
        else:
            messages.error(request, "Unknown action.")
            return redirect("wafinstaller:sites")
        with transaction.atomic():
            site.save(update_fields=["enabled", "waf_mode", "updated_at"])
            self.apply(request, site, success=success)
        return redirect("wafinstaller:sites")



class SiteHealthCheckView(SiteMixin, View):
    """Run a site's backend health check now (the same check the background task runs)."""

    def post(self, request, site_id):
        from wafinstaller.sites.health import BackendHealth
        site = self.get_site(site_id)
        if not site.health_enabled:
            messages.error(request, "Turn the health check on and save the site first.")
            return redirect("wafinstaller:site_edit", site_id=site.pk)
        health = BackendHealth(site)
        change = health.check()
        rows = [f"{url}: {'up' if st and st.get('up') else 'down' if st and st.get('up') is False else 'checking'}"
                f" ({st.get('detail') if st else 'no answer yet'})" for url, st in site.health_rows]
        (messages.warning if change else messages.success)(
            request, f"Health check: {'; '.join(rows)}." + (f" Config updated: {change}." if change else ""))
        return redirect(reverse("wafinstaller:site_edit", args=[site.pk]) + "#health")


class SiteUnbanView(SiteMixin, View):
    """Lift a ban (or all bans) of a site now."""

    def post(self, request, site_id):
        from wafinstaller.models import BannedIp
        from wafinstaller.sites.traffic import BanList
        site = self.get_site(site_id)
        ip = request.POST.get("ip", "")
        bans = BannedIp.objects.filter(site=site)
        if ip != "*":
            bans = bans.filter(ip=ip)
        count = bans.delete()[0]
        try:
            BanList().sync(site)
            messages.success(request, f"{count} ban(s) lifted." if count else "Nothing to unban.")
        except SiteConfigError as e:
            messages.error(request, str(e))
        return redirect(reverse("wafinstaller:site_edit", args=[site.pk]) + "#limits")


class SiteTrafficView(SiteMixin, View):
    """Requests, status codes, response time, bandwidth and top IPs/paths of one site."""
    template_name = "dashboard/panel/site_traffic.html"
    RANGES = {"1h": (timedelta(hours=1), 60), "24h": (timedelta(hours=24), 600), "7d": (timedelta(days=7), 3600)}

    def get(self, request, site_id):
        from wafinstaller.sites.stats import TrafficReport
        site = self.get_site(site_id)
        key = request.GET.get("range") if request.GET.get("range") in self.RANGES else "24h"
        span, step = self.RANGES[key]
        report = TrafficReport(site, timezone.now() - span, step)
        return render(request, self.template_name, {
            "site": site, "range": key, "ranges": list(self.RANGES), "report": report.summary(),
            "series": report.series(),
        })
