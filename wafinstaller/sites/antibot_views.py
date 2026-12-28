"""Panel side of the bot challenge: only nginx (with the site's secret) can reach these views."""
import hmac
import logging

from django.http import Http404, HttpResponse, HttpResponseRedirect
from django.shortcuts import render
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt

from wafinstaller.models import Site
from wafinstaller.sites.antibot import (EXPIRY_COOKIE, PASS_COOKIE, PREFIX, ImageCaptcha, Visitor,
                                        challenge_for, issue_pass, safe_next)

log = logging.getLogger(__name__)


class NginxVisitorMixin:
    """Who is asking, as nginx says; anything not sent by nginx with the site's secret is a 404."""

    def visitor(self, request) -> Visitor:
        name = request.headers.get("X-WafC-Site", "")
        key = request.headers.get("X-WafC-Antibot", "")
        ip = request.headers.get("X-WafC-Client-IP", "")
        site = Site.objects.filter(name=name, enabled=True).first() if name else None
        if not (site and site.antibot_enabled and site.antibot_secret and ip
                and hmac.compare_digest(site.antibot_secret, key)):
            raise Http404()
        return Visitor(site=site, ip=ip, uri=request.headers.get("X-WafC-URI", "/"),
                       https=request.headers.get("X-Forwarded-Proto", "") == "https")


@method_decorator([csrf_exempt, never_cache], name="dispatch")
class AntibotChallengeView(NginxVisitorMixin, View):
    template_name = "antibot/challenge.html"

    def get(self, request, rest=""):
        visitor = self.visitor(request)
        if rest == "captcha.png":
            return self.captcha_image(request, visitor)
        return self.page(request, visitor, visitor.next_url)

    def post(self, request, rest=""):
        visitor = self.visitor(request)
        next_url = safe_next(request.POST.get("next"))
        challenge = challenge_for(visitor.site)
        if not challenge.verify(visitor, request.POST.get("token", ""), request.POST.get("answer", "")):
            log.info("antibot: failed %s check for %s on %s", visitor.site.antibot, visitor.ip, visitor.site.name)
            error = ("The characters did not match, try again." if visitor.site.antibot == "captcha"
                     else "The check could not be completed, please try again.")
            return self.page(request, visitor, next_url, error=error, status=403)
        value, expires = issue_pass(visitor.site, visitor.ip)
        response = HttpResponseRedirect(next_url, status=303)
        for name, val in ((PASS_COOKIE, value), (EXPIRY_COOKIE, str(expires))):
            response.set_cookie(name, val, max_age=expires - int(__import__("time").time()), path="/",
                                secure=visitor.https, httponly=True, samesite="Lax")
        return response

    def page(self, request, visitor, next_url, error="", status=200):
        data = challenge_for(visitor.site).issue(visitor)
        response = render(request, self.template_name, {
            "mode": visitor.site.antibot, "data": data, "next": next_url, "error": error,
            "action": PREFIX + "verify", "image": PREFIX + "captcha.png",
        }, status=status)
        response["X-Robots-Tag"] = "noindex"
        return response

    @staticmethod
    def captcha_image(request, visitor):
        png = ImageCaptcha().image(visitor, request.GET.get("t", "")) if visitor.site.antibot == "captcha" else None
        if png is None:
            raise Http404()
        return HttpResponse(png, content_type="image/png")
