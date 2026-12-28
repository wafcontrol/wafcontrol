from django.contrib.auth.models import AbstractUser, User
from django.db import models
from django.utils.timezone import now


# Create your models here.

class AttackRequest(models.Model):
    """The HTTP request behind one or more Attack rows (one per ModSecurity transaction)."""
    unique_id = models.CharField(max_length=128, blank=True, db_index=True)
    method = models.CharField(max_length=16, blank=True)
    protocol = models.CharField(max_length=16, blank=True)
    user_agent = models.CharField(max_length=1024, blank=True)
    headers = models.JSONField(default=dict, blank=True)
    cookies = models.JSONField(default=dict, blank=True)
    body = models.TextField(blank=True)
    body_truncated = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.method} {self.unique_id}"


# models.py
class Attack(models.Model):
    timestamp = models.DateTimeField(auto_now_add=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    country = models.CharField(max_length=100)
    flag = models.CharField(max_length=10)
    # From the active GeoIP database when it has city data (GeoLite2-City, IP2Location DB3+).
    region = models.CharField(max_length=128, blank=True, default="")
    city = models.CharField(max_length=128, blank=True, default="")
    rule_id = models.CharField(max_length=20, default="UNKNOWN_RULE")
    message = models.TextField(default="No message")
    uri = models.CharField(max_length=2048)
    referer = models.CharField(max_length=2048, blank=True, null=True)
    status = models.CharField(max_length=20, default="Detected")
    version = models.CharField(max_length=20)
    host = models.CharField(max_length=255, null=True, blank=True)
    severity = models.IntegerField(default=2)      # 0=Info, 1=Low, 2=Medium, 3=High
    anomaly_score = models.IntegerField(default=0)
    request = models.ForeignKey(AttackRequest, null=True, blank=True, on_delete=models.SET_NULL,
                                related_name="attacks")
    # ModSecurity unique_id of the request: deduplicates re-read log entries without hiding repeated attacks.
    txn_id = models.CharField(max_length=128, blank=True, default="", db_index=True)

    def __str__(self):
        return f"{self.timestamp} - {self.ip} - Severity: {self.severity}"


class UserProfile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    two_factor_enabled = models.BooleanField(default=False)
    two_factor_secret = models.CharField(max_length=32, blank=True, null=True)


class CrsVersion(models.Model):
    tag = models.CharField(max_length=100, unique=True)
    published_at = models.DateTimeField()
    zip_url = models.URLField()
    fetched_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.tag

class DashboardStat(models.Model):
    fetched_at = models.DateTimeField(default=now)
    cpu_usage = models.CharField(max_length=20)
    cpu_load = models.CharField(max_length=20)
    ram_usage = models.CharField(max_length=20)
    disk_usage = models.CharField(max_length=20)
    storage_free = models.CharField(max_length=20)
    total_processes = models.CharField(max_length=20)
    total_threads = models.CharField(max_length=20)
    total_handles = models.CharField(max_length=20)

    def __str__(self):
        return f"DashboardStat at {self.fetched_at}"

class AppSetting(models.Model):
    key = models.CharField(max_length=255, unique=True)
    value = models.TextField()

    def __str__(self):
        return f"{self.key} = {self.value}"

class IpList(models.Model):
    """Named list of IPs / CIDR ranges rendered into include files for nginx and Apache."""
    ACTION_ALLOW = "allow"
    ACTION_DENY = "deny"
    ACTION_CHOICES = [(ACTION_ALLOW, "Allow"), (ACTION_DENY, "Deny")]
    KIND_IP = "ip"
    KIND_GEO = "geo"
    KIND_CHOICES = [(KIND_IP, "IP list"), (KIND_GEO, "Geo list (countries)")]

    name = models.CharField(max_length=64, unique=True)
    kind = models.CharField(max_length=3, choices=KIND_CHOICES, default=KIND_IP)
    action = models.CharField(max_length=5, choices=ACTION_CHOICES, default=ACTION_DENY)
    countries = models.CharField(max_length=1024, blank=True,
                                 help_text="Comma-separated ISO 3166-1 alpha-2 codes (geo lists).")
    description = models.CharField(max_length=255, blank=True)
    entries = models.TextField(blank=True, help_text="One IP or CIDR per line, optional '# comment'.")
    # Feed: entries downloaded from a URL and refreshed automatically (IP lists only).
    source_url = models.URLField(max_length=500, blank=True, default="")
    source_entries = models.TextField(blank=True, default="")
    source_updated_at = models.DateTimeField(null=True, blank=True)
    source_error = models.CharField(max_length=500, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} ({self.action})"

    @property
    def is_allow(self):
        return self.action == self.ACTION_ALLOW

    @property
    def is_geo(self):
        return self.kind == self.KIND_GEO

    @property
    def country_list(self):
        return [c for c in self.countries.split(",") if c]

    @property
    def nginx_variable(self):
        """nginx variable set to 1 for clients in a geo list (names allow only [A-Za-z0-9_])."""
        return "wafc_geo_" + self.name.replace("-", "_")

    @property
    def entry_count(self):
        return sum(1 for line in self.entries.splitlines() if line.split("#", 1)[0].strip())

    @property
    def source_count(self):
        return sum(1 for line in self.source_entries.splitlines() if line.strip())

    @property
    def has_source(self):
        return bool(self.source_url) and not self.is_geo


class ReportSchedule(models.Model):
    """A PDF attack report emailed every `interval` (e.g. every 7 days), covering that interval."""
    UNIT_HOURS = "hours"
    UNIT_DAYS = "days"
    UNIT_WEEKS = "weeks"
    UNIT_MONTHS = "months"
    UNIT_CHOICES = [(UNIT_HOURS, "Hours"), (UNIT_DAYS, "Days"), (UNIT_WEEKS, "Weeks"), (UNIT_MONTHS, "Months")]

    STATUS_NEVER = ""
    STATUS_SENT = "sent"
    STATUS_FAILED = "failed"

    name = models.CharField(max_length=100, unique=True)
    recipients = models.TextField(help_text="Email addresses, one per line or comma separated.")
    interval_value = models.PositiveIntegerField(default=7)
    interval_unit = models.CharField(max_length=8, choices=UNIT_CHOICES, default=UNIT_DAYS)
    timezone = models.CharField(max_length=64, default="UTC")
    enabled = models.BooleanField(default=True)
    # Runs are start_at + k * interval (in `timezone`), so month ends and DST do not drift.
    start_at = models.DateTimeField()
    next_run = models.DateTimeField(db_index=True)
    last_run = models.DateTimeField(null=True, blank=True)
    last_status = models.CharField(max_length=8, blank=True, default=STATUS_NEVER)
    last_error = models.TextField(blank=True, default="")
    created_by = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} (every {self.interval_label})"

    @property
    def recipient_list(self):
        import re
        return [r for r in re.split(r"[\s,;]+", self.recipients) if r]

    @property
    def interval_label(self):
        unit = self.get_interval_unit_display().lower()
        return f"{self.interval_value} {unit[:-1] if self.interval_value == 1 else unit}"


class Site(models.Model):
    """A website protected by the WAF, described by fields instead of raw web server config.

    The database is the source of truth: the nginx file is generated from it
    (wafinstaller.sites) and rewritten on every change.
    """
    TYPE_PROXY = "proxy"
    TYPE_STATIC = "static"
    TYPE_REDIRECT = "redirect"
    TYPE_CHOICES = [(TYPE_PROXY, "Reverse proxy"), (TYPE_STATIC, "Static files"), (TYPE_REDIRECT, "Redirect")]

    TLS_NONE = "none"
    TLS_LETSENCRYPT = "letsencrypt"
    TLS_FILES = "files"
    TLS_SELFSIGNED = "selfsigned"
    TLS_CHOICES = [(TLS_NONE, "HTTP only"), (TLS_LETSENCRYPT, "HTTPS with Let's Encrypt (automatic)"),
                   (TLS_FILES, "HTTPS with my own certificate files"),
                   (TLS_SELFSIGNED, "HTTPS with a self-signed certificate (testing, internal sites)")]

    WAF_ON = "on"
    WAF_DETECTION = "detection"
    WAF_OFF = "off"
    WAF_CHOICES = [(WAF_ON, "On (block attacks)"), (WAF_DETECTION, "Detection only (log, don't block)"),
                   (WAF_OFF, "Off")]

    name = models.CharField(max_length=48, unique=True)
    enabled = models.BooleanField(default=True)
    domains = models.TextField(help_text="One host name per line; the first is the primary domain.")
    site_type = models.CharField(max_length=8, choices=TYPE_CHOICES, default=TYPE_PROXY)

    LB_CHOICES = [
        ("round_robin", "Round robin (in turn, by weight)"),
        ("least_conn", "Least connections"),
        ("ip_hash", "IP hash (same visitor, same server)"),
        ("hash_uri", "URL hash (same URL, same server; good for caches)"),
        ("random", "Random (two choices, least connections)"),
    ]

    backends = models.TextField(blank=True, help_text="One backend per line: URL, then optional weight=, "
                                                      "max_fails=, fail_timeout=, backup or down.")
    lb_method = models.CharField(max_length=12, choices=LB_CHOICES, default="round_robin")
    preserve_host = models.BooleanField(default=True)
    websocket = models.BooleanField(default=False)
    proxy_timeout = models.PositiveIntegerField(default=60)
    # Optional active health check of the backends, run by WafControl (open-source nginx has none):
    # a failing server is marked `down` in the upstream until it answers again.
    HEALTH_OFF = ""
    HEALTH_TCP = "tcp"
    HEALTH_HTTP = "http"
    HEALTH_CHOICES = [(HEALTH_OFF, "Off"), (HEALTH_TCP, "TCP: the port accepts connections"),
                      (HEALTH_HTTP, "HTTP: a page answers with an expected status")]
    health_check = models.CharField(max_length=4, blank=True, default=HEALTH_OFF, choices=HEALTH_CHOICES)
    health_path = models.CharField(max_length=255, blank=True, default="/")
    health_status = models.CharField(max_length=64, blank=True, default="200-399")
    health_interval = models.PositiveIntegerField(default=10)
    health_timeout = models.PositiveIntegerField(default=3)
    health_fails = models.PositiveIntegerField(default=3)
    health_passes = models.PositiveIntegerField(default=2)
    # {backend URL: {"up": bool, "fails": n, "passes": n, "detail": str, "at": iso}, "_at": iso of the last run}
    health_state = models.JSONField(default=dict, blank=True)
    static_root = models.CharField(max_length=255, blank=True)
    default_type = models.CharField(max_length=100, blank=True, default="")  # empty: from nginx.conf
    redirect_to = models.CharField(max_length=2048, blank=True)
    redirect_keep_path = models.BooleanField(default=True)

    http_port = models.PositiveIntegerField(default=80)
    extra_http_ports = models.CharField(max_length=64, blank=True, default="")
    tls_mode = models.CharField(max_length=12, choices=TLS_CHOICES, default=TLS_NONE)
    https_port = models.PositiveIntegerField(default=443)
    extra_https_ports = models.CharField(max_length=64, blank=True, default="")
    certificate_path = models.CharField(max_length=255, blank=True)
    certificate_key_path = models.CharField(max_length=255, blank=True)
    force_https = models.BooleanField(default=True)

    waf_mode = models.CharField(max_length=10, choices=WAF_CHOICES, default=WAF_ON)
    ip_lists = models.ManyToManyField(IpList, blank=True, related_name="sites")
    max_body_mb = models.PositiveIntegerField(default=10)
    # Behind a CDN or load balancer: the header holding the visitor's IP, trusted only from these proxies.
    CLIENT_IP_CHOICES = [
        ("", "None: use the connection address"),
        ("X-Forwarded-For", "X-Forwarded-For (load balancers, most proxies)"),
        ("X-Real-IP", "X-Real-IP (nginx proxies)"),
        ("CF-Connecting-IP", "CF-Connecting-IP (Cloudflare)"),
        ("True-Client-IP", "True-Client-IP (Akamai, Cloudflare Enterprise)"),
    ]
    client_ip_header = models.CharField(max_length=32, blank=True, default="", choices=CLIENT_IP_CHOICES)
    trusted_proxies = models.TextField(blank=True, default="")
    custom_snippet = models.TextField(blank=True)

    # ---- Rate limiting (per visitor IP); 0 = off
    rate_limit = models.PositiveIntegerField(default=0)            # requests per second
    rate_burst = models.PositiveIntegerField(default=20)
    conn_limit = models.PositiveIntegerField(default=0)            # open connections
    rate_rules = models.TextField(blank=True, default="")          # "/login 5r/m burst=3", one per line

    # ---- Automatic ban of IPs that cause many error responses
    bad_behavior = models.BooleanField(default=False)
    bb_statuses = models.CharField(max_length=128, blank=True, default="400 401 403 404 405 429 444")
    bb_threshold = models.PositiveIntegerField(default=30)
    bb_period = models.PositiveIntegerField(default=60)
    bb_ban_time = models.PositiveIntegerField(default=3600)
    bb_exempt = models.TextField(blank=True, default="")
    # Reader state of the site's access log and of the bad behavior counters (kept by the log task).
    log_state = models.JSONField(default=dict, blank=True)

    # ---- Security headers and TLS
    HSTS_CHOICES = [("", "Off"), ("15768000", "6 months"), ("31536000", "1 year"),
                    ("31536000-sub", "1 year, with subdomains"),
                    ("31536000-sub-preload", "1 year, with subdomains, preload")]
    FRAME_CHOICES = [("", "Off"), ("SAMEORIGIN", "SAMEORIGIN (only this site may frame it)"),
                     ("DENY", "DENY (no site may frame it)")]
    REFERRER_CHOICES = [("", "Off")] + [(v, v) for v in (
        "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "no-referrer-when-downgrade")]
    TLS_PROFILE_CHOICES = [("intermediate", "TLS 1.2 and 1.3, strong ciphers (recommended)"),
                           ("modern", "TLS 1.3 only")]
    hsts = models.CharField(max_length=24, blank=True, default="", choices=HSTS_CHOICES)
    frame_options = models.CharField(max_length=12, blank=True, default="", choices=FRAME_CHOICES)
    nosniff = models.BooleanField(default=False)
    referrer_policy = models.CharField(max_length=40, blank=True, default="", choices=REFERRER_CHOICES)
    csp = models.CharField(max_length=2048, blank=True, default="")
    permissions_policy = models.CharField(max_length=1024, blank=True, default="")
    hide_server_version = models.BooleanField(default=True)
    tls_profile = models.CharField(max_length=12, default="intermediate", choices=TLS_PROFILE_CHOICES)

    # ---- Error pages, robots.txt, security.txt, CORS
    error_pages = models.BooleanField(default=False)
    error_contact = models.CharField(max_length=255, blank=True, default="")
    robots_txt = models.TextField(blank=True, default="")
    security_txt = models.TextField(blank=True, default="")
    cors_origins = models.TextField(blank=True, default="")
    cors_methods = models.CharField(max_length=128, blank=True, default="GET, POST, OPTIONS")
    cors_headers = models.CharField(max_length=255, blank=True, default="Content-Type, Authorization")
    cors_credentials = models.BooleanField(default=False)

    # ---- Client certificates (mTLS)
    mtls = models.BooleanField(default=False)
    mtls_ca = models.TextField(blank=True, default="")             # PEM of the CA that signs client certs
    mtls_path = models.CharField(max_length=255, blank=True, default="")  # empty: the whole site

    http2 = models.BooleanField(default=False)  # on the SSL ports

    # ---- Bot challenge (antibot)
    ANTIBOT_OFF, ANTIBOT_JS, ANTIBOT_CAPTCHA = "", "javascript", "captcha"
    ANTIBOT_CHOICES = [
        (ANTIBOT_OFF, "Off"),
        (ANTIBOT_JS, "JavaScript check (automatic, a second or two)"),
        (ANTIBOT_CAPTCHA, "Captcha (the visitor types the characters of an image)"),
    ]
    antibot = models.CharField(max_length=12, choices=ANTIBOT_CHOICES, blank=True, default=ANTIBOT_OFF)
    antibot_difficulty = models.PositiveSmallIntegerField(default=16)   # proof-of-work bits
    antibot_ttl = models.PositiveIntegerField(default=86400)             # seconds a passed check lasts
    antibot_paths = models.TextField(blank=True, default="")             # empty: the whole site
    antibot_exempt_paths = models.TextField(blank=True, default="")
    antibot_exempt_ips = models.TextField(blank=True, default="")
    antibot_secret = models.CharField(max_length=64, blank=True, default="")

    applied_hash = models.CharField(max_length=64, blank=True, default="")
    applied_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name

    @property
    def domain_list(self):
        return [d for d in self.domains.split() if d]

    @property
    def primary_domain(self):
        domains = self.domain_list
        return domains[0] if domains else ""

    @property
    def backend_list(self):
        """Backend URLs, without their options."""
        return [line.split()[0] for line in self.backends.splitlines() if line.strip()]

    def save(self, *args, **kwargs):
        if self.antibot and not self.antibot_secret:
            import secrets
            self.antibot_secret = secrets.token_hex(32)
            if kwargs.get("update_fields") is not None:
                kwargs["update_fields"] = list(kwargs["update_fields"]) + ["antibot_secret"]
        super().save(*args, **kwargs)

    @property
    def antibot_enabled(self):
        return bool(self.antibot) and self.site_type != self.TYPE_REDIRECT

    @property
    def health_enabled(self):
        return self.site_type == self.TYPE_PROXY and self.health_check != self.HEALTH_OFF

    @property
    def health_rows(self):
        """[(url, state dict or None)] for each backend, for the pages."""
        state = self.health_state or {}
        return [(url, state.get(url)) for url in self.backend_list]

    @property
    def http_ports(self):
        ports = [self.http_port] + [int(p) for p in self.extra_http_ports.replace(",", " ").split() if p.isdigit()]
        return [p for p in ports if p]  # http_port 0: the site has SSL ports only

    @property
    def https_ports(self):
        ports = [self.https_port] + [int(p) for p in self.extra_https_ports.replace(",", " ").split() if p.isdigit()]
        return [p for p in ports if p]

    @property
    def listen_ports_text(self):
        """The ports as the site form edits them: `80`, `443 ssl`, one per line."""
        lines = [str(p) for p in self.http_ports]
        if self.has_tls:
            lines += [f"{p} ssl" for p in self.https_ports]
        return "\n".join(lines)

    @property
    def has_tls(self):
        return self.tls_mode in (self.TLS_FILES, self.TLS_LETSENCRYPT, self.TLS_SELFSIGNED)

    @property
    def uses_letsencrypt(self):
        return self.tls_mode == self.TLS_LETSENCRYPT


class BannedIp(models.Model):
    """An IP banned from a site by the bad behavior check (or by hand), until `until`."""
    site = models.ForeignKey(Site, on_delete=models.CASCADE, related_name="bans")
    ip = models.GenericIPAddressField()
    reason = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    until = models.DateTimeField(db_index=True)

    class Meta:
        ordering = ["-created_at"]
        unique_together = [("site", "ip")]

    def __str__(self):
        return f"{self.ip} on {self.site_id}"


class SiteTraffic(models.Model):
    """Requests of one site in one minute, from its access log."""
    site = models.ForeignKey(Site, on_delete=models.CASCADE, related_name="traffic")
    minute = models.DateTimeField(db_index=True)
    requests = models.PositiveIntegerField(default=0)
    status_2xx = models.PositiveIntegerField(default=0)
    status_3xx = models.PositiveIntegerField(default=0)
    status_4xx = models.PositiveIntegerField(default=0)
    status_5xx = models.PositiveIntegerField(default=0)
    blocked = models.PositiveIntegerField(default=0)        # 403, 429, 444: refused by the WAF, lists, limits
    bytes_sent = models.BigIntegerField(default=0)
    time_total = models.FloatField(default=0)               # seconds, for the average response time
    top_ips = models.JSONField(default=dict, blank=True)    # up to 20 per minute
    top_paths = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["minute"]
        unique_together = [("site", "minute")]
