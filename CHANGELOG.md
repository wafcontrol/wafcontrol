# Changelog

## Unreleased

### Added
- **Managed sites** (Protection > Sites, nginx): add a website behind the WAF with forms instead of writing nginx
  config. A site has domains, a type (reverse proxy, static files or redirect), backends, HTTP/HTTPS ports and
  certificate files (Let's Encrypt paths by default), a WAF mode (on, detection only, off), IP and Geo lists, an
  upload limit, and an optional custom snippet for directives the form does not cover. Preview shows the generated
  file and the diff before applying; Apply writes `/etc/nginx/conf.d/wafc-site-<name>.conf`, runs `nginx -t` and
  reloads, and on a failed test restores the previous file and saves nothing. Quick actions in the list switch a
  site's WAF mode or disable it. Every value is checked against an allow-list (no `;`, `{`, `}`, quotes or `$` in
  domains, backends and paths); the snippet must keep its braces balanced and may not use `include`,
  `load_module` or Lua/Perl/JS directives. A file edited by hand is detected and only overwritten after
  confirmation, and hand-written files are never overwritten. Hand-written configs keep working and stay editable
  in Nginx Config; generated files are shown there as read-only. An IP list used by a site cannot be deleted.
  Update: run `python manage.py makemigrations wafinstaller && python manage.py migrate`.
- **Backend server groups for managed sites**: the site editor lists the backend servers in a table (add, remove,
  weight, max fails, fail timeout, and a role: active, backup or down) with "Edit as text" for pasting many at
  once, and a load balancing method: round robin, least connections, IP hash, URL hash or random. A site can also
  listen on more HTTP and HTTPS ports than the main ones (e.g. 8080, 8443). Backup servers are refused with IP
  hash, URL hash and random (nginx does not support them there), at least one server must stay active, and a port
  cannot be used for both HTTP and HTTPS. Update: run `makemigrations` and `migrate` (three new fields).
- **Let's Encrypt for managed sites**: choose "HTTPS with Let's Encrypt (automatic)" and Apply requests the
  certificate. WafControl first writes an HTTP-only config that serves `/.well-known/acme-challenge/` from
  `/var/lib/wafcontrol/acme` (WAF off and IP/Geo lists bypassed for that path only), runs `certbot certonly
  --webroot` (certbot never edits nginx files), then writes the HTTPS config. If validation fails, the previous
  file is restored and nothing is saved; the error shows Let's Encrypt's reason. The HTTP redirect keeps answering
  challenges, so renewals work. A daily task renews due certificates (`certbot renew`, nginx reloaded after a
  renewal), and the Sites list shows each certificate's expiry. Needs certbot (`apt install certbot`), port 80
  and every domain pointing to the server; wildcards are refused (they need DNS validation). Optional settings:
  `WAFCONTROL_ACME_SERVER` (e.g. Let's Encrypt staging), `WAFCONTROL_CERTBOT`, `WAFCONTROL_CERTBOT_DIR`.
- **IP and Geo lists, improved**:
  - Country picker with selected countries shown as removable chips, "add a continent" buttons, Clear all, search,
    and the number of IP ranges the selection adds.
  - Entries inside a wider range already in the list (e.g. `10.0.0.5` with `10.0.0.0/8`) are removed on save,
    with a note saying which. A text file (up to 2 MB) can be imported into a list.
  - Feeds: an IP list can follow a URL with one IP or CIDR per line (FireHOL, Spamhaus DROP, ...). It is
    downloaded on save, every 6 hours (`refresh_ip_list_feeds`) and with Refresh now. A failed download keeps the
    last good entries and shows the error. Downloads are limited to 10 MB and 200,000 entries; link-local
    addresses (cloud metadata services) are refused.
  - The lists page shows which managed sites use each list and the feed status, and can be filtered.
  - Check an IP: an address's country, the lists that contain it and, for each managed site, whether it is
    allowed or which list blocks it.
  - Bot challenge per site (Protection tab): a JavaScript proof-of-work check (automatic, under a second
    at the default difficulty) or an image captcha before the site opens. Works with stock nginx (no njs or
    Lua): the pass is a cookie tied to the visitor's IP and an expiry, checked by nginx's `secure_link`
    module; the page is served by the panel at `/__wafc_antibot/`. Options: the whole site or some paths,
    exempt paths (APIs, webhooks) and exempt IPs, difficulty, how long a pass lasts.
    The panel must be reachable from nginx: `WAFCONTROL_ANTIBOT_UPSTREAM` (default
    `http://unix:/run/wafcontrol/gunicorn.sock`, the installer's socket).
  - Default content type per site (nginx's `default_type`), for files whose extension nginx does not know,
    e.g. `text/plain; charset=utf-8` instead of `application/octet-stream`, which makes browsers download them.
  - HTTP/2 per site on the SSL ports (on by default for new sites); `http2 on;` on nginx 1.25.1+, the
    `listen ... http2` option on older nginx.
  - Sites page: summary cards (sites, HTTPS, requests, attacks, banned IPs, sites that need attention), search,
    a Protection column showing what each site uses, requests and attacks for the last 24 h, certificate days left,
    and Traffic / Attacks / Disable under a "More" menu.
  - Site page in tabs (General, Protection, Security, Pages & CORS, Advanced) with Previous/Next. Each tab shows
    how many options are on, a tab with an error shows the count and opens first, and "Use recommended" fills
    the usual security headers.
  - Rate limits per site: requests per second per IP (with burst), open connections per IP, and limits for
    specific paths (`/login 5r/m burst=3`). Extra requests get 429.
  - Automatic ban (bad behavior): an IP that gets N responses with chosen status codes within a period is
    banned from the site for a set time (`deny` in a per-site include, nginx reloaded). Exempt IPs/ranges,
    list of current bans with Unban on the site page; bans expire on their own.
  - Security headers and TLS per site: HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
    Content-Security-Policy, Permissions-Policy, hide the nginx version and X-Powered-By; TLS 1.2+1.3 with
    strong ciphers, or TLS 1.3 only.
  - Error pages: WafControl pages for 400/403/404/429/5xx produced by nginx (the backend's own pages are kept),
    with the request ID and an optional contact. The request ID is ModSecurity's transaction ID, so it can be
    searched in Attacks (new "Request ID" filter).
  - robots.txt and security.txt per site, and CORS (allowed origins with wildcards, methods, headers,
    credentials; preflight answered by nginx).
  - Self-signed certificate as an HTTPS option (generated with the site's domains, renewed before expiry).
  - Client certificates (mTLS) for the whole site or one path, from a pasted CA certificate.
  - Traffic page per site: requests by status, blocked requests, 4xx/5xx, response time, bandwidth, top IPs
    and paths (1 h, 24 h, 7 days). Each site now logs to `/var/log/nginx/wafc-site-<name>.access.log`, read
    by the `process_site_logs` task every 10 seconds; data follows the attack retention setting.
  - Backend health check (optional, per site): TCP connect or an HTTP request to a path with expected status
    codes, every N seconds. After N failures in a row a server is written as `down` in the site's upstream and
    nginx is reloaded; after N successes it comes back. If every server fails, none is taken out. Status per
    server on the site page (with "Check now") and in the Sites list. Runs in the `check_backend_health`
    task (celery beat, every 5 seconds; each site keeps its own interval).
  - GeoIP databases: choose the active database among MaxMind GeoLite2-Country (bundled), MaxMind
    GeoLite2-City and IP2Location LITE (DB1 to DB11, BIN, IPv4 and IPv6). The active one is used for Geo lists,
    the attack log and Check an IP; city-level databases also give the region and city, now stored with each
    attack (new `region` and `city` fields) and shown in the attacks list and Check an IP (with the time zone).
    The page lists the installed databases with their type, build date (outdated after 60 days) and size.
    Install by upload (`.mmdb`, `.BIN`, or MaxMind's `.tar.gz` / IP2Location's `.zip`), or download with a
    MaxMind account ID and license key (Country or City edition) or an IP2Location download token. Keys are
    stored encrypted. Every file is checked before it replaces the current one, streamed to disk (up to 600 MB),
    and geo lists are rebuilt after a new active database. A daily task (`update_geoip_database`) downloads a
    new file when the installed one is older than 3 days (MaxMind) or 25 days (IP2Location). Settings:
    `WAFCONTROL_GEOIP_URL`, `WAFCONTROL_IP2LOCATION_URL`. New dependency: `IP2Location` (official reader).
    IP2Location LITE data requires the attribution shown on the page.
  - nginx warns when an IP list has more than 5,000 entries (they are checked one by one).
- **Client IP header for managed sites**: for a site behind a CDN or load balancer, choose the header that
  carries the visitor's IP (X-Forwarded-For, X-Real-IP, CF-Connecting-IP or True-Client-IP) and the trusted
  proxies that may send it ("Use Cloudflare's IP ranges" fills them in). The site config gets
  `set_real_ip_from`, `real_ip_header` and `real_ip_recursive on`, so IP lists, Geo lists, ModSecurity and the
  attack log use the visitor's IP. A header without trusted proxies, or trusting every address, is refused:
  otherwise anyone could fake their IP and get around the lists.
- **Ports with an SSL choice per port**: section 3 of the site editor ("Ports and HTTPS") lists the site's ports
  in a table where each port is ticked SSL or not, replacing the separate HTTP/HTTPS port fields. A site can now
  listen on SSL ports only (e.g. just 443). The first SSL port is where HTTP redirects to. Choosing a certificate
  adds 443 SSL if no port has SSL yet; SSL ports without a certificate, a certificate without an SSL port,
  duplicate ports, and Let's Encrypt without port 80 (non-SSL) are refused. Stored in the existing fields: no
  migration needed for this change.
- Update for both: run `python manage.py makemigrations wafinstaller && python manage.py migrate` (new fields on
  IP lists, sites and attacks) and `pip install -r requirements.txt` (IP2Location). To upload a GeoIP database
  through the panel, allow larger requests in the panel's nginx server block: `client_max_body_size 256m;` (new
  installs get it from the installer).
- **Scheduled email reports (PDF)**: Reports page to create reports sent every N hours, days, weeks or months,
  starting at a chosen time in a chosen time zone. Each report covers the period that just ended: totals, attacks
  over time, status and severity, top IPs, countries, rules, hosts and URIs, and the latest serious attacks.
  Send Now and Download PDF buttons; last result and error shown per report. Runs are computed from the first
  scheduled time (month ends and DST do not drift); a late report is sent once and never twice for one period.
  Celery beat checks every 5 minutes (`send_due_reports`).
- **Mail settings** (Settings > Mail): SMTP server, port, STARTTLS/SSL, user, password and sender, with a test
  email. The password is stored encrypted (Fernet, key derived from `SECRET_KEY`). New dependency:
  `cryptography` (no known vulnerabilities).
- **Attack request details**: each detected attack now stores the HTTP request that triggered it: method, protocol,
  User-Agent, all headers, cookies and the request body (from ModSecurity audit log sections B and C/I, serial or
  JSON format). Stored once per request (`AttackRequest`) and shared by all rules it triggered. A Method column was
  added to the attacks pages and the details window shows the full request (loaded on demand).
- Owc Setting: `AttackStoreRequestBody`, `AttackStoreCookies`, `AttackMaxBodyBytes` (default: store both, 16 KB body).
- Syslog attack events include the method and User-Agent (body and cookies are never forwarded).

### Fixed
- UI: country flags were loaded from flagcdn.com, so they were broken on servers without direct internet access
  (and the country name appeared twice where the image failed). They are now bundled as small PNGs
  (`frontend/static/dashboard/images/flags`, from flag-icons, MIT) and no request leaves the panel.
- UI: the attacks status filter offered "Detected", a status that is never stored, so it always showed 0 attacks.
  It now lists Blocked / Critical / High / Medium / Low, and "Not blocked" (old `?status=Detected` links still work).
  Statuses are shown with their own badge instead of "Detected" for everything not blocked.
- UI: the top bar showed "Dashboard" on every page; it now names the current page. Attack tables keep time, IP,
  country and rule on one line. Alerts no longer split their text and links into columns.
- Attacks stopped being stored when saving the request details failed (e.g. a NUL byte in the body, rejected by
  PostgreSQL, or a missing migration): the error was swallowed and the whole attack dropped. Request details are now
  best effort, NUL bytes are stripped, store errors are logged, and when the tables are out of date the task logs
  that a migration is required and keeps its checkpoint so the attacks are stored once `migrate` is run.

- Repeated attacks were never stored again: duplicates were detected by content (IP, URI, rule, status...) with no
  time limit, so the same attack sent again (e.g. the same URL from Firefox, then curl) was silently skipped.
  Duplicates are now detected by ModSecurity's `unique_id` + rule (new `Attack.txn_id`), so re-read log entries are
  still ignored while every new request is stored.

- error.log fallback (used when no audit log is readable) stored nothing on nginx: its regex lost the unique_id, so
  the client IP could not be found. Error lines are now grouped by unique_id with the full ModSecurity text kept, the
  client IP is read from `[client ...]` / `client:`, and on nginx the method and Host come from `request:`/`host:`.
- nginx installer: the audit log file is created writable by the nginx worker user; otherwise libmodsecurity writes
  nothing and attacks have no request details.

- Attacks only appeared after restarting the services: Celery task time limits were set as `CELERYD_TASK_*`,
  which Celery ignores with the `CELERY` namespace, so a stuck task (e.g. `lsof` in the per-minute stats script)
  held a worker slot forever and starved the attack parser. Now `CELERY_TASK_TIME_LIMIT`/`SOFT_TIME_LIMIT` apply,
  per-minute beat tasks expire after 55s instead of piling up, the stats/server-detection scripts have timeouts,
  `lsof` is replaced by `/proc/sys/fs/file-nr`, and the parser lock is a kernel `flock` (released when the process
  ends, and on any error) instead of a `/tmp` marker file that blocked runs for 15 minutes after a crash.
- `CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP` was also set under an ignored name.

- Saving configuration in the panel returned 403: the panel itself is served through nginx/Apache with
  ModSecurity + CRS, and config text (`proxy_pass http://...`, `/var/log/...`, `SecRule`, `<VirtualHost>`) is
  flagged as SSRF / file access / command injection. New `scripts/panel_waf_exclusions.sh` (also run by the
  installers) skips the WAF only for POSTs to the panel's editing endpoints, and only inside the panel's vhost.
- Apache installer did not run at all (stray quote, bash syntax error).

### Security
- Django 5.2.20 (LTS, from 5.2.19). Fixes CVE-2026-124827 (high: server-side file write via GIS `RasterField`
  assignment) and the other issues of the same security release: CVE-2026-132092 (high: SQL injection in
  `range`/`in` lookups), CVE-2026-115868 (moderate: XSS in `truncatechars_html`), CVE-2026-125673 (cache poisoning
  via dot segments), CVE-2026-119642 and CVE-2026-127929 (admin changelist information leaks), CVE-2026-132809
  (`OGRGeometry.wkb` buffer overflow). WafControl does not use the affected GIS, cache or template features, so
  none was reachable in the panel; the upgrade removes the vulnerable version. Django stays on the 5.2 LTS line
  for Debian 12 / Python 3.11 compatibility.
- Dependencies updated to versions without known vulnerabilities (176 advisories found by pip-audit against the
  PyPI/OSV database): Django 5.2.19 (LTS), Pillow 13.0.0, aiohttp 3.14.5, tornado 6.6.1, gunicorn 27.0.1,
  urllib3 2.8.0, requests 2.34.2, sqlparse 0.6.1, idna 3.20, certifi 2026.11.20, fonttools 4.65.0, plus the
  aiohttp dependencies they need. Python 3.11 or newer is now required (Pillow 13 dropped 3.10).
- Fixed stored XSS on the attacks pages: the attacker-controlled URI was placed inside a JavaScript template literal
  in the "Copy" buttons.
- WAF bypass on protected sites: the dashboard exclusions (ids 1500010/1500011) were written into the global CRS
  REQUEST-900 file as `REQUEST_URI` rules, so any request to `/crs/rules/save/...` or `/dashboard/crs/settings/...`
  on *any* site behind the WAF ran with ModSecurity turned off. They are now panel-only and removed from the global
  file by the script, the installers, the CRS update and the CRS version switch.
- Apache: the panel exclusions file moved to `/etc/modsecurity/wafcontrol/panel.conf` (the script migrates the old
  `/etc/modsecurity/wafcontrol-panel.conf`). Debian's stock `security2.conf` includes `/etc/modsecurity/*.conf` for
  every site, which would have made the panel-only exclusions global.

### Changed
- `CELERY_BROKER_URL` / `CELERY_RESULT_BACKEND` can be set in `.env` or the environment (default
  `redis://localhost:6379/0`), so Redis can run as a separate service or container.
- `scripts/panel_waf_exclusions.sh` reloads nginx/Apache without systemd when it is not available (containers), and
  `WAFC_NO_RELOAD=1` only validates the config (used by installers and image builds).

### Upgrade notes
Reports and mail settings add a table: run `python manage.py makemigrations wafinstaller && python manage.py migrate`
and `pip install -r requirements.txt` (new `cryptography`), then restart the panel and Celery (beat included).
Run once on existing servers: `sudo bash scripts/panel_waf_exclusions.sh` (fixes 403 on panel saves and removes the
global exclusions).
New table and column: run `python manage.py makemigrations wafinstaller && python manage.py migrate`, then restart
the panel and Celery. The request body is only available if `SecAuditLogParts` includes `C` (or `I` on ModSecurity 2).

## v1.1.0

### Added
- **Nginx Config**: list, view, create and edit `/etc/nginx/conf.d/*.conf` from the panel (shown when nginx is installed).
- **Apache Config**: same for Apache (`/etc/apache2/sites-available` on Debian/Ubuntu with enable on create, `/etc/httpd/conf.d` on RHEL).
  Every change is validated with the server config test and rolled back on failure, then the server is reloaded.
- **Users Management**: list, create, edit, enable/disable and delete panel administrators, set passwords and reset 2FA.
  An admin cannot delete or disable their own account, and the last active admin is protected.
- **Syslog Config**: forward WAF attacks and user actions (audit log, login/logout, failed login/2FA) to a syslog / SIEM
  server over UDP or TCP, RFC 5424 or RFC 3164, with enable/disable, per-event toggles and a test message.
  Passwords, OTP codes and file contents are never sent.
- **IP Lists**: named allow/deny lists of IPv4/IPv6 addresses and CIDR ranges, published as include files for nginx
  (`/etc/nginx/wafcontrol/iplists/`) and Apache (`/etc/apache2/wafcontrol/iplists/`), with a usage guide for each server.
- **Geo Lists**: allow/deny lists by country (plus optional extra IPs), built from the bundled GeoLite2-Country database.
  nginx uses its built-in `geo` module (`$wafc_geo_<name>` variable, fast even for large countries); Apache gets the
  countries expanded into `Require ip` ranges. A "Refresh Geo Lists" button re-generates them after a GeoIP update.

### Fixed
- App signals were never connected (`WafinstallerConfig.ready()` was defined outside the class).
- CRS "Latest Version: None": versions are now fetched right away on a fresh install instead of waiting for the
  12-hour schedule, and Force Fetch reports the real error (no network, GitHub rate limit...) instead of always
  claiming success. Optional `GITHUB_TOKEN` in `.env` raises GitHub's rate limit.
- Force Fetch CRS Versions now requires login and CSRF protection.
- CRS version switch: download errors are now reported (was a silent `wget -q`), and a failed config test
  rolls back `main.conf` / the Apache `current` link instead of leaving the server pointing at a broken version.

### Upgrade notes
A database update is required (IP Lists / Geo Lists). After updating the code:

```bash
python manage.py makemigrations wafinstaller
python manage.py migrate
```

Then restart the panel and Celery services.

## v1.0.0
- Initial release.
