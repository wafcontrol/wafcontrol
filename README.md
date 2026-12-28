[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

# OWASP WAFControl

The **OWASP WAFControl** project provides a web-based dashboard and management interface for ModSecurity and the OWASP Core Rule Set (CRS).  
It simplifies installation, configuration, and operation of CRS and ModSecurity, enabling administrators and security engineers to deploy, monitor, and manage WAF rules more effectively.

WAFControl integrates rule management, attack monitoring, and configuration control into one centralized platform, making it easier to maintain strong web application security with reduced complexity.

![WAFControl dashboard](docs/images/dashboard.png)

## How To Use

The OWASP WAFControl installer automatically sets up **ModSecurity**, the **OWASP CRS**, and all required dependencies.  
It is recommended to install WAFControl on a clean server where these components are not yet installed.  

- Supported systems: **Debian 12+** and **Ubuntu 22.04+**, with **Python 3.11** or newer.
- If **Nginx** or **Apache** is not installed, the installer can install and configure them as well.  
- WAFControl uses **PostgreSQL** as its database backend and **Redis** for background tasks; both are installed and configured automatically.  
- After installation, the web-based dashboard will be available to manage rules, monitor attacks, and configure CRS/ModSecurity.  

### Quick Installation

Run the following commands on your server:

```bash
curl -fsSL https://wafcontrol.org/download/install.sh -o install.sh
```

```bash
chmod +x install.sh
```

```bash
sudo ./install.sh
```

### Upgrading

After pulling a new version, update the dependencies and the database, then restart the services:

```bash
cd /opt/WafControl
venv/bin/pip install -r requirements.txt
venv/bin/python manage.py makemigrations wafinstaller
venv/bin/python manage.py migrate
venv/bin/python manage.py collectstatic --noinput
sudo systemctl restart 'wafcontrol*'
```

Restarting all `wafcontrol*` services matters: background tasks (log reading, health checks, feed and
GeoIP updates, certificate renewal, reports) run in the Celery worker and scheduler.
The `upgrade.sh` script of the [installer](https://github.com/wafcontrol/install) does these steps for you, with a backup first.

See [CHANGELOG.md](./CHANGELOG.md) for what changed and any extra steps for each release.

## WAFControl Features

- **Attack Monitoring**:  
  - Real-time logging of attacks with detailed insights, including the HTTP request that triggered each one (method, URL, headers, and optionally the body and cookies).  
  - Dedicated **Critical WAF Attacks** section highlighting threats like SQL Injection (SQLi), Remote Code Execution (RCE), and Local File Inclusion (LFI).  
  - **Top Attacker** dashboard to identify frequent attackers based on attack frequency.  
  - Search attacks by the **request ID** shown on a site's error page.  
  - **Scheduled email reports**: PDF attack reports sent every N hours, days, weeks or months to the addresses you choose.

- **Managed Sites** (nginx): put a website behind the WAF by filling in a form, without writing nginx config.  
  - **Sites page**: every site with its backends, HTTPS status, WAF mode, the protections it uses, and its requests and attacks in the last 24 hours. Sites that need attention (certificate about to expire, file changed outside the panel) are counted at the top.  
  - **Site page in tabs**: General, Protection, Security, Pages & CORS, Advanced. Each tab shows how many options are on and opens by itself when it has an error.  
  - **What a site serves**: a reverse proxy, static files or a redirect, on one or more ports, each marked SSL or not, and the default content type for files nginx has no type for.  
  - **Load balancing**: a group of backend servers with weights, failure limits and backup servers, spread by round robin, least connections, IP hash, URL hash or random.  
  - **Backend health check** (optional): TCP or HTTP probes; a failing server is taken out of the group until it recovers.  
  - **HTTPS**: Let's Encrypt (requested when you apply, renewed automatically), your own certificate files, or a self-signed certificate. HTTP/2 on the SSL ports.  
  - Preview the generated file and the changes before applying. Every change is tested with `nginx -t`; a failed test changes nothing.  
  - Hand-written config files keep working and stay editable in the Nginx Config editor.

- **Site Protection** (per site, no nginx config to write):  
  - **WAF mode**: on, detection only or off, and the IP and Geo lists the site uses.  
  - **Rate limits**: requests per second and open connections per IP, and stricter limits for paths such as `/login`.  
  - **Automatic bans**: an IP that causes too many errors in a short time is banned for a while; current bans are listed with an Unban button.  
  - **Bot challenge**: a JavaScript check or an image captcha before the site opens, checked by nginx itself (no njs or Lua). For the whole site or only some paths.  
  - **Security headers and TLS**: HSTS, Content-Security-Policy, X-Frame-Options, Referrer-Policy and more, with a "Use recommended" button; TLS 1.2+1.3 or 1.3 only; client certificates (mTLS) for the whole site or one path.  
  - **Error pages** with the request ID, `robots.txt`, `security.txt` and **CORS**.  
  - **Traffic page**: requests by status, blocked requests, response time, bandwidth, top IPs and paths for the last hour, day or week.

- **Rule Management**:  
  - Upload and edit CRS rules.  
  - Rule viewer categorized by rule IDs.  
  - Custom rule creation and management.  

- **CRS & ModSecurity Control**:  
  - Version switcher to fetch and deploy different CRS versions from GitHub.  
  - GUI-based configuration for key ModSecurity and CRS settings, such as the rule engine mode (On, Off, DetectionOnly), request and response body inspection and limits, and audit logging.  

- **Access Lists**:  
  - **IP Lists**: named allow/deny lists of IPv4/IPv6 addresses and CIDR ranges. Import from a file, or follow a public blocklist URL (feed) that is downloaded again every 6 hours.  
  - **Geo Lists**: allow/deny lists by country, picked by name or by continent, built from the active GeoIP database.  
  - **Check an IP**: shows an address's country, the lists that contain it, and whether each managed site lets it in.  
  - **GeoIP database**: use MaxMind GeoLite2-Country (bundled), GeoLite2-City or IP2Location LITE (DB1 to DB11). Upload one, or let WafControl download and update it with a free MaxMind account or IP2Location token. City-level databases add the region and city to attacks.  
  - **Real client IP**: for a site behind Cloudflare, another CDN or a load balancer, pick the header that carries the visitor's IP (only trusted proxies may set it), so lists, the WAF and the attack log see the real visitor.

- **Web Server Config**:  
  - View, create and edit nginx (`/etc/nginx/conf.d`) and Apache config files from the panel, tested before every reload.

- **Administration**:  
  - **Users Management**: create, edit, enable/disable and delete panel administrators, set passwords and reset 2FA.  
  - Two-factor authentication (TOTP) for every panel login.  
  - **Syslog**: forward WAF attacks and user actions to a syslog server or SIEM.  
  - **Mail Settings**: SMTP server and sender used for reports, with a test email.

## Guides

### Let's Encrypt for managed sites

1. Make sure every domain of the site points to this server and port 80 is reachable from the internet.
2. Install certbot if it is not installed yet: `sudo apt install certbot`.
3. In **Protection > Sites**, create or edit the site. In **General > Ports and HTTPS**, choose **HTTPS with Let's Encrypt (automatic)** and keep port 80 without SSL. Optionally enter an email address for expiry notices.
4. Click **Save and apply**. The certificate is requested, the HTTPS config is written and nginx is reloaded. If Let's Encrypt cannot validate a domain, the site stays as it was and the panel shows the reason.

Certificates are renewed daily when they are within 30 days of expiry. Wildcard domains (`*.example.com`) need DNS validation and are not supported; use your own certificate files for them.

To try it first without hitting Let's Encrypt's rate limits, add this line to `.env` and restart the services, then remove it to get real certificates:

```bash
WAFCONTROL_ACME_SERVER=https://acme-staging-v02.api.letsencrypt.org/directory
```

### Bot challenge

![The captcha a visitor sees before the site opens](docs/images/bot-challenge.png)

1. Open the site, go to the **Protection** tab and pick a **Bot challenge**:
   - **JavaScript check**: the browser solves a small proof-of-work, then the site opens by itself (well under a second at the default difficulty, 16). Scripts and bots without a browser stop there.
   - **Captcha**: the visitor types the characters of an image.
2. Choose where it applies: the whole site, or only some paths (e.g. `/login`). Exempt the paths used by clients that are not browsers (APIs, webhooks, mobile apps) and any IPs you trust.
3. Click **Save and apply**.

A visitor who passes gets a cookie tied to their IP address, valid for the time you set (one day by default). nginx checks it on every request with its standard `secure_link` module, so the panel is only involved when the challenge page is shown. `robots.txt`, `/.well-known/` and `/favicon.ico` are never challenged.

Search engines cannot pass the challenge either: if the site must be indexed, use it only on paths such as `/login`, or exempt the public pages.

The challenge page is served by the panel through nginx. The installer sets where nginx reaches it in `.env`; set it yourself if the panel runs somewhere else:

```bash
WAFCONTROL_ANTIBOT_UPSTREAM=http://unix:/run/wafcontrol/gunicorn.sock
```

### Real client IP behind a CDN or load balancer

When a site is behind Cloudflare, another CDN or a load balancer, nginx sees the proxy's address instead of the visitor's. In the site's **Protection** tab, choose the **Client IP header** the proxy sends (for Cloudflare, `CF-Connecting-IP`) and list the proxies in **Trusted proxies** ("Use Cloudflare's IP ranges" fills them in). The header is ignored when it comes from any other address, so visitors cannot fake their IP. IP and Geo lists, rate limits, bans, the bot challenge and the attack log then all use the real visitor IP.

### Settings in `.env`

| Setting | Default | Use |
|---|---|---|
| `WAFCONTROL_ACME_SERVER` | Let's Encrypt production | ACME server for certificates, e.g. the staging server for tests. |
| `WAFCONTROL_CERTBOT` | `certbot` from `PATH` | Path of the certbot program. |
| `WAFCONTROL_CERTBOT_DIR` | `/etc/letsencrypt` | certbot's config directory. |
| `WAFCONTROL_ANTIBOT_UPSTREAM` | `http://unix:/run/wafcontrol/gunicorn.sock` | Where nginx reaches the panel for the bot challenge. |
| `WAFCONTROL_GEOIP_URL` | MaxMind's download URL | Mirror for GeoLite2 downloads. |
| `WAFCONTROL_IP2LOCATION_URL` | IP2Location's download URL | Mirror for IP2Location downloads (`{token}` and `{file}` are filled in). |

Restart the services after changing `.env`.

## Screenshots

| Attacks | Sites |
|---|---|
| ![Detected WAF attacks](docs/images/attacks.png) | ![Managed sites with their protections and traffic](docs/images/sites.png) |

**Editing a site:** the settings in tabs on the left, and on the right the change to the generated nginx file, shown before it is applied (here, rate limits added in the Protection tab).

![Editing a managed site with the config preview](docs/images/site-form.png)

**Traffic of a site:** requests by status, blocked requests, errors, response time and bandwidth.

![Traffic page of a managed site](docs/images/site-traffic.png)

## WAFControl Resources
- [OWASP WAFControl Project Site](https://wafcontrol.org/)
- [OWASP WAFControl Project Page](https://owasp.org/www-project-wafcontrol/)  

## Documentation
- [OWASP WAFControl Docs](https://wafcontrol.org/docs)


## Contributing to WAFControl

We welcome contributions from developers, researchers, and users.  
You can help us by:  
- Reporting bugs, usability issues, or false positives.  
- Suggesting new features and improvements.  
- Contributing code, documentation, or testing.  

👉 [Create an issue on GitHub](https://github.com/wafcontrol/wafcontrol/issues) to report bugs or request features.  
👉 [Join the OWASP Slack](https://owasp.org/slack/invite) and participate in the **#wafcontrol** channel to discuss and collaborate.  


## License

Copyright (c) 2025 OWASP WAFControl Project.  
All rights reserved.  

The OWASP WAFControl project is distributed under the Apache Software License (ASL) version 2.0.  
See the enclosed [LICENSE](./LICENSE) file for full details.
