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

See [CHANGELOG.md](./CHANGELOG.md) for what changed and any extra steps for each release.

## WAFControl Features

- **Attack Monitoring**:  
  - Real-time logging of attacks with detailed insights, including the HTTP request that triggered each one (method, URL, headers, and optionally the body and cookies).  
  - Dedicated **Critical WAF Attacks** section highlighting threats like SQL Injection (SQLi), Remote Code Execution (RCE), and Local File Inclusion (LFI).  
  - **Top Attacker** dashboard to identify frequent attackers based on attack frequency.  
  - **Scheduled email reports**: PDF attack reports sent every N hours, days, weeks or months to the addresses you choose.

- **Managed Sites** (nginx):  
  - Put a website behind the WAF by filling in a form, without writing nginx config: domains, reverse proxy, static files or redirect, ports, WAF mode (on, detection only, off), IP and Geo lists, upload limit.  
  - **Load balancing**: a group of backend servers with weights, failure limits and backup servers, spread by round robin, least connections, IP hash, URL hash or random. A site can listen on several ports, each marked SSL or not.  
  - **Backend health check** (optional): TCP or HTTP probes; a failing server is taken out of the group until it recovers.  
  - **Rate limits and automatic bans**: per IP and per path; IPs that cause many errors are banned for a while.  
  - **Security headers and TLS**: HSTS, CSP, X-Frame-Options and more, TLS profile, self-signed certificates, client certificates (mTLS).  
  - **Error pages, robots.txt, security.txt, CORS**: branded error pages show a request ID you can search in Attacks.  
  - **Traffic per site**: requests, status codes, blocked requests, response time, top IPs and paths.  
  - **Bot challenge**: a JavaScript check or a captcha before the site opens, checked by nginx itself (no njs or Lua). HTTP/2 per site.  
  - **HTTPS with Let's Encrypt**: the panel requests the certificate when you apply and renews it automatically. Your own certificate files are supported too.  
  - Preview the generated file and the changes before applying. Every change is tested with `nginx -t`; a failed test changes nothing.  
  - Hand-written config files keep working and stay editable in the Nginx Config editor.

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

### Let's Encrypt for managed sites

1. Make sure every domain of the site points to this server and port 80 is reachable from the internet.
2. Install certbot if it is not installed yet: `sudo apt install certbot`.
3. In **Protection > Sites**, create or edit the site and choose **HTTPS with Let's Encrypt (automatic)**. Optionally enter an email address for expiry notices.
4. Click **Save and apply**. The certificate is requested, the HTTPS config is written and nginx is reloaded. If Let's Encrypt cannot validate a domain, the site stays as it was and the panel shows the reason.

Certificates are renewed daily when they are within 30 days of expiry. Wildcard domains (`*.example.com`) need DNS validation and are not supported; use your own certificate files for them.

To try it first without hitting Let's Encrypt's rate limits, add this line to `.env` and restart the services, then remove it to get real certificates:

```bash
WAFCONTROL_ACME_SERVER=https://acme-staging-v02.api.letsencrypt.org/directory
```

## Screenshots

| Attacks | Sites |
|---|---|
| ![Detected WAF attacks](docs/images/attacks.png) | ![Managed sites with Let's Encrypt certificates](docs/images/sites.png) |

**Editing a site:** the form on the left, and on the right the change to the generated nginx file, shown before it is applied.

![Editing a managed site with the config preview](docs/images/site-form.png)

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
