"""Strict validation of every value that ends up in a generated web server config.

Values are checked against allow-lists of characters, never escaped after the fact:
a value that could close a directive (`;`), open or close a block (`{` `}`), start a
variable (`$`) or a quoted string is rejected before anything is rendered.
"""
import ipaddress
import os
import re
from dataclasses import dataclass
from typing import List, Set, Tuple
from urllib.parse import urlsplit

from django.core.exceptions import ValidationError

MAX_DOMAINS = 20
MAX_BACKENDS = 16
MAX_SNIPPET = 8000

SITE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN_RE = re.compile(rf"^(\*\.)?(?:{_LABEL}\.)*{_LABEL}$")
SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]*$")
SAFE_URL_RE = re.compile(r"^[A-Za-z0-9._~:/?#\[\]@!&()*+,=%-]+$")

# Folders a static site must not serve.
FORBIDDEN_ROOTS = ("/", "/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/run", "/var/lib", "/usr")

# Directives the custom snippet may not use: they load code or files from outside the site.
FORBIDDEN_DIRECTIVES = {
    "include", "load_module", "modsecurity_rules_remote", "user", "pid", "worker_processes",
    "daemon", "env", "server", "http", "events", "stream", "mail", "upstream",
}
FORBIDDEN_PREFIXES = ("lua", "perl", "js_", "access_by_lua", "content_by_lua")
MAX_SNIPPET_DEPTH = 2


def split_lines(text: str) -> List[str]:
    """Words (domains, ports...): any whitespace separates them."""
    return [v for v in (text or "").split() if v]


def text_lines(text: str) -> List[str]:
    """Non-empty lines, stripped."""
    return [v.strip() for v in (text or "").splitlines() if v.strip()]


def validate_site_name(name: str) -> str:
    name = (name or "").strip()
    if not SITE_NAME_RE.match(name):
        raise ValidationError("Use lowercase letters, digits and '-' (max 48), starting with a letter or digit.")
    return name


def validate_domain(value: str) -> str:
    domain = (value or "").strip().lower().rstrip(".")
    if len(domain) > 253 or not DOMAIN_RE.match(domain):
        raise ValidationError(f"'{value}' is not a valid host name (use punycode for non-ASCII names).")
    if domain.replace("*.", "").replace(".", "").isdigit():
        raise ValidationError(f"'{value}': use a host name, not an IP address.")
    return domain


def validate_domains(text: str) -> List[str]:
    values = split_lines(text)
    if not values:
        raise ValidationError("Enter at least one domain.")
    if len(values) > MAX_DOMAINS:
        raise ValidationError(f"At most {MAX_DOMAINS} domains per site.")
    errors, domains = [], []
    for value in values:
        try:
            domain = validate_domain(value)
        except ValidationError as e:
            errors.extend(e.messages)
            continue
        if domain not in domains:
            domains.append(domain)
    if errors:
        raise ValidationError(errors)
    return domains


def _host(host: str) -> str:
    """A backend host: an IP address (IPv6 in brackets) or a host name."""
    try:
        ip = ipaddress.ip_address(host)
        return f"[{ip}]" if ip.version == 6 else str(ip)
    except ValueError:
        pass
    if host == "localhost":
        return host
    return validate_domain(host)


def validate_backend(value: str) -> Tuple[str, str, int]:
    """Returns (scheme, host, port) for 'http(s)://host[:port]'."""
    raw = (value or "").strip()
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        raise ValidationError(f"'{value}' is not a valid backend address.")
    if parts.scheme not in ("http", "https"):
        raise ValidationError(f"'{value}': the backend must use http:// or https://.")
    if parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise ValidationError(f"'{value}': give only scheme, host and port (no path, user or query).")
    if not parts.hostname or "*" in parts.hostname:
        raise ValidationError(f"'{value}' has no valid host.")
    try:
        host = _host(parts.hostname)
    except ValidationError:
        raise ValidationError(f"'{value}' has no valid host.")
    port = port or (443 if parts.scheme == "https" else 80)
    return parts.scheme, host, port


LB_ROUND_ROBIN = "round_robin"
LB_LEAST_CONN = "least_conn"
LB_IP_HASH = "ip_hash"
LB_HASH_URI = "hash_uri"
LB_RANDOM = "random"
# nginx refuses `backup` with these methods.
LB_WITHOUT_BACKUP = (LB_IP_HASH, LB_HASH_URI, LB_RANDOM)

ROLE_ACTIVE, ROLE_BACKUP, ROLE_DOWN = "active", "backup", "down"
MAX_WEIGHT = 100
MAX_FAILS = 100
MAX_FAIL_TIMEOUT = 3600
MAX_EXTRA_PORTS = 8


@dataclass
class Backend:
    """One server of a site's backend group, as one line of `Site.backends`:
    `http://10.0.0.1:8080 weight=3 max_fails=2 fail_timeout=10s backup`."""
    url: str
    weight: int = 1
    max_fails: int = 1
    fail_timeout: int = 10
    role: str = ROLE_ACTIVE

    @property
    def netloc(self) -> str:
        return urlsplit(self.url).netloc

    @property
    def scheme(self) -> str:
        return urlsplit(self.url).scheme

    def line(self) -> str:
        """Canonical text form; defaults are left out."""
        parts = [self.url]
        if self.weight != 1:
            parts.append(f"weight={self.weight}")
        if self.max_fails != 1:
            parts.append(f"max_fails={self.max_fails}")
        if self.fail_timeout != 10:
            parts.append(f"fail_timeout={self.fail_timeout}s")
        if self.role != ROLE_ACTIVE:
            parts.append(self.role)
        return " ".join(parts)

    def nginx_server(self) -> str:
        """The `server` line of the upstream block (nginx takes host:port, not a URL)."""
        return f"server {self.netloc}{self.line()[len(self.url):]};"


def _int_option(raw: str, name: str, low: int, high: int, value: str, suffix: str = "") -> int:
    number = raw[:-len(suffix)] if suffix and raw.endswith(suffix) else raw
    if not number.isdigit() or not low <= int(number) <= high:
        raise ValidationError(f"'{value}': {name} must be a number from {low} to {high}.")
    return int(number)


def parse_backend(value: str) -> Backend:
    """One line: an address, then optional weight=, max_fails=, fail_timeout= and backup or down."""
    tokens = (value or "").split()
    if not tokens:
        raise ValidationError("Empty backend line.")
    scheme, host, port = validate_backend(tokens[0])
    backend = Backend(url=f"{scheme}://{host}:{port}")
    for token in tokens[1:]:
        key, _, raw = token.partition("=")
        if key == "weight" and raw:
            backend.weight = _int_option(raw, "weight", 1, MAX_WEIGHT, value)
        elif key == "max_fails" and raw:
            backend.max_fails = _int_option(raw, "max_fails", 0, MAX_FAILS, value)
        elif key == "fail_timeout" and raw:
            backend.fail_timeout = _int_option(raw, "fail_timeout", 1, MAX_FAIL_TIMEOUT, value, suffix="s")
        elif token in (ROLE_BACKUP, ROLE_DOWN) and not raw:
            backend.role = token
        else:
            raise ValidationError(f"'{value}': unknown option '{token}'. "
                                  f"Use weight=, max_fails=, fail_timeout=, backup or down.")
    return backend


def parse_backends(text: str) -> List[Backend]:
    """Parse without the group checks (for rendering already validated values)."""
    return [parse_backend(line) for line in (text or "").splitlines() if line.strip()]


def validate_backends(text: str, lb_method: str = LB_ROUND_ROBIN) -> List[str]:
    """Validate the backend group; returns the canonical lines."""
    values = [line.strip() for line in (text or "").splitlines() if line.strip()]
    if not values:
        raise ValidationError("Enter at least one backend, e.g. http://127.0.0.1:8080.")
    if len(values) > MAX_BACKENDS:
        raise ValidationError(f"At most {MAX_BACKENDS} backends per site.")
    errors, backends, seen = [], [], set()
    for value in values:
        try:
            backend = parse_backend(value)
        except ValidationError as e:
            errors.extend(e.messages)
            continue
        if backend.url in seen:
            errors.append(f"{backend.url} is listed twice.")
            continue
        seen.add(backend.url)
        backends.append(backend)
    if errors:
        raise ValidationError(errors)
    if len({b.scheme for b in backends}) > 1:
        errors.append("All backends must use the same scheme (all http:// or all https://).")
    if lb_method in LB_WITHOUT_BACKUP and any(b.role == ROLE_BACKUP for b in backends):
        errors.append("Backup servers only work with Round robin or Least connections.")
    if not any(b.role == ROLE_ACTIVE for b in backends):
        errors.append("At least one server must be active (not backup or down).")
    if errors:
        raise ValidationError(errors)
    return [b.line() for b in backends]


def validate_ports(text: str, label: str) -> List[int]:
    """Comma- or space-separated list of ports, without duplicates."""
    ports = []
    for raw in re.split(r"[\s,]+", (text or "").strip()):
        if not raw:
            continue
        if not raw.isdigit():
            raise ValidationError(f"{label}: '{raw}' is not a port number.")
        port = validate_port(int(raw), label)
        if port not in ports:
            ports.append(port)
    if len(ports) > MAX_EXTRA_PORTS:
        raise ValidationError(f"{label}: at most {MAX_EXTRA_PORTS} ports.")
    return ports


MAX_LISTEN_PORTS = 16


def parse_listen_ports(text: str) -> Tuple[List[int], List[int]]:
    """Lines like `80` or `443 ssl` -> (HTTP ports, SSL ports), each in the order given."""
    http, ssl, seen = [], [], set()
    for line in re.split(r"[\n,]+", text or ""):
        parts = line.lower().split()
        if not parts:
            continue
        if len(parts) > 2 or (len(parts) == 2 and parts[1] != "ssl") or not parts[0].isdigit():
            raise ValidationError(f"'{line.strip()}' is not a port (use e.g. 80 or 443 ssl).")
        port = validate_port(int(parts[0]), "Port")
        if port in seen:
            raise ValidationError(f"Port {port} is listed twice.")
        seen.add(port)
        (ssl if len(parts) == 2 else http).append(port)
    if not seen:
        raise ValidationError("Add at least one port.")
    if len(seen) > MAX_LISTEN_PORTS:
        raise ValidationError(f"At most {MAX_LISTEN_PORTS} ports.")
    return http, ssl


def validate_safe_path(value: str, label: str) -> str:
    path = (value or "").strip()
    if not SAFE_PATH_RE.match(path) or "/../" in f"{path}/" or "//" in path:
        raise ValidationError(f"{label}: use an absolute path with letters, digits, '.', '_', '-' and '/'.")
    return os.path.normpath(path)


def validate_static_root(value: str) -> str:
    path = validate_safe_path(value, "Folder")
    if any(path == root or (root != "/" and path.startswith(root + "/")) for root in FORBIDDEN_ROOTS):
        raise ValidationError(f"'{path}' is a system folder and cannot be served.")
    return path


def validate_redirect_url(value: str) -> str:
    url = (value or "").strip()
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValidationError("Enter a full URL starting with http:// or https://.")
    if not SAFE_URL_RE.match(url):
        raise ValidationError("The URL contains characters that are not allowed (spaces, quotes, ';', '{', '}' or '$').")
    try:
        _host(parts.hostname)
    except ValidationError:
        raise ValidationError("The URL has no valid host.")
    return url


def validate_port(value: int, label: str) -> int:
    if not 1 <= int(value) <= 65535:
        raise ValidationError(f"{label} must be between 1 and 65535.")
    return int(value)


# -------------------------
# Custom snippet
# -------------------------

def _tokens(text: str):
    """Yield (kind, value, line) for an nginx fragment: word, '{', '}', ';'. Raises on bad quoting."""
    i, line, n = 0, 1, len(text)
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif c == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif c in "{};":
            yield c, c, line
            i += 1
        elif c in "'\"":
            quote, start, i = c, line, i + 1
            word = []
            while i < n and text[i] != quote:
                if text[i] == "\\" and i + 1 < n:
                    word.append(text[i:i + 2])
                    i += 2
                    continue
                if text[i] == "\n":
                    line += 1
                word.append(text[i])
                i += 1
            if i >= n:
                raise ValidationError(f"Line {start}: unclosed quote.")
            i += 1
            yield "word", "".join(word), start
        else:
            # As nginx does: '#' and quotes are literal inside a word, '\' escapes the
            # next character and '${name}' is a variable, not a block.
            start = i
            while i < n and not text[i].isspace() and text[i] not in "{};":
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                elif text[i] == "$" and text[i + 1:i + 2] == "{":
                    end = text.find("}", i)
                    if end < 0:
                        raise ValidationError(f"Line {line}: unclosed '${{'.")
                    i = end + 1
                else:
                    i += 1
            yield "word", text[start:i], line


def _forbidden(directive: str) -> bool:
    d = directive.lower()
    return d in FORBIDDEN_DIRECTIVES or d.startswith(FORBIDDEN_PREFIXES) or "by_lua" in d


def validate_snippet(text: str) -> str:
    """Check a custom snippet placed inside `server { }`.

    Braces must balance (so it cannot close the server block and add http-level
    config), every statement must end with ';' or a block, and directives that load
    code or files are refused. The full syntax is still checked by `nginx -t`.
    """
    text = (text or "").replace("\r\n", "\n").strip()
    if not text:
        return ""
    if len(text) > MAX_SNIPPET:
        raise ValidationError(f"The custom snippet is limited to {MAX_SNIPPET} characters.")
    errors, depth, statement = [], 0, []
    for kind, value, line in _tokens(text):
        if kind == "word":
            if not statement and _forbidden(value):
                errors.append(f"Line {line}: '{value}' is not allowed in a site snippet.")
            statement.append(value)
        elif kind == ";":
            if not statement:
                errors.append(f"Line {line}: empty statement.")
            statement = []
        elif kind == "{":
            if not statement:
                errors.append(f"Line {line}: '{{' without a directive before it.")
            depth += 1
            if depth > MAX_SNIPPET_DEPTH:
                errors.append(f"Line {line}: blocks can be nested at most {MAX_SNIPPET_DEPTH} levels deep.")
            statement = []
        else:  # "}"
            if statement:
                errors.append(f"Line {line}: missing ';' before '}}'.")
            depth -= 1
            if depth < 0:
                errors.append(f"Line {line}: '}}' closes a block that the snippet did not open.")
                depth = 0
            statement = []
    if statement:
        errors.append("The last statement is missing its ';'.")
    if depth:
        errors.append("A block is not closed: add the missing '}'.")
    if errors:
        raise ValidationError(errors)
    return text


# ---------------------------------------------------------------- client IP header

CLIENT_IP_HEADERS = ("X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP")
MAX_TRUSTED_PROXIES = 100

# https://www.cloudflare.com/ips/ (check there if Cloudflare adds ranges).
CLOUDFLARE_RANGES = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
)


def validate_client_ip(header: str, proxies_text: str) -> List[str]:
    """The header nginx takes the visitor's IP from, and the proxies allowed to set it.

    Without a trusted-proxy list anyone could send the header and pick their own IP, which
    would get around IP and Geo lists, so a header always needs at least one trusted range.
    """
    header = (header or "").strip()
    proxies = []
    for raw in re.split(r"[\s,]+", (proxies_text or "").strip()):
        if not raw:
            continue
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            raise ValidationError(f"Trusted proxies: '{raw}' is not an IP address or CIDR range.")
        if net.prefixlen == 0:
            raise ValidationError("Trusted proxies: trusting every address would let anyone fake their IP.")
        value = str(net.network_address) if net.num_addresses == 1 else str(net)
        if value not in proxies:
            proxies.append(value)
    if not header:
        return []
    if header not in CLIENT_IP_HEADERS:
        raise ValidationError("Unknown client IP header.")
    if not proxies:
        raise ValidationError("Enter the proxies or load balancers that send this header (IP or CIDR).")
    if len(proxies) > MAX_TRUSTED_PROXIES:
        raise ValidationError(f"Trusted proxies: at most {MAX_TRUSTED_PROXIES} entries.")
    return proxies


# ---------------------------------------------------------------- health check

def parse_status_ranges(text: str) -> Set[int]:
    """`200-399, 401` -> the set of HTTP status codes; raises ValidationError on bad input."""
    codes: Set[int] = set()
    for part in (text or "").replace(",", " ").split():
        low, _, high = part.partition("-")
        if not low.isdigit() or (high and not high.isdigit()):
            raise ValidationError(f"'{part}': use status codes like 200 or ranges like 200-399.")
        a, b = int(low), int(high or low)
        if not 100 <= a <= b <= 599:
            raise ValidationError(f"'{part}': status codes go from 100 to 599.")
        codes.update(range(a, b + 1))
    if not codes:
        raise ValidationError("Enter the status codes that mean healthy, e.g. 200-399.")
    return codes


def validate_health_path(value: str) -> str:
    value = (value or "/").strip()
    if not value.startswith("/") or any(c.isspace() or ord(c) < 32 for c in value) or len(value) > 255:
        raise ValidationError("The path starts with / and has no spaces, e.g. /health or /status?full=0.")
    return value


# ---------------------------------------------------------------- rate limits, bans, headers, CORS, mTLS

URL_PATH_RE = re.compile(r"^/[A-Za-z0-9._~%/@+:=,!-]*$")
RESERVED_PATHS = ("/.well-known/acme-challenge", "/__wafc")
MAX_RATE_RULES = 10
RATE_RE = re.compile(r"^(\d{1,5})r/([sm])$")


@dataclass
class RateRule:
    path: str
    rate: int
    per: str          # "s" or "m"
    burst: int = 0

    @property
    def nginx_rate(self) -> str:
        return f"{self.rate}r/{self.per}"

    def line(self) -> str:
        return f"{self.path} {self.nginx_rate}" + (f" burst={self.burst}" if self.burst else "")


def validate_url_path(value: str, label: str = "Path") -> str:
    value = (value or "").strip()
    if not URL_PATH_RE.match(value) or len(value) > 200 or "//" in value or "/../" in value + "/":
        raise ValidationError(f"{label}: '{value}' must start with / and use only URL characters, e.g. /login.")
    if any(value.startswith(p) for p in RESERVED_PATHS):
        raise ValidationError(f"{label}: '{value}' is used by WafControl itself.")
    return value


def path_regex(path: str) -> str:
    """nginx regex matching a validated path prefix."""
    return "^" + re.sub(r"([.+:=,!@%~])", r"\\\1", path)


def parse_rate_rules(text: str) -> List[RateRule]:
    """`/login 5r/m burst=3` per line: requests per second (r/s) or minute (r/m) per IP on that path."""
    rules, seen = [], set()
    for line in text_lines(text):
        parts = line.split()
        if len(parts) not in (2, 3):
            raise ValidationError(f"'{line}': write a path, a rate and an optional burst, e.g. /login 5r/m burst=3.")
        path = validate_url_path(parts[0], "Rate rule")
        if path == "/":
            raise ValidationError("Rate rule '/': use the site-wide limit above for the whole site.")
        match = RATE_RE.match(parts[1])
        if not match or not 1 <= int(match.group(1)) <= 10000:
            raise ValidationError(f"'{line}': the rate is like 10r/s (per second) or 30r/m (per minute).")
        burst = 0
        if len(parts) == 3:
            if not parts[2].startswith("burst="):
                raise ValidationError(f"'{line}': the third part is burst=N.")
            burst = _int_option(parts[2][6:], "burst", 0, 10000, line)
        if path in seen:
            raise ValidationError(f"'{path}' has two rate rules.")
        seen.add(path)
        rules.append(RateRule(path, int(match.group(1)), match.group(2), burst))
    if len(rules) > MAX_RATE_RULES:
        raise ValidationError(f"At most {MAX_RATE_RULES} rate rules.")
    return rules


def parse_status_list(text: str) -> List[int]:
    codes = sorted({c for c in parse_status_ranges(text)})
    if len(codes) > 50:
        raise ValidationError("At most 50 status codes.")
    return codes


def parse_networks(text: str, label: str) -> List[str]:
    nets = []
    for raw in re.split(r"[\s,]+", (text or "").strip()):
        if not raw:
            continue
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            raise ValidationError(f"{label}: '{raw}' is not an IP address or CIDR range.")
        if str(net) not in nets:
            nets.append(str(net))
    if len(nets) > 200:
        raise ValidationError(f"{label}: at most 200 entries.")
    return nets


def validate_header_value(value: str, label: str) -> str:
    """A value placed in double quotes in nginx: no quote, backslash, variable or control character."""
    value = " ".join((value or "").split())
    if any(c in value for c in '"\\${}') or any(ord(c) < 32 for c in value):
        raise ValidationError(f'{label}: the characters " \\ $ {{ }} are not allowed.')
    return value


TOKEN_LIST_RE = re.compile(r"^[A-Za-z0-9-]+(\s*,\s*[A-Za-z0-9-]+)*$")


def validate_token_list(value: str, label: str) -> str:
    value = (value or "").strip()
    if value and not TOKEN_LIST_RE.match(value):
        raise ValidationError(f"{label}: names separated by commas, e.g. GET, POST.")
    return ", ".join(v.strip() for v in value.split(",")) if value else ""


ORIGIN_RE = re.compile(rf"^https?://(\*\.)?(?:{_LABEL}\.)*{_LABEL}(:\d{{1,5}})?$")


def parse_cors_origins(text: str) -> List[str]:
    """Allowed origins, one per line: `https://app.example.com`, `https://*.example.com`, or `*`."""
    origins = []
    for raw in split_lines(text):
        value = raw.strip().rstrip("/").lower()
        if value != "*" and not ORIGIN_RE.match(value):
            raise ValidationError(f"CORS: '{raw}' is not an origin like https://app.example.com.")
        if value not in origins:
            origins.append(value)
    if "*" in origins and len(origins) > 1:
        raise ValidationError("CORS: '*' already allows every origin; remove the others.")
    if len(origins) > 50:
        raise ValidationError("CORS: at most 50 origins.")
    return origins


def origin_regex(origin: str) -> str:
    scheme, rest = origin.split("://", 1)
    host = re.escape(rest).replace(r"\*\.", r"[a-z0-9.-]+\.")
    return f"~*^{scheme}://{host}$"


def validate_text_file(value: str, label: str, limit: int = 32768) -> str:
    value = (value or "").replace("\r\n", "\n").strip()
    if len(value.encode()) > limit:
        raise ValidationError(f"{label}: at most {limit // 1024} KB.")
    if any(ord(c) < 32 and c not in "\n\t" for c in value):
        raise ValidationError(f"{label}: plain text only.")
    return value


def validate_ca_pem(value: str) -> str:
    """One or more PEM certificates (the CA that signs client certificates)."""
    from cryptography import x509
    value = (value or "").strip()
    if not value:
        raise ValidationError("Paste the CA certificate (PEM) that signs the client certificates.")
    try:
        certs = x509.load_pem_x509_certificates(value.encode())
    except ValueError:
        raise ValidationError("Not a PEM certificate (-----BEGIN CERTIFICATE----- ...).")
    if not certs or len(value) > 65536:
        raise ValidationError("Paste one or more PEM certificates (up to 64 KB).")
    if "PRIVATE KEY" in value:
        raise ValidationError("Paste only the certificate, never a private key.")
    return value


def validate_antibot(site) -> None:
    """Values of the bot challenge; the secret goes into nginx files, so it must be plain hex."""
    from wafinstaller.sites.antibot import MAX_DIFFICULTY, MAX_TTL, MIN_DIFFICULTY, MIN_TTL
    if site.antibot not in dict(site.ANTIBOT_CHOICES):
        raise ValidationError("Unknown bot challenge type.")
    if not re.fullmatch(r"[0-9a-f]{32,64}", site.antibot_secret or ""):
        raise ValidationError("The bot challenge secret is missing: save the site again.")
    if not MIN_DIFFICULTY <= site.antibot_difficulty <= MAX_DIFFICULTY:
        raise ValidationError(f"Difficulty must be between {MIN_DIFFICULTY} and {MAX_DIFFICULTY}.")
    if not MIN_TTL <= site.antibot_ttl <= MAX_TTL:
        raise ValidationError("A passed check must last between 5 minutes and 30 days.")
    for p in text_lines(site.antibot_paths):
        validate_url_path(p, "Challenge path")
    for p in text_lines(site.antibot_exempt_paths):
        validate_url_path(p, "Exempt path")
    parse_networks(site.antibot_exempt_ips, "Exempt IPs")


MIME_RE = re.compile(r"^[a-z0-9][a-z0-9!#$&^_.+-]{0,62}/[a-z0-9][a-z0-9!#$&^_.+-]{0,62}$")
MIME_PARAM_RE = re.compile(r"^charset=[a-z0-9_-]{1,40}$")


def validate_mime_type(value: str) -> str:
    """`type/subtype`, optionally `; charset=...`, as nginx's default_type takes it."""
    value = (value or "").strip().lower()
    if not value:
        return ""
    main, _, param = (p.strip() for p in value.partition(";"))
    if not MIME_RE.match(main) or (param and not MIME_PARAM_RE.match(param)):
        raise ValidationError(f"'{value}' is not a content type, e.g. text/html or text/plain; charset=utf-8.")
    return f"{main}; {param}" if param else main
