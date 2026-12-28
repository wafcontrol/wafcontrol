"""Strict validation of every value that ends up in a generated web server config.

Values are checked against allow-lists of characters, never escaped after the fact:
a value that could close a directive (`;`), open or close a block (`{` `}`), start a
variable (`$`) or a quoted string is rejected before anything is rendered.
"""
import ipaddress
import os
import re
from typing import List, Tuple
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
    return [v for v in (text or "").split() if v]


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


def validate_backends(text: str) -> List[str]:
    values = split_lines(text)
    if not values:
        raise ValidationError("Enter at least one backend, e.g. http://127.0.0.1:8080.")
    if len(values) > MAX_BACKENDS:
        raise ValidationError(f"At most {MAX_BACKENDS} backends per site.")
    errors, backends, schemes = [], [], set()
    for value in values:
        try:
            scheme, host, port = validate_backend(value)
        except ValidationError as e:
            errors.extend(e.messages)
            continue
        schemes.add(scheme)
        url = f"{scheme}://{host}:{port}"
        if url not in backends:
            backends.append(url)
    if len(schemes) > 1:
        errors.append("All backends must use the same scheme (all http:// or all https://).")
    if errors:
        raise ValidationError(errors)
    return backends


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
