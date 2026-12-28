"""Remote IP lists (feeds): download a public blocklist and keep an IP list in sync with it.

A feed is a plain text file with one IP or CIDR per line; comments start with `#` or `;`
(the formats of FireHOL, Spamhaus DROP, blocklist.de, AbuseIPDB exports, ...).
"""
import ipaddress
import socket
from dataclasses import dataclass, field
from typing import List
from urllib.parse import urlsplit

import requests

MAX_BYTES = 10 * 1024 * 1024
MAX_ENTRIES = 200_000
TIMEOUT = 20
USER_AGENT = "OWASP-WafControl-feed/1.0"


class IpFeedError(Exception):
    """The feed could not be downloaded or holds no usable entry."""


@dataclass
class FeedResult:
    entries: List[str] = field(default_factory=list)
    skipped: int = 0

    def text(self) -> str:
        return "\n".join(self.entries)

    def summary(self) -> str:
        note = f", {self.skipped} lines skipped" if self.skipped else ""
        return f"{len(self.entries)} entries{note}"


class IpFeed:
    """Downloads and parses one feed URL."""

    def __init__(self, url: str, timeout: int = TIMEOUT, max_bytes: int = MAX_BYTES):
        self.url = (url or "").strip()
        self.timeout = timeout
        self.max_bytes = max_bytes

    @staticmethod
    def validate_url(url: str) -> str:
        parts = urlsplit((url or "").strip())
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise IpFeedError("Use an http:// or https:// URL.")
        if parts.username or parts.password:
            raise IpFeedError("Do not put a user name or password in the URL.")
        return parts.geturl()

    def _check_host(self) -> None:
        """Refuse link-local targets (cloud metadata services): the panel runs as root."""
        host = urlsplit(self.url).hostname
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror as e:
            raise IpFeedError(f"Cannot resolve {host}: {e}")
        for info in infos:
            address = ipaddress.ip_address(info[4][0].split("%")[0])
            if address.is_link_local:
                raise IpFeedError(f"{host} resolves to a link-local address ({address}), which is not allowed.")

    def fetch(self) -> FeedResult:
        self.validate_url(self.url)
        self._check_host()
        try:
            # Redirects are not followed: the target host would skip the address check above.
            with requests.get(self.url, timeout=self.timeout, stream=True, allow_redirects=False,
                              headers={"User-Agent": USER_AGENT}) as response:
                if response.is_redirect:
                    raise IpFeedError(f"The URL redirects to {response.headers.get('Location', '?')[:200]}; "
                                      f"enter that URL instead.")
                if response.status_code != 200:
                    raise IpFeedError(f"The server answered HTTP {response.status_code}.")
                body = bytearray()
                for chunk in response.iter_content(65536):
                    body += chunk
                    if len(body) > self.max_bytes:
                        raise IpFeedError(f"The feed is larger than {self.max_bytes // (1024 * 1024)} MB.")
        except requests.RequestException as e:
            raise IpFeedError(f"Download failed: {e.__class__.__name__}: {e}") from e
        return self.parse(body.decode("utf-8", errors="replace"))

    @staticmethod
    def parse(text: str) -> FeedResult:
        result, seen = FeedResult(), set()
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].split(";", 1)[0].strip()
            if not line:
                continue
            token = line.split()[0].rstrip(",")
            try:
                # strict=False: some feeds write 1.2.3.4/24 for 1.2.3.0/24.
                net = ipaddress.ip_network(token, strict=False)
            except ValueError:
                result.skipped += 1
                continue
            value = str(net.network_address) if net.num_addresses == 1 else str(net)
            if value not in seen:
                seen.add(value)
                result.entries.append(value)
                if len(result.entries) >= MAX_ENTRIES:
                    raise IpFeedError(f"The feed has more than {MAX_ENTRIES} entries.")
        if not result.entries:
            raise IpFeedError("The feed holds no IP address or CIDR range.")
        return result
