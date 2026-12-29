"""Bot challenge (antibot) for managed sites, without njs or Lua in nginx.

How it works:
- nginx sends visitors without a valid pass to `/__wafc_antibot/`, which it proxies to this panel.
- The panel shows a JavaScript proof-of-work or an image captcha. When it is solved, the panel sets
  two cookies: `wafc_ab_exp` (expiry, a Unix time) and `wafc_ab` (the pass).
- nginx checks the pass itself with the standard `secure_link` module:
  pass = base64url(md5("<expiry><visitor IP> <site secret>")), so it is tied to the visitor's IP,
  expires on its own, and cannot be made without the site's secret.
- nginx authenticates itself to the panel with the same secret (header X-WafC-Antibot), so the
  client IP it sends can be trusted and nobody can get passes from the panel directly.
"""
import base64
import hashlib
import hmac
import io
import json
import secrets
import string
import time
from dataclasses import dataclass
from typing import Optional

from django.core import signing

PREFIX = "/__wafc_antibot/"
PASS_COOKIE, EXPIRY_COOKIE = "wafc_ab", "wafc_ab_exp"
CHALLENGE_MAX_AGE = 300      # seconds to solve a challenge
MIN_DIFFICULTY, MAX_DIFFICULTY = 8, 24
MIN_TTL, MAX_TTL = 300, 30 * 86400


class AntibotPass:
    """The pass cookie, computed exactly as nginx's `secure_link_md5` expression checks it."""

    @staticmethod
    def nginx_expression(secret: str) -> str:
        return f'"$secure_link_expires$remote_addr {secret}"'

    @staticmethod
    def make(secret: str, ip: str, expires: int) -> str:
        digest = hashlib.md5(f"{expires}{ip} {secret}".encode()).digest()
        return base64.urlsafe_b64encode(digest).decode().rstrip("=")

    @classmethod
    def is_valid(cls, secret: str, ip: str, value: str, expires: str) -> bool:
        try:
            exp = int(expires)
        except (TypeError, ValueError):
            return False
        return exp > time.time() and hmac.compare_digest(cls.make(secret, ip, exp), value or "")


@dataclass
class Visitor:
    """The request as nginx describes it to the panel."""
    site: object
    ip: str
    uri: str
    https: bool

    @property
    def next_url(self) -> str:
        return safe_next(self.uri)


def safe_next(uri: Optional[str]) -> str:
    """Only a local path, never a link to another site, and never the challenge itself."""
    uri = (uri or "/").strip()
    if not uri.startswith("/") or uri.startswith("//") or uri.startswith("/\\") or uri.startswith(PREFIX):
        return "/"
    if any(c in uri for c in "\r\n"):
        return "/"
    return uri[:2000]


class Challenge:
    """Base: issue a signed challenge for one site and visitor IP, then check the answer."""
    salt = "wafcontrol.antibot"

    def _sign(self, visitor: Visitor, **data) -> str:
        data.update(s=visitor.site.pk, ip=visitor.ip)
        return signing.dumps(data, salt=self.salt + visitor.site.antibot_secret, compress=True)

    def _unsign(self, visitor: Visitor, token: str) -> Optional[dict]:
        try:
            data = signing.loads(token or "", salt=self.salt + visitor.site.antibot_secret,
                                 max_age=CHALLENGE_MAX_AGE)
        except signing.BadSignature:
            return None
        if data.get("s") != visitor.site.pk or data.get("ip") != visitor.ip:
            return None
        return data


class ProofOfWork(Challenge):
    """The browser finds a number n so that sha256("<challenge>:<n>") starts with `bits` zero bits."""

    def issue(self, visitor: Visitor) -> dict:
        bits = min(max(visitor.site.antibot_difficulty, MIN_DIFFICULTY), MAX_DIFFICULTY)
        token = self._sign(visitor, r=secrets.token_hex(8), b=bits)
        return {"token": token, "bits": bits}

    def verify(self, visitor: Visitor, token: str, answer: str) -> bool:
        data = self._unsign(visitor, token)
        if not data or not (answer or "").isdigit() or len(answer) > 12:
            return False
        return leading_zero_bits(hashlib.sha256(f"{token}:{answer}".encode()).digest()) >= int(data["b"])


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        return bits + 8 - byte.bit_length()
    return bits


class ImageCaptcha(Challenge):
    """Five characters drawn with noise. The answer travels encrypted in the token, so no state is kept."""
    ALPHABET = "".join(c for c in string.ascii_uppercase + string.digits if c not in "0O1IL5S2Z8B")
    LENGTH = 5

    @staticmethod
    def _fernet(visitor: Visitor):
        from cryptography.fernet import Fernet
        key = hashlib.sha256(("captcha" + visitor.site.antibot_secret).encode()).digest()
        return Fernet(base64.urlsafe_b64encode(key))

    def issue(self, visitor: Visitor) -> dict:
        answer = "".join(secrets.choice(self.ALPHABET) for _ in range(self.LENGTH))
        payload = json.dumps({"a": answer, "s": visitor.site.pk, "ip": visitor.ip}).encode()
        return {"token": self._fernet(visitor).encrypt(payload).decode()}

    def _open(self, visitor: Visitor, token: str) -> Optional[dict]:
        from cryptography.fernet import InvalidToken
        try:
            data = json.loads(self._fernet(visitor).decrypt((token or "").encode(), ttl=CHALLENGE_MAX_AGE))
        except (InvalidToken, ValueError):
            return None
        if data.get("s") != visitor.site.pk or data.get("ip") != visitor.ip:
            return None
        return data

    def verify(self, visitor: Visitor, token: str, answer: str) -> bool:
        data = self._open(visitor, token)
        guess = (answer or "").strip().upper().replace(" ", "")
        return bool(data) and hmac.compare_digest(data["a"], guess)

    def image(self, visitor: Visitor, token: str) -> Optional[bytes]:
        data = self._open(visitor, token)
        if not data:
            return None
        return self.draw(data["a"])

    @staticmethod
    def draw(text: str) -> bytes:
        from PIL import Image, ImageDraw, ImageFilter, ImageFont
        rnd = secrets.SystemRandom()
        width, height = 220, 80
        img = Image.new("RGB", (width, height), (246, 248, 252))
        draw = ImageDraw.Draw(img)
        for _ in range(6):  # background lines
            draw.line([(rnd.randint(0, width), rnd.randint(0, height)) for _ in range(2)],
                      fill=(rnd.randint(150, 210),) * 3, width=2)
        try:
            font = ImageFont.load_default(size=44)
        except TypeError:  # very old Pillow
            font = ImageFont.load_default()
        x = 14
        for ch in text:
            glyph = Image.new("RGBA", (56, 70), (0, 0, 0, 0))
            ImageDraw.Draw(glyph).text((8, 4), ch, font=font,
                                       fill=(rnd.randint(10, 60), rnd.randint(40, 90), rnd.randint(110, 170), 255))
            glyph = glyph.rotate(rnd.uniform(-28, 28), resample=Image.BICUBIC, expand=False)
            img.paste(glyph, (x, rnd.randint(0, 10)), glyph)
            x += rnd.randint(36, 42)
        for _ in range(3):  # lines across the text
            draw.line([(0, rnd.randint(15, 65)), (width, rnd.randint(15, 65))], fill=(40, 70, 130), width=2)
        for _ in range(500):
            draw.point((rnd.randint(0, width - 1), rnd.randint(0, height - 1)), fill=(rnd.randint(60, 200),) * 3)
        img = img.filter(ImageFilter.SMOOTH)
        out = io.BytesIO()
        img.save(out, "PNG")
        return out.getvalue()


CHALLENGES = {"javascript": ProofOfWork, "captcha": ImageCaptcha}


def challenge_for(site) -> Challenge:
    return CHALLENGES.get(site.antibot, ProofOfWork)()


def issue_pass(site, ip: str):
    """(cookie value, expiry) for a visitor who passed."""
    expires = int(time.time()) + min(max(site.antibot_ttl, MIN_TTL), MAX_TTL)
    return AntibotPass.make(site.antibot_secret, ip, expires), expires
