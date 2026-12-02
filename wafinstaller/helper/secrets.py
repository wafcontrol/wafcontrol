import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings


class SecretBox:
    """Encrypts small secrets (e.g. the SMTP password) before they are stored in the database.

    The key is derived from SECRET_KEY, so a database dump alone does not reveal them. Changing
    SECRET_KEY makes stored secrets unreadable: they then have to be entered again.
    """

    PREFIX = "enc:v1:"

    @staticmethod
    def _fernet() -> Fernet:
        digest = hashlib.sha256(b"wafcontrol-secretbox:" + settings.SECRET_KEY.encode()).digest()
        return Fernet(base64.urlsafe_b64encode(digest))

    @classmethod
    def encrypt(cls, value: str) -> str:
        if not value:
            return ""
        return cls.PREFIX + cls._fernet().encrypt(value.encode()).decode()

    @classmethod
    def decrypt(cls, stored: str) -> str:
        """Returns "" for an empty value or one that cannot be decrypted (e.g. SECRET_KEY changed)."""
        if not stored or not stored.startswith(cls.PREFIX):
            return ""
        try:
            return cls._fernet().decrypt(stored[len(cls.PREFIX):].encode()).decode()
        except (InvalidToken, ValueError):
            return ""
