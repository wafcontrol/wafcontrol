import smtplib
import socket
from dataclasses import asdict, dataclass
from email.utils import formataddr
from typing import Any, Dict, Iterable, List, Optional, Tuple

from django.core.mail import EmailMessage, get_connection

from wafinstaller.helper.secrets import SecretBox
from wafinstaller.models import AppSetting

SECURITY_CHOICES = (
    ("starttls", "STARTTLS (usually port 587)"),
    ("ssl", "SSL/TLS (usually port 465)"),
    ("none", "None (port 25, not recommended)"),
)

Attachment = Tuple[str, bytes, str]  # (filename, content, mimetype)


class MailError(Exception):
    """Raised when an email cannot be sent; the message is safe to show in the panel."""


@dataclass
class MailConfig:
    host: str = ""
    port: int = 587
    security: str = "starttls"
    username: str = ""
    password: str = ""          # plain text in memory only; stored encrypted
    from_email: str = ""
    from_name: str = "OWASP WafControl"

    # AppSetting key <-> field
    KEYS = {
        "host": "MailHost",
        "port": "MailPort",
        "security": "MailSecurity",
        "username": "MailUsername",
        "password": "MailPassword",
        "from_email": "MailFromEmail",
        "from_name": "MailFromName",
    }

    @property
    def is_configured(self) -> bool:
        return bool(self.host and self.from_email)

    @property
    def sender(self) -> str:
        return formataddr((self.from_name, self.from_email)) if self.from_name else self.from_email

    @classmethod
    def load(cls) -> "MailConfig":
        stored = dict(AppSetting.objects.filter(key__in=cls.KEYS.values()).values_list("key", "value"))
        cfg = cls()
        for field, key in cls.KEYS.items():
            if key not in stored:
                continue
            raw = stored[key]
            if field == "password":
                cfg.password = SecretBox.decrypt(raw)
            elif field == "port":
                cfg.port = int(raw) if raw.isdigit() else cfg.port
            else:
                setattr(cfg, field, raw)
        return cfg

    def save(self) -> None:
        for field, key in self.KEYS.items():
            value = getattr(self, field)
            if field == "password":
                value = SecretBox.encrypt(value)
            AppSetting.objects.update_or_create(key=key, defaults={"value": str(value)})

    def as_dict(self, with_password: bool = False) -> Dict[str, Any]:
        data = asdict(self)
        if not with_password:
            data.pop("password")
        return data


class MailService:
    """Sends email through the SMTP server configured in the panel (Settings > Mail)."""

    TIMEOUT = 20

    @staticmethod
    def config() -> MailConfig:
        return MailConfig.load()

    @classmethod
    def connection(cls, cfg: MailConfig):
        return get_connection(
            "django.core.mail.backends.smtp.EmailBackend",
            host=cfg.host, port=cfg.port,
            username=cfg.username or None, password=cfg.password or None,
            use_tls=cfg.security == "starttls", use_ssl=cfg.security == "ssl",
            timeout=cls.TIMEOUT, fail_silently=False,
        )

    @classmethod
    def send(cls, subject: str, body: str, to: Iterable[str],
             attachments: Optional[List[Attachment]] = None, config: Optional[MailConfig] = None) -> None:
        cfg = config or cls.config()
        if not cfg.is_configured:
            raise MailError("The mail sender is not configured (Settings > Mail).")
        recipients = [r for r in to if r]
        if not recipients:
            raise MailError("No recipients.")
        message = EmailMessage(subject=subject, body=body, from_email=cfg.sender, to=recipients,
                               connection=cls.connection(cfg))
        for filename, content, mimetype in attachments or []:
            message.attach(filename, content, mimetype)
        try:
            message.send()
        except smtplib.SMTPAuthenticationError:
            raise MailError("The SMTP server rejected the username or password.") from None
        except smtplib.SMTPRecipientsRefused as e:
            raise MailError(f"The SMTP server refused the recipients: {', '.join(e.recipients)}.") from None
        except smtplib.SMTPException as e:
            raise MailError(f"SMTP error: {e}") from None
        except (socket.timeout, TimeoutError):
            raise MailError(f"Timed out connecting to {cfg.host}:{cfg.port}.") from None
        except OSError as e:
            raise MailError(f"Cannot connect to {cfg.host}:{cfg.port}: {e}") from None

    @classmethod
    def test(cls, config: MailConfig, to: str) -> None:
        cls.send("WafControl test email",
                 "This is a test email from OWASP WafControl.\n\n"
                 f"SMTP server: {config.host}:{config.port} ({config.security}).\n",
                 [to], config=config)
