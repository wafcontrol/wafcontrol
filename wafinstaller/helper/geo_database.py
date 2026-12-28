"""The GeoLite2 country database: what is installed, replacing it, and updating it from MaxMind.

After a new database is installed the country index is rebuilt and every geo list is
re-published, so geo lists follow the new country ranges without any manual step.
"""
import io
import os
import tarfile
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime, timezone as dt_timezone
from typing import Optional

import requests
from django.conf import settings

from wafinstaller.helper.geo_index import GeoIndex
from wafinstaller.helper.secrets import SecretBox

MAXMIND_URL = "https://download.maxmind.com/geoip/databases/GeoLite2-Country/download?suffix=tar.gz"
MAX_ARCHIVE = 100 * 1024 * 1024
MAX_DB = 200 * 1024 * 1024
# A well-known address that every country database places in a country.
PROBE_IP = "8.8.8.8"


class GeoDatabaseError(Exception):
    """The file is not a usable country database, or the download failed."""


@dataclass
class GeoDatabaseInfo:
    exists: bool
    path: str
    database_type: str = ""
    built_at: Optional[datetime] = None
    size_mb: float = 0.0

    @property
    def age_days(self) -> Optional[int]:
        if not self.built_at:
            return None
        return (datetime.now(dt_timezone.utc) - self.built_at).days


class MaxMindSettings:
    """Account ID and license key for automatic updates (the key is stored encrypted)."""

    ACCOUNT = "MaxMindAccountId"
    KEY = "MaxMindLicenseKey"
    LAST_UPDATE = "GeoIpLastUpdate"
    LAST_ERROR = "GeoIpLastError"

    @staticmethod
    def _get(key: str) -> str:
        from wafinstaller.models import AppSetting
        return AppSetting.objects.filter(key=key).values_list("value", flat=True).first() or ""

    @staticmethod
    def _set(key: str, value: str) -> None:
        from wafinstaller.models import AppSetting
        AppSetting.objects.update_or_create(key=key, defaults={"value": value})

    @classmethod
    def account_id(cls) -> str:
        return cls._get(cls.ACCOUNT)

    @classmethod
    def license_key(cls) -> str:
        return SecretBox.decrypt(cls._get(cls.KEY))

    @classmethod
    def is_configured(cls) -> bool:
        return bool(cls.account_id() and cls.license_key())

    @classmethod
    def save(cls, account_id: str, license_key: Optional[str]) -> None:
        """license_key None keeps the stored key; "" removes it."""
        cls._set(cls.ACCOUNT, account_id.strip())
        if license_key is not None:
            cls._set(cls.KEY, SecretBox.encrypt(license_key.strip()))

    @classmethod
    def record(cls, error: str = "") -> None:
        if error:
            cls._set(cls.LAST_ERROR, f"{datetime.now(dt_timezone.utc):%Y-%m-%d %H:%M} UTC: {error}"[:500])
        else:
            cls._set(cls.LAST_UPDATE, f"{datetime.now(dt_timezone.utc):%Y-%m-%d %H:%M} UTC")
            cls._set(cls.LAST_ERROR, "")

    @classmethod
    def status(cls) -> dict:
        return {"account_id": cls.account_id(), "has_key": bool(cls.license_key()),
                "last_update": cls._get(cls.LAST_UPDATE), "last_error": cls._get(cls.LAST_ERROR)}


class GeoDatabase:
    """The installed .mmdb file."""

    @staticmethod
    def path() -> str:
        return str(GeoIndex.db_path())

    @classmethod
    def info(cls) -> GeoDatabaseInfo:
        path = cls.path()
        if not os.path.isfile(path):
            return GeoDatabaseInfo(exists=False, path=path)
        import maxminddb
        try:
            with maxminddb.open_database(path) as reader:
                meta = reader.metadata()
            return GeoDatabaseInfo(
                exists=True, path=path, database_type=meta.database_type,
                built_at=datetime.fromtimestamp(meta.build_epoch, dt_timezone.utc),
                size_mb=round(os.path.getsize(path) / (1024 * 1024), 1))
        except Exception:
            return GeoDatabaseInfo(exists=True, path=path, database_type="unreadable")

    @staticmethod
    def validate(path: str) -> str:
        """Returns the database type; raises if the file is not a country database."""
        import maxminddb
        try:
            with maxminddb.open_database(path) as reader:
                meta = reader.metadata()
                record = reader.get(PROBE_IP) or {}
        except Exception:
            raise GeoDatabaseError("This file is not a MaxMind database (.mmdb).")
        if not ((record.get("country") or record.get("registered_country") or {}).get("iso_code")):
            raise GeoDatabaseError(f"'{meta.database_type}' has no country data; use GeoLite2-Country.")
        return meta.database_type

    @classmethod
    def install(cls, data: bytes) -> str:
        """Validate and atomically replace the database, then rebuild geo lists in the background."""
        if len(data) > MAX_DB:
            raise GeoDatabaseError("The file is too large for a country database.")
        target = cls.path()
        os.makedirs(os.path.dirname(target), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(target), suffix=".mmdb.tmp")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            db_type = cls.validate(tmp)
            os.chmod(tmp, 0o644)
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        cls.after_install()
        return db_type

    @staticmethod
    def after_install() -> None:
        """Rebuild the country index and re-publish geo lists, without blocking the request."""
        def work():
            try:
                rebuild_geo_lists()
            except Exception:
                pass
        threading.Thread(target=work, name="geo-refresh", daemon=True).start()

    @classmethod
    def download_from_maxmind(cls) -> str:
        if not MaxMindSettings.is_configured():
            raise GeoDatabaseError("Enter a MaxMind account ID and license key first.")
        url = getattr(settings, "WAFCONTROL_GEOIP_URL", "") or MAXMIND_URL
        try:
            with requests.get(url, auth=(MaxMindSettings.account_id(), MaxMindSettings.license_key()),
                              timeout=60, stream=True) as response:
                if response.status_code in (401, 403):
                    raise GeoDatabaseError("MaxMind refused the account ID or license key.")
                if response.status_code != 200:
                    raise GeoDatabaseError(f"MaxMind answered HTTP {response.status_code}.")
                archive = bytearray()
                for chunk in response.iter_content(65536):
                    archive += chunk
                    if len(archive) > MAX_ARCHIVE:
                        raise GeoDatabaseError("The download is unexpectedly large.")
        except requests.RequestException as e:
            raise GeoDatabaseError(f"Download failed: {e.__class__.__name__}: {e}") from e
        return cls.install(cls.extract_mmdb(bytes(archive)))

    @staticmethod
    def extract_mmdb(archive: bytes) -> bytes:
        """Read the .mmdb member of MaxMind's tar.gz (nothing is written to disk from the archive)."""
        try:
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
                member = next((m for m in tar.getmembers() if m.isfile() and m.name.endswith(".mmdb")), None)
                if member is None:
                    raise GeoDatabaseError("The archive holds no .mmdb file.")
                if member.size > MAX_DB:
                    raise GeoDatabaseError("The database in the archive is too large.")
                return tar.extractfile(member).read()
        except tarfile.TarError as e:
            raise GeoDatabaseError(f"Not a valid tar.gz archive: {e}") from e


def rebuild_geo_lists() -> str:
    """Build the country index for the current database and re-publish every geo list."""
    from wafinstaller.helper.ip_lists import IpListService
    from wafinstaller.models import IpList
    GeoIndex.build()
    done, failed = IpListService().refresh_geo(IpList.objects.filter(kind=IpList.KIND_GEO))
    return f"geo lists refreshed: {', '.join(done) or 'none'}" + (f"; failed: {'; '.join(failed)}" if failed else "")
