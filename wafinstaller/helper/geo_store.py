"""Which GeoIP databases are installed, which one is active, and cached lookups.

Databases live in the `geo/` folder under fixed names, one per kind. The active one
(AppSetting "GeoIpActive") is used for Geo lists, the attack log and Check an IP.
"""
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from django.conf import settings

from wafinstaller.helper.geo_readers import GeoLocation, GeoReader, GeoReaderError, GeoReaderInfo


@dataclass(frozen=True)
class GeoKind:
    key: str
    filename: str
    label: str


KINDS = (
    GeoKind("maxmind-city", "GeoLite2-City.mmdb", "MaxMind GeoLite2-City"),
    GeoKind("ip2location", "IP2LOCATION-LITE.BIN", "IP2Location LITE"),
    GeoKind("maxmind-country", "GeoLite2-Country.mmdb", "MaxMind GeoLite2-Country"),
)
KIND_BY_KEY = {k.key: k for k in KINDS}
ACTIVE_SETTING = "GeoIpActive"


@dataclass
class InstalledDatabase:
    kind: GeoKind
    path: str
    active: bool
    size_mb: float
    info: Optional[GeoReaderInfo] = None
    error: str = ""

    @property
    def age_days(self) -> Optional[int]:
        if not self.info or not self.info.built_at:
            return None
        from django.utils import timezone
        return (timezone.now() - self.info.built_at).days


class GeoStore:
    """The geo/ folder: installed databases and the active choice."""

    @staticmethod
    def folder() -> Path:
        here = Path(settings.BASE_DIR) / "geo"
        if here.is_dir():
            return here
        return Path(__file__).resolve().parents[2] / "geo"

    @classmethod
    def path(cls, kind_key: str) -> Path:
        return cls.folder() / KIND_BY_KEY[kind_key].filename

    @classmethod
    def installed_keys(cls) -> List[str]:
        return [k.key for k in KINDS if cls.path(k.key).is_file()]

    @staticmethod
    def _setting() -> str:
        try:
            from wafinstaller.models import AppSetting
            return AppSetting.objects.filter(key=ACTIVE_SETTING).values_list("value", flat=True).first() or ""
        except Exception:  # no database yet (install, migrations)
            return ""

    @classmethod
    def active_key(cls) -> str:
        """The chosen database if it is installed, else the most detailed one installed."""
        installed = cls.installed_keys()
        chosen = cls._setting()
        if chosen in installed:
            return chosen
        return installed[0] if installed else "maxmind-country"

    @classmethod
    def active_path(cls) -> Path:
        return cls.path(cls.active_key())

    @classmethod
    def set_active(cls, kind_key: str) -> None:
        if kind_key not in cls.installed_keys():
            raise GeoReaderError("That database is not installed.")
        from wafinstaller.models import AppSetting
        AppSetting.objects.update_or_create(key=ACTIVE_SETTING, defaults={"value": kind_key})

    @classmethod
    def installed(cls) -> List[InstalledDatabase]:
        active = cls.active_key()
        result = []
        for key in cls.installed_keys():
            path = cls.path(key)
            item = InstalledDatabase(kind=KIND_BY_KEY[key], path=str(path), active=key == active,
                                     size_mb=round(path.stat().st_size / (1024 * 1024), 1))
            try:
                with GeoReader.open(str(path)) as reader:
                    item.info = reader.info()
            except GeoReaderError as e:
                item.error = str(e)
            result.append(item)
        return result

    @staticmethod
    def kind_for(reader: GeoReader) -> str:
        if reader.kind == "ip2location":
            return "ip2location"
        return "maxmind-city" if reader.info().has_city else "maxmind-country"

    @classmethod
    def place(cls, source: str, activate: bool = True) -> str:
        """Validate `source` and move it into place (atomic). Returns the kind key."""
        with GeoReader.open(source) as reader:
            reader.validate()
            key = cls.kind_for(reader)
        target = cls.path(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(source, 0o644)
        os.replace(source, target)
        GeoLocator.reset()
        if activate:
            cls.set_active(key)
        return key


class GeoLocator:
    """Cached lookups in the active database (reopened when the file or the choice changes)."""

    _lock = threading.Lock()
    _reader: Optional[GeoReader] = None
    _stamp = None

    @classmethod
    def reset(cls) -> None:
        with cls._lock:
            if cls._reader:
                cls._reader.close()
            cls._reader, cls._stamp = None, None

    @classmethod
    def _current(cls) -> Optional[GeoReader]:
        path = GeoStore.active_path()
        try:
            st = path.stat()
        except OSError:
            return None
        stamp = (str(path), st.st_mtime, st.st_size)
        with cls._lock:
            if cls._stamp != stamp:
                if cls._reader:
                    cls._reader.close()
                try:
                    cls._reader = GeoReader.open(str(path))
                except GeoReaderError:
                    cls._reader = None
                cls._stamp = stamp
            return cls._reader

    @classmethod
    def lookup(cls, ip: str) -> GeoLocation:
        reader = cls._current()
        if reader is None or not ip:
            return GeoLocation()
        try:
            return reader.lookup(ip)
        except Exception:
            return GeoLocation()
