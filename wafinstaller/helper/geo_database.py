"""Installing and updating the local GeoIP databases.

Sources:
  * Upload: a .mmdb (MaxMind), a .BIN (IP2Location), or the archive either one is
    distributed in (.tar.gz from MaxMind, .zip from IP2Location).
  * MaxMind: GeoLite2-Country or GeoLite2-City, with a free account ID and license key.
  * IP2Location: LITE DB1 ... DB11 (BIN, IPv4+IPv6), with a free download token.

Files are streamed to a temporary file next to the database folder, checked, then moved
into place atomically. After a new active database the country index is rebuilt and
every geo list is re-published in the background.
"""
import os
import shutil
import tarfile
import tempfile
import threading
import zipfile
from datetime import datetime, timezone as dt_timezone
from typing import IO, Iterable, Optional

import requests
from django.conf import settings

from wafinstaller.helper.geo_readers import GeoReaderError
from wafinstaller.helper.geo_store import KIND_BY_KEY, GeoStore
from wafinstaller.helper.secrets import SecretBox

MAX_DOWNLOAD = 600 * 1024 * 1024  # an IP2Location DB11 IPv6 archive is about 150 MB
CHUNK = 1024 * 1024


class GeoDatabaseError(Exception):
    """The file is not a usable GeoIP database, or the download failed."""


def _setting(key: str) -> str:
    from wafinstaller.models import AppSetting
    return AppSetting.objects.filter(key=key).values_list("value", flat=True).first() or ""


def _set(key: str, value: str) -> None:
    from wafinstaller.models import AppSetting
    AppSetting.objects.update_or_create(key=key, defaults={"value": value})


def _now() -> str:
    return f"{datetime.now(dt_timezone.utc):%Y-%m-%d %H:%M} UTC"


# --------------------------------------------------------------------------- installing

class GeoInstaller:
    """Turns an uploaded or downloaded file into an installed database."""

    @staticmethod
    def _temp(suffix: str) -> str:
        folder = GeoStore.folder()
        folder.mkdir(parents=True, exist_ok=True)
        fd, path = tempfile.mkstemp(dir=str(folder), prefix=".incoming-", suffix=suffix)
        os.close(fd)
        return path

    @classmethod
    def save_chunks(cls, chunks: Iterable[bytes], suffix: str = "") -> str:
        path = cls._temp(suffix)
        size = 0
        try:
            with open(path, "wb") as f:
                for chunk in chunks:
                    size += len(chunk)
                    if size > MAX_DOWNLOAD:
                        raise GeoDatabaseError("The file is larger than 600 MB.")
                    f.write(chunk)
        except BaseException:
            os.unlink(path)
            raise
        return path

    @classmethod
    def _extract(cls, archive: str) -> str:
        """The .mmdb/.BIN inside a MaxMind .tar.gz or an IP2Location .zip (or the file itself)."""
        with open(archive, "rb") as f:
            magic = f.read(4)
        if magic[:2] == b"\x1f\x8b":
            opener = lambda: tarfile.open(archive, "r:gz")  # noqa: E731
            try:
                with opener() as tar:
                    member = next((m for m in tar.getmembers()
                                   if m.isfile() and m.name.lower().endswith((".mmdb", ".bin"))), None)
                    if member is None:
                        raise GeoDatabaseError("The archive holds no .mmdb or .BIN file.")
                    return cls._copy(tar.extractfile(member), member.size, member.name)
            except tarfile.TarError as e:
                raise GeoDatabaseError(f"Not a valid tar.gz archive: {e}") from e
        if magic == b"PK\x03\x04":
            try:
                with zipfile.ZipFile(archive) as zf:
                    member = next((m for m in zf.infolist()
                                   if not m.is_dir() and m.filename.lower().endswith((".bin", ".mmdb"))), None)
                    if member is None:
                        raise GeoDatabaseError("The zip file holds no .BIN or .mmdb file.")
                    with zf.open(member) as src:
                        return cls._copy(src, member.file_size, member.filename)
            except zipfile.BadZipFile as e:
                raise GeoDatabaseError(f"Not a valid zip file: {e}") from e
        return archive

    @classmethod
    def _copy(cls, src: IO[bytes], size: int, name: str) -> str:
        if size > MAX_DOWNLOAD:
            raise GeoDatabaseError("The database in the archive is too large.")
        path = cls._temp(os.path.splitext(name)[1])
        try:
            with open(path, "wb") as dst:
                shutil.copyfileobj(src, dst, CHUNK)  # only the database member is written out
        except BaseException:
            os.unlink(path)
            raise
        return path

    @classmethod
    def install(cls, incoming: str, activate: bool = True) -> str:
        """Check and install a downloaded/uploaded file. Returns the kind key; removes temp files."""
        extracted = None
        try:
            extracted = cls._extract(incoming)
            try:
                key = GeoStore.place(extracted, activate=activate)
            except GeoReaderError as e:
                raise GeoDatabaseError(str(e)) from e
            extracted = None  # moved into place
        finally:
            for path in {incoming, extracted}:
                if path and os.path.exists(path):
                    os.unlink(path)
        if activate or GeoStore.active_key() == key:
            rebuild_geo_lists_async()
        return key


# --------------------------------------------------------------------------- download sources

class DatabaseSource:
    """A place to download a database from, with credentials stored in AppSetting."""

    key = ""
    label = ""
    kind_keys: tuple = ()
    max_age_days = 3  # update when the installed file is older than this

    def setting(self, name: str) -> str:
        return f"{self.key}.{name}"

    def is_configured(self) -> bool:
        raise NotImplementedError

    def url(self) -> str:
        raise NotImplementedError

    def auth(self):
        return None

    def target_kind(self) -> str:
        raise NotImplementedError

    def check_response(self, response) -> None:
        if response.status_code in (401, 403):
            raise GeoDatabaseError(f"{self.label} refused the credentials.")
        if response.status_code != 200:
            raise GeoDatabaseError(f"{self.label} answered HTTP {response.status_code}.")

    def download(self, activate: bool = True) -> str:
        if not self.is_configured():
            raise GeoDatabaseError(f"Enter the {self.label} credentials first.")
        try:
            with requests.get(self.url(), auth=self.auth(), timeout=120, stream=True) as response:
                self.check_response(response)
                incoming = GeoInstaller.save_chunks(response.iter_content(CHUNK))
        except requests.RequestException as e:
            from urllib.parse import urlsplit
            host = urlsplit(self.url()).hostname
            raise GeoDatabaseError(f"Download from {self.label} failed: could not reach {host} "
                                   f"({e.__class__.__name__}).") from e
        key = GeoInstaller.install(incoming, activate=activate)
        self.record()
        return key

    def is_due(self) -> bool:
        path = GeoStore.path(self.target_kind())
        if not path.is_file():
            return True
        age = datetime.now().timestamp() - path.stat().st_mtime
        return age > self.max_age_days * 86400

    def record(self, error: str = "") -> None:
        if error:
            _set(self.setting("last_error"), f"{_now()}: {error}"[:500])
        else:
            _set(self.setting("last_update"), _now())
            _set(self.setting("last_error"), "")

    def status(self) -> dict:
        return {"last_update": _setting(self.setting("last_update")),
                "last_error": _setting(self.setting("last_error"))}


class MaxMindSource(DatabaseSource):
    key = "maxmind"
    label = "MaxMind"
    EDITIONS = (("GeoLite2-City", "GeoLite2-City (country, region, city)"),
                ("GeoLite2-Country", "GeoLite2-Country (country only, smaller)"))
    URL = "https://download.maxmind.com/geoip/databases/{edition}/download?suffix=tar.gz"
    # Settings kept from the first version of this page.
    ACCOUNT, KEY = "MaxMindAccountId", "MaxMindLicenseKey"

    def account_id(self) -> str:
        return _setting(self.ACCOUNT)

    def license_key(self) -> str:
        return SecretBox.decrypt(_setting(self.KEY))

    def edition(self) -> str:
        value = _setting(self.setting("edition"))
        return value if value in dict(self.EDITIONS) else "GeoLite2-City"

    def is_configured(self) -> bool:
        return bool(self.account_id() and self.license_key())

    def save(self, account_id: str, license_key: Optional[str], edition: str) -> None:
        """license_key None keeps the stored key."""
        _set(self.ACCOUNT, (account_id or "").strip())
        if license_key is not None:
            _set(self.KEY, SecretBox.encrypt(license_key.strip()))
        if edition in dict(self.EDITIONS):
            _set(self.setting("edition"), edition)

    def url(self) -> str:
        return getattr(settings, "WAFCONTROL_GEOIP_URL", "") or self.URL.format(edition=self.edition())

    def auth(self):
        return (self.account_id(), self.license_key())

    def target_kind(self) -> str:
        return "maxmind-city" if self.edition() == "GeoLite2-City" else "maxmind-country"

    def status(self) -> dict:
        return {**super().status(), "account_id": self.account_id(), "has_key": bool(self.license_key()),
                "edition": self.edition()}


class Ip2LocationSource(DatabaseSource):
    key = "ip2location"
    label = "IP2Location"
    max_age_days = 25  # LITE databases are published monthly
    FILES = (("DB11LITEBINIPV6", "LITE DB11: country, region, city, coordinates, ZIP, time zone"),
             ("DB5LITEBINIPV6", "LITE DB5: country, region, city, coordinates"),
             ("DB3LITEBINIPV6", "LITE DB3: country, region, city"),
             ("DB1LITEBINIPV6", "LITE DB1: country only"))
    URL = "https://www.ip2location.com/download/?token={token}&file={file}"

    def token(self) -> str:
        return SecretBox.decrypt(_setting(self.setting("token")))

    def file_code(self) -> str:
        value = _setting(self.setting("file"))
        return value if value in dict(self.FILES) else "DB11LITEBINIPV6"

    def is_configured(self) -> bool:
        return bool(self.token())

    def save(self, token: Optional[str], file_code: str) -> None:
        if token is not None:
            _set(self.setting("token"), SecretBox.encrypt(token.strip()))
        if file_code in dict(self.FILES):
            _set(self.setting("file"), file_code)

    def url(self) -> str:
        override = getattr(settings, "WAFCONTROL_IP2LOCATION_URL", "")
        return (override or self.URL).format(token=self.token(), file=self.file_code())

    def target_kind(self) -> str:
        return "ip2location"

    def check_response(self, response) -> None:
        super().check_response(response)
        # Errors come back as a short text page with HTTP 200 ("NO PERMISSION", "THIS FILE CAN ONLY BE
        # DOWNLOADED 5 TIMES PER HOUR", ...); a database is a zip file.
        if "zip" not in response.headers.get("Content-Type", "") and \
                int(response.headers.get("Content-Length") or 0) < 10000:
            text = response.text.strip()[:200]
            raise GeoDatabaseError(f"IP2Location: {text or 'empty answer'}")

    def status(self) -> dict:
        return {**super().status(), "has_token": bool(self.token()), "file": self.file_code()}


SOURCES = (MaxMindSource(), Ip2LocationSource())


# --------------------------------------------------------------------------- after install

def rebuild_geo_lists() -> str:
    """Build the country index for the active database and re-publish every geo list."""
    from wafinstaller.helper.geo_index import GeoIndex
    from wafinstaller.helper.ip_lists import IpListService
    from wafinstaller.models import IpList
    GeoIndex.build()
    done, failed = IpListService().refresh_geo(IpList.objects.filter(kind=IpList.KIND_GEO))
    return f"geo lists refreshed: {', '.join(done) or 'none'}" + (f"; failed: {'; '.join(failed)}" if failed else "")


def rebuild_geo_lists_async() -> None:
    def work():
        try:
            rebuild_geo_lists()
        except Exception:
            pass
    threading.Thread(target=work, name="geo-refresh", daemon=True).start()


def activate(kind_key: str) -> None:
    if kind_key not in KIND_BY_KEY:
        raise GeoDatabaseError("Unknown database.")
    try:
        GeoStore.set_active(kind_key)
    except GeoReaderError as e:
        raise GeoDatabaseError(str(e)) from e
    rebuild_geo_lists_async()
