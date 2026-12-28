"""Readers for the local GeoIP databases WafControl can use.

Every reader answers two questions:
  * lookup(ip): where is this address (country, region, city, time zone)?
  * country_networks(): every IP range of every country, for Geo lists.

MaxMindReader reads .mmdb files (GeoLite2-Country, GeoLite2-City, GeoIP2-*).
Ip2LocationReader reads IP2Location .BIN files (LITE DB1 to DB11, IPv4 or IPv6 editions).
"""
import ipaddress
import mmap
import struct
from dataclasses import dataclass
from datetime import date, datetime, timezone as dt_timezone
from typing import Iterator, Optional, Tuple

from wafinstaller.helper.geo_continents import CONTINENT_OF

# (iso code, English name, IP version, first address as int, prefix length)
CountryNetwork = Tuple[str, str, int, int, int]

PROBE_IP = "8.8.8.8"  # every country database places it in a country


class GeoReaderError(Exception):
    """The file is not a database this reader understands, or it is damaged."""


@dataclass
class GeoLocation:
    country_code: str = ""
    country: str = ""
    continent: str = ""
    region: str = ""
    city: str = ""
    timezone: str = ""
    latitude: Optional[float] = None
    longitude: Optional[float] = None

    @property
    def found(self) -> bool:
        return bool(self.country_code)

    def place(self) -> str:
        """"City, Region" (whatever is known), for display."""
        return ", ".join(p for p in (self.city, self.region) if p)


@dataclass
class GeoReaderInfo:
    database_type: str
    built_at: Optional[datetime]
    has_city: bool
    ip_versions: str


class GeoReader:
    """Base class: open a database file, look up addresses, list country ranges."""

    kind = ""

    def __init__(self, path: str):
        self.path = path

    def info(self) -> GeoReaderInfo:
        raise NotImplementedError

    def lookup(self, ip: str) -> GeoLocation:
        raise NotImplementedError

    def country_networks(self) -> Iterator[CountryNetwork]:
        raise NotImplementedError

    def close(self) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def validate(self) -> GeoReaderInfo:
        """Raises unless the file holds country data for a well-known address."""
        info = self.info()
        if not self.lookup(PROBE_IP).found:
            raise GeoReaderError(f"'{info.database_type}' has no country data.")
        return info

    @staticmethod
    def open(path: str) -> "GeoReader":
        """Open the file with whichever reader understands it."""
        errors = []
        for cls in (MaxMindReader, Ip2LocationReader):
            try:
                return cls(path)
            except GeoReaderError as e:
                errors.append(str(e))
        raise GeoReaderError("Not a MaxMind (.mmdb) or IP2Location (.BIN) database.")


# --------------------------------------------------------------------------- MaxMind

class MaxMindReader(GeoReader):
    kind = "maxmind"

    def __init__(self, path: str):
        super().__init__(path)
        import maxminddb
        try:
            self._reader = maxminddb.open_database(path)
        except Exception as e:
            raise GeoReaderError(f"Not a MaxMind database: {e}") from e

    def close(self) -> None:
        self._reader.close()

    def info(self) -> GeoReaderInfo:
        meta = self._reader.metadata()
        db_type = meta.database_type
        return GeoReaderInfo(
            database_type=db_type,
            built_at=datetime.fromtimestamp(meta.build_epoch, dt_timezone.utc),
            has_city="city" in db_type.lower(),
            ip_versions="IPv4 and IPv6" if meta.ip_version == 6 else "IPv4",
        )

    @staticmethod
    def _name(obj) -> str:
        if isinstance(obj, dict):
            return (obj.get("names") or {}).get("en", "")
        return obj if isinstance(obj, str) else ""

    @classmethod
    def _country(cls, record: dict) -> Tuple[str, str]:
        country = record.get("country") or record.get("registered_country")
        if isinstance(country, dict):
            iso = country.get("iso_code") or ""
            return iso, cls._name(country) or iso
        iso = record.get("country_code") or ""  # flattened third-party layouts
        return iso, iso

    def lookup(self, ip: str) -> GeoLocation:
        try:
            record = self._reader.get(ip) or {}
        except ValueError:
            return GeoLocation()
        iso, name = self._country(record)
        location = record.get("location") or {}
        subdivisions = record.get("subdivisions") or []
        return GeoLocation(
            country_code=iso, country=name,
            continent=(record.get("continent") or {}).get("code") or CONTINENT_OF.get(iso, ""),
            region=self._name(subdivisions[0]) if subdivisions else record.get("state1") or "",
            city=self._name(record.get("city")) if record.get("city") else "",
            timezone=location.get("time_zone") or record.get("timezone") or "",
            latitude=location.get("latitude", record.get("latitude")),
            longitude=location.get("longitude", record.get("longitude")),
        )

    def country_networks(self) -> Iterator[CountryNetwork]:
        for net, record in self._reader:
            iso, name = self._country(record or {})
            if iso:
                yield iso, name, net.version, int(net.network_address), net.prefixlen


# --------------------------------------------------------------------------- IP2Location

class Ip2LocationReader(GeoReader):
    """IP2Location BIN files.

    Lookups use the official IP2Location library. Listing every range (for Geo lists) reads
    the rows directly: each row starts with the first address of its range (4 bytes for
    IPv4, 16 for IPv6, little-endian) followed by 4-byte column pointers; column 2 points
    to the country (short code, then the long name 3 bytes later). A range ends where the
    next row starts.
    """

    kind = "ip2location"
    MAX_TYPE = 26
    # IPv6 ranges that only repeat IPv4 data: IPv4-mapped, 6to4 and Teredo.
    IPV4_MIRRORS = [ipaddress.ip_network(n) for n in ("::ffff:0:0/96", "2002::/16", "2001::/32")]
    UNAVAILABLE = ("-", "This parameter is unavailable", "INVALID", "IPV6 ADDRESS MISSING", "MISSING FILE")

    def __init__(self, path: str):
        super().__init__(path)
        try:
            with open(path, "rb") as f:
                header = f.read(32)
                if len(header) < 32:
                    raise GeoReaderError("Not an IP2Location database: file too short.")
                self._mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        except OSError as e:
            raise GeoReaderError(f"Cannot read the file: {e}") from e
        (self.db_type, self.columns, self.year, self.month, self.day,
         self.v4_count, self.v4_addr, self.v6_count, self.v6_addr) = struct.unpack("<BBBBBIIII", header[:21])
        if not (1 <= self.db_type <= self.MAX_TYPE and 2 <= self.columns <= 64 and 1 <= self.month <= 12
                and 1 <= self.day <= 31 and (self.v4_count or self.v6_count)):
            self.close()
            raise GeoReaderError("Not an IP2Location database.")
        try:
            import IP2Location
            self._db = IP2Location.IP2Location(path)  # checks that every section fits in the file
        except Exception as e:
            self.close()
            raise GeoReaderError(f"Damaged IP2Location database: {e}") from e

    def close(self) -> None:
        if getattr(self, "_db", None) is not None:
            self._db.close()
            self._db = None
        if getattr(self, "_mm", None) is not None:
            self._mm.close()
            self._mm = None

    def info(self) -> GeoReaderInfo:
        try:
            built = datetime(2000 + self.year, self.month, self.day, tzinfo=dt_timezone.utc)
        except ValueError:
            built = None
        return GeoReaderInfo(
            database_type=f"IP2Location DB{self.db_type}",
            built_at=built,
            has_city=self.db_type >= 3,
            ip_versions="IPv4 and IPv6" if self.v6_count else "IPv4",
        )

    @classmethod
    def _clean(cls, value) -> str:
        value = (value or "").strip() if isinstance(value, str) else ""
        return "" if not value or value.startswith(cls.UNAVAILABLE) else value

    def lookup(self, ip: str) -> GeoLocation:
        try:
            rec = self._db.get_all(ip)
        except Exception:
            return GeoLocation()
        iso = self._clean(getattr(rec, "country_short", ""))
        if len(iso) != 2:
            return GeoLocation()

        def number(name):
            try:
                value = float(getattr(rec, name, None))
            except (TypeError, ValueError):
                return None
            return value if self.db_type >= 5 else None

        tz = self._clean(getattr(rec, "timezone", ""))
        return GeoLocation(
            country_code=iso, country=self._clean(getattr(rec, "country_long", "")) or iso,
            continent=CONTINENT_OF.get(iso, ""),
            region=self._clean(getattr(rec, "region", "")),
            city=self._clean(getattr(rec, "city", "")),
            timezone=f"UTC{tz}" if tz and tz[0] in "+-" else tz,
            latitude=number("latitude"), longitude=number("longitude"),
        )

    # ---------- ranges ----------

    def _string(self, pos: int) -> str:
        length = self._mm[pos]
        return self._mm[pos + 1:pos + 1 + length].decode("iso-8859-1")

    def _rows(self, version: int):
        """(first address, last address, iso, name) per row, merged when the country repeats."""
        count, addr = (self.v4_count, self.v4_addr) if version == 4 else (self.v6_count, self.v6_addr)
        if not count:
            return
        ip_size = 4 if version == 4 else 16
        width = self.columns * 4 + (0 if version == 4 else 12)
        base = addr - 1  # header addresses are 1-based
        top = (1 << (32 if version == 4 else 128)) - 1
        mm, names = self._mm, {}
        current = None
        for i in range(count):
            row = base + i * width
            first = int.from_bytes(mm[row:row + ip_size], "little")
            nxt = int.from_bytes(mm[row + width:row + width + ip_size], "little")
            last = min(nxt - 1, top) if nxt else top
            pointer = int.from_bytes(mm[row + ip_size:row + ip_size + 4], "little")
            country = names.get(pointer)
            if country is None:
                iso = self._string(pointer)
                country = names[pointer] = (iso, self._string(pointer + 3) or iso)
            iso, name = country
            if len(iso) != 2 or iso == "-" or last < first:
                if current:
                    yield current
                current = None
                continue
            if current and current[2] == iso and current[1] + 1 == first:
                current = (current[0], last, iso, name)
            else:
                if current:
                    yield current
                current = (first, last, iso, name)
        if current:
            yield current

    def _mirrors_ipv4(self, first: int, last: int) -> bool:
        for net in self.IPV4_MIRRORS:
            lo, hi = int(net.network_address), int(net.broadcast_address)
            if first <= hi and last >= lo:
                return True
        return False

    def country_networks(self) -> Iterator[CountryNetwork]:
        for version, address in ((4, ipaddress.IPv4Address), (6, ipaddress.IPv6Address)):
            for first, last, iso, name in self._rows(version):
                if version == 6 and self._mirrors_ipv4(first, last):
                    continue
                for net in ipaddress.summarize_address_range(address(first), address(last)):
                    yield iso, name, version, int(net.network_address), net.prefixlen


def build_date(info: GeoReaderInfo) -> Optional[date]:
    return info.built_at.date() if info.built_at else None
