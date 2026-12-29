import os
from pathlib import Path
from django.conf import settings
from wafinstaller.helper.adapters import detect_crs_version, rules_dir as _rules_dir


def _geo_db_path() -> Path:
    """The active GeoIP database (see GeoStore)."""
    from wafinstaller.helper.geo_store import GeoStore
    return GeoStore.active_path()


def get_location(ip_address: str):
    """Country, region and city of an address in the active GeoIP database."""
    from wafinstaller.helper.geo_store import GeoLocator
    return GeoLocator.lookup(ip_address)


def get_country_info(ip_address: str):
    """{"country", "iso_code" (lower case), "region", "city"}; "Unknown"/"xx" when not found."""
    loc = get_location(ip_address)
    if not loc.found:
        return {"country": "Unknown", "iso_code": "xx", "region": "", "city": ""}
    return {"country": loc.country or "Unknown", "iso_code": loc.country_code.lower(),
            "region": loc.region, "city": loc.city}


def get_crs_full_version():
    """Return full CRS version string as detected by adapters.detect_crs_version()."""
    return detect_crs_version()


def get_rules_dir(version: str) -> str:
    """Return rules directory path for given CRS version."""
    return _rules_dir(version) if version else ""
