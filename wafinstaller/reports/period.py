from dataclasses import dataclass
from datetime import datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dateutil.relativedelta import relativedelta


def interval_delta(value: int, unit: str):
    """timedelta / relativedelta for "every <value> <unit>" (months follow the calendar)."""
    value = max(int(value), 1)
    if unit == "hours":
        return timedelta(hours=value)
    if unit == "weeks":
        return timedelta(weeks=value)
    if unit == "months":
        return relativedelta(months=value)
    return timedelta(days=value)


def zone(name: str) -> tzinfo:
    try:
        return ZoneInfo(name or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        return ZoneInfo("UTC")


@dataclass(frozen=True)
class ReportPeriod:
    """[start, end) in UTC, plus the time zone the report is shown in."""
    start: datetime
    end: datetime
    tz: tzinfo

    @classmethod
    def ending_at(cls, end: datetime, value: int, unit: str, tz_name: str = "UTC") -> "ReportPeriod":
        tz = zone(tz_name)
        # Step back in the report's time zone, so "1 month" or "1 day" keeps local wall-clock times.
        local_end = end.astimezone(tz)
        return cls(start=(local_end - interval_delta(value, unit)).astimezone(end.tzinfo), end=end, tz=tz)

    @property
    def span(self) -> timedelta:
        return self.end - self.start

    def local(self, dt: datetime) -> datetime:
        return dt.astimezone(self.tz)

    def label(self) -> str:
        fmt = "%Y-%m-%d %H:%M"
        return f"{self.local(self.start).strftime(fmt)} - {self.local(self.end).strftime(fmt)} ({self.tz})"


def run_at(start: datetime, k: int, value: int, unit: str, tz: tzinfo) -> datetime:
    """The k-th run of a schedule anchored at `start`, stepped in its own time zone."""
    if unit == "months":
        step = relativedelta(months=max(int(value), 1) * k)
    else:
        step = interval_delta(value, unit) * k
    return (start.astimezone(tz) + step).astimezone(start.tzinfo)


def next_run_after(start: datetime, value: int, unit: str, tz_name: str, now: datetime) -> datetime:
    """The first run after `now` of the schedule anchored at `start` (missed runs are skipped).

    Each run is computed from the anchor, not from the previous run, so "monthly on the 31st"
    returns to the 31st after a shorter month, and local times survive DST changes.
    """
    tz = zone(tz_name)
    k = 0
    if unit != "months" and now > start:
        k = max(int((now - start) / interval_delta(value, unit)) - 1, 0)   # skip ahead, then step
    while run_at(start, k, value, unit, tz) <= now:
        k += 1
    return run_at(start, k, value, unit, tz)
