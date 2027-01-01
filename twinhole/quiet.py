"""Quiet hours: nothing is pushed overnight; what happened is sent when they end.

A problem that starts during quiet hours is held back. If it is still there when they end
its alert goes out then, at its usual priority. Problems that came and went in the
meantime, and recoveries of earlier alerts, are rolled into one low-priority summary.
What is held is kept in SQLite, so a restart overnight neither sends nor forgets it.
"""

from __future__ import annotations

import json
from datetime import datetime, time, tzinfo
from typing import Any

from .store import Store

MAX_FIXED = 100  # a problem that flaps all night shouldn't grow the list without limit


class QuietHours:
    def __init__(self, store: Store, hours: tuple[time, time] | None, tz: tzinfo | None = None):
        self.store, self.hours, self.tz = store, hours, tz
        saved = json.loads(store.get_meta("quiet_held") or "{}")
        self.alerts: dict[str, dict[str, Any]] = saved.get("alerts", {})  # fired, not sent yet
        self.fixed: list[dict[str, Any]] = saved.get("fixed", [])  # over already, for the summary

    def now(self, ts: float) -> bool:
        if self.hours is None:
            return False
        start, end = self.hours
        t = datetime.fromtimestamp(ts, self.tz).time()
        return start <= t < end if start < end else t >= start or t < end

    def hold(self, key: str, alert: dict[str, Any]) -> None:
        self.alerts[key] = alert
        self._save()

    def add_fixed(self, key: str, title: str, since: float, until: float) -> None:
        """Note a problem that is over, dropping its held alert if it has one."""
        self.alerts.pop(key, None)
        self.fixed.append({"title": title, "since": int(since), "until": int(until)})
        del self.fixed[:-MAX_FIXED]
        self._save()

    def take_alert(self) -> dict[str, Any] | None:
        if not self.alerts:
            return None
        alert = self.alerts.pop(next(iter(self.alerts)))
        self._save()
        return alert

    def take_fixed(self) -> list[dict[str, Any]]:
        fixed, self.fixed = self.fixed, []
        if fixed:
            self._save()
        return fixed

    def clock_time(self, ts: float) -> str:
        return datetime.fromtimestamp(ts, self.tz).strftime("%H:%M")

    def _save(self) -> None:
        self.store.set_meta("quiet_held", json.dumps({"alerts": self.alerts, "fixed": self.fixed}))
