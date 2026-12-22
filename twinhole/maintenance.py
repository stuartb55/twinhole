"""Maintenance mode: silence one Pi-hole's alerts while you work on it.

While a Pi-hole is in maintenance no new alert starts for it, and checks it fails don't
count against its uptime. A timed window also ends early, once the Pi-hole has gone down
and then been healthy again for a while. Windows are kept in SQLite, so they survive
twinhole restarting (it may well run on the machine being worked on).
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

from .store import Store

# An update restarts Pi-hole several times, so it has to stay healthy this long before a
# timed window ends early.
HEALTHY_FOR = 5 * 60


class Maintenance:
    def __init__(self, store: Store, clock: Callable[[], float] = time.time):
        self.store = store
        self.clock = clock
        # Pi-hole id -> {since, until (None = until ended by hand), went_down, healthy_since}
        self._windows: dict[str, dict[str, Any]] = json.loads(store.get_meta("maintenance") or "{}")

    def _save(self) -> None:
        self.store.set_meta("maintenance", json.dumps(self._windows))

    def start(self, pihole: str, name: str, minutes: int | None) -> None:
        """Start a window, or replace the one that's running."""
        now = int(self.clock())
        until = now + minutes * 60 if minutes else None
        self._windows[pihole] = {"since": now, "until": until, "went_down": False, "healthy_since": None}
        self._save()
        length = f"for {minutes} min" if minutes else "until you end it"
        self.store.add_event("action", f"Maintenance started on {name} {length}: its alerts are silenced", pihole)

    def end(self, pihole: str, name: str, reason: str) -> bool:
        if self._windows.pop(pihole, None) is None:
            return False
        self._save()
        self.store.add_event("action", f"Maintenance ended on {name}: {reason}", pihole)
        return True

    def active(self, pihole: str | None) -> bool:
        w = self._windows.get(pihole) if pihole else None
        return w is not None and (w["until"] is None or self.clock() < w["until"])

    def status(self, pihole: str) -> dict[str, Any] | None:
        if not self.active(pihole):
            return None
        w = self._windows[pihole]
        return {"since": w["since"], "until": w["until"]}

    def observe(self, pihole: str, name: str, *, down: bool, healthy: bool) -> None:
        """Take in one round of checks, and end the window if its time is up or the work looks done."""
        w = self._windows.get(pihole)
        if w is None:
            return
        if not self.active(pihole):
            self.end(pihole, name, "its time is up")
            return
        now = int(self.clock())
        before = (w["went_down"], w["healthy_since"])
        w["went_down"] = w["went_down"] or down
        w["healthy_since"] = (w["healthy_since"] or now) if healthy else None
        if (w["went_down"], w["healthy_since"]) != before:
            self._save()
        if (w["until"] is not None and w["went_down"] and w["healthy_since"] is not None
                and now - w["healthy_since"] >= HEALTHY_FOR):
            self.end(pihole, name, f"it has been healthy again for {HEALTHY_FOR // 60} min")
