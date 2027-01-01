"""Alert state machine and ntfy delivery.

Each condition (e.g. "192.168.1.118:dns4") is observed every cycle as bad, good or
unknown. It fires once it has been bad for long enough, sends exactly one alert,
and sends one "recovered" message when it next comes good. Active alerts are kept
in SQLite so a restart neither repeats nor forgets them. During quiet hours nothing is
sent; see quiet.py.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

import httpx

from .maintenance import Maintenance
from .quiet import QuietHours
from .store import Store

log = logging.getLogger(__name__)

URGENT, DEFAULT, LOW = 5, 3, 2
RETRY_FOR = 24 * 3600  # keep trying a message that couldn't be sent for this long
OUTBOX_MAX = 100
SUMMARY_LINES = 10


class Notifier(Protocol):
    async def send(self, title: str, message: str, priority: int, tags: list[str]) -> None: ...


class Ntfy:
    def __init__(self, url: str, topic: str, token: str = "", transport: httpx.AsyncBaseTransport | None = None):
        self.url, self.topic = url, topic
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._http = httpx.AsyncClient(timeout=10, headers=headers, transport=transport)

    async def send(self, title: str, message: str, priority: int, tags: list[str]) -> None:
        body = {"topic": self.topic, "title": title, "message": message, "priority": priority, "tags": tags}
        r = await self._http.post(self.url, json=body)
        r.raise_for_status()

    async def aclose(self) -> None:
        await self._http.aclose()


class NoNotifier:
    async def send(self, title: str, message: str, priority: int, tags: list[str]) -> None:
        log.info("ntfy not configured; would send: %s - %s", title, message)


@dataclass
class _Pending:
    count: int = 0
    since: float = 0.0


@dataclass
class _Unsent:
    title: str
    message: str
    priority: int
    tags: list[str] = field(default_factory=list)
    at: float = 0.0  # when it should have been sent


class AlertManager:
    def __init__(
        self,
        store: Store,
        notifier: Notifier,
        clock: Callable[[], float] = time.time,
        maintenance: Maintenance | None = None,
        quiet: QuietHours | None = None,
    ):
        self.store = store
        self.quiet = quiet or QuietHours(store, None)
        self.maintenance = maintenance or Maintenance(store, clock)
        self.notifier = notifier
        self.clock = clock
        self._pending: dict[str, _Pending] = {}
        self.active = store.active_alerts()
        # Messages ntfy didn't take, oldest first. Sent again by flush(), in order, so a
        # recovery never arrives before the alert it belongs to.
        self.outbox: list[_Unsent] = []

    async def observe(
        self,
        key: str,
        bad: bool | None,
        *,
        pihole: str | None,
        title: str,
        detail: str,
        priority: int,
        after_count: int = 1,
        after_seconds: float = 0,
        recovered_detail: str = "",
    ) -> None:
        """Record one observation. `bad=None` means "couldn't tell" and changes nothing.

        While its Pi-hole is in maintenance nothing new fires, and a problem has to last its
        full time again afterwards. An alert that was already sent still gets its recovery.
        """
        if bad is None:
            return
        now = self.clock()
        if bad:
            if key not in self.active and self.maintenance.active(pihole):
                self._pending.pop(key, None)
                return
            p = self._pending.setdefault(key, _Pending(since=now))
            p.count += 1
            if key in self.active:
                return
            if p.count >= after_count and now - p.since >= after_seconds:
                self.active[key] = {
                    "key": key, "since": int(p.since), "title": title, "detail": detail,
                    "pihole": pihole, "priority": priority,
                }
                self.store.save_alert(key, int(p.since), title, detail)
                self.store.add_event("alert", f"{title}: {detail}", pihole)
                if self.quiet.now(now):
                    self.quiet.hold(key, self.active[key])
                else:
                    await self._send(title, detail, priority, ["warning"])
            return

        self._pending.pop(key, None)
        alert = self.active.pop(key, None)
        if alert:
            self.store.clear_alert(key)
            self.store.add_past_alert(
                key, alert.get("pihole", pihole), alert.get("priority") or priority, alert["title"],
                int(alert["since"]), int(now),
            )
            lasted = _duration(now - alert["since"])
            message = f"{recovered_detail or 'OK again'} (was down {lasted})"
            self.store.add_event("recovered", f"Recovered - {alert['title']}: {message}", pihole)
            if key in self.quiet.alerts or self.quiet.now(now):  # never sent, or not to be sent now
                self.quiet.add_fixed(key, alert["title"], alert["since"], now)
            else:
                await self._send(f"Recovered - {alert['title']}", message, LOW, ["white_check_mark"])

    async def _send(self, title: str, message: str, priority: int, tags: list[str]) -> None:
        unsent = _Unsent(title, message, priority, tags, self.clock())
        if self.outbox:  # ntfy was failing a moment ago: queue behind the older messages
            self._queue(unsent, "ntfy wasn't taking messages")
            await self._flush_outbox()
            return
        try:
            await self.notifier.send(title, message, priority, tags)
        except Exception as e:  # a broken ntfy must never stop monitoring
            self._queue(unsent, _ntfy_reason(e))

    def _queue(self, unsent: _Unsent, reason: str) -> None:
        log.warning("could not send ntfy message %r: %s; will retry", unsent.title, reason)
        self.store.add_event("info", f"Could not send alert '{unsent.title}': {reason}. twinhole will keep trying.")
        self.outbox.append(unsent)
        if len(self.outbox) > OUTBOX_MAX:
            dropped = self.outbox.pop(0)
            self.store.add_event("info", f"Gave up sending alert '{dropped.title}': too many unsent messages")

    async def flush(self) -> None:
        """Send what is waiting: messages ntfy didn't take, then whatever quiet hours held back."""
        if self.quiet.now(self.clock()):
            return
        await self._flush_outbox()
        while alert := self.quiet.take_alert():
            detail = f"{alert['detail']} (since {self.quiet.clock_time(alert['since'])})"
            await self._send(alert["title"], detail, alert["priority"], ["warning"])
        if fixed := self.quiet.take_fixed():
            lines = [
                f"{f['title']}: from {self.quiet.clock_time(f['since'])}, lasted {_duration(f['until'] - f['since'])}"
                for f in fixed[:SUMMARY_LINES]
            ]
            if len(fixed) > SUMMARY_LINES:
                lines.append(f"and {len(fixed) - SUMMARY_LINES} more")
            count = "1 problem" if len(fixed) == 1 else f"{len(fixed)} problems"
            await self._send(f"{count} fixed during quiet hours", "\n".join(lines), LOW, ["zzz"])

    async def _flush_outbox(self) -> None:
        """Try the unsent messages again, oldest first, stopping at the first that still fails."""
        now = self.clock()
        while self.outbox:
            u = self.outbox[0]
            if now - u.at > RETRY_FOR:
                self.outbox.pop(0)
                self.store.add_event("info", f"Gave up sending alert '{u.title}' after {_duration(now - u.at)}")
                continue
            late = f" (sent late: this happened at {datetime.fromtimestamp(u.at).strftime('%H:%M')})"
            try:
                await self.notifier.send(u.title, u.message + late, u.priority, u.tags)
            except Exception as e:
                log.info("ntfy still not taking messages: %s", _ntfy_reason(e))
                return
            self.outbox.pop(0)
            self.store.add_event("info", f"Sent alert '{u.title}' late, after ntfy recovered")


def _ntfy_reason(e: Exception) -> str:
    if isinstance(e, httpx.HTTPStatusError):
        code = e.response.status_code
        if code in (401, 403):
            return f"ntfy refused it ({code}); set NTFY_TOKEN in .env to a token allowed to publish"
        return f"ntfy answered HTTP {code}"
    return str(e) or type(e).__name__


def _duration(seconds: float) -> str:
    s = int(seconds)
    if s < 120:
        return f"{s}s"
    if s < 7200:
        return f"{s // 60} min"
    if s < 2 * 86400:
        return f"{s // 3600}h {s % 3600 // 60}m"
    return f"{s // 86400} days"
