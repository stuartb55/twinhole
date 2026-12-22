"""Health checks every CHECK_INTERVAL: API, DNS over IPv4/IPv6, blocking state, gravity age.

Less often it also checks the resolver behind each Pi-hole (Unbound, say): a lookup of a
random name that can't be cached proves it really recurses, and a lookup of a domain with
deliberately broken DNSSEC, which must fail, proves it validates.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import secrets
import time
from collections.abc import Awaitable, Callable
from typing import Any

from . import adlists, devices, dnsprobe, hardware, releases
from .alerts import DEFAULT, LOW, URGENT, AlertManager
from .config import Settings
from .heartbeat import Heartbeat
from .pihole import Pihole, PiholeError

log = logging.getLogger(__name__)

SLOW_REFRESH = 600  # versions and the IPv6 address change rarely
HARDWARE_REFRESH = 60  # temperature, load, memory and disk warnings
HOT_FOR = 300  # the CPU has to stay too hot this long before an alert
HOT_MARGIN = 5  # and cool this far below the limit to recover, so it doesn't flap
DEVICE_REFRESH = 300  # the network table is a bigger read than the summary
RELEASE_REFRESH = 86400  # how often to ask GitHub for the latest Unbound release
RELEASE_RETRY = 3600  # sooner if that failed
EXPIRY_MARGIN = 2.0  # re-read blocking this long after a pause should have ended

Probe = Callable[[str, int, str, float], Awaitable[dnsprobe.ProbeResult]]
VersionQuery = Callable[[str, int, float], Awaitable[dnsprobe.VersionResult]]
LatestRelease = Callable[[], Awaitable[str]]


def pick_ipv6(interfaces: list[dict[str, Any]], ipv4: str) -> str | None:
    """The stable global IPv6 address on the interface that holds `ipv4`, if any."""
    for iface in interfaces:
        addrs = iface.get("addresses") or []
        if not any(a.get("family") == "inet" and a.get("address") == ipv4 for a in addrs):
            continue
        candidates = []
        for a in addrs:
            flags = set(a.get("flags") or [])
            if a.get("family") != "inet6" or a.get("scope") != "universe":
                continue
            if flags & {"temporary", "deprecated", "tentative", "dadfailed"}:
                continue
            try:
                ip = ipaddress.IPv6Address(a["address"])
            except ValueError:
                continue
            # Prefer globally routable addresses over ULAs (fc00::/7).
            candidates.append((ip.is_private, a["address"]))
        if candidates:
            return sorted(candidates)[0][1]
    return None


def _upstreams(raw: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Real upstream servers (not Pi-hole's cache or blocklist, which have port -1), busiest first."""
    out = []
    for u in raw:
        if (u.get("port") or -1) < 0:
            continue
        stats = u.get("statistics") or {}
        out.append({
            "server": f"{u.get('ip') or u.get('name')}#{u['port']}",
            "name": u.get("name") or u.get("ip"),
            "count": u.get("count") or 0,
            "ms": round((stats.get("response") or 0) * 1000, 1),
        })
    return sorted(out, key=lambda u: -u["count"])


def _local_resolver_ports(raw: list[dict[str, Any]], host: str) -> list[int]:
    """Ports of upstreams on the Pi-hole's own machine (127.0.0.1#5335, say), busiest first.
    twinhole can only reach them at the Pi-hole's own address."""
    ports = []
    for u in sorted(raw, key=lambda u: -(u.get("count") or 0)):
        port = u.get("port") or -1
        try:
            local = ipaddress.ip_address(u.get("ip") or "").is_loopback or u.get("ip") == host
        except ValueError:
            local = u.get("ip") == host
        if port > 0 and local and port not in ports:
            ports.append(port)
    return ports


def _resolver_version(r: dnsprobe.VersionResult, port: int, now: float) -> dict[str, Any]:
    name, version = None, r.version
    if version:
        # Unbound answers "unbound 1.22.0"; keep anything else as it came.
        first, _, rest = version.partition(" ")
        if rest and first.lower() == "unbound":
            name, version = "Unbound", rest
    return {"name": name, "version": version, "server": f"{r.server}#{port}", "error": r.error, "checked": int(now)}


def _versions(raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for part in ("core", "web", "ftl"):
        info = raw.get(part) or {}
        local = (info.get("local") or {}).get("version")
        remote = (info.get("remote") or {}).get("version")
        out[part] = {"local": local, "remote": remote, "update": bool(local and remote and local != remote)}
    return out


class Monitor:
    def __init__(
        self,
        settings: Settings,
        piholes: list[Pihole],
        alerts: AlertManager,
        probe: Probe = dnsprobe.probe,
        clock: Callable[[], float] = time.time,
        version_query: VersionQuery = dnsprobe.server_version,
        latest_unbound: LatestRelease = releases.latest_unbound,
        heartbeat: Heartbeat | None = None,
    ):
        self.settings = settings
        self.heartbeat = heartbeat
        self.piholes = piholes
        self.alerts = alerts
        self.probe = probe
        self.clock = clock
        self.version_query = version_query
        self.latest_unbound = latest_unbound
        self._unbound_latest: str | None = None
        self._unbound_latest_due = 0.0
        self._unbound_latest_lock = asyncio.Lock()
        self._resolver_ports: dict[str, list[int]] = {}
        self._slow_due: dict[str, float] = {}
        self._recursion_due: dict[str, float] = {}
        self._dnssec_due: dict[str, float] = {}
        self._devices_due: dict[str, float] = {}
        self._hardware_due: dict[str, float] = {}
        self._lists_due: dict[str, float] = {}
        self._lists_gravity: dict[str, int | None] = {}  # the gravity run the list check last saw
        self._active_devices: dict[str, int] = {}
        self._ipv6: dict[str, str | None] = {}
        self._expiry: dict[str, asyncio.Task] = {}
        self.started = clock()
        self.last_cycle: float | None = None
        self.status: dict[str, dict[str, Any]] = {
            p.id: {
                "id": p.id,
                "name": p.name,
                "role": p.cfg.role,
                "url": p.cfg.url,
                "checked": None,
                "api": {"ok": None, "error": None},
                "dns": {"v4": None, "v6": None},
                "blocking": None,
                "blocking_timer": None,
                "blocking_until": None,
                "gravity": None,
                "summary": None,
                "hardware": None,
                "lists": None,
                "versions": None,
                "resolver": {"recursion": None, "dnssec": None, "upstreams": None, "version": None},
            }
            for p in piholes
        }

    async def run_cycle(self) -> None:
        await asyncio.gather(*(self._check(p) for p in self.piholes))
        await self._compare_gravity()
        self.last_cycle = self.clock()
        await self.alerts.flush()
        if self.heartbeat is not None:
            await self.heartbeat.beat()

    def stop(self) -> None:
        for task in self._expiry.values():
            task.cancel()
        self._expiry.clear()

    def _set_blocking(self, p: Pihole, blocking: dict[str, Any], now: float) -> None:
        st = self.status[p.id]
        timer = blocking.get("timer")
        st["blocking"] = blocking.get("blocking")
        st["blocking_timer"] = timer
        st["blocking_until"] = int(now + timer) if timer else None
        # A timed pause ends between checks; read the state again as soon as it should
        # have ended, so the dashboard shows blocking back on without waiting a cycle.
        old = self._expiry.pop(p.id, None)
        if old and old is not asyncio.current_task():
            old.cancel()
        if timer:
            self._expiry[p.id] = asyncio.create_task(self._recheck_blocking(p, timer + EXPIRY_MARGIN))

    async def _recheck_blocking(self, p: Pihole, delay: float) -> None:
        await asyncio.sleep(delay)
        if not await self.refresh_blocking(p) and self._expiry.get(p.id) is asyncio.current_task():
            del self._expiry[p.id]

    async def refresh_blocking(self, p: Pihole) -> bool:
        """Read just the blocking state, e.g. right after it was changed or a pause ran out."""
        try:
            blocking = await p.blocking()
        except PiholeError as e:
            log.info("blocking re-read failed for %s: %s", p.name, e)
            return False
        self._set_blocking(p, blocking, self.clock())
        return True

    def stalled(self) -> bool:
        """True when no check cycle has finished for a while, e.g. the loop is stuck."""
        last = self.last_cycle or self.started
        return self.clock() - last > max(3 * self.settings.check_interval, 120)

    def _ipv6_target(self, p: Pihole) -> str | None:
        if p.cfg.ipv6 == "off":
            return None
        if p.cfg.ipv6 == "auto":
            return self._ipv6.get(p.id)
        return p.cfg.ipv6

    async def _check(self, p: Pihole) -> None:
        s = self.settings
        now = self.clock()
        st = self.status[p.id]

        # The DNS lookups start first and run alongside the API reads, so a Pi-hole whose
        # web API hangs still has its DNS checked (and alerted on) on time.
        v4_task = asyncio.ensure_future(self.probe(p.cfg.dns_host, p.cfg.dns_port, s.dns_probe_domain, s.dns_timeout))
        v6 = self._ipv6_target(p)
        v6_task = asyncio.ensure_future(self.probe(v6, p.cfg.dns_port, s.dns_probe_domain, s.dns_timeout)) if v6 else None

        summary = blocking = None
        try:
            summary, blocking = await asyncio.gather(p.summary(), p.blocking())
            api_error = None
        except PiholeError as e:
            api_error = e.message
        if api_error is None:
            try:
                raw = await p.upstreams()
                st["resolver"]["upstreams"] = _upstreams(raw)
                self._resolver_ports[p.id] = _local_resolver_ports(raw, p.cfg.dns_host)
            except PiholeError as e:
                log.info("upstream stats failed for %s: %s", p.name, e)

        if api_error is None and self._due(self._devices_due, p, now, DEVICE_REFRESH):
            try:
                self._active_devices[p.id] = devices.count_active(await p.network_devices(), now)
            except PiholeError as e:
                log.info("device list failed for %s: %s", p.name, e)

        if api_error is None and self._due(self._hardware_due, p, now, HARDWARE_REFRESH):
            await self._check_hardware(p, st)
        if summary is not None:
            last_gravity = (summary.get("gravity") or {}).get("last_update")
            if last_gravity != self._lists_gravity.get(p.id):
                self._lists_due.pop(p.id, None)  # gravity has run since, so its results are new
            if self._due(self._lists_due, p, now, SLOW_REFRESH):
                await self._check_lists(p, st)
                self._lists_gravity[p.id] = last_gravity

        if api_error is None and now >= self._slow_due.get(p.id, 0):
            await self._slow_refresh(p, st)
            self._slow_due[p.id] = now + SLOW_REFRESH

        if v6_task is None and (v6 := self._ipv6_target(p)):  # address only just found (first check)
            v6_task = asyncio.ensure_future(self.probe(v6, p.cfg.dns_port, s.dns_probe_domain, s.dns_timeout))
        r4 = await v4_task
        r6 = await v6_task if v6_task else None

        st["checked"] = int(now)
        st["api"] = {"ok": api_error is None, "error": api_error}
        st["dns"] = {"v4": _probe_dict(r4), "v6": _probe_dict(r6) if r6 else None}
        if summary is not None and blocking is not None:
            q = summary.get("queries", {})
            st["summary"] = {
                "total": q.get("total"),
                "blocked": q.get("blocked"),
                "percent_blocked": q.get("percent_blocked"),
                "cached": q.get("cached"),
                "forwarded": q.get("forwarded"),
                # Pi-hole counts every address as a client; its figure is only used until
                # the device count has been read.
                "clients_active": self._active_devices.get(p.id, (summary.get("clients") or {}).get("active")),
            }
            st["gravity"] = summary.get("gravity")
            self._set_blocking(p, blocking, now)

        await self._evaluate(p, now, api_error, r4, r6, summary, blocking)
        rec_ms = await self._check_resolver(p, now, r4)
        up = api_error is None and r4.ok
        planned = self.alerts.maintenance.active(p.id)
        if up or not planned:  # downtime during maintenance is planned, so it isn't counted
            self.alerts.store.record_check(p.id, int(now), up, r4.ms if r4.ok else None, rec_ms)
        self.alerts.maintenance.observe(
            p.id, p.name, down=not up,
            healthy=up and (r6 is None or r6.ok) and st["blocking"] == "enabled"
            and (st["resolver"]["recursion"] or {}).get("ok") is not False,
        )

    def _due(self, due: dict[str, float], p: Pihole, now: float, interval: int) -> bool:
        if interval <= 0 or now < due.get(p.id, 0):
            return False
        due[p.id] = now + interval
        return True

    async def _check_resolver(self, p: Pihole, now: float, r4: dnsprobe.ProbeResult) -> float | None:
        """Run the resolver checks that are due. Returns the recursion check's reply time, if one ran and worked."""
        s, a, st = self.settings, self.alerts, self.status[p.id]["resolver"]
        rec_ms = None
        if not r4.ok:
            return None  # the DNS alert already covers a Pi-hole that doesn't answer at all

        if self._due(self._recursion_due, p, now, s.recursion_interval):
            name = f"twinhole-{secrets.token_hex(4)}.{s.dns_probe_domain}"
            r = await self.probe(p.cfg.dns_host, p.cfg.dns_port, name, s.recursion_timeout)
            # NXDOMAIN is the right answer: it came from the domain's own servers, so the
            # resolver went out and asked.
            ok = r.rcode in ("NOERROR", "NXDOMAIN")
            rec_ms = r.ms if ok else None
            st["recursion"] = {"ok": ok, "ms": None if r.ms is None else round(r.ms, 1),
                               "error": None if ok else r.error, "checked": int(now)}
            await a.observe(
                f"{p.id}:recursion", not ok, pihole=p.id,
                title=f"{p.name} can't resolve new names",
                detail=f"A lookup that has to go past Pi-hole's cache failed ({r.error}). "
                "Its upstream resolver (Unbound?) may be down.",
                priority=URGENT, after_count=s.fail_threshold,
                recovered_detail="Its resolver is answering new lookups again",
            )

        if self._due(self._dnssec_due, p, now, s.dnssec_interval):
            r = await self.probe(p.cfg.dns_host, p.cfg.dns_port, s.dnssec_probe_domain, s.recursion_timeout)
            # A validating resolver refuses this domain with SERVFAIL. An answer means it
            # isn't validating; anything else (a timeout, say) tells us nothing.
            validating = True if r.rcode == "SERVFAIL" else False if r.ok else None
            st["dnssec"] = {"ok": validating, "checked": int(now),
                            "detail": {True: "validating", False: "not validating"}.get(validating, r.error)}
            await a.observe(
                f"{p.id}:dnssec", None if validating is None else not validating, pihole=p.id,
                title=f"{p.name} isn't validating DNSSEC",
                detail=f"{s.dnssec_probe_domain} has broken DNSSEC on purpose and should fail, but it "
                "resolved. Check the resolver's DNSSEC settings and trust anchor.",
                priority=DEFAULT, recovered_detail="DNSSEC validation is working again",
            )
        return rec_ms

    async def _check_hardware(self, p: Pihole, st: dict[str, Any]) -> None:
        try:
            hw = hardware.readings(*await asyncio.gather(p.system(), p.sensors(), p.messages()))
        except PiholeError as e:
            log.info("system readings failed for %s: %s", p.name, e)
            return
        st["hardware"] = hw
        limit, temp, key = self.settings.cpu_temp_max, hw["temp"], f"{p.id}:temp"
        hot = None
        if temp is not None:  # with the check turned off, an alert that's still active clears
            hot = limit > 0 and temp >= (limit - HOT_MARGIN if key in self.alerts.active else limit)
        hw["hot"] = bool(hot)
        await self.alerts.observe(
            key, hot, pihole=p.id,
            title=f"{p.name} is running hot",
            detail=f"Its CPU has been at {limit} °C or more for {HOT_FOR // 60} min (now {temp} °C). "
            "Check its fan, case and airflow.",
            priority=DEFAULT, after_seconds=HOT_FOR, recovered_detail=f"Its CPU is down to {temp} °C",
        )
        await self.alerts.observe(
            f"{p.id}:disk", hw["disk_warning"] is not None, pihole=p.id,
            title=f"{p.name} disk is nearly full",
            detail=f"{hw['disk_warning']}. Once you've freed some space, delete the message under "
            "Tools > Pi-hole diagnosis in its web interface to clear this.",
            priority=DEFAULT, recovered_detail="Pi-hole's disk warning is gone",
        )

    async def _check_lists(self, p: Pihole, st: dict[str, Any]) -> None:
        try:
            st["lists"] = found = adlists.check(await p.lists())
        except PiholeError as e:
            log.info("adlist check failed for %s: %s", p.name, e)
            return
        dead = [x for x in found["problems"] if x["problem"] != "cached"]
        cached = [x for x in found["problems"] if x["problem"] == "cached"]
        await self.alerts.observe(
            f"{p.id}:lists", bool(dead), pihole=p.id,
            title=f"{p.name} has an adlist that isn't working",
            detail="; ".join(
                f"{x['name']}: " + ("couldn't be downloaded and there's no earlier copy" if x["problem"] == "unavailable"
                                    else "has no domains in it") for x in dead
            ) + ". Check the address, then update gravity.",
            priority=DEFAULT, recovered_detail="All its adlists have domains again",
        )
        await self.alerts.observe(
            f"{p.id}:lists-cached", bool(cached), pihole=p.id,
            title=f"{p.name} couldn't download an adlist",
            detail=f"{'; '.join(x['name'] for x in cached)}. It's still blocking from the last copy, "
            "which won't get updates until the download works.",
            priority=LOW, recovered_detail="All its adlists downloaded",
        )

    async def _compare_gravity(self) -> None:
        """The two Pi-holes have the same adlists, so their blocked-domain counts should be close."""
        limit = self.settings.gravity_gap_percent
        a, b = (self.status[p.id] for p in self.piholes)
        counts = [(st["gravity"] or {}).get("domains_being_blocked") if st["api"]["ok"] else None for st in (a, b)]
        gap = adlists.count_gap(*counts)
        if gap is None or any(self.alerts.maintenance.active(p.id) for p in self.piholes):
            return
        fewer = (a, b)[counts[0] > counts[1]]
        await self.alerts.observe(
            "gravity:gap", 0 < limit < gap, pihole=None,
            title="Pi-holes block different numbers of domains",
            detail=f"{a['name']} has {counts[0]:,} and {b['name']} has {counts[1]:,}. "
            f"The last gravity run on {fewer['name']} may have gone wrong; try updating gravity there.",
            priority=DEFAULT, after_seconds=self.settings.drift_grace,
            recovered_detail="Their blocked-domain counts are close again",
        )

    async def _slow_refresh(self, p: Pihole, st: dict[str, Any]) -> None:
        try:
            st["versions"] = _versions(await p.version())
        except PiholeError as e:
            log.info("version check failed for %s: %s", p.name, e)
        else:
            v = st["versions"]
            updates = [f"{'FTL' if k == 'ftl' else k.title()} {v[k]['local']} → {v[k]['remote']}" for k in v if v[k]["update"]]
            await self.alerts.observe(
                f"{p.id}:update", bool(updates), pihole=p.id,
                title=f"{p.name} has a Pi-hole update",
                detail=", ".join(updates) + ". Update it with `pihole -up` (or pull a new image).",
                priority=LOW, recovered_detail="Up to date",
            )
        await self._resolver_version(p, st)
        if p.cfg.ipv6 == "auto":
            try:
                self._ipv6[p.id] = pick_ipv6(await p.interfaces(), p.cfg.dns_host)
            except PiholeError as e:
                log.info("interface lookup failed for %s: %s", p.name, e)

    async def _resolver_version(self, p: Pihole, st: dict[str, Any]) -> None:
        """Ask the resolver on the Pi-hole's machine (Unbound, say) for its version. It has to
        listen on the Pi-hole's LAN address for this to work; on 127.0.0.1 only, it can't be reached."""
        ports = self._resolver_ports.get(p.id) or []
        result = None
        for port in ports:
            r = await self.version_query(p.cfg.dns_host, port, self.settings.dns_timeout)
            result = _resolver_version(r, port, self.clock())
            if r.version:
                break
        if result and result["name"] == "Unbound":
            latest = await self._latest_unbound()
            local, newest = releases.parse_version(result["version"]), releases.parse_version(latest or "")
            result["latest"] = latest
            result["update"] = bool(local and newest and local < newest)
        st["resolver"]["version"] = result

    async def _latest_unbound(self) -> str | None:
        """The latest Unbound release, asked of GitHub once a day and shared by both Pi-holes.
        A failed lookup keeps the last answer, so a GitHub hiccup doesn't hide the notice."""
        if not self.settings.check_releases:
            return None
        async with self._unbound_latest_lock:
            now = self.clock()
            if now >= self._unbound_latest_due:
                try:
                    self._unbound_latest = await self.latest_unbound()
                    self._unbound_latest_due = now + RELEASE_REFRESH
                except Exception as e:
                    log.info("latest Unbound release lookup failed: %s", e or type(e).__name__)
                    self._unbound_latest_due = now + RELEASE_RETRY
            return self._unbound_latest

    async def _evaluate(self, p, now, api_error, r4, r6, summary, blocking) -> None:
        s, a, name = self.settings, self.alerts, p.name
        await a.observe(
            f"{p.id}:api", api_error is not None, pihole=p.id,
            title=f"{name} is unreachable", detail=f"API not answering: {api_error}",
            priority=URGENT, after_count=s.fail_threshold, recovered_detail="API answering again",
        )
        await a.observe(
            f"{p.id}:dns4", not r4.ok, pihole=p.id,
            title=f"{name} DNS failing (IPv4)",
            detail=f"Lookup of {s.dns_probe_domain} via {r4.server}: {r4.error}",
            priority=URGENT, after_count=s.fail_threshold,
            recovered_detail=f"Resolving via {r4.server} again",
        )
        await a.observe(
            f"{p.id}:dns6", None if r6 is None else not r6.ok, pihole=p.id,
            title=f"{name} DNS failing (IPv6)",
            detail=f"Lookup of {s.dns_probe_domain} via {r6.server}: {r6.error}" if r6 else "",
            priority=URGENT, after_count=s.fail_threshold,
            recovered_detail=f"Resolving via {r6.server} again" if r6 else "",
        )

        blocking_off = None if blocking is None else blocking.get("blocking") != "enabled"
        timer = (blocking or {}).get("timer")
        await a.observe(
            f"{p.id}:blocking", blocking_off, pihole=p.id,
            title=f"{name} blocking is off",
            detail=f"Ad blocking has been {(blocking or {}).get('blocking', 'off')} for over "
            f"{s.blocking_grace // 60} min" + (f"; it re-enables in {int(timer) // 60} min" if timer else ""),
            priority=DEFAULT, after_seconds=s.blocking_grace, recovered_detail="Blocking enabled again",
        )

        gravity_stale = None
        age_days = 0
        if summary is not None:
            last = (summary.get("gravity") or {}).get("last_update")
            if last:
                age_days = (now - last) / 86400
                gravity_stale = now - last > s.gravity_max_age
        await a.observe(
            f"{p.id}:gravity", gravity_stale, pihole=p.id,
            title=f"{name} gravity is stale",
            detail=f"Blocklists last updated {age_days:.0f} days ago",
            priority=DEFAULT, recovered_detail="Blocklists updated",
        )


def _probe_dict(r: dnsprobe.ProbeResult) -> dict[str, Any]:
    return {"server": r.server, "ok": r.ok, "ms": None if r.ms is None else round(r.ms, 1), "error": r.error}
