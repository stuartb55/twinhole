"""An in-memory stand-in for the Pi-hole v6 API, served through httpx.MockTransport.

It mirrors the behaviour checked against real Pi-hole containers in tests/integration.
"""

from __future__ import annotations

import copy
import json
import re
import time
from typing import Any
from urllib.parse import unquote

import httpx


def _err(status: int, key: str, message: str, hint: str | None = None) -> httpx.Response:
    return httpx.Response(status, json={"error": {"key": key, "message": message, "hint": hint}, "took": 0})


DEFAULT_CONFIG: dict[str, Any] = {
    "dns": {
        "upstreams": ["127.0.0.1#5335"], "dnssec": False, "revServers": [], "domainNeeded": False,
        "expandHosts": False, "bogusPriv": True, "domain": {"name": "lan", "local": True},
        "listeningMode": "LOCAL", "queryLogging": True, "port": 53, "interface": "eth0",
        "cache": {"size": 10000, "optimizer": 3600, "upstreamBlockedTTL": 86400, "rrtype": "ANY"},
        "blocking": {"active": True, "mode": "NULL", "edns": "TEXT"}, "blockTTL": 2,
        "rateLimit": {"count": 1000, "interval": 60}, "CNAMEdeepInspect": True, "blockESNI": True,
        "EDNS0ECS": True, "ignoreLocalhost": False,
        "specialDomains": {"mozillaCanary": True, "iCloudPrivateRelay": True, "designatedResolver": True},
        "replyWhenBusy": "ALLOW", "piholePTR": "PI.HOLE", "hosts": [], "cnameRecords": [],
    },
    "misc": {"privacylevel": 0, "etc_dnsmasq_d": False, "dnsmasq_lines": []},
    "database": {"maxDBdays": 91},
    "webserver": {"port": "80o,443os"},
}

DUPLICATE = ("database_error", "Could not add to gravity database", "The item is already present")


class FakePihole:
    def __init__(self, ipv4: str = "192.168.1.118", ipv6: str | None = "2a00::118"):
        self.ipv4 = ipv4
        self.ipv6 = ipv6
        self.down = False
        self.blocking = "enabled"
        self.blocking_timer: int | None = None
        self.gravity_last_update = int(time.time()) - 86400
        self.next_id = 1
        self.groups: dict[str, dict[str, Any]] = {
            "Default": {"name": "Default", "comment": "The default group", "enabled": True, "id": 0}
        }
        self.domains: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.lists: dict[tuple[str, str], dict[str, Any]] = {}
        self.clients: dict[str, dict[str, Any]] = {}
        self.hosts: list[str] = []
        self.cnames: list[str] = []
        self.history: list[dict[str, int]] = []
        self.history_db: list[dict[str, int]] = []
        self.query_log: list[dict[str, Any]] = []
        self.devices: list[dict[str, Any]] = []  # the network table
        self.top: dict[str, list[dict[str, Any]]] = {"domains": [], "blocked": [], "clients": []}
        self.upstreams: list[dict[str, Any]] = [
            {"ip": "blocklist", "name": "blocklist", "port": -1, "count": 250, "statistics": {"response": 0, "variance": 0}},
            {"ip": "cache", "name": "cache", "port": -1, "count": 400, "statistics": {"response": 0, "variance": 0}},
            {"ip": "127.0.0.1", "name": "localhost", "port": 5335, "count": 350,
             "statistics": {"response": 0.0254856, "variance": 0.02}},
        ]
        # What each adlist holds after gravity, by (type, address): plain domains or ||abp^ entries.
        self.gravity: dict[tuple[str, str], list[str]] = {}
        self.blocked_domains = 100000
        self.cpu_temp: float | None = 48.0
        self.sensors: list[dict[str, Any]] = []
        self.messages: list[dict[str, Any]] = []  # Pi-hole diagnosis
        self.config: dict[str, Any] = copy.deepcopy(DEFAULT_CONFIG)
        self.calls: list[tuple[str, str]] = []
        self.cluster: bool | None = None  # v7's clustering on or off; None is v6, which has none
        self.restarts = 0  # FTL restarts caused by local DNS / CNAME changes

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def _id(self) -> int:
        self.next_id += 1
        return self.next_id

    def group_ids(self, names: list[str]) -> list[int]:
        return [self.groups[n]["id"] for n in names]

    # --- seeding helpers --------------------------------------------------------

    def add_group(self, name: str, comment: str = "", enabled: bool = True) -> None:
        self.groups[name] = {"name": name, "comment": comment, "enabled": enabled, "id": self._id()}

    def add_domain(self, type_, kind, domain, comment=None, groups=("Default",), enabled=True) -> None:
        self.domains[(type_, kind, domain)] = {
            "domain": domain, "unicode": domain, "type": type_, "kind": kind, "comment": comment,
            "groups": self.group_ids(list(groups)), "enabled": enabled, "id": self._id(),
        }

    def add_list(self, type_, address, comment=None, groups=("Default",), enabled=True, status=1, number=100) -> None:
        self.lists[(type_, address)] = {
            "address": address, "type": type_, "comment": comment,
            "groups": self.group_ids(list(groups)), "enabled": enabled, "id": self._id(),
            "status": status, "number": number, "abp_entries": 0,
        }

    def add_client(self, client, comment=None, groups=("Default",)) -> None:
        self.clients[client] = {
            "client": client, "name": "", "comment": comment, "groups": self.group_ids(list(groups)), "id": self._id()
        }

    # --- request handling -------------------------------------------------------

    def handle(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("Connection refused", request=request)
        raw = request.url.raw_path.decode().split("?")[0]
        assert raw.startswith("/api/"), raw
        parts = [unquote(p) for p in raw[len("/api/"):].split("/")]
        method = request.method
        self.calls.append((method, "/".join(parts)))
        body = json.loads(request.content) if request.content else {}
        params = request.url.params
        head = parts[0]

        if head == "stats" and parts[1] == "summary":
            return httpx.Response(200, json={
                "queries": {"total": 1000, "blocked": 250, "percent_blocked": 25.0, "cached": 400, "forwarded": 350},
                "clients": {"active": 12, "total": 20},
                "gravity": {"domains_being_blocked": self.blocked_domains, "last_update": self.gravity_last_update},
            })
        if head == "stats" and parts[1] == "upstreams":
            return httpx.Response(200, json={"upstreams": self.upstreams, "forwarded_queries": 350, "total_queries": 1000})
        if head == "stats" and parts[1] == "database":
            if parts[2] == "top_domains":
                kind = "blocked" if params.get("blocked") == "true" else "domains"
                return httpx.Response(200, json={"domains": self.top[kind]})
            return httpx.Response(200, json={"clients": self.top["clients"]})
        if head == "dns" and parts[1] == "blocking":
            if method == "POST":
                self.blocking = "enabled" if body["blocking"] else "disabled"
                self.blocking_timer = body.get("timer")
            return httpx.Response(200, json={"blocking": self.blocking, "timer": self.blocking_timer})
        if head == "cluster" and self.cluster is not None:
            return httpx.Response(200, json={"cluster": {"enabled": self.cluster, "running": self.cluster, "peers": []}})
        if head == "info" and parts[1] == "version":
            v = {"local": {"version": "v6.5"}, "remote": {"version": "v6.5"}}
            return httpx.Response(200, json={"version": {"core": v, "web": v, "ftl": v}})
        if head == "info" and parts[1] == "system":
            return httpx.Response(200, json={"system": {
                "uptime": 3984449,
                "memory": {"ram": {"total": 8255792, "free": 3772976, "used": 405840, "available": 7582752, "%used": 4.9158}},
                "cpu": {"nprocs": 4, "%cpu": 0.375, "load": {"raw": [0.03, 0.06, 0.02], "percent": [0.75, 1.5, 0.5]}},
            }})
        if head == "info" and parts[1] == "sensors":
            return httpx.Response(200, json={"sensors": {
                "list": self.sensors, "cpu_temp": self.cpu_temp, "hot_limit": 60, "unit": "C"}})
        if head == "info" and parts[1] == "messages":
            return httpx.Response(200, json={"messages": self.messages})
        if head == "network" and parts[1] == "devices":
            return httpx.Response(200, json={"devices": self.devices})
        if head == "network" and parts[1] == "interfaces":
            addrs = [{"family": "inet", "address": self.ipv4, "scope": "universe", "flags": []}]
            if self.ipv6:
                addrs.append({"family": "inet6", "address": self.ipv6, "scope": "universe", "flags": []})
            addrs.append({"family": "inet6", "address": "fe80::1", "scope": "link", "flags": ["permanent"]})
            return httpx.Response(200, json={"interfaces": [{"name": "eth0", "addresses": addrs}]})
        if head == "history":
            if len(parts) > 1 and parts[1] == "database":
                lo, hi = int(params["from"]), int(params["until"])
                return httpx.Response(200, json={"history": [b for b in self.history_db if lo <= b["timestamp"] <= hi]})
            return httpx.Response(200, json={"history": self.history})
        if head == "queries":
            log = self.query_log
            if "client_ip" in params:
                log = [q for q in log if (q.get("client") or {}).get("ip") == params["client_ip"]]
            if "domain" in params:
                log = [q for q in log if q.get("domain") == params["domain"]]
            return httpx.Response(200, json={"queries": log[: int(params.get("length", 100))]})
        if head == "groups":
            return self._groups(method, parts, body)
        if head == "domains":
            return self._domains(method, parts, body)
        if head == "lists":
            return self._lists(method, parts, body, params.get("type"))
        if head == "clients":
            return self._clients(method, parts, body)
        if head == "search":
            return httpx.Response(200, json={"search": self._search(parts[1].lower())})
        if head == "config" and len(parts) == 1 and method == "GET":
            cfg = copy.deepcopy(self.config)
            cfg["dns"]["hosts"], cfg["dns"]["cnameRecords"] = list(self.hosts), list(self.cnames)
            return httpx.Response(200, json={"config": cfg})
        if head == "config" and len(parts) == 1 and method == "PATCH":
            dns = body["config"]["dns"]
            self.hosts[:] = [" ".join(h.split()) for h in dns.get("hosts", self.hosts)]
            self.cnames[:] = dns.get("cnameRecords", self.cnames)
            self.restarts += 1
            return httpx.Response(200, json={"config": {"dns": dns}})
        if head == "config" and parts[1] == "dns":
            return self._config(method, parts)
        if head == "info" and parts[1] == "login":
            return httpx.Response(200, json={"dns": True})
        if head == "action" and parts[1] == "gravity":
            self.gravity_last_update = int(time.time())
            return httpx.Response(200, text="  [i] Neutrino emissions detected...\n  [✓] Done.\n")
        return httpx.Response(404, json={"error": {"key": "not_found", "message": "Not found", "hint": raw}})

    def _search(self, domain: str) -> dict[str, Any]:
        """Like FTL: exact entries for the domain, regexes that match it, and adlist entries
        for the domain or, as ||abp^ entries, any of its parent domains."""
        found = [d for (_, kind, entry), d in self.domains.items()
                 if (kind == "exact" and entry == domain) or (kind == "regex" and re.search(entry, domain))]
        parents = [".".join(domain.split(".")[i:]) for i in range(domain.count(".") + 1)]
        wanted = {domain} | {f"||{p}^" for p in parents}
        gravity = []
        for key, entries in self.gravity.items():
            lst = self.lists.get(key)
            for entry in entries:
                if lst and entry in wanted:
                    gravity.append({**lst, "domain": entry})
        return {"domains": found, "gravity": gravity, "results": {}, "parameters": {"domain": domain}}

    def _groups(self, method, parts, body) -> httpx.Response:
        if method == "GET":
            return httpx.Response(200, json={"groups": sorted(self.groups.values(), key=lambda g: g["id"])})
        if method == "POST":
            if body["name"] in self.groups:
                return _err(400, *DUPLICATE)
            self.add_group(body["name"], body.get("comment"), body.get("enabled", True))
            return httpx.Response(201, json={"groups": [self.groups[body["name"]]], "processed": {"errors": [], "success": []}})
        name = parts[1]
        if method == "PUT":  # like the real API, PUT creates a missing group
            g = self.groups.pop(name, None) or {"name": name, "id": self._id()}
            g.update(name=body.get("name", name), comment=body.get("comment"), enabled=body.get("enabled", True))
            self.groups[g["name"]] = g
            return httpx.Response(200, json={"groups": [g], "processed": {"errors": [], "success": []}})
        if name not in self.groups:
            return httpx.Response(404, json={"took": 0})
        gid = self.groups.pop(name)["id"]
        for item in [*self.domains.values(), *self.lists.values(), *self.clients.values()]:
            item["groups"] = [i for i in item["groups"] if i != gid]
        return httpx.Response(204)

    def _domains(self, method, parts, body) -> httpx.Response:
        if method == "GET":
            return httpx.Response(200, json={"domains": list(self.domains.values())})
        type_, kind = parts[1], parts[2]
        if method == "POST":
            key = (type_, kind, body["domain"])
            if key in self.domains:
                return _err(400, *DUPLICATE)
            self.domains[key] = {
                "domain": body["domain"], "unicode": body["domain"], "type": type_, "kind": kind,
                "comment": body.get("comment"), "groups": body.get("groups", [0]),
                "enabled": body.get("enabled", True), "id": self._id(),
            }
            return httpx.Response(201, json={"domains": [self.domains[key]], "processed": {"errors": [], "success": []}})
        key = (type_, kind, parts[3])
        if method == "PUT":
            d = self.domains.setdefault(key, {"domain": parts[3], "unicode": parts[3], "type": type_, "kind": kind, "id": self._id()})
            d.update(comment=body.get("comment"), groups=body.get("groups", [0]), enabled=body.get("enabled", True))
            return httpx.Response(200, json={"domains": [d], "processed": {"errors": [], "success": []}})
        if key not in self.domains:
            return httpx.Response(404, json={"took": 0})
        del self.domains[key]
        return httpx.Response(204)

    def _lists(self, method, parts, body, type_) -> httpx.Response:
        if method == "GET":
            return httpx.Response(200, json={"lists": list(self.lists.values())})
        if method == "POST":
            if " " in body["address"]:
                return _err(400, "bad_request", "Spaces and tabs are not allowed in domains and URLs", body["address"])
            key = (type_, body["address"])
            if key in self.lists:
                return _err(400, *DUPLICATE)
            self.lists[key] = {
                "address": body["address"], "type": type_, "comment": body.get("comment"),
                "groups": body.get("groups", [0]), "enabled": body.get("enabled", True), "id": self._id(),
            }
            return httpx.Response(201, json={"lists": [self.lists[key]], "processed": {"errors": [], "success": []}})
        key = (type_, parts[1])
        if key not in self.lists:
            return httpx.Response(404, json={"took": 0})
        if method == "PUT":
            self.lists[key].update(comment=body.get("comment"), groups=body.get("groups", [0]), enabled=body.get("enabled", True))
            return httpx.Response(200, json={"lists": [self.lists[key]], "processed": {"errors": [], "success": []}})
        del self.lists[key]
        return httpx.Response(204)

    def _clients(self, method, parts, body) -> httpx.Response:
        if method == "GET":
            return httpx.Response(200, json={"clients": list(self.clients.values())})
        if method == "POST":
            if body["client"] in self.clients:
                return _err(400, *DUPLICATE)
            self.clients[body["client"]] = {
                "client": body["client"], "name": "", "comment": body.get("comment"),
                "groups": body.get("groups", [0]), "id": self._id(),
            }
            return httpx.Response(201, json={"clients": [self.clients[body["client"]]], "processed": {"errors": [], "success": []}})
        client = parts[1]
        if client not in self.clients:
            return httpx.Response(404, json={"took": 0})
        if method == "PUT":
            self.clients[client].update(comment=body.get("comment"), groups=body.get("groups", [0]))
            return httpx.Response(200, json={"clients": [self.clients[client]], "processed": {"errors": [], "success": []}})
        del self.clients[client]
        return httpx.Response(204)

    def _config(self, method, parts) -> httpx.Response:
        name = parts[2]
        entries = self.hosts if name == "hosts" else self.cnames
        if method == "GET":
            return httpx.Response(200, json={"config": {"dns": {name: entries}}})
        value = parts[3]
        if method == "PUT":
            if value in entries:
                return _err(400, "bad_request", "Item already present", "Uniqueness of items is enforced")
            entries.append(value)
            self.restarts += 1
            return httpx.Response(201, json={"took": 0})
        if value not in entries:
            return httpx.Response(404, json={"took": 0})
        entries.remove(value)
        self.restarts += 1
        return httpx.Response(204)
