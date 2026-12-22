"""Turn Pi-hole's own system readings into what the dashboard and alerts need."""

from __future__ import annotations

from typing import Any


def _celsius(value: float | None, unit: str | None) -> float | None:
    """Pi-hole reports temperatures in whichever unit its web interface is set to."""
    if value is None:
        return None
    if unit == "F":
        value = (value - 32) * 5 / 9
    elif unit == "K":
        value -= 273.15
    return round(value, 1)


# Kernel names for the CPU's own sensors: Intel, AMD, and ARM boards such as the Raspberry Pi.
CPU_SENSORS = {"coretemp", "k10temp", "zenpower", "cpu_thermal", "soc_thermal"}


def _hottest_cpu(sensors: dict[str, Any]) -> float | None:
    """Pi-hole's cpu_temp can be just one core, so take the hottest reading the CPU gives."""
    temps = [t.get("value") for s in sensors.get("list") or [] if s.get("name") in CPU_SENSORS for t in s.get("temps") or []]
    temps = [t for t in (*temps, sensors.get("cpu_temp")) if t is not None]
    return max(temps, default=None)


def _round(value: float | None) -> float | None:
    return None if value is None else round(value, 1)


def readings(system: dict[str, Any], sensors: dict[str, Any], messages: list[dict[str, Any]]) -> dict[str, Any]:
    """CPU temperature (None without a sensor, as in most VMs), load, memory, uptime, and any
    disk warning. Pi-hole's API doesn't give disk use as a number, but it checks the disks itself and
    adds a message when one passes its limit (misc.check.disk, 90% by default)."""
    load = ((system.get("cpu") or {}).get("load") or {}).get("percent") or []
    ram = (system.get("memory") or {}).get("ram") or {}
    disk = [m for m in messages if str(m.get("type", "")).startswith("DISK")]
    newest = max(disk, key=lambda m: m.get("timestamp") or 0, default=None)
    return {
        "temp": _celsius(_hottest_cpu(sensors), sensors.get("unit")),
        "load_pct": _round(load[1]) if len(load) > 1 else None,  # 5-minute average, 100 = every core busy
        "memory_pct": _round(ram.get("%used")),
        "uptime": system.get("uptime"),
        "disk_warning": newest and str(newest.get("plain") or "A disk is nearly full"),
    }
