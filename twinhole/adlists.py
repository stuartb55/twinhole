"""Spot adlists that quietly stopped working, from what each Pi-hole's last gravity run recorded."""

from __future__ import annotations

from typing import Any

# Pi-hole's status for each list after gravity. 0 means gravity hasn't processed it yet.
DOWNLOADED, UNCHANGED, CACHED, UNAVAILABLE = 1, 2, 3, 4


def problem(entry: dict[str, Any]) -> str | None:
    """"unavailable" and "empty" lists block nothing; a "cached" one still works from its last copy."""
    status = entry.get("status")
    if status == UNAVAILABLE:
        return "unavailable"
    if status in (DOWNLOADED, UNCHANGED, CACHED) and not (entry.get("number") or entry.get("abp_entries")):
        return "empty"
    if status == CACHED:
        return "cached"
    return None


def check(lists: list[dict[str, Any]]) -> dict[str, Any]:
    enabled = [entry for entry in lists if entry.get("enabled")]
    found = [
        {"address": entry["address"], "name": entry.get("comment") or entry["address"], "problem": p}
        for entry in enabled
        if (p := problem(entry))
    ]
    return {"enabled": len(enabled), "problems": found}


def count_gap(main: int | None, secondary: int | None) -> float | None:
    """How far apart the two blocked-domain counts are, as a percentage of the larger one.
    None when either isn't known (Pi-hole gives a negative count if it can't read its database)."""
    if main is None or secondary is None or main < 0 or secondary < 0:
        return None
    most = max(main, secondary)
    return 100 * (most - min(main, secondary)) / most if most else 0.0
