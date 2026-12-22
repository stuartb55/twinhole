"""Hardware readings, adlists that stopped working and mismatched gravity counts."""

import pytest

from twinhole import adlists, hardware
from twinhole.alerts import DEFAULT, LOW

from .test_maintenance import MAIN, cycles, mon  # noqa: F401  (fixture)

pytestmark = pytest.mark.anyio

DISK = {"id": 7, "timestamp": 1, "type": "DISK", "html": "",
        "plain": "Disk shortage ahead: 93% is used (27GB used, 29GB total) on partition containing the file /etc/pihole/pihole-FTL.db"}


def test_readings_use_the_hottest_cpu_sensor_in_celsius():
    # From a real Intel machine: cpu_temp is one core, and the network card isn't the CPU.
    sensors = {"cpu_temp": 49, "unit": "C", "list": [
        {"name": "coretemp", "temps": [{"name": "Core 1", "value": 49}, {"name": "Package id 0", "value": 62}]},
        {"name": "r8169_0_700:00", "temps": [{"name": None, "value": 90}]},
        {"name": "pwmfan", "temps": []},
    ]}
    assert hardware.readings({}, sensors, [])["temp"] == 62
    assert hardware.readings({}, {"cpu_temp": 122, "unit": "F", "list": []}, [])["temp"] == 50
    empty = hardware.readings({}, {"cpu_temp": None, "unit": "C", "list": []}, [])
    assert empty == {"temp": None, "load_pct": None, "memory_pct": None, "uptime": None, "disk_warning": None}


async def test_hardware_shows_on_the_status(mon):  # noqa: F811
    await mon.run_cycle()
    hw = mon.status[MAIN]["hardware"]
    assert (hw["temp"], hw["load_pct"], hw["memory_pct"], hw["disk_warning"], hw["hot"]) == (48.0, 1.5, 4.9, None, False)


async def test_hot_cpu_alerts_only_once_it_stays_hot_and_recovers_with_a_margin(mon, main_fake, notifier, clock):  # noqa: F811
    main_fake.cpu_temp = 85
    await cycles(mon, clock, 4)
    main_fake.cpu_temp = 60
    await cycles(mon, clock, 2)
    assert notifier.sent == []  # a short burst is fine

    main_fake.cpu_temp = 85
    await cycles(mon, clock, 13)
    assert [(m["title"], m["priority"]) for m in notifier.sent] == [("Main is running hot", DEFAULT)]
    main_fake.cpu_temp = 78
    await cycles(mon, clock, 3)
    assert len(notifier.sent) == 1  # not cool enough yet
    main_fake.cpu_temp = 70
    await cycles(mon, clock, 3)
    assert notifier.sent[-1]["title"] == "Recovered - Main is running hot"


async def test_full_disk_alerts_from_piholes_own_warning(mon, sec_fake, notifier, clock):  # noqa: F811
    sec_fake.messages = [{"id": 1, "timestamp": 1, "type": "NTP", "plain": "no NTP", "html": ""}, DISK]
    await cycles(mon, clock, 3)
    assert [m["title"] for m in notifier.sent] == ["Secondary disk is nearly full"]
    assert "93% is used" in notifier.sent[0]["message"]
    sec_fake.messages = []
    await cycles(mon, clock, 2)
    assert notifier.sent[-1]["title"].startswith("Recovered")


def test_adlist_problems():
    def one(**kw):
        found = adlists.check([{"address": "https://a.example/x", "enabled": True, "status": 1, "number": 5, **kw}])
        return [p["problem"] for p in found["problems"]]

    assert one() == one(status=2) == one(status=0, number=0) == []  # 0: gravity hasn't run on it yet
    assert one(status=4, number=0) == ["unavailable"]
    assert one(status=1, number=0) == one(status=3, number=0) == ["empty"]
    assert one(number=0, abp_entries=9) == []
    assert one(status=3) == ["cached"]
    assert one(status=4, enabled=False) == []


async def test_dead_and_cached_adlists_alert_and_clear_as_soon_as_gravity_runs(mon, main_fake, notifier, clock):  # noqa: F811
    main_fake.add_list("block", "https://ok.example/hosts")
    main_fake.add_list("block", "https://dead.example/hosts", comment="Dead list", status=4, number=0)
    main_fake.add_list("block", "https://slow.example/hosts", status=3)
    await cycles(mon, clock, 2)
    assert {(m["title"], m["priority"]) for m in notifier.sent} == {
        ("Main has an adlist that isn't working", DEFAULT), ("Main couldn't download an adlist", LOW)}
    assert "Dead list" in notifier.sent[0]["message"] and "slow.example" in notifier.sent[1]["message"]
    lists = mon.status[MAIN]["lists"]
    assert lists["enabled"] == 3 and [p["problem"] for p in lists["problems"]] == ["unavailable", "cached"]

    for entry in main_fake.lists.values():
        entry.update(status=1, number=100)
    main_fake.gravity_last_update += 60
    await cycles(mon, clock, 1)  # well before the next ten-minute look
    assert mon.status[MAIN]["lists"]["problems"] == []
    assert sum(m["title"].startswith("Recovered") for m in notifier.sent) == 2


def test_count_gap():
    assert adlists.count_gap(100, 90) == adlists.count_gap(90, 100) == 10
    assert adlists.count_gap(0, 0) == 0 and adlists.count_gap(0, 100) == 100
    assert adlists.count_gap(None, 5) is None and adlists.count_gap(-2, 5) is None


async def test_mismatched_gravity_counts_alert_after_the_grace_period(mon, sec_fake, notifier, clock):  # noqa: F811
    sec_fake.blocked_domains = 96_000
    await cycles(mon, clock, 125)
    assert notifier.sent == []  # 4% apart is normal between gravity runs
    sec_fake.blocked_domains = 60_000
    await cycles(mon, clock, 115)
    assert notifier.sent == []
    await cycles(mon, clock, 10)
    assert [m["title"] for m in notifier.sent] == ["Pi-holes block different numbers of domains"]
    assert "Secondary has 60,000" in notifier.sent[0]["message"]
    assert "gravity run on Secondary" in notifier.sent[0]["message"]
