from datetime import datetime, time
from zoneinfo import ZoneInfo

import pytest

from twinhole import config
from twinhole.alerts import DEFAULT, LOW, URGENT, AlertManager
from twinhole.quiet import QuietHours

pytestmark = pytest.mark.anyio

TZ = ZoneInfo("Europe/London")
NIGHT = (time(23), time(8))


def at(clock, hour, minute=0, day=20):  # October 2026, so British Summer Time (UTC+1)
    clock.t = datetime(2026, 10, day, hour, minute, tzinfo=TZ).timestamp()


@pytest.fixture
def make(store, notifier, clock):
    return lambda: AlertManager(store, notifier, clock, quiet=QuietHours(store, NIGHT, TZ))


async def observe(mgr, bad, key="p1:dns4", title="Main DNS failing (IPv4)", priority=URGENT):
    await mgr.observe(key, bad, pihole="p1", title=title, detail="timeout", priority=priority)


def test_hours_are_local_and_can_cross_midnight(store, clock):
    def quiet(hours, *when):
        at(clock, *when)
        return QuietHours(store, hours, TZ).now(clock())

    assert [quiet(NIGHT, *t) for t in [(22, 59), (23, 0), (3, 0), (7, 59), (8, 0)]] == [False, True, True, True, False]
    assert [quiet((time(1), time(6)), *t) for t in [(0, 59), (1, 0), (5, 59), (6, 0)]] == [False, True, True, False]
    assert quiet(None, 3, 0) is False


async def test_a_short_outage_at_night_sends_only_a_silent_summary_in_the_morning(make, notifier, clock, store):
    mgr = make()
    at(clock, 3, 12)
    await observe(mgr, True)
    await mgr.flush()
    clock.advance(180)
    await observe(mgr, False)
    await mgr.flush()
    at(clock, 7, 59)
    await mgr.flush()
    assert notifier.sent == []
    assert [e["kind"] for e in store.events()] == ["recovered", "alert"]  # the event log still has it

    at(clock, 8)
    await mgr.flush()
    await mgr.flush()
    assert notifier.sent == [{
        "title": "1 problem fixed during quiet hours",
        "message": "Main DNS failing (IPv4): from 03:12, lasted 3 min",
        "priority": LOW,
    }]


async def test_an_outage_still_there_in_the_morning_is_sent_then_even_after_a_restart(make, notifier, clock):
    mgr = make()
    at(clock, 3, 12)
    await observe(mgr, True)
    mgr = make()
    await observe(mgr, True)
    await mgr.flush()
    assert notifier.sent == []

    at(clock, 8)
    await observe(mgr, True)
    await mgr.flush()
    await mgr.flush()
    assert notifier.sent == [
        {"title": "Main DNS failing (IPv4)", "message": "timeout (since 03:12)", "priority": URGENT}
    ]
    clock.advance(60)
    await observe(mgr, False)
    assert notifier.sent[-1]["title"] == "Recovered - Main DNS failing (IPv4)"


async def test_an_evening_alert_that_recovers_at_night_is_in_the_summary(make, notifier, clock):
    mgr = make()
    at(clock, 22, 50)
    await observe(mgr, True)
    at(clock, 23, 10)
    await observe(mgr, False)
    assert len(notifier.sent) == 1
    at(clock, 8, day=21)
    await mgr.flush()
    assert notifier.sent[-1]["title"] == "1 problem fixed during quiet hours"


async def test_messages_ntfy_missed_in_the_evening_are_not_retried_at_night(make, notifier, clock):
    mgr = make()
    at(clock, 22, 59)
    notifier.fail = True
    await observe(mgr, True)
    notifier.fail = False
    at(clock, 23, 1)
    await observe(mgr, True, key="p1:temp", title="Main is running hot", priority=DEFAULT)
    await mgr.flush()
    assert notifier.sent == []
    at(clock, 8, day=21)
    await mgr.flush()
    assert [m["title"] for m in notifier.sent] == ["Main DNS failing (IPv4)", "Main is running hot"]


async def test_morning_messages_wait_if_ntfy_is_down(make, notifier, clock):
    mgr = make()
    at(clock, 3)
    await observe(mgr, True)
    notifier.fail = True
    at(clock, 8)
    await mgr.flush()
    notifier.fail = False
    clock.advance(30)
    await mgr.flush()
    assert [(m["title"], m["priority"]) for m in notifier.sent] == [("Main DNS failing (IPv4)", URGENT)]


async def test_a_night_of_flapping_is_one_short_summary(make, notifier, clock):
    mgr = make()
    at(clock, 1)
    for _ in range(12):
        await observe(mgr, True)
        clock.advance(60)
        await observe(mgr, False)
    at(clock, 8)
    await mgr.flush()
    [m] = notifier.sent
    assert m["title"] == "12 problems fixed during quiet hours"
    assert m["message"].count("\n") == 10 and m["message"].endswith("and 2 more")


def test_quiet_hours_setting():
    def load(value):
        return config.load({
            "PIHOLE_MAIN_URL": "http://192.168.1.118", "PIHOLE_SECONDARY_URL": "http://192.168.1.33",
            "QUIET_HOURS": value,
        }).quiet_hours

    assert load("") == NIGHT
    assert load("22:30 - 07:00") == (time(22, 30), time(7))
    assert load("off") is None
    for bad in ("23-8", "23:00", "25:00-08:00", "08:00-08:00"):
        with pytest.raises(config.ConfigError):
            load(bad)
