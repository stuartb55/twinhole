import pytest

from twinhole.alerts import AlertManager
from twinhole.maintenance import HEALTHY_FOR, Maintenance
from twinhole.monitor import Monitor

from .test_app import make_client  # noqa: F401  (fixture)

MAIN = "192.168.1.118"


@pytest.fixture
def mon(settings, main, secondary, store, notifier, fake_dns, clock):
    alerts = AlertManager(store, notifier, clock)
    return Monitor(settings, [main, secondary], alerts, fake_dns, clock, fake_dns.version, fake_dns.latest_unbound)


async def cycles(mon, clock, n):
    for _ in range(n):
        await mon.run_cycle()
        clock.advance(30)


@pytest.mark.anyio
async def test_maintenance_silences_only_that_pihole_and_leaves_its_uptime_alone(
    mon, main_fake, sec_fake, fake_dns, store, notifier, clock
):
    mon.alerts.maintenance.start(MAIN, "Main", 30)
    main_fake.down = sec_fake.down = True
    fake_dns.failing = {MAIN, "192.168.1.33"}
    await cycles(mon, clock, 4)
    assert {m["title"] for m in notifier.sent} == {"Secondary is unreachable", "Secondary DNS failing (IPv4)"}
    up = store.uptime(0)
    assert MAIN not in up and up["192.168.1.33"]["up"] == 0


@pytest.mark.anyio
async def test_a_problem_that_outlasts_maintenance_alerts_after_the_usual_threshold(
    mon, main_fake, notifier, clock
):
    mon.alerts.maintenance.start(MAIN, "Main", 2)
    main_fake.down = True
    await cycles(mon, clock, 4)  # two minutes: the window has just run out
    assert notifier.sent == []
    await cycles(mon, clock, 1)
    assert notifier.sent == []  # first failed check since
    await cycles(mon, clock, 1)
    assert [m["title"] for m in notifier.sent] == ["Main is unreachable"]


@pytest.mark.anyio
async def test_timed_window_ends_early_once_the_pihole_has_been_down_and_back_for_a_while(
    mon, main_fake, notifier, store, clock
):
    m = mon.alerts.maintenance
    m.start(MAIN, "Main", 60)
    await cycles(mon, clock, HEALTHY_FOR // 30 + 2)
    assert m.active(MAIN)  # healthy, but the work hasn't started yet
    main_fake.down = True
    await cycles(mon, clock, 2)
    main_fake.down = False
    await cycles(mon, clock, 4)
    main_fake.down = True  # a second reboot starts the wait again
    await cycles(mon, clock, 1)
    main_fake.down = False
    await cycles(mon, clock, HEALTHY_FOR // 30)
    assert m.active(MAIN)
    await cycles(mon, clock, 1)
    assert not m.active(MAIN)
    assert notifier.sent == []
    assert "healthy again" in store.events()[0]["message"]


@pytest.mark.anyio
async def test_open_ended_window_stays_until_ended_and_survives_a_restart(mon, main_fake, store, clock):
    mon.alerts.maintenance.start(MAIN, "Main", None)
    main_fake.down = True
    await cycles(mon, clock, 2)
    main_fake.down = False
    await cycles(mon, clock, HEALTHY_FOR // 30 + 5)
    restarted = Maintenance(store, clock)
    assert restarted.status(MAIN) == {"since": 1_792_500_000, "until": None}
    assert restarted.end(MAIN, "Main", "done")
    assert not Maintenance(store, clock).active(MAIN)


@pytest.mark.anyio
async def test_an_alert_sent_before_maintenance_still_recovers(mon, main_fake, notifier, clock):
    main_fake.down = True
    await cycles(mon, clock, 2)
    mon.alerts.maintenance.start(MAIN, "Main", 30)
    main_fake.down = False
    await cycles(mon, clock, 1)
    assert [m["title"] for m in notifier.sent] == ["Main is unreachable", "Recovered - Main is unreachable"]


def test_maintenance_from_the_dashboard(make_client):  # noqa: F811
    c = make_client(allow_writes=True)
    r = c.post("/api/actions/maintenance", json={"target": "main", "minutes": 30})
    window = r.json()["maintenance"][MAIN]
    assert window["until"] - window["since"] == 1800
    by_role = {p["role"]: p["maintenance"] for p in c.get("/api/status").json()["piholes"]}
    assert by_role == {"main": window, "secondary": None}

    assert c.post("/api/actions/maintenance", json={"target": "main", "on": False}).json() == {"maintenance": {MAIN: None}}
    messages = [e["message"] for e in c.get("/api/events").json()]
    assert messages[0].startswith("Maintenance ended on Main") and messages[1].startswith("Maintenance started on Main for 30 min")
    assert c.post("/api/actions/maintenance", json={"target": "main", "minutes": 0}).status_code == 422
    assert c.post("/api/actions/maintenance", json={"target": "nope"}).status_code == 400


def test_maintenance_needs_writes(make_client):  # noqa: F811
    c = make_client(allow_writes=False)
    assert c.post("/api/actions/maintenance", json={"target": "main", "minutes": 30}).status_code == 403
