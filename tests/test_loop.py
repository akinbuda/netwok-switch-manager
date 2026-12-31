"""Loop kontrolü: her markada korumalı/korumasız loop, sağlıklı ağda yanlış alarm yok."""
from __future__ import annotations

import pytest

from app.core.models import DeviceState, Facts, Neighbor, Port
from app.drivers.diag import DiagReader
from app.drivers.loop import LoopReader
from app.simulator import fleet
from conftest import REG
from test_field import FLEET, network


def check(connect, sim, proto, wait=1.0):
    with connect(sim, proto) as (drv, s):
        st = drv.read_state(s)
        return st, LoopReader(drv, st, wait).read(s, DiagReader(drv, st).read(s, ("neighbors",)).neighbors)


@pytest.mark.parametrize("n,proto", FLEET)
def test_healthy_network_is_clean(connect, n, proto):
    _, r = check(connect, network()[n], proto)
    assert r.verdict == "clean" and not r.ports, r
    assert "MAC taşınması" in r.checked and "LLDP komşuları" in r.checked


@pytest.mark.parametrize("n,proto", FLEET)
def test_unguarded_loop_is_found_on_exact_ports(connect, n, proto):
    sim = network()[n]
    sim.plug_loop(False)
    _, r = check(connect, sim, proto)
    assert r.verdict == "loop"
    assert {p for p, v in r.ports.items() if v == "loop"} == {sim.loop.a, sim.loop.b}, r
    signals = {f.signal for f in r.findings}
    assert "MAC taşınması" in signals
    if sim.kind not in ("aruba_aoscx", "juniper"):
        assert {"Broadcast artışı", "İki işaret birlikte", "Cihaz kaydı"} <= signals, signals


@pytest.mark.parametrize("n,proto", [p for p in FLEET if p.id not in ("aoscx", "juniper")])
def test_guarded_loop(connect, n, proto):
    sim = network()[n]
    sim.plug_loop(True)
    _, r = check(connect, sim, proto)
    got = {f.signal for f in r.of(sim.loop.b) if f.level == "loop"}
    assert r.stp and "STP" in got and got & {"Loop koruması", "Kilitlenen port"}, r
    assert "MAC taşınması" not in {f.signal for f in r.findings}


def test_closing_port_or_unplugging_ends_loop(connect):
    sim = fleet.procurve()
    sim.plug_loop(False)
    assert not sim.unsaved
    sim.running.ports[sim.loop.a].enabled = False
    assert check(connect, sim, "ssh")[1].verdict == "clean"
    sim.unplug_loop()
    assert not sim.running.ports["10"].link


def reader(kind="hp_procurve", stp=None):
    st = DeviceState(facts=Facts(mac="00:23:47:aa:bb:cc"), ports={str(i): Port(name=str(i), link=True) for i in range(1, 25)})
    r = LoopReader(REG.driver(kind, {}), st)
    r.report.stp = stp
    return r


def test_two_cables_to_same_switch_depend_on_stp():
    ns = [Neighbor(port="1", name="B", chassis="00 11 22 33 44 55"), Neighbor(port="7", name="B", chassis="001122-334455")]
    r = reader(stp=False)
    r._parallel(ns)
    assert set(r.report.ports) == {"1", "7"} and r.report.verdict == "suspect"
    r = reader(stp=True)
    r._parallel(ns)
    assert r.report.verdict == "clean" and r.report.findings
    r = reader(stp=False)  # LACP grubu
    r.state.ports["1"].special = r.state.ports["7"].special = "Trk1 üyesi"
    r._parallel(ns)
    assert not r.report.findings


def test_storm_limits_and_counter_reset():
    r = reader()
    a = (0.0, {"1": (None, 100), "2": (None, 100), "3": (5000, None), "4": (0, None)})
    b = (4.0, {"1": (None, 40_100), "2": (None, 8_100), "3": (10, None), "4": (4_000, None)})
    assert r._storm(a, b) == {"1", "4"}  # 2: saniyede 2000 multicast (kamera) normal, 3: sayaç sıfırlanmış


class Say:
    def __init__(self, text):
        self.text = text

    def run(self, cmd, timeout=0, enough=0):
        return self.text


def test_log_lines():
    r = reader()
    r._log(Say("W 01/05/90 00:20:51 00331 FFI: port 5-Excessive Broadcasts. See help.\n"
               "I 01/05/90 00:20:51 00435 ports: port 6 is Blocked by STP\n"
               "I 01/05/90 00:20:51 00077 ports: port 7 is now off-line (link flap)\n"
               "I 01/05/90 00:20:51 00077 vlan: loop-protect enabled by user on port 8"))
    assert r.report.ports == {"5": "log"} and r.report.verdict == "log"


def test_stp_blocked_port_is_loop_only_when_it_returns_to_same_switch():
    r = reader()
    r._stp(Say("  STP Enabled   : Yes\n  3     100/1000T | 20000     128  Blocking   | 002347-aabbcc 2    Yes No\n"
               "  4     100/1000T | 20000     128  Blocking   | 001122-334455 2    Yes No\n  5     100/1000T | 20000     128  Forwarding | 002347-aabbcc 2    Yes No"))
    assert r.report.ports == {"3": "loop"} and [f.port for f in r.report.findings if f.level == "info"] == ["4"]


def test_combo_ports_on_2910al(connect):
    st, _ = check(connect, fleet.procurve(), "ssh", 0)
    assert len(st.ports) == 24 and [p.name for p in st.ports.values() if p.combo] == ["21", "22", "23", "24"]
    assert st.ports["24"].media == "S" and st.ports["21"].media == "T" and st.ports["1"].media == ""
