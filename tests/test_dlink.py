"""D-Link aileleri: web arayüzlü Smart modeller (SNMP) ve ayrı yazılan komut satırlı aileler."""
from __future__ import annotations

import time

import pytest

import test_manage as manage_tests
import test_restore as restore_tests
from app.core.errors import AppError, ConnectTimeout, Unsupported, VendorMismatch
from app.core.intents import DhcpGuard, Feature, LagCreate, LagDelete, PortAccess, PortAdmin, PortDescription, PortPoe, PortSpeed, PortTrunk, SetHostname
from app.discovery.identify import guess_profile
from app.drivers.registry import Registry
from app.services import snmp as ber
from app.services.diagnostics import DiagService
from app.services.monitor import reachable
from app.services.portjobs import PortJobService
from app.services.reboot import RebootService
from app.services.snmp import Snmp
from app.simulator import fleet
from app.simulator.smartsim import SmartServer
from app.simulator.snmp_agent import SimSnmp
from app.transport import snmp_link
from test_changes import lab  # noqa: F401
from test_web import login, web  # noqa: F401

SMART = [pytest.param(m, "snmp", id=m.__name__) for m in (fleet.dlink_smart, fleet.dlink_smart_f, fleet.dlink_des1210, fleet.dlink_dgs1500, fleet.dlink_dgs1100, fleet.dlink_dgs1100_v2)]
CLI = [pytest.param(fleet.dlink_me, "telnet", id="me"), pytest.param(fleet.dlink_r, "ssh", id="r")]
smart = pytest.mark.parametrize("make,proto", SMART)
every = pytest.mark.parametrize("make,proto", [*SMART, *CLI])


@every
def test_vlan_page(lab, make, proto):  # noqa: F811
    manage_tests.test_vlan_add_edit_delete(lab, make, proto)


@pytest.mark.parametrize("make,proto", [x for x in [*SMART, *CLI] if x.id != "dlink_dgs1500"])
def test_ports_and_restore(lab, make, proto):  # noqa: F811
    manage_tests.test_many_ports_at_once(lab, make, proto)
    restore_tests.test_parsed_backup_equals_live_state(lab, make, proto)


@pytest.mark.parametrize("make,proto", [x for x in [*SMART, *CLI] if x.id != "dlink_dgs1500"])
def test_restore(lab, make, proto):  # noqa: F811
    restore_tests.test_restore_brings_everything_back(lab, make, proto)


@smart
def test_settings_save_and_reboot(lab, make, proto, monkeypatch):  # noqa: F811
    monkeypatch.setattr("app.simulator.smartsim.BOOT_SECONDS", 2.5)
    monkeypatch.setattr(snmp_link, "ASK_SECONDS", 0.6)
    x = lab(make, proto)
    cmds = x.svc.registry.get(x.dev.profile_id).commands
    up = list(x.st.ports)[-1]
    todo = [SetHostname(name="YENI-AD"), Feature(feature="stp", enabled=True), Feature(feature="loop_guard", enabled=True), PortAdmin(port="6", enabled=False), PortAdmin(port="5", enabled=True)]
    todo += [i for i in (PortDescription(port="7", text="Kasa 2"), PortPoe(port="7", enabled=False), PortSpeed(port="8", speed="100-full"), DhcpGuard(enabled=True, trusted=[up])) if i.kind in cmds]
    if "poe" not in x.sim.traits and make not in (fleet.dlink_dgs1100, fleet.dlink_dgs1100_v2):
        todo = [i for i in todo if i.kind != "port_poe"]
    o = x.go(*todo)
    assert o.kind == "ok" and {r for _, r in o.checks} <= {"ok", "sent"}, o
    run, st = x.sim.running, x.st
    assert run.hostname == st.facts.hostname == "YENI-AD" and st.features == {"stp": "on", "loop_guard": "on"}
    assert not run.ports["6"].enabled and run.ports["5"].enabled
    if "dhcp_guard" in cmds:
        assert st.dhcp_guard == "on" and st.dhcp_trusted == [up]
        assert (run.ports["8"].speed, run.ports["8"].duplex) == ("100", "full") and "port 8 speed 100-full" in st.config
    assert x.sim.save_count == 0 and x.sim.unsaved
    assert x.ch.save(x.dev).kind == "saved" and x.sim.save_count == 1 and not x.sim.unsaved
    assert x.go(SetHostname(name="GECICI")).kind == "ok"
    rb = RebootService(x.ch)
    rb.poll_seconds, rb.settle_seconds = 0.05, 0.1
    rb.start(x.dev, lose=True)
    end = time.monotonic() + 25
    while rb.job(x.id).stage == "running" and time.monotonic() < end:
        time.sleep(0.05)
    assert rb.job(x.id).stage != "failed" and x.sim.boots == 1 and x.sim.running.hostname == "YENI-AD", rb.job(x.id)


def test_port_group(lab):  # noqa: F811
    x = lab(fleet.dlink_smart, "snmp")
    assert x.go(LagCreate(group=2, ports=["9", "10"], name="Grup 2")).kind == "ok"
    assert x.sim.running.trunks == {2: ["9", "10"]} and x.st.groups["Grup 2"].members == ["9", "10"] and x.st.ports["9"].special
    with pytest.raises(Unsupported, match="port grubu"):
        x.ch.add(x.dev, [PortAccess(port="9", vlan=10)])
    x.ch.discard(x.id)
    assert x.go(LagDelete(name="Grup 2", ports=["9", "10"])).kind == "ok" and x.sim.running.trunks == {} and not x.st.groups


@pytest.mark.parametrize("make", [fleet.dlink_smart, fleet.dlink_smart_f, fleet.dlink_dgs1100, fleet.dlink_dgs1100_v2])
def test_diagnostics_and_loop(lab, make):  # noqa: F811
    x = lab(make, "snmp")
    x.sim.running.ports["8"].link = x.sim.running.ports["9"].link = False
    diag = DiagService(x.svc, Snmp(9, loopback_only=True))
    x.sim.plug_loop(guarded=True)
    d = diag.read(x.dev, loop=True, state_too=True)
    assert len(d.macs) >= 3 and {m.port for m in d.macs} <= set(x.st.ports)
    assert x.sim.loop.b in {f.port for f in d.loop.findings} if hasattr(d.loop, "findings") else d.loop
    if make is not fleet.dlink_smart_f:
        assert x.st.poe["4"].status == "delivering" and x.st.poe["7"].status == "fault"


def test_cable(lab, monkeypatch):  # noqa: F811
    monkeypatch.setattr(snmp_link, "CABLE_WAIT", 0)
    x = lab(fleet.dlink_smart, "snmp")
    jobs = PortJobService(x.ch)
    jobs.start(x.dev, "cable", "7")
    while jobs.job(x.id).stage == "running":
        time.sleep(0.02)
    j = jobs.job(x.id)
    assert j.stage == "done" and [(w.pair, w.length) for w in j.wires][:2] == [("1", 12), ("2", 23)], j


def connect(srv, community, profile="dlink_smart", timeout=0.3):
    return snmp_link.SnmpSession(srv.host, srv.port, community, "t", timeout)


def test_read_only_and_wrong_community(lab):  # noqa: F811
    x = lab(fleet.dlink_smart, "snmp")
    x.svc.creds.set(x.id, "public")
    assert x.svc.refresh(x.dev).error is None
    o = x.go(PortAccess(port="5", vlan=10))
    assert o.kind == "failed" and "yazma yetkili" in f"{o.error}{getattr(o.error, 'detail', '')}{o}"
    assert x.sim.running == x.sim.startup, "yarım ayar kalmamalı"
    with pytest.raises(ConnectTimeout) as e:
        connect(x.srv, "yanlis")
    assert "topluluk" in e.value.hint
    d = x.dev
    assert reachable(d, x.sim.password, 0.3) and not reachable(d, "yanlis", 0.2)


def test_failure_in_the_middle_restores_membership(lab, monkeypatch):  # noqa: F811
    x = lab(fleet.dlink_smart, "snmp")
    up = x.sim.running.ports["28"]
    before = (up.untagged, set(up.tagged), up.access)
    real = type(x.sim).write

    def broken(self, o, v):
        if o[-2:] == (4, 10) and isinstance(v, bytes):
            from app.simulator.smartsim import Refuse
            raise Refuse(5)
        real(self, o, v)
    monkeypatch.setattr(type(x.sim), "write", broken)
    s = connect(x.srv, x.sim.password)
    assert s.run("port 28 access vlan 10").startswith("Fail: ")
    s.close()
    assert (up.untagged, set(up.tagged), up.access) == before


def test_lost_packets_are_asked_again(lab):  # noqa: F811
    x = lab(fleet.dlink_smart, "snmp")
    n = [0]

    def drop(m):
        n[0] += 1
        return n[0] % 7 == 0
    x.srv.drop = drop
    s = connect(x.srv, x.sim.password)
    s._c.timeout = 0.05
    assert s.run("port 5 access vlan 20") == "Success" and x.sim.running.ports["5"].untagged == 20
    s.close()


def test_other_devices_are_refused(monkeypatch):
    for model, version, text in (("DGS-1210-28/ME", "6.1", "ME"), ("DGS-9999-28", "1", "tanınmadı")):
        sim = fleet.dlink_smart()
        sim.model, sim.version = model, version
        if "9999" in model:
            sim.root = (*snmp_link.DLINK, 10, 200, 9)
            sim.product = (*snmp_link.DLINK, 10, 201, 1)
        srv = SmartServer(sim)
        with pytest.raises(VendorMismatch) as e:
            connect(srv, sim.password)
        assert text in e.value.detail
        srv.close()


def test_unknown_lines_and_long_names(lab):  # noqa: F811
    x = lab(fleet.dlink_smart, "snmp")
    s = connect(x.srv, x.sim.password)
    for bad in ("reset", "port 5 access vlan 99", "port 5 speed 40g", "port 99 enable", "no vlan 1"):
        assert s.run(bad).startswith("Fail: "), bad
    s.close()
    for i in (SetHostname(name="A" * 21), PortDescription(port="1", text="x" * 33)):
        with pytest.raises(AppError, match="karakter"):
            x.ch.add(x.dev, [i])
            x.ch.plan(x.dev)
        x.ch.discard(x.id)


def test_missing_description_is_explained(lab):  # noqa: F811
    x = lab(fleet.dlink_dgs1500, "snmp")
    with pytest.raises(Unsupported):
        x.ch.add(x.dev, [PortDescription(port="1", text="a")])
    s = connect(x.srv, x.sim.password)
    assert "açıklaması yok" in s.run("port 1 description a")
    s.close()


def test_pvid_mismatch_and_asymmetric_vlan(lab):  # noqa: F811
    x = lab(fleet.dlink_smart, "snmp")
    x.sim.running.ports["9"].access = 30
    x.svc.refresh(x.dev)
    assert any("PVID" in w and "9" in w for w in x.st.warnings)
    assert x.go(PortTrunk(port="9", native=1, tagged=[30])).kind == "ok" and x.sim.running.ports["9"].access == 1


def test_numbers_match_the_mib_files():
    """D-Link'in MIB dosyalarından elle çıkarıldı. Sahte switch aynı sabitleri kullandığı için yanlış numarayı kendisi yakalayamaz."""
    got = []

    class Probe(snmp_link.Client):
        def __init__(self): pass
        def set(self, what, *items, **kw): got.extend(".".join(map(str, o[7:])) for o, _ in items)
        def get(self, *oids): return [2] * len(oids)
        def column(self, base): return {}
    for base, want in ((snmp_link.PRIME, "15.11.1.1.1.1.1.4 15.22.1.6.0 15.22.1.5.0 15.7.1.1.0 15.18.1.1.1.0"),
                       (snmp_link.PRIME_V2, "11.170.1000.11.1.2.1.1.1.4 11.170.1000.22.1.6.0 11.170.1000.22.1.7.0 11.170.1000.7.1.1.0 11.170.1000.18.1.1.1.0")):
        d = snmp_link.Prime(Probe(), "", base)
        for call in (lambda: d.poe(4, True), d.save, d.reboot, lambda: d.loop(True, []), lambda: d.stp(True)):
            call()
        assert got == want.split()
        got.clear()
    for root, want in (("10.76.21.1", "1.10.0 1.9.0 22.1.1.3.1.4 17.1.0 51.1.1.0"), ("11.153.1000", "1.10.0 1.9.0 22.1.1.3.1.4 17.1.0 51.1.1.0"), ("10.126.2.1", "1.11.0 1.10.0 22.1.1.3.1.4 17.1.0 51.1.1.0")):
        s = snmp_link.Smart(Probe(), "", (*snmp_link.DLINK, *ber.oid(root)))
        for call in (s.save, s.reboot, lambda: s.poe(4, True), lambda: s.loop(True, []), lambda: s.stp(True)):
            call()
        assert got == [f"{root}.{x}" for x in want.split()]
        got.clear()


def test_every_family_is_listed_and_recognised():
    reg = Registry()
    want = {"DGS-1210-28 4.21": "dlink_smart", "DGS-1210-28P/ME B1": "dlink_1210me", "DES-1210-28/ME": "dlink_1210me", "DGS-1210-28 R1 1.00": "dlink_1210r", "DES-1210-52": "dlink_smart_des1210",
            "DGS-1500-20": "dlink_smart_dgs1500", "DGS-1100-24PV2": "dlink_smart_dgs1100", "DGS-1100-10/ME": "dlink_smart_dgs1100", "DGS-1100-06/ME": "dlink_1210me", "DGS-1250-28X": "dlink_dgs1250",
            "DXS-1210-12SC": "dlink_dxs1210", "DGS-1510-28X": "dlink_dgs1510", "DGS-1520-52": "dlink_dgs1520", "DGS-3130-30TS": "dlink_dgs3130", "DGS-3630-28SC": "dlink_dgs3630", "DGS-3000-28L": "dlink_dgs3000",
            "DGS-3120-24TC": "dlink_dgs3120", "DGS-3420-26SC": "dlink_dgs3120", "DES-3200-28": "dlink_des3200", "DES-3528": "dlink_des3200", "D-Link Switch": "dlink"}
    assert {k: guess_profile(k) for k in want} == want
    assert set(want.values()) | {"dlink_ios"} == {p.id for p in reg.ordered() if p.vendor == "D-Link"}


def test_dxs1210_interface_names():
    drv = Registry().driver("dlink_dxs1210")
    st = drv.parse_config("vlan 10\n name OFIS\ninterface ethernet 1/0/1\n switchport mode access\n switchport access vlan 10\ninterface ethernet 1/0/2\n shutdown\n")
    drv.merge_status(st, "ethernet 1/0/1  Connected  00-00-04-01-02-02 1 Auto-Full Auto-1000M\neth1/0/2   Disabled  00-00")
    assert st.ports["ethernet 1/0/1"].link and st.ports["ethernet 1/0/1"].pvid == 10 and not st.ports["ethernet 1/0/2"].link
    assert drv.render(PortAccess(port="ethernet 1/0/2", vlan=10), st)[0] == "interface ethernet 1/0/2"


def test_search_recognises_smart(monkeypatch):
    sim = fleet.dlink_smart()
    agent = SimSnmp([sim])
    found = Snmp(agent.port, loopback_only=True).discover([min(sim.running.addresses)], "public")
    agent.close()
    assert [f.profile_id for f in found] == ["dlink_smart"]


def test_web_form(web):  # noqa: F811
    login(web)
    srv = SmartServer(fleet.dlink_smart())
    data = dict(name="Smart", host=srv.host, port=srv.port, protocol="snmp", profile_id="dlink_smart", username="", password=srv.dev.password)
    assert "Read Write" in web.get("/cihaz/yeni").text and "value=\"dlink_smart\"" in web.get("/cihaz/yeni").text
    r = web.post("/cihaz/yeni", data=data | {"password": "public"})
    assert r.status_code == 422 and "herkesçe bilinir" in r.text
    r = web.post("/cihaz/yeni", data=data | {"password": ""})
    assert r.status_code == 422 and "topluluk adı" in r.text
    r = web.post("/cihaz/yeni", data=data | {"protocol": "ssh"})
    assert r.status_code == 422 and "SNMP yapın" in r.text
    assert web.post("/cihaz/yeni", data=data).status_code == 200
    d = web.svc.store.list()[0]
    r = web.post(f"/cihaz/{d.id}/baglan")
    assert r.status_code == 200 and "DGS-1210-28P" in web.get(f"/cihaz/{d.id}").text and "SNMP" in web.get("/").text
    srv.close()
