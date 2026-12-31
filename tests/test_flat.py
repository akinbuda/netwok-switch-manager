"""Aptal mod ve fabrika ayarına sıfırlama."""
from __future__ import annotations

import pytest

from app.core.errors import Refused, Unsupported
from app.core.models import Protocol
from app.services.flatten import FlattenService
from app.simulator import fleet
from test_changes import ALL, Lab

LIMITS = {
    "huawei": (["traffic-filter inbound acl 3000", "port-security enable", "port-security max-mac-num 2"], []),
    "huawei_ce": (["traffic-filter inbound acl 3000"], []),
    "hp_comware": (["packet-filter 3000 inbound", "port-security port-mode autolearn"], []),
    "cisco_ios": (["ip access-group KAMERA in", "switchport port-security", "switchport port-security maximum 2"], []),
    "dlink_ios": (["ip access-group KAMERA in", "switchport port-security"], []),
    "bdcom": (["ip access-group KAMERA in"], []),
    "aruba_aoscx": (["apply access-list ip KAMERA in"], []),
    "hp_procurve": (["ip access-group KAMERA in"], ["port-security 4 learn-mode static address-limit 1"]),
    "dlink": ([], ["config port_security ports {p} admin_state enable max_learning_addr 1 lock_address_mode deleteonreset"]),
}


@pytest.fixture
def lab(tmp_path):
    made = []

    def _make(make=fleet.huawei, proto="ssh"):
        x = Lab(tmp_path, make(), proto)
        made.append(x)
        x.flat = FlattenService(x.ch)
        return x

    yield _make
    for x in made:
        x.srv.close()


def limit(x):
    port, glob = LIMITS.get(x.sim.kind, ([], []))
    names = list(x.sim.running.ports)
    x.sim.running.ports[names[3]].limits = list(port)
    x.sim.running.limits = [g.format(p=names[3]) for g in glob]
    assert x.svc.refresh(x.dev).error is None


def run(x, **kw):
    kw = {"keep_ip": True, "open_ports": True} | kw
    fp = x.flat.plan(x.dev, **kw)
    assert not fp.blockers, fp.blockers
    return fp, x.flat.apply(x.dev, fp.plan.digest, **kw)


@pytest.mark.parametrize("make,proto", ALL)
def test_becomes_flat_and_stays_reachable(lab, make, proto):
    x = lab(make, proto)
    limit(x)
    svis = {v: list(i) for v, i in x.sim.running.svis.items()}
    fp, o = run(x)
    assert o.kind == "ok", (o, fp.commands)
    c = x.sim.running
    assert set(c.vlans) == {1} and c.svis == svis and x.st.vlans.keys() == {1}
    assert all(p.pvid == 1 and not p.tagged and p.enabled and p.mode.value != "trunk" for p in x.st.ports.values())
    left = [ln for p in c.ports.values() for ln in p.limits] + c.limits
    assert not [ln for ln in left if "max" not in ln], left
    assert o.backup and x.dev.unsaved and x.sim.save_count == 0
    assert x.ch.save(x.dev).kind == "saved"
    assert not x.flat.plan(x.dev).intents  # ikinci kez yapılacak iş yok


def test_ports_open_last_and_warnings(lab):
    x = lab(fleet.procurve)
    fp = x.flat.plan(x.dev)
    assert [i.kind for i in fp.intents][-1] == "port_admin"
    text = " ".join(fp.warnings)
    assert "birbirini görür" in text and "Loop kontrolü" in text and "24" in text
    assert "port_admin" not in [i.kind for i in x.flat.plan(x.dev, open_ports=False).intents]


def test_stp_and_loop_protection_untouched(lab):
    for make in (fleet.procurve, fleet.huawei, fleet.cisco):
        x = lab(make)
        assert not [c for c in x.flat.plan(x.dev).commands if "spanning" in c or "stp" in c or "loop" in c]


def test_port_group_blocks(lab):
    x = lab(fleet.huawei)
    x.sim.running.ports["GigabitEthernet0/0/7"].limits = ["eth-trunk 1"]
    x.svc.refresh(x.dev)
    fp = x.flat.plan(x.dev)
    assert fp.plan is None and "GigabitEthernet0/0/7" in fp.blockers[0] and "loop" in fp.blockers[0]
    x.sim.history.clear()
    with pytest.raises(Refused):
        x.flat.apply(x.dev, "x", keep_ip=True, open_ports=True)
    assert "system-view" not in x.sim.history


def test_unknown_limits_are_listed_not_removed(lab):
    x = lab(fleet.bdcom, "telnet")
    line = "dot1x port-control auto"
    p = x.sim.running.ports["GigaEthernet0/4"]
    p.limits = [line]
    x.svc.refresh(x.dev)
    fp, o = run(x)
    assert o.kind == "ok" and fp.manual == [f"interface GigaEthernet0/4: {line}"] and p.limits == [line]


def test_removing_ip_needs_console(lab):
    x = lab()
    fp = x.flat.plan(x.dev, keep_ip=False)
    assert fp.plan is None and "Konsol" in fp.blockers[0] and "DHCP" in fp.blockers[0]


def test_management_vlan_elsewhere_needs_console(lab):
    x = lab()
    c = x.sim.running
    c.svis = {10: c.svis[1]}
    x.svc.refresh(x.dev)
    assert "VLAN 10" in x.flat.plan(x.dev).blockers[0]


def test_routing_switch_blocks(lab):
    x = lab()
    x.sim.running.svis[20] = ["127.200.1.1/24"]
    x.svc.refresh(x.dev)
    assert "yönlendirme" in x.flat.plan(x.dev).blockers[0]


def test_changed_device_sends_nothing(lab):
    x = lab()
    fp = x.flat.plan(x.dev)
    x.sim.running.vlans[77] = "YENI"
    x.sim.history.clear()
    with pytest.raises(Refused, match="değişmiş"):
        x.flat.apply(x.dev, fp.plan.digest, keep_ip=True, open_ports=True)
    assert "system-view" not in x.sim.history and not x.ch.draft(x.id)


# --- konsol -----------------------------------------------------------------
@pytest.fixture
def console(tmp_path):
    from app.simulator.server import SimServer
    from app.transport.serial_link import VIRTUAL
    made = []

    def _make(make):
        sim = make()
        x = Lab(tmp_path, sim, "ssh" if sim.kind != "bdcom" else "telnet")
        con = SimServer(sim, "console")
        con.peers, x.srv.peers = [x.srv], [con]
        VIRTUAL["SIM-TEST"] = f"socket://127.0.0.1:{con.port}"
        x.svc.store.save(x.dev.model_copy(update={"protocol": Protocol.SERIAL, "host": "SIM-TEST", "port": 1}))
        assert (e := x.svc.refresh(x.dev).error) is None, e
        x.flat = FlattenService(x.ch)
        made.extend([x.srv, con])
        return x

    yield _make
    VIRTUAL.pop("SIM-TEST", None)
    for s in made:
        s.close()


@pytest.mark.parametrize("make", [fleet.huawei, fleet.huawei_ce, fleet.comware, fleet.procurve, fleet.aoscx, fleet.cisco, fleet.dlink_ios, fleet.bdcom], ids=lambda m: m.__name__)
def test_console_removes_ip(console, make):
    x = console(make)
    fp, o = run(x, keep_ip=False)
    assert o.kind == "ok", (o, fp.commands)
    assert not x.sim.running.addresses and set(x.sim.running.vlans) == {1}
    assert any("tamamen kesilir" in w for w in fp.warnings)
    assert x.ch.save(x.dev).kind == "saved" and not x.sim.startup.addresses


@pytest.mark.parametrize("make", [fleet.huawei, fleet.procurve, fleet.cisco, fleet.aoscx], ids=lambda m: m.__name__)
def test_console_moves_ip_to_vlan1(console, make):
    x = console(make)
    c = x.sim.running
    ip = list(c.svis[1])
    c.svis = {10: list(ip)}
    x.svc.refresh(x.dev)
    fp, o = run(x)
    assert o.kind == "ok", (o, fp.commands)
    assert {v: i for v, i in x.sim.running.svis.items() if i} == {1: ip} and set(x.sim.running.vlans) == {1}


# --- fabrika ayarı ------------------------------------------------------------
@pytest.mark.parametrize("make,proto", ALL)
def test_factory_reset(lab, make, proto):
    x = lab(make, proto)
    if x.svc.registry.get(x.sim.kind).factory is None:
        x.sim.history.clear()
        with pytest.raises(Unsupported):
            x.ch.factory_reset(x.dev)
        assert not x.sim.history
        return
    x.sim.running.hostname = "KAYDEDILMEMIS"
    o = x.ch.factory_reset(x.dev)
    assert o.kind == "ok", o
    assert x.sim.boots == 1 and x.sim.running == x.sim.startup and set(x.sim.running.vlans) == {1}
    assert x.sim.running.hostname != "KAYDEDILMEMIS" and x.sim.running.users != {"admin": "Sim12345"}
    b = x.ch.backups.list(x.id)[0]
    assert b.name == o.backup and "sıfırlama" in b.reason and "KAYDEDILMEMIS" in x.ch.backups.read(x.id, b.name)
    assert not x.dev.unsaved and x.svc.live(x.id).state is None


def test_factory_reset_without_backup_sends_nothing(lab, monkeypatch):
    x = lab(fleet.procurve)
    monkeypatch.setattr("app.simulator.vendors.ProcurveShell.show", lambda self: "")
    x.sim.history.clear()
    assert x.ch.factory_reset(x.dev).kind == "failed"
    assert "erase startup-config" not in x.sim.history and x.sim.boots == 0


def test_factory_reset_rejected(lab, monkeypatch):
    monkeypatch.setattr("app.simulator.devices.Shell.reset_cmds", lambda self: None)
    x = lab(fleet.huawei)
    o = x.ch.factory_reset(x.dev)
    assert o.kind == "failed" and o.title == "Sıfırlanmadı" and x.sim.boots == 0

