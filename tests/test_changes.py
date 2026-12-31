"""Değişiklik akışı: yedek, uygulama, yeniden bağlanma, doğrulama, kaydetme kuralı."""
from __future__ import annotations

import uuid

import pytest

from app.core.credentials import MemoryCredentials
from app.core.errors import Unsupported
from app.core.intents import (
    AdminUser, CreateVlan, DnsServer, EnableSsh, ManagementIp, NtpServer, PortAccess, PortDescription, PortPoe, PortSpeed, PortTrunk, SetHostname,
)
from app.core.logging_setup import setup_logging
from app.core.models import Device, Protocol
from app.core.paths import DataPaths
from app.core.store import DeviceStore
from app.services.backups import BackupStore
from app.services.changes import ChangeService
from app.services.devices import DeviceService
from app.simulator import fleet
from app.simulator.server import SimServer
from app.simulator.smartsim import SmartServer
from conftest import REG

ALL = [pytest.param(m, p.value, id=m.__name__) for m, p in fleet.FLEET]


class Lab:
    def __init__(self, tmp, sim, proto):
        self.paths = DataPaths(tmp)
        setup_logging(self.paths.log_file)
        self.sim, self.srv = sim, SmartServer(sim) if proto == "snmp" else SimServer(sim, proto)
        self.svc = DeviceService(self.paths, DeviceStore(self.paths.db), MemoryCredentials(), REG)
        self.ch = ChangeService(self.svc, BackupStore(self.paths.root / "yedekler"), simulation=True)
        self.ch.reconnect_seconds = 2
        self.id = uuid.uuid4().hex
        self.svc.store.save(Device(id=self.id, name="t", host=self.srv.host, port=self.srv.port, protocol=Protocol(proto), profile_id=sim.profile, username="admin"))
        self.svc.creds.set(self.id, sim.password)
        assert self.svc.refresh(self.dev).error is None

    @property
    def dev(self):
        return self.svc.store.get(self.id)

    @property
    def st(self):
        return self.svc.live(self.id).state

    def go(self, *intents):
        return self.ch.apply(self.dev, self.ch.add(self.dev, intents).digest)


@pytest.fixture
def lab(tmp_path):
    made = []

    def _make(make=fleet.huawei, proto="ssh"):
        made.append(Lab(tmp_path, make(), proto))
        return made[-1]

    yield _make
    for x in made:
        x.srv.close()


def new_ip(sim, last=77):
    return next(iter(sim.running.svis.values()))[0].rsplit(".", 1)[0] + f".{last}"


@pytest.mark.parametrize("make,proto", [c for c in ALL if c.id != "juniper"])  # Junos profilinde bilerek yok
def test_management_ip(lab, make, proto):
    x = lab(make, proto)
    old, ip = x.dev.host, new_ip(x.sim)
    gw = ip.rsplit(".", 1)[0] + ".1"
    o = x.go(ManagementIp(address=f"{ip}/25", gateway=gw))
    assert (o.kind, [r for _, r in o.checks]) == ("ok", ["ok"]), o
    assert x.sim.running.svis == {1: [f"{ip}/25"]} and x.sim.running.gateway == gw
    assert x.dev.host == ip != old and x.dev.unsaved and x.dev.pending is None
    assert x.sim.save_count == 0
    assert x.ch.save(x.dev).kind == "saved"
    assert x.sim.save_count == 1 and not x.sim.unsaved and not x.dev.unsaved
    # Geçit ikinci kez değişince eskisi kalmamalı
    gw2 = ip.rsplit(".", 1)[0] + ".2"
    assert x.go(ManagementIp(address=f"{ip}/25", gateway=gw2)).kind == "ok"
    assert x.sim.running.gateway == gw2


@pytest.mark.parametrize("make,proto", [(fleet.huawei, "ssh"), (fleet.huawei_ce, "ssh"), (fleet.dlink_old, "telnet")])
def test_unreachable_new_ip_is_never_saved(lab, make, proto):
    x = lab(make, proto)
    old = x.dev.host
    o = x.go(ManagementIp(address="10.99.99.5/24"))
    assert o.kind == "unreachable" and "kaydedilmedi" in o.title
    assert x.dev.host == old and x.dev.pending.host == "10.99.99.5" and x.dev.unsaved
    assert x.ch.save(x.dev).kind == "failed" and x.sim.save_count == 0  # kural zorlanamaz
    x.srv.reboot()  # kullanıcı cihazı kapatıp açar
    x.ch.forget_pending(x.dev)
    assert x.svc.refresh(x.dev).error is None and not x.sim.unsaved


def test_retry_after_pc_joins_new_network(lab, monkeypatch):
    x = lab()
    ip = new_ip(x.sim)
    real, on = SimServer.sync, [False]
    monkeypatch.setattr(SimServer, "sync", lambda self: real(self) if on[0] else [s.close() for s in self._socks.values()])
    assert x.go(ManagementIp(address=f"{ip}/24")).kind == "unreachable"
    x.srv._socks.clear()
    on[0] = True
    x.srv.sync()
    assert x.ch.retry(x.dev).kind == "ok"
    assert x.dev.host == ip and x.dev.pending is None


def test_other_device_on_new_ip_gets_no_password(lab, monkeypatch):
    x = lab()
    ip = new_ip(x.sim)
    other = fleet.huawei()
    other.running.svis = {1: [f"{ip}/24"]}
    seen = []
    other.login_ok = lambda u, p: seen.append(p) or True
    real = SimServer.sync

    def hijack(self):
        if self.dev is x.sim and ip in x.sim.running.addresses:
            for s in self._socks.values():
                s.close()
            self._socks.clear()
            if not getattr(other, "srv", None):
                other.srv = SimServer.__new__(SimServer)
                other.srv.__dict__.update(self.__dict__, dev=other, _socks={})
                import paramiko
                other.srv._key = paramiko.RSAKey.generate(2048)
                real(other.srv)
        else:
            real(self)

    monkeypatch.setattr(SimServer, "sync", hijack)
    o = x.go(ManagementIp(address=f"{ip}/24"))
    other.srv.close()
    assert o.kind == "unreachable" and o.error.code == "hostkey" and seen == []
    assert x.sim.save_count == 0


def test_simulation_never_touches_real_network(lab, monkeypatch):
    x = lab()
    monkeypatch.setattr("app.services.devices.open_session", lambda *a, **k: pytest.fail("bağlantı denendi"))
    e = x.svc.refresh(x.dev.model_copy(update={"host": "192.168.1.1"})).error
    assert e and "Simülasyon" in e.detail


def test_address_in_use(lab, monkeypatch):
    x = lab()
    monkeypatch.setattr("app.services.changes.address_in_use", lambda ip: True)
    x.sim.history.clear()
    o = x.go(ManagementIp(address=f"{new_ip(x.sim)}/24"))
    assert o.kind == "failed" and "kullanımda" in o.title
    assert "system-view" not in x.sim.history and not x.dev.unsaved


@pytest.mark.parametrize("make,proto", ALL)
def test_basic_settings_and_ports_together(lab, make, proto):
    x = lab(make, proto)
    p = list(x.st.ports)
    items = [SetHostname(name="MERKEZ"), CreateVlan(vlan=50, name="DEPO"), PortAccess(port=p[0], vlan=50),
             PortTrunk(port=p[1], native=1, tagged=[10, 50]), PortDescription(port=p[2], text="Yazici"),
             PortPoe(port=p[3], enabled=False), NtpServer(server="10.0.0.5"),
             AdminUser(username="yonetici", password="Gizli12345")]
    if make not in (fleet.dlink_old, fleet.dlink_new):
        items.append(DnsServer(server="10.0.0.6"))
    speed = make is not fleet.juniper
    if speed:
        items.append(PortSpeed(port=p[3], speed="100-full"))
    if make is not fleet.dlink_ios:
        items.append(EnableSsh(username="yonetici"))
    o = x.go(*items)
    assert o.kind == "ok", o
    got = dict(zip([i.kind for i in items], [r for _, r in o.checks]))
    assert all(got[k] == "ok" for k in ("hostname", "vlan_create", "port_access", "port_trunk", "port_description", "ntp")), got
    run = x.sim.running
    assert run.ports[p[3]].poe is False and (not speed or (run.ports[p[3]].speed, run.ports[p[3]].duplex) == ("100", "full"))
    assert run.users["yonetici"] == "Gizli12345" and run.ntp == ["10.0.0.5"]
    assert run.ssh_lines or make is fleet.dlink_ios
    assert any(t == "add" for t, _ in o.diff) and x.sim.save_count == 0
    if not speed:
        return
    # Hız otomatiğe döner
    assert x.go(PortSpeed(port=p[3], speed="auto"), PortPoe(port=p[3], enabled=True)).kind == "ok"
    assert (run := x.sim.running).ports[p[3]].speed == "auto" and run.ports[p[3]].poe
    # Yedek gerçekten değişiklik öncesini içermeli
    first = x.ch.backups.list(x.id)[-1]
    assert "MERKEZ" not in x.ch.backups.read(x.id, first.name) and first.reason == "Değişiklik öncesi"
    logs = x.paths.log_file.read_text(encoding="utf-8")
    assert "Gizli12345" not in logs and "Gizli12345" not in repr(o)


def test_own_password_change_is_followed(lab):
    x = lab(fleet.procurve)
    assert x.go(AdminUser(username="yeni", password="Yeni12345")).kind == "ok"
    assert x.sim.running.users == {"yeni": "Yeni12345"}
    assert x.dev.username == "yeni" and x.svc.creds.get(x.id) == "Yeni12345"
    assert x.ch.save(x.dev).kind == "saved"


def test_stale_preview_sends_nothing(lab):
    x = lab()
    p = "GigabitEthernet0/0/2"
    plan = x.ch.add(x.dev, [PortTrunk(port=p, tagged=[20])])
    port = x.sim.running.ports[p]  # başka biri portu arada değiştirir
    port.mode, port.access, port.allowed = "trunk", 1, {1, 30}
    x.sim.history.clear()
    o = x.ch.apply(x.dev, plan.digest)
    assert o.kind == "failed" and "önizlemeden bu yana" in o.title
    assert "system-view" not in x.sim.history and x.ch.backups.list(x.id) == []
    assert x.ch.apply(x.dev, x.ch.plan(x.dev).digest).kind == "ok"  # yenilenen önizleme onaylanabilir


def test_rejection_midway(lab):
    x = lab(fleet.bdcom)
    x.svc.set_options(x.dev, {"access_vlan_cmd": "access_vlan"})
    o = x.go(SetHostname(name="YARIM"), PortAccess(port="GigaEthernet0/1", vlan=10))
    assert o.kind == "partial" and "switchport access vlan 10" in o.text
    assert [r for _, r in o.checks] == ["ok", "bad"] and x.dev.unsaved


def test_rejection_without_effect(lab):
    x = lab(fleet.huawei_ce)
    REG_drv = x.svc.registry.driver("huawei_ce")
    x.ch._driver = lambda d: REG_drv
    REG_drv.profile = REG_drv.profile.model_copy(deep=True)
    REG_drv.profile.commands["hostname"] = "sysname X\nyok boyle komut"
    o = x.go(SetHostname(name="X"))
    assert o.kind == "failed" and "ayarlar değişmedi" in o.title and not x.dev.unsaved


def test_no_backup_no_change(lab, monkeypatch):
    x = lab(fleet.dlink_old, "telnet")
    x.svc.set_options(x.dev, {"config_cmd": "effective"})
    x.svc.refresh(x.dev)
    o = x.go(SetHostname(name="X"))
    assert o.kind == "failed" and "yedek alınamadı" in o.title and x.sim.running.hostname == "DEPO-SW1"


def test_cutting_own_access_is_not_saved(lab):
    """Değişiklik erişimi keserse (yanlış VLAN vb.) kaydedilmez, yeniden başlatınca döner."""
    x = lab()
    plan = x.ch.add(x.dev, [SetHostname(name="KOPTU")])
    orig = x.ch._driver(x.dev).__class__.apply

    def cut(self, *a):
        r = orig(self, *a)
        x.srv.close()
        return r

    import app.drivers.block as b
    b.BlockConfigDriver.apply, keep = cut, orig
    try:
        o = x.ch.apply(x.dev, plan.digest)
    finally:
        b.BlockConfigDriver.apply = keep
    assert o.kind == "unreachable" and x.dev.unsaved and x.sim.save_count == 0
    assert x.ch.save(x.dev).kind == "failed" and x.sim.save_count == 0


def test_draft_rules(lab):
    x = lab()
    x.ch.add(x.dev, [CreateVlan(vlan=60, name="A")])
    with pytest.raises(Unsupported, match="tek başına"):
        x.ch.add(x.dev, [ManagementIp(address="127.0.14.9/24")])
    x.ch.add(x.dev, [PortAccess(port="GigabitEthernet0/0/1", vlan=60)])
    with pytest.raises(Unsupported, match="VLAN yok"):
        x.ch.remove(x.dev, 0)  # port hâlâ VLAN 60'a bağlı
    assert len(x.ch.draft(x.id)) == 2
    x.ch.simulation = False
    x.ch.remove(x.dev)
    with pytest.raises(Unsupported, match="127"):
        x.ch.add(x.dev, [ManagementIp(address="127.0.14.9/24")])
