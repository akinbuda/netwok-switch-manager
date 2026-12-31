"""Canlı port bilgisi, ağ taraması, kayıt silme ve konsolsuz aptal mod."""
from __future__ import annotations

import time
import uuid

import pytest

from app.core.models import Protocol
from app.discovery import netscan
from app.discovery.factory_ips import Found
from app.services.diagnostics import DiagService
from app.services.flatten import FlattenService
from app.services.live import LiveService
from app.services.snmp import Snmp
from app.simulator import fleet
from test_changes import ALL, lab  # noqa: F401
from test_web import add, login, web  # noqa: F401

DHCP = [c for c in ALL if c.id != "juniper"]


def wait(fn, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        if v := fn():
            return v
        time.sleep(0.05)
    raise AssertionError("beklenen olmadı")


# --- aptal mod: konsolsuz, DHCP ile ------------------------------------------------
def to_dhcp(x):
    x.ch.finder = lambda mac, old: [x.srv.host] if mac == x.st.facts.mac and x.srv.host else []
    flat = FlattenService(x.ch)
    fp = flat.plan(x.dev, dhcp=True)
    assert not fp.blockers and any("DHCP" in w for w in fp.warnings)
    return fp, flat.apply(x.dev, fp.plan.digest, keep_ip=False, open_ports=True, dhcp=True)


@pytest.mark.parametrize("make,proto", DHCP)
def test_flat_without_console_moves_to_dhcp_address(lab, make, proto):
    x = lab(make, proto)
    old = x.dev.host
    fp, o = to_dhcp(x)
    assert o.kind == "ok", (o, fp.plan.commands)
    assert x.dev.host == x.srv.host != old and not x.dev.pending and x.dev.unsaved
    assert old in next(iter(x.sim.startup.svis.values()))[0], "onaysız kalıcı kaydedilmemeli"
    assert x.ch.save(x.dev).kind == "saved" and x.sim.startup.lease


def test_no_dhcp_server_is_recoverable(lab):
    x = lab(fleet.procurve)
    old = x.dev.host
    x.sim.traits = (*x.sim.traits, "no_dhcp")
    _, o = to_dhcp(x)
    assert o.kind == "unreachable" and x.dev.pending and x.dev.pending.host == "" and x.dev.host == old
    assert x.ch.save(x.dev).kind == "failed"
    x.srv.reboot()
    x.ch.forget_pending(x.dev)
    assert x.svc.refresh(x.dev).error is None and x.dev.host == old


def test_address_typed_by_user(lab):
    x = lab(fleet.cisco)
    x.ch.finder = lambda mac, old: []
    flat = FlattenService(x.ch)
    fp = flat.plan(x.dev, dhcp=True)
    o = flat.apply(x.dev, fp.plan.digest, keep_ip=False, open_ports=True, dhcp=True)
    assert o.kind == "unreachable"
    assert x.ch.retry(x.dev, "127.0.0.250").kind == "unreachable" and x.dev.pending.host == ""
    assert x.ch.retry(x.dev, x.srv.host).kind == "ok" and x.dev.host == x.srv.host


# --- canlı izleme --------------------------------------------------------------------
@pytest.fixture
def live(lab):
    made = []

    def make(*a):
        x = lab(*a)
        x.diag = DiagService(x.svc, Snmp(loopback_only=True))
        x.live = LiveService(x.svc, x.diag)
        x.live.every = 0.2
        made.append(x)
        return x
    yield make
    for x in made:
        x.live.close()


@pytest.mark.parametrize("make,proto", ALL)
def test_cable_change_is_seen_without_refresh(live, make, proto):
    x = live(make, proto)
    name = next(n for n, p in x.st.ports.items() if not p.link and p.enabled)
    config = x.st.config
    x.live.ask(x.dev)
    x.sim.running.ports[name].link = True
    wait(lambda: x.st.ports[name].link)
    wait(lambda: x.diag.port_data(x.id))
    x.sim.running.ports[name].link = False
    wait(lambda: x.st.ports[name].link is False)
    assert x.st.config == config and not x.live.ask(x.dev).error


def test_other_work_closes_live_session(live):
    x = live(fleet.procurve)
    w = x.live.ask(x.dev)
    wait(lambda: w.session)
    lock = x.svc.lock(x.id)
    assert lock.acquire(timeout=10) and w.session is None
    time.sleep(0.6)
    assert w.session is None
    lock.release()
    wait(lambda: w.session)


def test_live_stops_when_page_closed_and_on_wrong_password(live):
    x = live(fleet.huawei)
    x.live.idle = 0.5
    w = x.live.ask(x.dev)
    wait(lambda: not w.running)
    assert w.session is None and w.error is None
    x.live.idle = 20
    x.svc.set_password(x.id, "yanlis123")
    w = x.live.ask(x.dev)
    wait(lambda: not w.running)
    assert w.error and w.error.code == "auth" and x.live.ask(x.dev) is w, "yanlış şifre tekrar tekrar denenmemeli"


# --- kayıtlar ------------------------------------------------------------------------
@pytest.mark.parametrize("make,proto", ALL)
@pytest.mark.parametrize("refuses", [False, True], ids=["siler", "reddeder"])
def test_old_loop_records_can_be_cleared(lab, make, proto, refuses, monkeypatch):
    monkeypatch.setattr("app.drivers.loop.INTERVAL", 0.1)
    x = lab(make, proto)
    diag = DiagService(x.svc, Snmp(loopback_only=True))
    if refuses:
        x.sim.traits = (*x.sim.traits, "no_clear")
    x.sim.plug_loop(False)
    d = diag.refresh(x.dev)
    if not any(f.signal == "Cihaz kaydı" for f in d.loop.findings):
        pytest.skip("bu markanın sahte kaydında loop satırı yok")
    boots = x.sim.boots
    note = diag.clear_log(x.dev)
    assert x.sim.boots == boots and ("gizlendi" in note) is refuses
    assert list((x.paths.root / "switch-kayitlari").glob("*.log"))
    assert not any(f.signal == "Cihaz kaydı" for f in diag.refresh(x.dev).loop.findings)


# --- ağ taraması -------------------------------------------------------------------
def test_arp_and_mac_matching():
    text = "Interface: 192.168.1.5 --- 0x7\n  192.168.1.10     00-23-47-aa-bb-cc   dinamik\n  192.168.1.255  ff-ff-ff-ff-ff-ff  statik\n"
    assert netscan.parse_arp(text) == {"192.168.1.10": "00:23:47:aa:bb:cc"}
    assert netscan.near_mac("00:23:47:aa:bb:cc", "00:23:47:aa:bb:d0") and not netscan.near_mac("00:23:47:aa:bb:cc", "00:23:48:aa:bb:cc")


def test_scan_reads_banner_and_separates_computers(monkeypatch):
    texts = {("10.0.0.1", 22): "SSH-2.0-HUAWEI-1.5", ("10.0.0.2", 22): "SSH-2.0-OpenSSH_9.6 Ubuntu", ("10.0.0.3", 23): "ProCurve J9146A Switch 2910al", ("10.0.0.4", 22): "SSH-2.0-Cisco-1.25"}
    monkeypatch.setattr(netscan, "_knock", lambda ip, port, t: texts.get((ip, port)))
    monkeypatch.setattr(netscan, "arp_table", dict)
    got = {f.ip: f for f in netscan.scan([f"10.0.0.{i}" for i in range(1, 9)])}
    assert {k: f.profile_id for k, f in got.items()} == {"10.0.0.1": "huawei", "10.0.0.2": "", "10.0.0.3": "hp_procurve", "10.0.0.4": "cisco_ios"}
    assert not netscan.is_switch(got["10.0.0.2"]) and got["10.0.0.3"].services == {"Telnet": 23}


def test_real_socket_knock():
    from app.simulator.server import SimServer

    srv = SimServer(fleet.procurve(), "ssh")
    try:
        assert "SSH-2.0" in netscan._knock(srv.host, srv.port, 2)
        assert netscan._knock("127.0.0.1", 1, 0.5) is None
    finally:
        srv.close()


def test_web_scan_select_and_add(web):  # noqa: F811
    login(web)
    page = web.get("/cihaz/yeni").text
    assert "Ağdaki switch'leri bul" in page
    scan = web.app.state.netscan
    scan.scanner = lambda hosts, progress: [Found("127.0.0.8", services={"SSH": 22}, vendor="Huawei", profile_id="huawei"), Found("127.0.0.9", services={"Telnet": 23}, profile_id="bdcom"),
                                            Found("127.0.0.7", services={"SSH": 22}, banner="OpenSSH Ubuntu")]
    web.post("/ag-tara", data={"aralik": "127.0.0.0/24"})
    wait(lambda: not scan.last.running)
    r = web.get("/ag-tara").text
    assert "127.0.0.8:22" in r and "Diğer cihazlar (1)" in r
    form = {"sec": ["127.0.0.8:22", "127.0.0.9:23"], "marka_127.0.0.8:22": "huawei", "marka_127.0.0.9:23": "bdcom", "username": "admin"}
    assert "Şifre: boş" in web.post("/ag-tara/ekle", data=form).text and not web.svc.store.list()
    r = web.post("/ag-tara/ekle", data=form | {"password": "Sim12345"})
    assert r.headers["HX-Redirect"] == "/"
    assert {(d.host, d.protocol, d.profile_id) for d in web.svc.store.list()} == {("127.0.0.8", Protocol.SSH, "huawei"), ("127.0.0.9", Protocol.TELNET, "bdcom")}


def test_web_live_restore_and_flat(web):  # noqa: F811
    login(web)
    sim = fleet.procurve()
    i = add(web, sim)
    assert web.get(f"/cihaz/{i}/canli").text == ""
    page = web.post(f"/cihaz/{i}/baglan").text
    assert 'id="live"' in page and "Sabit IP" in page
    web.app.state.live.every = 0.2
    wait(lambda: "Canlı, son okuma" in web.get(f"/cihaz/{i}/canli?ad=4").text)
    r = web.get(f"/cihaz/{i}/canli?ad=4").text
    assert 'data-card="4"' in r and r.count('class="jack') >= 24
    r = web.post(f"/cihaz/{i}/yedek").text
    name = web.app.state.live.devices.paths.backups / i
    name = next(name.glob("*.cfg")).name
    assert "Geri yükle" in r and "Geri yüklemeyi önizle" in web.get(f"/cihaz/{i}/yedek/{name}").text
    sim.running.vlans[555] = "FAZLA"
    web.post(f"/cihaz/{i}/baglan")
    r = web.post(f"/cihaz/{i}/yedek/{name}/geri/onizle", data={"digerleri": "1"}).text
    assert "no vlan 555" in r
    digest = r.split('name="onay" value="')[1].split('"')[0]
    r = web.post(f"/cihaz/{i}/yedek/{name}/geri/uygula", data={"onay": digest, "digerleri": "1"})
    assert r.headers["HX-Redirect"] == f"/cihaz/{i}" and 555 not in sim.running.vlans
    assert "geri yüklendi" in web.get(f"/cihaz/{i}").text
    r = web.post(f"/cihaz/{i}/yedek-yukle", files={"dosya": ("x.cfg", b"a\0b")})
    assert "metin dosyası" in r.text
    assert "Dosyadan yüklendi" in web.post(f"/cihaz/{i}/yedek-yukle", files={"dosya": ("x.cfg", b"hostname x\n")}).text
    web.post(f"/cihaz/{i}/kaydet")
    r = web.post(f"/cihaz/{i}/aptal/onizle", data={"yonetim": "dhcp"}).text
    assert "bağlantının kopacağını" in r
    assert uuid
