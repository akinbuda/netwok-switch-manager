"""Ulaşılamayan switch'i kabloda bulma ve sabit IP'ye güvenli geçiş."""
from __future__ import annotations

import threading
import time
from ipaddress import IPv4Interface

import pytest

from app.core.intents import ManagementDhcp, ManagementIp
from app.core.models import Device, PendingIp
from app.platform_win.adapters import Adapter
from app.services.lost import Hunt, LostFinder, candidates, match
from app.simulator import fleet
from app.simulator.netlab import SimLab
from app.transport import snmp_link
from test_changes import lab  # noqa: F401
from test_modems import two, until  # noqa: F401
from test_web import office  # noqa: F401

CARD = Adapter("1", "Ethernet", mac="02:00:00:00:00:01", up=True, ips=[IPv4Interface("192.168.1.50/24")])


def dev(i, host, mac, **kw):
    return Device(id=i, name=i, host=host, port=22, protocol="ssh", profile_id="dlink", username="a", mac=mac, **kw)


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(snmp_link, "ASK_SECONDS", 0.5)


def test_likely_addresses_are_asked_first():
    d = dev("a", "10.10.0.23", "00:11:22:33:44:00", pending=PendingIp(host="192.168.1.11"))
    c = candidates([d, dev("b", "ofis.local", "")], CARD, ["172.16.5.1"])
    assert c[:3] == ["192.168.1.11", "10.10.0.23", "10.90.90.90"] and len(c) == len(set(c))
    assert {"10.10.0.200", "192.168.1.77", "172.16.5.9", "192.168.0.30"} <= set(c)


def test_twins_are_told_apart_and_shared_address_is_reported():
    a, b = dev("a", "10.10.0.22", "00:11:22:33:44:00"), dev("b", "10.10.0.23", "00:11:22:33:44:20")
    got = {s.device.id: s for s in match([a, b], [("10.90.90.90", "00:11:22:33:44:20"), ("192.168.1.10", "00:11:22:33:44:01"), ("192.168.1.9", "aa:bb:cc:00:00:01")], CARD)}
    assert (got["a"].ip, got["a"].reachable, got["b"].ip, got["b"].factory, got["b"].reachable) == ("192.168.1.10", True, "10.90.90.90", True, False)
    both = match([a, b], [("10.90.90.90", a.mac), ("10.90.90.90", b.mac)], CARD)
    assert len(both) == 2 and all(s.shared for s in both)


def test_static_address_is_stored_before_dhcp_is_turned_off(lab):  # noqa: F811
    """Fabrika adresine (10.90.90.90) hiç uğramamalı."""
    x = lab(fleet.dlink_smart_f, "snmp")
    x.ch.finder = lambda mac, old: [x.srv.host]
    assert x.go(ManagementDhcp()).kind == "ok"
    seen, real = [], x.sim._ip
    x.sim._ip = lambda what, v: (real(what, v), seen.append((what, next(iter(x.sim.running.addresses), ""))))
    assert x.go(ManagementIp(address="127.0.210.250/24", gateway="127.0.210.1")).kind == "ok"
    assert [w for w, _ in seen] == [2, 3, 4, 1] and "127.90.90.90" not in [ip for _, ip in seen] and x.dev.host == "127.0.210.250"


def test_switch_that_would_get_lost_is_left_alone(lab):  # noqa: F811
    x = lab(fleet.dlink_smart_f, "snmp")
    x.ch.finder = lambda mac, old: [x.srv.host]
    assert x.go(ManagementDhcp()).kind == "ok"
    x.sim.traits = (*x.sim.traits, "dhcp_locks_ip")
    old = x.dev.host
    o = x.go(ManagementIp(address="127.0.210.250/24"))
    assert o.kind == "failed" and "dokunulmadı" in o.text and x.dev.host == old == x.srv.host and x.sim.running.lease and not x.dev.pending


def test_lost_switch_is_found_and_opened(two):  # noqa: F811
    web = two
    i, sim, srv = web.sims[0]
    finder = web.app.state.lost
    finder.lab.fleet = [s for _, s, _ in web.sims]
    sim.running.svis = {next(iter(sim.running.svis)): ["127.90.90.90/24"]}
    srv.sync()
    d = web.svc.store.get(i)
    web.svc.refresh(web.sims[1][0] and web.svc.store.get(web.sims[1][0]))
    web.svc.store.save(d.model_copy(update={"mac": __import__("app.simulator.netview", fromlist=["x"]).base_mac(sim), "pending": PendingIp(host="127.0.210.10"), "unsaved": True}))
    page = web.get(f"/cihaz/{i}").text
    assert 'href="/bul"' in page and "kayıp" in web.get("/").text.lower()
    # 127.90.90.x taranan ağlardan değil; gerçekte fabrika adresi olarak sorulur
    web.app.state.modem_search.found[0].ip = "127.90.90.1"
    assert "Ara" in web.get("/bul").text
    web.post("/bul")
    until(lambda: not finder.last.running)
    t = web.get("/bul/durum").text
    assert "127.90.90.90" in t and "Bu adrese bağlan" in t, t
    web.svc.creds.set(i, "yanlis")
    assert "yanıt alınamadı" in web.post("/bul/baglan", data={"cihaz": i}).text
    web.svc.creds.set(i, sim.password)
    r = web.post("/bul/baglan", data={"cihaz": i})
    assert r.status_code == 204, r.text
    d = web.svc.store.get(i)
    assert d.host == "127.90.90.90" and not d.pending and sim.save_count == 0
    assert "Switch bulundu" in web.get(f"/cihaz/{i}").text


def test_without_npcap_it_says_so(monkeypatch):
    from app.core.errors import NpcapMissing
    sim = SimLab()
    try:
        monkeypatch.setattr(sim, "blocked", lambda t: NpcapMissing())
        f = LostFinder(sim)
        h = f.start([dev("a", "10.0.0.1", "00:11:22:33:44:00")])
        until(lambda: not h.running, 3)
        assert isinstance(h.error, NpcapMissing) and f.spot(dev("a", "10.0.0.1", "00:11:22:33:44:00")) == ""
    finally:
        sim.close()


def test_unknown_mac_is_listed(monkeypatch):
    sim = SimLab()
    sim.modem_wait = 0
    try:
        h = LostFinder(sim).look(Hunt(), [dev("a", "10.0.0.1", ""), dev("b", "10.0.0.2", "00:11:22:33:44:00")])
        assert [d.id for d in h.unknown] == ["a"] and [d.id for d in h.missing] == ["b"]
    finally:
        sim.close()


def test_who_has_reads_every_answer(monkeypatch):
    """Aynı adresi iki cihaz yanıtlarsa ikisi de görünür; soranın adresi yalnızca o ağdaysa yazılır."""
    import socket

    from scapy.config import conf

    from app.discovery import sniffer
    sent, queue, lock = [], [], threading.Lock()

    class Sock:
        def __init__(self, **kw): ...

        @staticmethod
        def select(s, t):
            if not queue:
                time.sleep(min(t, 0.02))
            return s if queue else []

        def send(self, p):
            f = bytes(p)
            sent.append((socket.inet_ntoa(f[38:42]), socket.inet_ntoa(f[28:32])))
            if f[38:42] == socket.inet_aton("10.90.90.90"):
                for last in (1, 2):
                    m = bytes((0, 1, 2, 3, 4, last))
                    with lock:
                        queue.append(f[6:12] + m + b"\x08\x06\0\x01\x08\0\x06\x04\0\x02" + m + f[38:42] + f[6:12] + bytes(4) + bytes(18))

        def recv_raw(self):
            return None, queue.pop(0), None

        def close(self): ...
    monkeypatch.setattr(sniffer, "_iface", lambda a: "x")
    monkeypatch.setattr(conf, "L2socket", Sock)
    got = sniffer.who_has(CARD, ["10.90.90.90", "192.168.1.11"], 0.2)
    assert got == [("10.90.90.90", "00:01:02:03:04:01"), ("10.90.90.90", "00:01:02:03:04:02")]
    assert sent == [("10.90.90.90", "0.0.0.0"), ("192.168.1.11", "192.168.1.50")]


def test_pc_outside_the_network_is_told(two, monkeypatch):  # noqa: F811
    import app.services.devices as devices
    from app.core.errors import ConnectTimeout
    web = two
    i = web.sims[0][0]
    assert web.post(f"/cihaz/{i}/baglan").status_code == 200

    def dead(*a, **k):
        raise ConnectTimeout("yanıt yok")
    monkeypatch.setattr(devices, "open_session", dead)
    near = web.post(f"/cihaz/{i}/baglan").text
    assert "ağında değil" not in near and 'href="/bul"' in near
    monkeypatch.setattr(web.app.state.bulk.changes, "_local_network_has", lambda ip: False)
    assert "ağında değil" in web.post(f"/cihaz/{i}/baglan").text
