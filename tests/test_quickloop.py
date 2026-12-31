"""Şifresiz loop kontrolü: paket çözümleme, karar ve sayfa."""
from __future__ import annotations

import threading
import time

import pytest

from app.core.errors import NpcapMissing
from app.discovery.frames import parse
from app.discovery.looptap import Analyzer, parse_bpdu
from app.platform_win.adapters import Adapter
from app.services import quickloop
from app.services.quickloop import QuickLoop
from app.simulator.netlab import SimLab, SimTap, bpdu_frame, lldp_frame

ME, OTHER = "02:00:00:00:00:01", "00:e0:fc:00:00:09"


def arp(n: int = 0) -> bytes:
    return b"\xff" * 6 + bytes.fromhex(OTHER.replace(":", "")) + b"\x08\x06" + n.to_bytes(4) + bytes(42)


def run(seconds, copies=1, extra=lambda a, t: None):
    a = Analyzer(ME)
    for s in range(seconds):
        f = a.probe(100.0 + s)
        for _ in range(copies):
            a.feed(f, 100.0 + s)
        extra(a, 100.0 + s)
    return a


def test_clean_network():
    r = run(6, extra=lambda a, t: [a.feed(arp(i), t) for i in range(30)]).report(105.9)
    assert (r.verdict, r.broadcast, r.reasons) == ("clean", 30, [])


def test_first_seconds_are_not_called_clean():
    assert run(2).report(101.9).verdict == "checking"


def test_returned_probe_is_a_loop_and_ends():
    a = run(3, copies=5)
    assert a.report(102.5).verdict == "loop" and a.looping(102.5)
    assert a.report(107).verdict != "loop"
    for s in range(105, 111):
        a.feed(a.probe(float(s)), float(s))
    assert a.report(111.0).verdict == "clean"


def test_single_echo_is_only_suspicious():
    """Sanal ağ sürücüsü paketi iki kez gösterebilir; buna kesin loop denmez."""
    assert run(5, copies=2).report(104.9).verdict == "suspect"


def test_foreign_packet_repeating():
    def rep(n):
        return run(5, extra=lambda a, t: [a.feed(arp(), t) for _ in range(n)]).report(104.9).verdict
    assert [rep(n) for n in (5, 40, 200)] == ["clean", "suspect", "loop"]


def test_camera_multicast_is_not_a_storm():
    cam = bytes.fromhex("01005e010101") + bytes.fromhex("44196b000001") + b"\x08\x00" + bytes(60)
    r = run(5, extra=lambda a, t: [a.feed(cam, t) for _ in range(3000)]).report(104.9)
    assert (r.verdict, r.multicast) == ("clean", 3000)


def test_broadcast_storm_of_different_packets():
    assert run(5, extra=lambda a, t: [a.feed(arp(i), t) for i in range(1500)]).report(104.9).verdict == "suspect"


def test_someone_elses_probe_is_ignored():
    """Aynı ağda ikinci bir laptop da bu programı kullanıyor olabilir."""
    a, b = Analyzer(ME), Analyzer(OTHER)
    f = b.probe(100)
    for _ in range(5):
        a.feed(f, 100.0)
    assert a.report(100.9).verdict == "checking"


def test_nothing_captured_is_not_clean():
    a = Analyzer(ME)
    for s in range(6):
        a.probe(100.0 + s)
    assert a.report(106).verdict == "deaf"


def test_switch_and_stp_are_read():
    a = Analyzer(ME)
    a.feed(bpdu_frame("00:e0:fc:00:00:01", "00:e0:fc:00:00:02", 7, changed=True), 100.0)
    a.feed(lldp_frame(OTHER, "Kat-1", "S5720", "10.0.0.5"), 100.0)
    r = a.report(101)
    assert (r.bridge.mac, r.bridge.root, r.bridge.port, r.bridge.version, r.topology) == ("00:e0:fc:00:00:01", "00:e0:fc:00:00:02", 7, "RSTP", 1)
    assert (r.switch.name, r.switch.ip, r.switch.port) == ("Kat-1", "10.0.0.5", "1")


def test_pvst_bpdu():
    plain = bpdu_frame(OTHER, ME, 3)
    f = bytes.fromhex("01000ccccccd") + plain[6:14] + bytes.fromhex("aaaa0300000c010b") + plain[17:]
    assert parse_bpdu(f)[0].port == 3


@pytest.mark.parametrize("cut", [0, 5, 14, 17, 20, 30, 40])
def test_broken_packets_do_not_stop_it(cut):
    a = Analyzer(ME)
    for f in (bpdu_frame(OTHER, ME, 3), lldp_frame(OTHER, "x", "y", "1.2.3.4"), a.probe(1)):
        a.feed(f[:cut], 100.0)
        parse(f[:cut])
    a.report(101)


def wait(q, want, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if q.run.verdict == want:
            return True
        time.sleep(0.1)
    return False


def test_finds_the_cable(monkeypatch):
    """Loop bulunur, kablo çıkınca yeşile döner; loop sürerken yeni paket gönderilmez."""
    monkeypatch.setattr(SimTap, "LOOP_SECONDS", 4.0)
    sent = []
    real = SimTap.send
    monkeypatch.setattr(SimTap, "send", lambda self, f: (sent.append(time.time()), real(self, f)))
    lab = SimLab()
    q = QuickLoop(lab)
    try:
        q.start("")
        assert wait(q, "loop", 3)
        assert len(sent) == 1
        assert wait(q, "clean", 14)
        assert [k for _, k, _ in q.run.log] == ["clean", "loop"] and "En son çıkardığınız kablo" in q.run.log[0][2]
    finally:
        q.stop()
        lab.close()
    assert not q.run.running


class NoNpcap:
    simulated = False

    def adapters(self, quick=False):
        return [Adapter("1", "Wi", up=False), Adapter("2", "Ethernet", mac=ME, up=True)]

    def blocked(self, tool):
        return NpcapMissing()

    def tap(self, *a):
        raise AssertionError("Npcap yokken karta dokunulmamalı")


def test_without_npcap_never_says_clean(monkeypatch):
    count = [0]
    q = QuickLoop(NoNpcap())
    q.cable, q.packets = lambda n: True, lambda n: count[0]
    q.start("")
    assert q.run.adapter.name == "Ethernet"
    assert wait(q, "unsure", 9)
    end = time.time() + 5
    while time.time() < end and q.run.verdict != "suspect":
        count[0] += 5000
        time.sleep(0.1)
    assert q.run.verdict == "suspect"
    q.cable = lambda n: False
    assert wait(q, "nocable", 2)
    q.stop()


def test_no_cable_card(monkeypatch):
    lab = NoNpcap()
    lab.adapters = lambda quick=False: [Adapter("1", "Ethernet", up=False)]
    with pytest.raises(Exception, match="Kablolu bağlantı bulunamadı"):
        QuickLoop(lab).start("")


def test_time_limit(monkeypatch):
    monkeypatch.setattr(quickloop, "MINUTES", 0.01)
    lab = SimLab()
    q = QuickLoop(lab)
    q.start("1")
    time.sleep(1.3)
    lab.close()
    assert not q.run.running


def test_switch_is_recognised_in_a_storm():
    a = Analyzer(ME)
    for i in range(2000):
        a.feed(arp(i), 100.0)
    a.feed(bpdu_frame(OTHER, ME, 4), 100.1)
    a.feed(lldp_frame(OTHER, "Kat-2", "S5720", "10.0.0.5"), 100.1)
    r = a.report(100.5)
    assert r.bridge.port == 4 and r.switch.name == "Kat-2"


# --- port bulma ve kablo yardımcısı ------------------------------------------------------------------------------------
from ipaddress import IPv4Interface  # noqa: E402

from app.core.errors import AppError  # noqa: E402
from app.discovery.looptap import Report  # noqa: E402
from app.services import loopports  # noqa: E402
from app.services.loopports import PortFinder, Reader, pick, rate  # noqa: E402
from app.services.quickloop import Run  # noqa: E402
from app.services.snmp import Snmp, SnmpError  # noqa: E402
from app.simulator.netview import Loop  # noqa: E402
from app.simulator.snmp_agent import SimSnmp  # noqa: E402


@pytest.fixture
def lab():
    lab = SimLab()
    lab.agent = SimSnmp([lab.loopy, lab.dlink])
    lab.snmp = Snmp(lab.agent.port, loopback_only=True, timeout=0.3)
    yield lab
    lab.agent.close()
    lab.close()


def finder(lab, monkeypatch, table):
    monkeypatch.setattr(loopports, "GAP", 0.3)
    return PortFinder(lab.snmp, arp=lambda: table)


CARD = Adapter("1", "Ethernet", mac=ME, up=True, ips=[IPv4Interface("127.0.90.77/24")])


def test_pick_and_counter_wrap():
    assert pick({"1": 5, "3": 90_000, "15": 88_000, "20": 900}) == [("3", 90_000), ("15", 88_000)]
    assert pick({"1": 5, "2": 99}) == []
    assert rate(2**32 - 1000, 1000, 2) == 1000
    assert rate(10**12, 5, 1) == 0 and rate(4_000_000, 5, 1) == 0  # switch yeniden başladı, sayaç sıfırlandı


def test_ports_are_found_from_arp(lab, monkeypatch):
    lab.loopy.loop = Loop("3", "15")
    got = finder(lab, monkeypatch, {"127.0.90.5": OTHER}).look(CARD, Report(), threading.Event())
    assert got.state == "found" and got.spots[0].host == "127.0.90.5" and got.spots[0].name == "Kat-1"
    assert sorted(n for n, _ in got.spots[0].ports) == ["15", "3"] and got.spots[0].certain


def test_ports_are_found_by_sweep_once(lab, monkeypatch):
    f, asked = finder(lab, monkeypatch, {}), []
    real = lab.snmp.discover
    monkeypatch.setattr(lab.snmp, "discover", lambda hosts, c: (asked.append(len(hosts)), real(hosts, c))[1])
    lab.loopy.loop = Loop("3", "15")
    assert f.look(CARD, Report(), threading.Event()).state == "found" and asked == [254]


def test_closed_snmp_is_told_and_not_swept_again(lab, monkeypatch):
    f, asked = finder(lab, monkeypatch, {}), []
    monkeypatch.setattr(lab.snmp, "discover", lambda hosts, c: asked.append(len(hosts)) or [])
    r = Report(switch=parse(lldp_frame(OTHER, "x", "y", "127.0.90.9")))
    for _ in range(3):
        got = f.look(CARD, r, threading.Event())
    assert got.state == "silent" and got.asked == "127.0.90.9" and asked.count(254) == 1
    assert finder(lab, monkeypatch, {}).look(Adapter("1", "x"), Report(), threading.Event()).state == "noip"


def test_no_loop_and_guarded_loop_name_no_port(lab, monkeypatch):
    f = finder(lab, monkeypatch, {"127.0.90.5": OTHER})
    assert f.look(CARD, Report(), threading.Event()).state == "quiet"


def test_neighbour_switch_is_not_blamed(lab, monkeypatch):
    """Loop A'da; B'de yalnızca aradaki port yoğun görünür ve listelenmez."""
    f = finder(lab, monkeypatch, {})
    f.readers = {"a": Reader(lab.snmp, "a"), "b": Reader(lab.snmp, "b")}
    data = {"a": {"3": 9000, "15": 9000, "1": 2}, "b": {"24": 9000, "1": 3}}
    monkeypatch.setattr(Reader, "sample", lambda self: data[self.host])
    assert [s.host for s in f.look(CARD, Report(), threading.Event()).spots] == ["a"]
    data["a"] = {"1": 2}
    only = f.look(CARD, Report(), threading.Event()).spots
    assert [(s.host, s.certain) for s in only] == [("b", False)]


def test_printer_is_not_a_switch(lab, monkeypatch):
    monkeypatch.setattr(loopports, "MIN_PORTS", 99)
    with pytest.raises(SnmpError):
        Reader(lab.snmp, "127.0.90.5").sample()


def test_simulated_loop_shows_ports_and_cable(lab, monkeypatch):
    monkeypatch.setattr(SimTap, "LOOP_SECONDS", 40.0)
    monkeypatch.setattr(quickloop, "SETTLE", 5.0)
    monkeypatch.setattr(loopports, "GAP", 0.5)
    q = QuickLoop(lab, lab.snmp)
    try:
        q.start("")
        with pytest.raises(AppError, match="Henüz loop"):
            q.pulled("4")
        assert wait(q, "loop", 4)
        q.pulled(" 4 ")
        with pytest.raises(AppError, match="bekleniyor"):
            q.pulled("5")
        with pytest.raises(AppError, match="boş"):
            q.pulled("  ")
        end = time.time() + 12
        while time.time() < end and (q.run.ports.state != "found" or q.run.pulls[0].result == "wait"):
            time.sleep(0.1)
        assert sorted(n for n, _ in q.run.ports.spots[0].ports) == ["15", "3"]
        assert q.run.pulls[0].port == "4" and q.run.pulls[0].result == "loop"
        q.pulled("15")
        assert wait(q, "clean", 14)
        time.sleep(0.6)
        assert lab.loopy.loop is None
        assert q.run.culprit == "15" and "Loop bu porttaydı: 15" in " ".join(t for _, _, t in q.run.log)
        q.pulled("7")  # loop zaten 15 ile bitti
        assert q.run.pulls[0].result == "unknown" and q.run.culprit == "15"
    finally:
        q.stop()


def test_late_note_still_names_the_cable(lab):
    q = QuickLoop(lab)
    q.run = r = Run(CARD, True, looped=True, ended=time.time(), report=Report("clean"))
    q.pulled("15")
    assert r.culprit == "15"
    r.report = Report("loop")  # kablo geri takıldı, loop yeniden başladı
    q._history(r, "clean")
    assert r.culprit == "" and not r.ended


def test_pages(tmp_path, lab):
    from fastapi.testclient import TestClient

    from app.core.credentials import MemoryCredentials
    from app.core.paths import DataPaths
    from app.core.store import DeviceStore
    from app.drivers.registry import Registry
    from app.services.backups import BackupStore
    from app.services.changes import ChangeService
    from app.services.devices import DeviceService
    from app.web.server import create_app

    p = DataPaths(tmp_path)
    svc = DeviceService(p, DeviceStore(p.db), MemoryCredentials(), Registry())
    app = create_app(svc, "k", changes=ChangeService(svc, BackupStore(p.backups), simulation=True), lab=lab, snmp=lab.snmp)
    c = TestClient(app, base_url="http://127.0.0.1:9")
    c.get("/giris?anahtar=k")
    assert "Kontrol çalışmıyor" in c.post("/loop/kablo", data={"port": "3"}).text
    r = Run(CARD, True, looped=True, running=False, report=Report("loop", ["x"]))
    q = app.state.quickloop
    q.run = r
    for state, want in (("silent", "Port numarası okunamadı"), ("noip", "IP almadığı"), ("quiet", "hiçbir porta"), ("looking", "okunmaya")):
        r.ports = loopports.Search(state)
        assert want in c.get("/loop/durum").text
    r.ports = loopports.Search("found", [loopports.Spot("1.2.3.4", "<b>x", [("3", 9), ("15", 8)])])
    html = c.get("/loop").text
    assert 'port-chip">3<' in html and "<b>x" not in html and "&lt;b&gt;x" in html
    # her sayfa sürümlü dosya ister, dosyalar önbellekten gelir, sayfalar gelmez
    import re
    css = re.search(r'/static/app\.css\?v=\w+', html)[0]
    assert "immutable" in c.get(css).headers["cache-control"] and c.get("/loop").headers["cache-control"] == "no-store"
    assert c.get("/static/yok.css").headers["cache-control"] == "no-store"


def test_responses_are_not_held_back():
    """Windows ve Linux'ta sayfa geçişini yavaşlatan bekletme (Nagle) kapalıdır."""
    import socket

    import uvicorn

    from app.web.speed import QuickHttp

    seen = []

    async def app(scope, receive, send):
        if scope["type"] == "http":
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
            await send({"type": "http.response.body", "body": b"ok"})

    class Spy(QuickHttp):
        def connection_made(self, transport):
            super().connection_made(transport)
            seen.append(transport.get_extra_info("socket").getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY))

    sock = socket.create_server(("127.0.0.1", 0))
    srv = uvicorn.Server(uvicorn.Config(app, log_config=None, http=Spy, lifespan="off"))
    t = threading.Thread(target=srv.run, kwargs={"sockets": [sock]}, daemon=True)
    t.start()
    with socket.create_connection(sock.getsockname(), 5) as s:
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        assert s.recv(100).startswith(b"HTTP/1.1 200")
    srv.should_exit = True
    t.join(5)
    assert seen and seen[0]


def test_adapter_details_are_remembered(monkeypatch):
    """Windows'taki yavaş PowerShell sorgusu her sayfada yinelenmez, işlem sırasında yenilenir."""
    from app.platform_win import adapters as m

    asked, fail, names = [], [], ["Ethernet"]
    row = {"Name": "Ethernet", "Desc": "Intel", "Index": 7, "Virtual": False, "Dhcp": "Enabled", "Gw": True}

    def ask(script):
        asked.append(1)
        if fail:
            raise AppError("olmadı")
        return [row]

    monkeypatch.setattr(m.sys, "platform", "win32")
    monkeypatch.setattr(m, "powershell_json", ask)
    monkeypatch.setattr(m, "_from_psutil", lambda: [Adapter(n, n, up=True) for n in names])
    monkeypatch.setattr(m.psutil, "net_if_addrs", lambda: dict.fromkeys(names))
    monkeypatch.setattr(m, "_known", {"names": None, "rows": [], "at": 0.0})
    for _ in range(3):
        assert m.list_adapters(quick=True)[0].id == "7"
    assert len(asked) == 1
    m.list_adapters()
    assert len(asked) == 2
    names.append("USB")  # yeni kart takıldı
    m.list_adapters(quick=True)
    assert len(asked) == 3
    names.append("USB 2")
    fail.append(1)
    for _ in range(3):
        assert len(m.list_adapters(quick=True)) == 3  # ayrıntısız liste
    assert len(asked) == 4


def test_device_list_sees_outside_changes(tmp_path):
    from app.core.models import Device
    from app.core.store import DeviceStore

    a, b = DeviceStore(tmp_path / "x.db"), DeviceStore(tmp_path / "x.db")
    d = Device(id="a", name="A", host="10.0.0.1", port=22, profile_id="huawei")
    a.save(d)
    assert [x.name for x in b.list()] == ["A"]
    got = a.get(d.id)
    got.name = "değişti ama kaydedilmedi"
    assert a.get(d.id).name == "A"
    time.sleep(0.02)
    b.save(d.model_copy(update={"name": "B"}))
    assert a.get(d.id).name == "B"
    b.delete(d.id)
    assert a.list() == [] and a.get(d.id) is None


class Flooded:
    """Hiç boşalmayan kart."""

    opened = 0

    def __init__(self, **kw):
        type(self).opened += 1
        self.sent, self.closed = [], False

    @staticmethod
    def select(socks, timeout):
        return socks

    def recv_raw(self):
        assert not self.closed
        return None, arp(), None

    def send(self, p):
        self.sent.append(p)

    def close(self):
        self.closed = True


def test_storm_is_sampled_not_swallowed(monkeypatch):
    """Saniyede yüz binlerce paket gelirken yalnızca küçük bir kısmı okunur, sonuç yine doğru çıkar."""
    from scapy.config import conf

    from app.discovery import sniffer
    monkeypatch.setattr(sniffer, "_iface", lambda a: "x")
    monkeypatch.setattr(conf, "L2socket", Flooded)
    a, n = Analyzer(ME), []
    tap = sniffer.Tap(CARD, lambda f, t: (n.append(1), a.feed(f, t)), on_flood=a.flood)
    try:
        time.sleep(1.5)
        r = a.report(time.time())
        assert r.verdict == "loop" and r.broadcast > 2000
        assert 1500 <= len(n) <= 3000 and Flooded.opened == 2 and not tap.failure
    finally:
        tap.stop()


def test_heavy_loop_is_not_fed_with_a_sweep(lab, monkeypatch):
    asked = []
    monkeypatch.setattr(lab.snmp, "discover", lambda hosts, c: asked.append(list(hosts)) or [])
    f = finder(lab, monkeypatch, {})
    f.saved = lambda: ["127.0.90.5", "10.1.1.1", "ofis-sw"]
    f.look(CARD, Report(broadcast=50_000), threading.Event())
    assert asked == [["127.0.90.5"]]  # listedeki switch sorulur, 254 adres taranmaz
    f.look(CARD, Report(broadcast=10), threading.Event())
    assert 254 in map(len, asked) or 253 in map(len, asked)


def test_forgotten_page_stops_it(monkeypatch):
    monkeypatch.setattr(quickloop, "UNSEEN", 0.5)
    q = QuickLoop(SimLab())
    q.start("")
    time.sleep(1.2)
    assert not q.run.running
