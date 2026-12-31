"""IP'siz kurulum: çerçeve ayrıştırma, DHCP, konsol, uçtan uca kurulum, eksik ortam."""
from __future__ import annotations

import os
import random
import re
import socket
import struct
import sys
import time
from ipaddress import IPv4Interface

import pytest

from app.core.credentials import MemoryCredentials
from app.core.errors import AppError, AuthError, ConsoleGarbled, ConsoleSilent, NeedsAdmin, NpcapMissing, SerialPortError
from app.core.intents import AdminUser, ManagementIp, SetHostname
from app.core.logging_setup import setup_logging
from app.core.models import Device, Protocol
from app.core.paths import DataPaths
from app.core.store import DeviceStore
from app.discovery.factory_ips import FACTORY, helper_ip, groups
from app.discovery.frames import parse, parse_dhcp
from app.discovery.identify import guess_profile, vendor_of
from app.provisioning.dhcp import DhcpServer, LeasePool, dhcp_request, find_other_server, refuse_if_real_network
from app.provisioning.discovery import Discovery
from app.provisioning.lab import WindowsLab
from app.provisioning.setup import SetupService
from app.services.backups import BackupStore
from app.services.changes import ChangeService
from app.services.devices import DeviceService
from app.simulator.netlab import DLINK_IP, SimLab, lldp_frame, udp_frame
from app.transport.serial_link import ConsoleChannel, detect_baud, open_port
from conftest import REG


# --- çerçeveler ---------------------------------------------------------------
def test_lldp_cdp_mndp_arp():
    h = parse(lldp_frame("fc:75:16:00:00:01", "SW\x001", "DGS-3120\r\n v4", "10.90.90.90"))
    assert (h.protocol, h.name, h.model, h.ip) == ("LLDP", "SW 1", "DGS-3120 v4", "10.90.90.90")

    def t(k, v):
        return struct.pack("!HH", k, len(v) + 4) + v
    addr = b"\0\0\0\x01\x01\x01\xcc\0\x04" + socket.inet_aton("10.1.1.1")
    cdp = b"\x02\xb4\0\0" + t(1, b"SW2") + t(6, b"cisco WS-C2960") + t(2, addr)
    f = bytes.fromhex("01000ccccccc") + b"\0\x01\x02\x03\x04\x05" + struct.pack("!H", len(cdp) + 8) + bytes.fromhex("aaaa0300000c2000") + cdp
    h = parse(f)
    assert (h.protocol, h.name, h.model, h.ip) == ("CDP", "SW2", "cisco WS-C2960", "10.1.1.1")

    def m(k, v):
        return struct.pack("!HH", k, len(v)) + v
    h = parse(udp_frame("4c:5e:0c:00:00:01", 5678, 5678, b"\0\0\0\0" + m(5, b"MikroTik") + m(12, b"CRS326"), "192.168.88.1"))
    assert (h.protocol, h.name, h.model, h.ip) == ("MNDP", "MikroTik", "CRS326", "192.168.88.1")
    arp = b"\xff" * 6 + b"\0\xe0\xfc\0\0\x01" + b"\x08\x06\0\x01\x08\0\x06\x04\0\x01" + b"\0\xe0\xfc\0\0\x01" + socket.inet_aton("192.168.1.253") + b"\0" * 10
    assert parse(arp).ip == "192.168.1.253"
    h = parse(udp_frame("00:e0:0f:00:00:01", 68, 67, dhcp_request("00:e0:0f:00:00:01", 1, "BDCOM")))
    assert h.wants_dhcp and h.model == "BDCOM"


def test_garbage_never_raises():
    rnd = random.Random(1)
    base = [lldp_frame("fc:75:16:00:00:01", "a", "b", "1.1.1.1"), udp_frame("00:e0:0f:00:00:01", 68, 67, dhcp_request("00:e0:0f:00:00:01", 1, "x")),
            bytes.fromhex("01000ccccccc") + b"\0" * 6 + b"\0\x30" + bytes.fromhex("aaaa0300000c2000") + b"\0" * 30]
    for _ in range(6000):
        b = bytearray(rnd.choice(base))
        for _ in range(rnd.randint(1, 8)):
            b[rnd.randrange(12, len(b))] = rnd.randrange(256)
        parse(bytes(b[: rnd.randint(0, len(b))]))


def test_identify():
    assert "Huawei" in vendor_of("00:e0:fc:11:22:33") and "D-Link" in vendor_of("fc:75:16:00:00:01")
    assert "rastgele" in vendor_of("02:00:00:00:00:01") and vendor_of("bozuk") == ""
    for text, pid in [("DGS-1510-28X", "dlink_dgs1510"), ("DES-3200-28 Fast Ethernet", "dlink_des3200"), ("D-Link", "dlink"), ("SSH-2.0-HUAWEI-1.5", "huawei"), ("Huawei CE6851", "huawei_ce"),
                      ("SSH-2.0-Comware-7.1.045", "hp_comware"), ("HP J9776A 2530-24G", "hp_procurve"), ("Shanghai Baud Data", "bdcom"), ("Intel", "")]:
        assert guess_profile(text) == pid, text


def test_helper_ips_do_not_hit_factory_addresses():
    for hosts in groups().values():
        h = helper_ip([f.ip for f in hosts])
        assert str(h.ip) not in {f.ip for f in FACTORY}


# --- DHCP -----------------------------------------------------------------------
M = "00:e0:0f:00:00:0%d"


def test_dhcp_pool_rules():
    p = LeasePool(IPv4Interface("192.168.250.1/24"), size=2)
    offer = parse_dhcp(p.handle(dhcp_request(M % 1, 1, "x")))
    ip = p.leases[M % 1].ip
    assert offer.type == 2 and offer.options[1] == b"\xff\xff\xff\0" and 3 not in offer.options and 6 not in offer.options
    assert parse_dhcp(p.handle(dhcp_request(M % 1, 3, "x", want=ip, server="192.168.250.1"))).type == 5 and p.leases[M % 1].confirmed
    assert parse_dhcp(p.handle(dhcp_request(M % 2, 3, "x", want="10.0.0.9"))).type == 6  # başka ağdan kalma adres
    p.handle(dhcp_request(M % 2, 1, "x"))
    assert p.handle(dhcp_request(M % 3, 1, "x")) is None  # havuz doldu
    assert not p.foreign and p.handle(b"cop" * 200) is None
    p.handle(dhcp_request(M % 1, 3, "x", want="10.0.0.9", server="10.0.0.1"))
    assert p.foreign == "10.0.0.1"


def test_dhcp_server_over_udp_stops_on_foreign_server():
    got = []
    srv = DhcpServer(LeasePool(IPv4Interface("127.0.0.1/24")), port=0, client_port=9, on_lease=got.append)
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent = []
    srv._s = type("S", (), {"recvfrom": srv._s.recvfrom, "close": srv._s.close, "sendto": lambda self, d, a: sent.append((d, a))})()
    to = ("127.0.0.1", srv.port)
    c.sendto(dhcp_request(M % 1, 1, "BDCOM"), to)
    time.sleep(0.8)
    c.sendto(dhcp_request(M % 1, 3, "BDCOM", want="127.0.0.100", server="127.0.0.1"), to)
    time.sleep(0.8)
    assert [x.ip for x in got] == ["127.0.0.100"] and {a for _, a in sent} <= {("255.255.255.255", 9)}
    c.sendto(dhcp_request(M % 2, 3, "x", want="10.0.0.9", server="10.0.0.1"), to)
    time.sleep(0.8)
    assert not srv.running and "10.0.0.1" in srv.stopped_because


def test_dhcp_port_conflict_is_explained():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        with pytest.raises(AppError, match="kullanılamıyor"):
            DhcpServer(LeasePool(IPv4Interface("127.0.0.1/24")), port=s.getsockname()[1])


def test_dhcp_refused_on_real_network():
    for gw, ip in ((True, False), (False, True)):
        with pytest.raises(AppError, match="çalışan bir ağa"):
            refuse_if_real_network(gw, ip, "Ethernet")
    refuse_if_real_network(False, False, "Ethernet")


# --- konsol ---------------------------------------------------------------------
class FakePort:
    def __init__(self, reply):
        self.reply, self.buf = reply, b""

    def write(self, b):
        self.buf += self.reply

    def flush(self): ...
    def close(self): ...

    @property
    def in_waiting(self):
        return len(self.buf)

    def read(self, n):
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def test_detect_baud():
    def opener(name, baud):
        return FakePort(b"\r\n<HUAWEI>" if baud == 115200 else bytes([0xF8, 0x80, 0xE0, 0x9C, 0xFE, 0x81]))
    assert detect_baud("COM3", opener, 0.1) == 115200
    with pytest.raises(ConsoleSilent):
        detect_baud("COM3", lambda n, b: FakePort(b""), 0.05)
    with pytest.raises(ConsoleGarbled):
        detect_baud("COM3", lambda n, b: FakePort(b"\xf8\x80\xe0\x9c\xfe"), 0.05)


def test_com_port_errors(monkeypatch):
    with pytest.raises(SerialPortError, match="bulunamadı"):
        open_port("COM99", 9600)
    import serial
    def busy(*a, **k):
        raise serial.SerialException("could not open port 'COM3': PermissionError(13, 'Access is denied.', None, 5)")
    monkeypatch.setattr("app.transport.serial_link.serial.serial_for_url", busy)
    with pytest.raises(SerialPortError, match="başka bir program"):
        open_port("COM3", 9600)


# --- uçtan uca -------------------------------------------------------------------
class Bench:
    def __init__(self, tmp):
        self.lab = SimLab()
        self.paths = DataPaths(tmp)
        setup_logging(self.paths.log_file)
        self.svc = DeviceService(self.paths, DeviceStore(self.paths.db), MemoryCredentials(), REG)
        self.ch = ChangeService(self.svc, BackupStore(self.paths.backups), simulation=True)
        self.ch.reconnect_seconds = 4
        self.setup = SetupService(self.ch, self.lab)

    def add(self, profile, host, port, proto, user="", pw=""):
        d = self.svc.save(Device(id="", name="yeni", host=host, port=port, protocol=Protocol(proto), profile_id=profile, username=user), pw, blank_password=not pw)
        return d, self.svc.refresh(d)

    def install(self, d, ip, **kw):
        a = dict(hostname=SetHostname(name="YENI-SW"), user=AdminUser(username="yonetici", password="Gizli12345"), ssh=True,
                 address=ManagementIp(address=ip, gateway=ip.split("/")[0].rsplit(".", 1)[0] + ".1", vlan=kw.pop("vlan", 1)), join=True) | kw
        return self.setup.run(d, self.setup.plan(d, **a).token)


@pytest.fixture
def bench(tmp_path):
    b = Bench(tmp_path)
    yield b
    b.lab.close()


@pytest.mark.parametrize("com,kind,pw", [("SIM-COM7", "huawei", "Konsol12345"), ("SIM-COM8", "hp_procurve", "")])
def test_console_setup(bench, com, kind, pw):
    d, live = bench.add(kind, com, 1, "serial", pw=pw)
    assert live.error is None, live.error.detail
    dev = getattr(bench.lab, {"huawei": "huawei", "hp_procurve": "hp"}[kind])
    r = bench.install(d, "127.0.31.5/24")
    assert r.ok, r
    assert [s.state for s in r.steps] == ["ok"] * len(r.steps)
    assert dev.startup.hostname == "YENI-SW" and dev.startup.svis == {1: ["127.0.31.5/24"]} and dev.startup.users["yonetici"] == "Gizli12345"
    net = bench.svc.store.get(r.device_id)
    assert (net.host, net.protocol.value, net.username, net.status.value) == ("127.0.31.5", "ssh", "yonetici", "connected")
    assert len(bench.svc.store.list()) == 1  # konsol kaydı ağ kaydına dönüştü
    log = bench.paths.log_file.read_text(encoding="utf-8")
    assert "Gizli12345" not in log and (not pw or pw not in log)


def test_console_new_management_vlan_and_later_login(bench):
    d, _ = bench.add("huawei", "SIM-COM7", 1, "serial", pw="Konsol12345")
    r = bench.install(d, "127.0.32.5/24", vlan=99)
    assert r.ok and bench.lab.huawei.startup.vlans[99] == "YONETIM" and bench.lab.huawei.startup.svis == {99: ["127.0.32.5/24"]}
    _, live = bench.add("huawei", "SIM-COM7", 1, "serial", pw="Konsol12345")  # sonraki girişte artık şifre sorar
    assert live.error is None
    _, live = bench.add("huawei", "SIM-COM7", 1, "serial", pw="Yanlis12345")
    assert isinstance(live.error, AuthError)


def test_first_password_must_be_given(bench):
    _, live = bench.add("huawei", "SIM-COM7", 1, "serial")
    assert isinstance(live.error, AuthError) and "yeni bir konsol şifresi" in live.error.detail


def test_console_left_in_config_mode(bench):
    import serial
    from app.transport.serial_link import VIRTUAL
    p = serial.serial_for_url(VIRTUAL["SIM-COM8"], timeout=0.5)
    for ln in (b"\r", b"\r", b"configure terminal\r", b"vlan 1\r"):
        p.write(ln)
        time.sleep(0.15)
    p.close()
    _, live = bench.add("hp_procurve", "SIM-COM8", 1, "serial")
    assert live.error is None and len(live.state.ports) == 28


def test_factory_ip_flow(bench):
    disc = Discovery(bench.lab)
    disc.scan("1")
    _wait(lambda: "scan" in disc.view().done)
    f = disc.view().found[0]
    assert f.ip == DLINK_IP and f.profile_id == "dlink"
    d, live = bench.add("dlink", f.ip, f.services["Telnet"], "telnet")
    assert live.error is None
    r = bench.install(d, "127.0.33.5/24")
    assert r.ok, r
    assert bench.lab.dlink.startup.users == {"yonetici": "Gizli12345"} and bench.lab.dlink.startup.gateway == "127.0.33.1"
    assert bench.svc.store.get(d.id).host == "127.0.33.5" and bench.lab.leftovers()


def test_listen_and_dhcp_flow(bench):
    disc = Discovery(bench.lab)
    disc.listen("1", seconds=2.6)
    _wait(lambda: "listen" in disc.view().done)
    by = {n.profile_id: n for n in disc.view().neighbors}
    assert by["bdcom"].wants_dhcp and next(n for k, n in by.items() if k.startswith("dlink")).ips == [DLINK_IP]
    disc.start_dhcp("1")
    _wait(lambda: disc.view().leases and disc.view().leases[0].services)
    n = disc.view().leases[0]
    assert n.profile_id == "bdcom"
    d, live = bench.add("bdcom", n.ips[0], n.services["Telnet"], "telnet", "admin", "admin")
    assert live.error is None
    r = bench.install(d, "127.0.34.5/24")
    assert r.ok and bench.lab.bdcom.startup.svis == {1: ["127.0.34.5/24"]}
    disc.stop_dhcp()
    assert disc.view().dhcp == "off"


def test_unreachable_setup_is_not_saved(bench):
    d, _ = bench.add("dlink", DLINK_IP, bench.lab.net["dlink"].port, "telnet")
    r = bench.install(d, "10.77.0.5/24")
    assert not r.ok and r.outcome.kind == "unreachable" and bench.lab.dlink.save_count == 0


def test_stale_token(bench):
    d, _ = bench.add("dlink", DLINK_IP, bench.lab.net["dlink"].port, "telnet")
    with pytest.raises(AppError, match="geçerli değil"):
        bench.setup.run(d, "x")


def _wait(cond, seconds=8):
    end = time.time() + seconds
    while not cond():
        assert time.time() < end, "zaman aşımı"
        time.sleep(0.05)


# --- eksik ortam: hiçbir araç çökmez ------------------------------------------------
@pytest.mark.parametrize("admin,npcap,expect", [(False, False, {"listen": NpcapMissing, "scan": NeedsAdmin, "dhcp": NeedsAdmin}),
                                                (True, False, {"listen": NpcapMissing}), (False, True, {"scan": NeedsAdmin, "dhcp": NeedsAdmin})])
def test_missing_windows_pieces(tmp_path, monkeypatch, admin, npcap, expect):
    import app.provisioning.lab as lab
    monkeypatch.setattr(lab.sys, "platform", "win32")
    monkeypatch.setattr(lab, "is_admin", lambda: admin)
    monkeypatch.setattr(lab, "has_npcap", lambda: npcap)
    w = WindowsLab(tmp_path)
    disc = Discovery(w)
    for tool, start in (("listen", disc.listen), ("scan", disc.scan), ("dhcp", disc.start_dhcp)):
        why = w.blocked(tool)
        assert type(why) is expect.get(tool, type(None))
        if why:
            start("1")
            assert type(disc.view().error) is type(why) and not disc.view().busy


def test_broken_adapter_or_lab_becomes_message(bench, monkeypatch):
    disc = Discovery(bench.lab)
    disc.scan("999")
    assert "bulunamadı" in disc.view().error.detail
    monkeypatch.setattr(bench.lab, "scan", lambda *a: 1 / 0)
    disc.scan("1")
    _wait(lambda: disc.view().error is not None and not disc.view().busy)
    monkeypatch.undo()
    disc.scan("1")  # sonraki deneme etkilenmez
    _wait(lambda: "scan" in disc.view().done)


def test_temp_ip_journal(tmp_path, monkeypatch):
    """Geçici adres, komuttan ÖNCE günlüğe yazılır; DHCP kullanan kart eski hâline döner."""
    import app.platform_win.temp_net as tn
    from app.platform_win.adapters import Adapter
    calls, j = [], tmp_path / "j.json"
    monkeypatch.setattr(tn.TempNet, "_require_admin", staticmethod(lambda: None))
    monkeypatch.setattr(tn.TempNet, "_wait_ready", staticmethod(lambda ip: None))
    monkeypatch.setattr(tn, "netsh", lambda *a: calls.append((a, j.exists())))
    a = Adapter("12", "Ethernet", dhcp=True)
    monkeypatch.setattr(tn, "list_adapters", lambda: [Adapter("12", "Ethernet", dhcp=False)])
    t = tn.TempNet(j)
    t.add_ip(a, IPv4Interface("127.0.0.1/8"))
    assert all(existed for _, existed in calls) and any("dhcpstaticipcoexistence=enabled" in c for c, _ in calls)
    assert tn.TempNet(j).leftovers() == ["Ethernet: 127.0.0.1/8"]  # çökme sonrası yeni örnek de görür
    calls.clear()
    assert t.clean() == [] and not j.exists()
    flat = [" ".join(c) for c, _ in calls]
    assert any("delete address" in c for c in flat) and any("source=dhcp" in c for c in flat)
    t.add_ip(a, IPv4Interface("203.0.113.9/24"))
    assert t.leftovers() == []  # yeniden başlatma silmiş: kayıt kendiliğinden düşer


def test_windows_only_calls_fail_politely(tmp_path):
    if sys.platform == "win32":
        pytest.skip("Windows dışı davranış")
    w = WindowsLab(tmp_path)
    for tool in ("listen", "scan", "dhcp"):
        assert "Windows" in w.blocked(tool).detail
    assert w.clean() == [] and isinstance(w.adapters(), list) and isinstance(w.com_ports(), list)
    assert os.path.isdir(tmp_path)


# --- Windows tarafının karar mantığı (netsh ve ağ sahte) ------------------------------
class FakeNet:
    def __init__(self):
        self.ips, self.fire = set(), False

    def add_ip(self, a, ip):
        self.ips.add(str(ip))

    def drop_ip(self, ip):
        self.ips.discard(ip)

    def own_ips(self):
        return {i.split("/")[0] for i in self.ips}

    def allow_dhcp(self):
        self.fire = True

    def clean(self, only=""):
        self.fire = False
        return []


@pytest.fixture
def winlab(tmp_path, monkeypatch):
    import app.provisioning.lab as lab
    from app.platform_win.adapters import Adapter
    w = WindowsLab(tmp_path)
    w.net = FakeNet()
    w.card = Adapter("12", "Ethernet", up=True, dhcp=True)
    monkeypatch.setattr(lab, "_all_ips", lambda: [("Ethernet", w.card.ips), ("Wi-Fi", [IPv4Interface("192.168.1.55/24")])])
    monkeypatch.setattr(w, "blocked", lambda tool: None)
    return w


def test_scan_skips_wifi_network_and_keeps_only_useful_ip(winlab, monkeypatch):
    import app.provisioning.lab as lab
    from app.discovery.factory_ips import Found
    asked = []

    def probe(ip, source=""):
        asked.append((ip, source))
        return Found(ip, services={"Telnet": 23}) if ip == "10.90.90.90" else None
    monkeypatch.setattr(lab, "probe", probe)
    found, skipped = winlab.scan(winlab.card, lambda t: None)
    assert [f.ip for f in found] == ["10.90.90.90"] and "192.168.1.x" in skipped[0]
    assert not any(ip.startswith("192.168.1.") for ip, _ in asked)  # Wi-Fi'daki gerçek cihazlara dokunulmaz
    assert all(src.rsplit(".", 1)[0] == ip.rsplit(".", 1)[0] for ip, src in asked)
    assert winlab.net.ips == {"10.90.90.247/24"}


def test_reach_neighbor_outside_own_network(winlab, monkeypatch):
    import app.provisioning.lab as lab
    from app.discovery.factory_ips import Found
    monkeypatch.setattr(lab, "probe", lambda ip, source="": Found(ip, services={"SSH": 22}))
    assert winlab.reach(winlab.card, "172.20.5.7").ip == "172.20.5.7" and winlab.net.ips == {"172.20.5.247/24"}
    with pytest.raises(AppError, match="başka bir bağlantısında"):
        winlab.reach(winlab.card, "192.168.1.9")


def test_dhcp_start_rules(winlab, monkeypatch):
    import app.provisioning.lab as lab
    started = []
    monkeypatch.setattr(lab, "DhcpServer", lambda *a, **k: started.append(a) or "sunucu")
    monkeypatch.setattr(lab, "find_other_server", lambda *a: "10.0.0.1")
    with pytest.raises(AppError, match="zaten bir DHCP"):
        winlab.start_dhcp(winlab.card, print)
    assert not started and not winlab.net.ips and not winlab.net.fire
    monkeypatch.setattr(lab, "find_other_server", lambda *a: "")
    winlab.net.ips.add("10.90.90.247/24")  # taramadan kalan kendi adresimiz "gerçek ağ" sayılmaz
    winlab.card.ips = [IPv4Interface("10.90.90.247/24"), IPv4Interface("169.254.3.4/16")]
    assert winlab.start_dhcp(winlab.card, print) == "sunucu" and winlab.net.fire
    winlab.card.ips.append(IPv4Interface("172.16.0.9/24"))
    with pytest.raises(AppError, match="çalışan bir ağa"):
        winlab.start_dhcp(winlab.card, print)


def test_find_other_dhcp_server():
    import threading
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind(("127.0.0.1", 0))
        pool = LeasePool(IPv4Interface("127.0.0.1/24"))

        def serve():
            data, addr = other.recvfrom(2048)
            other.sendto(pool.handle(data), addr)
        threading.Thread(target=serve, daemon=True).start()
        assert find_other_server("127.0.0.1", wait=2, port=0, to=other.getsockname()) == "127.0.0.1"
        assert find_other_server("127.0.0.1", wait=0.2, port=0, to=other.getsockname()) == ""


# --- web -------------------------------------------------------------------------
@pytest.fixture
def web(bench):
    from fastapi.testclient import TestClient

    from app.web.server import create_app

    def make(lab):
        c = TestClient(create_app(bench.svc, "k", changes=bench.ch, lab=lab), base_url="http://127.0.0.1:9")
        c.get("/giris?anahtar=k")
        return c
    return make


def test_pages_when_everything_is_missing(web, tmp_path, monkeypatch):
    """Npcap, yetki, kart ve COM port yokken sayfalar açılır ve nedenini söyler."""
    import app.provisioning.lab as lab
    c = web(WindowsLab(tmp_path / "w"))
    monkeypatch.setattr(lab.sys, "platform", "win32")
    for name, value in (("is_admin", False), ("has_npcap", False), ("list_adapters", []), ("list_com_ports", [])):
        monkeypatch.setattr(lab, name, lambda *a, v=value: v)
    t = c.get("/ilk-kurulum").text
    for text in ("Npcap eksik", "Yönetici yetkisi yok", "Yönetici olarak yeniden başlat", "Kablolu ağ kartı bulunamadı", "/ilk-kurulum/konsol"):
        assert text in t
    assert "COM port bulunamadı" in c.get("/ilk-kurulum/konsol").text
    for a in ("dinle", "tara", "dhcp", "dinlemeyi-durdur", "dhcp-durdur", "temizle", "ulas"):
        assert c.post(f"/ilk-kurulum/{a}", data={"adapter": "1", "ip": "x"}).status_code == 200, a
    assert "COM port seçin" in c.post("/baglan-ilk", data={"protocol": "serial", "profile_id": "huawei"}).text
    monkeypatch.undo()
    assert "Yönetici izni verilmedi" in c.post("/yonetici").text
    assert c.get("/").status_code == 200


def test_web_connect_leaves_no_trace_on_failure(web, bench):
    c = web(bench.lab)
    data = {"protocol": "serial", "host": "SIM-COM7", "baud": "auto", "profile_id": "huawei"}
    assert "yeni bir konsol şifresi" in c.post("/baglan-ilk", data=data).text and not bench.svc.store.list()
    assert "gerçek COM port açılmaz" in _simulation(bench, c, data | {"host": "COM3"})
    ids = []
    for _ in range(2):  # yeniden deneme çift kayıt oluşturmaz
        r = c.post("/baglan-ilk", data=data | {"password": "Konsol12345"})
        assert r.status_code == 204
        ids.append(r.headers["HX-Redirect"])
    assert len(bench.svc.store.list()) == 1
    page = ids[-1]
    assert c.get(page).status_code == 200
    assert "fabrika girişiyle" in c.post(page + "/onizle", data={"ip": "127.0.36.5", "prefix": "24"}).text
    r = c.post(page + "/onizle", data={"ip": "127.0.36.5", "prefix": "24", "username": "yonetici", "password": "Gizli12345", "password2": "Gizli12345", "ssh": "1"})
    assert "Onayla ve kur" in r.text and "Gizli12345" not in r.text
    dev = bench.svc.store.list()[0].id
    form = c.get(f"/cihaz/{dev}/duzenle").text
    assert 'value="serial"' in form and 'value="9600"' in form


def _simulation(bench, c, data):
    bench.svc.loopback_only = True
    try:
        return c.post("/baglan-ilk", data=data).text
    finally:
        bench.svc.loopback_only = False


# --- IP'siz kurulum ----------------------------------------------------------------
@pytest.mark.parametrize("kind,com,pw", [("huawei", "SIM-COM7", "Konsol12345"), ("hp_procurve", "SIM-COM8", "")])
def test_console_setup_without_ip(bench, kind, com, pw):
    from app.core.intents import AdminUser, SetHostname
    from pydantic import SecretStr
    d, live = bench.add(kind, com, 1, "serial", pw=pw)
    assert live.error is None, live.error.detail
    dev = getattr(bench.lab, {"huawei": "huawei", "hp_procurve": "hp"}[kind])
    before = dict(dev.startup.svis)
    sp = bench.setup.plan(d, hostname=SetHostname(name="IPSIZ-SW"), user=AdminUser(username="yonetici", password=SecretStr("Gizli12345")), ssh=False, address=None)
    assert not any(i.kind == "mgmt_ip" for i in sp.intents)
    r = bench.setup.run(d, sp.token)
    assert r.ok, r
    assert dev.startup.hostname == "IPSIZ-SW" and dev.startup.svis == before and "yonetici" in dev.startup.users
    assert r.device_id == d.id and [x.protocol.value for x in bench.svc.store.list()] == ["serial"]  # ağ kaydı uydurulmaz
    assert not bench.svc.store.get(d.id).unsaved
    assert bench.svc.refresh(bench.svc.store.get(d.id)).error is None


def test_setup_without_ip_and_without_anything(bench):
    d, _ = bench.add("hp_procurve", "SIM-COM8", 1, "serial")
    with pytest.raises(AppError, match="Değiştirilecek bir şey"):
        bench.setup.plan(d, hostname=None, user=None, ssh=False, address=None)
    assert bench.setup.pending(d.id) is None


def test_web_setup_without_ip(web, bench):
    c = web(bench.lab)
    page = c.post("/baglan-ilk", data={"protocol": "serial", "host": "SIM-COM8", "baud": "auto", "profile_id": "hp_procurve"}).headers["HX-Redirect"]
    assert 'value="noip"' in c.get(page).text
    assert "Değiştirilecek bir şey" in c.post(page + "/onizle", data={"mode": "noip"}).text
    t = c.post(page + "/onizle", data={"mode": "noip", "name": "DEPO-SW", "ssh": "1", "ip": "bozuk"}).text  # gizli alanlar yok sayılır
    assert "Yönetici şifresi belirlenmedi" in t and "Onayla ve kur" in t and "ip address" not in t and "ssh" not in t.split('<pre class="cli">')[1].split("</pre>")[0]
    token = re.search(r'name="onay" value="([^"]+)"', t)[1]
    t = c.post(page + "/uygula", data={"onay": token}).text
    assert "Switch kuruldu" in t and "Yönetim IP&#39;si verilmedi" in t and bench.lab.hp.startup.hostname == "DEPO-SW"


def test_theme_is_remembered(web, bench):
    c = web(bench.lab)
    assert 'data-theme="auto"' in c.get("/").text
    assert c.post("/tema", data={"theme": "dark"}).status_code == 204
    assert c.post("/tema", data={"theme": '"><script>'}).status_code == 204
    assert 'data-theme="dark"' in web(bench.lab).get("/").text  # uygulama yeniden açılınca da
    (bench.paths.root / "ayarlar.json").write_text("bozuk", encoding="utf-8")
    assert 'data-theme="auto"' in web(bench.lab).get("/").text


def test_status_bar_follows_device(web, bench):
    c = web(bench.lab)
    page = c.post("/baglan-ilk", data={"protocol": "serial", "host": "SIM-COM8", "baud": "auto", "profile_id": "hp_procurve"}).headers["HX-Redirect"]
    dev = page.rsplit("/", 1)[1]
    bar = c.get(f"/cihaz/{dev}").text.split('id="status"')[1].split("</div>")[0]
    assert "Konsol" in bar and "badge connected" in bar
    r = c.post(f"/cihaz/{dev}/baglan", headers={"HX-Request": "true"}).text
    assert 'hx-swap-oob="true"' in r
    assert 'data-count="connected">1<' in c.get("/").text
