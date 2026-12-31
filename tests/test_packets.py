"""Paket izleme: çözümleme, süzgeç, uyarılar, kaydetme ve sayfa."""
from __future__ import annotations

import socket
import struct
import time

import pytest

from app.discovery.packets import decode, hexdump, matches, pcap
from app.platform_win.adapters import Adapter
from app.services import packetwatch
from app.services.packetwatch import PacketWatch
from app.simulator import fleet
from app.simulator.netlab import SimLab, SimTraffic, arp_frame, ip_frame, lldp_frame, tcp, udp_frame
from app.provisioning.dhcp import OFFER, dhcp_request
from test_web import add, login, office, web  # noqa: F401

A, B, ME = "00:1b:78:01:02:03", "00:21:5a:04:05:06", "02:00:00:00:00:01"


def test_common_packets_are_readable():
    dns = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x05kasa1\x05local\0\0\x01\0\x01"
    p = decode(ip_frame(A, B, "10.0.0.5", "10.0.0.1", 17, struct.pack("!4H", 5000, 53, 8 + len(dns), 0) + dns), 1.5)
    assert (p.proto, p.src, p.dst, p.dport, p.info, p.cast) == ("DNS", "10.0.0.5", "10.0.0.1", 53, "Soru: kasa1.local", "tekil")
    p = decode(arp_frame(A, "10.0.0.5", "10.0.0.9"), 1)
    assert p.proto == "ARP" and "10.0.0.9 adresi kimde" in p.info and p.cast == "yayin"
    tagged = ip_frame(A, B, "10.0.0.5", "10.0.0.1", 6, tcp(40000, 443, 0x02, b""))
    p = decode(tagged[:12] + b"\x81\x00\x00\x14" + tagged[12:], 1)
    assert (p.vlan, p.proto, p.info) == (20, "HTTPS", "40000 → 443 SYN")
    assert "Kat-1" in decode(lldp_frame(A, "Kat-1", "DGS", "10.0.0.2"), 1).info
    p = decode(udp_frame(A, 68, 67, dhcp_request(A, 1)), 1)
    assert p.proto == "DHCP" and "Discover" in p.info and ("İstemci", A) in p.layers[-1][1]


def test_site_name_is_read_from_tls():
    got = []
    t = SimTraffic(lambda f, at: got.append(decode(f, at)))
    end = time.time() + 8
    while time.time() < end and not {"HTTPS", "DNS"} <= {p.proto for p in got if "www.meb.tr" in p.info}:
        time.sleep(0.05)
    t.stop()
    assert any("www.meb.tr" in p.info and p.proto == "HTTPS" for p in got) and any(p.info == "Soru: www.meb.tr" for p in got)


def test_broken_packets_do_not_raise():
    import random

    rnd = random.Random(4)
    samples = [ip_frame(A, B, "1.2.3.4", "5.6.7.8", n, tcp(1, 443, 2, b"\x16\x03\x01" + bytes(60))) for n in (1, 2, 6, 17, 58)] + [arp_frame(A, "1.1.1.1", "2.2.2.2"), lldp_frame(A, "x", "y", "1.1.1.1")]
    for _ in range(4000):
        f = bytearray(rnd.choice(samples))
        for _ in range(rnd.randrange(6)):
            f[rnd.randrange(len(f))] = rnd.randrange(256)
        decode(bytes(f[: rnd.randrange(len(f) + 1)]), 1.0)


def test_filter_words():
    p = decode(ip_frame(A, B, "10.0.0.5", "10.0.0.1", 6, tcp(40000, 443, 2, b"")), 1)
    for text in ("", "443", "10.0.0.5", "https 10.0.0.1", "00-1B-78", "!arp", "syn"):
        assert matches(p, text), text
    for text in ("44", "arp", "10.0.0.5 dns", "!443", "vlan 20"):
        assert not matches(p, text), text


def test_pcap_file_layout():
    f = arp_frame(A, "1.1.1.1", "2.2.2.2")
    data = pcap([decode(f, 1700000000.25)])
    assert struct.unpack("<IHHiIII", data[:24]) == (0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    assert struct.unpack("<IIII", data[24:40]) == (1700000000, 250000, len(f), len(f)) and data[40:] == f
    import scapy.layers.l2  # noqa: F401
    from scapy.utils import rdpcap
    from io import BytesIO
    assert rdpcap(BytesIO(data))[0].psrc == "1.1.1.1"
    assert hexdump(b"AB\0").endswith("AB.")


class Quiet:
    failure = ""

    def stop(self): ...


def watching(monkeypatch):
    lab, box = SimLab(), {}
    monkeypatch.setattr(lab, "tap", lambda card, on, every=False, on_flood=None: box.update(on=on) or Quiet())
    w = PacketWatch(lab)
    w.start("1")
    return w, box["on"], lab


def test_warnings_name_the_problem(monkeypatch):
    w, on, lab = watching(monkeypatch)
    now = time.time()
    on(arp_frame(A, "10.0.0.7", "10.0.0.1"), now)
    assert not w.notices()
    on(arp_frame(B, "10.0.0.7", "10.0.0.1"), now)
    for server in ("10.0.0.1", "192.168.1.1"):
        on(udp_frame(A, 67, 68, dhcp_request(B, OFFER), server), now)
    titles = [n.title for n in w.notices()]
    assert titles == ["IP çakışması: 10.0.0.7", "Birden çok DHCP sunucusu"]
    for _ in range(1600):
        on(arp_frame(A, "10.0.0.8", "10.0.0.1"), now)
    n = next(n for n in w.notices() if "yayın" in n.title)
    assert n.look == A and len(w.rows(n.look, 50)) == 50
    lab.close()


def test_memory_is_bounded_and_forgotten_watch_stops(monkeypatch):
    monkeypatch.setattr(packetwatch, "KEEP", 50)
    monkeypatch.setattr(packetwatch, "MAX_KEYS", 40)
    w, on, lab = watching(monkeypatch)
    for i in range(300):
        on(arp_frame(A, socket.inet_ntoa(struct.pack("!I", 0x0A000001 + i)), "10.0.0.1"), time.time())
    s = w.now
    assert len(s.packets) == 50 and s.total == 300 and len(s.talkers) <= 41 and s.held == sum(len(p.raw) for p in s.packets)
    w._asked -= packetwatch.FORGOTTEN + 1
    on(arp_frame(A, "10.0.0.1", "10.0.0.2"), time.time())
    end = time.time() + 3
    while w._tap and time.time() < end:
        time.sleep(0.02)
    assert not s.running and w._tap is None and s.total == 300
    lab.close()


def test_unplugged_card_ends_the_watch(monkeypatch):
    w, on, lab = watching(monkeypatch)
    w._tap.failure = "kart yok"
    assert w.poll().error == "kart yok" and not w.now.running
    lab.close()


def test_page(office):  # noqa: F811
    web = office
    login(web)
    t = web.get("/paket").text
    assert "İzleme başlamadı" in t and "Port aynalama" in t
    assert "Bir ağ kartı seçin" in web.post("/paket/basla", data={"adapter": "9"}).text
    assert "/paket/canli" in web.post("/paket/basla", data={"adapter": "1"}).text
    end = time.time() + 10
    while time.time() < end and "IP çakışması" not in (t := web.get("/paket/canli").text):
        time.sleep(0.2)
    assert "IP çakışması: 10.10.0.30" in t and "RTSP (kamera)" in t and "<circle" not in t
    only = web.get("/paket/canli", params={"q": "arp"}).text
    assert "adresi kimde" in only and "554 → 40000" not in only
    assert "<script" not in web.get("/paket/canli", params={"q": "<script>"}).text
    no = web.app.state.packets.rows("arp")[0].no
    t = web.get(f"/paket/ayrinti/{no}").text
    assert "Ham veri" in t and "ARP" in t and "0000  ff ff ff ff ff ff" in t
    assert "artık bellekte yok" in web.get("/paket/ayrinti/999999").text
    r = web.get("/paket/kaydet.pcap", params={"q": "arp"})
    assert r.content[:4] == b"\xd4\xc3\xb2\xa1" and ".pcap" in r.headers["content-disposition"]
    assert "Durduruldu" in web.post("/paket/durdur").text


def test_busy_ports_of_all_switches(web, monkeypatch):  # noqa: F811
    from app.services.live import LiveService

    monkeypatch.setattr(LiveService, "every", 0.3)
    login(web)
    add(web, fleet.cisco(), name="Depo")
    assert "Henüz okunmayan switch" in web.get("/paket/portlar").text
    i = web.svc.store.list()[0].id
    web.post(f"/cihaz/{i}/baglan")
    end = time.time() + 20
    while time.time() < end and "bit/sn" not in (t := web.get("/paket/portlar").text):
        time.sleep(0.3)
    assert "bit/sn" in t and f"/cihaz/{i}" in t


def test_adapter_router_is_read(monkeypatch):
    from app.platform_win import adapters

    monkeypatch.setattr(adapters, "_from_psutil", lambda: [Adapter("eth", "Ethernet", up=True)])
    monkeypatch.setattr(adapters.sys, "platform", "win32")
    monkeypatch.setattr(adapters, "_details", lambda quick: [{"Name": "Ethernet", "Desc": "x", "Index": 5, "Virtual": False, "Dhcp": "Enabled", "Gw": "192.168.1.1"}])
    a = adapters.list_adapters()[0]
    assert a.gateway and a.router == "192.168.1.1"
