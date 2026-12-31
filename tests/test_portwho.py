"""Porta takılı cihazın markası, modeli ve türü."""
from __future__ import annotations

import socket
import struct
import threading
import time

import pytest

from app.core.models import Device, Neighbor
from app.discovery import whois
from app.discovery.whois import Clues, conclude, parse_netbios, parse_onvif, parse_txt, parse_upnp
from app.services.portwho import PortWho, neighbor
from app.services.snmp import Snmp
from app.simulator import fleet
from test_web import add, login, web  # noqa: F401

HIK, DELL, HP, ESP, RANDOM = "44:19:b6:01:02:03", "f8:b1:56:01:02:03", "00:1b:78:01:02:03", "24:0a:c4:01:02:03", "da:a1:19:01:02:03"


@pytest.mark.parametrize("mac,clues,want", [
    (HIK, Clues(ports={80, 554}, onvif={"name": "HIKVISION DS-2CD1043G0-I", "hardware": "DS-2CD1043G0-I"}), ("IP kamera", "Hikvision", "DS-2CD1043G0-I", False)),
    (HIK, Clues(onvif={"name": "NVR", "hardware": "DS-7608NI-K2"}), ("Kayıt cihazı (NVR/DVR)", "Hikvision", "DS-7608NI-K2", False)),
    (HIK, Clues(ports={554}), ("IP kamera", "Hikvision", "", True)),
    (HP, Clues(ports={80, 9100}, snmp="HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT", printer="HP LaserJet MFP M227fdn"), ("Yazıcı", "HP", "LaserJet MFP M227fdn", False)),
    (HP, Clues(ports={139, 445}, netbios="SATIS-3"), ("Bilgisayar", "HP", "", True)),
    (HP, Clues(ports={9100}), ("Yazıcı", "HP", "", True)),
    (HP, Clues(snmp="ProCurve J9146A Switch 2910al-24G-PoE+, revision W.15.14"), ("Switch", "HP", "J9146A", False)),
    (DELL, Clues(), ("Bilgisayar", "Dell", "", True)),
    (ESP, Clues(), ("Akıllı ev cihazı", "Espressif", "", True)),
    (ESP, Clues(upnp={"manufacturer": "TP-Link", "modelName": "Archer C6", "deviceType": "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}), ("Modem veya router", "TP-Link", "Archer C6", False)),
    (ESP, Clues(mdns={"ty": "Brother HL-L2350DW series"}, ports={631}), ("Yazıcı", "Brother", "HL-L2350DW series", False)),
    (DELL, Clues(snmp="Yealink SIP-T46S 66.85.0.5"), ("IP telefon", "Yealink", "SIP-T46S", False)),
    (RANDOM, Clues(), ("Telefon, tablet veya bilgisayar", "", "", True)),
])
def test_kind_brand_and_model(mac, clues, want):
    i = conclude(mac, "192.168.1.9", clues)
    assert (i.kind, i.brand, i.model, i.guess) == want, i


def test_poe_is_a_hint_only_when_nothing_else_is_known():
    i = conclude("fc:ff:fe:01:02:03", "", Clues(), poe=True)
    assert i.kind == "Kamera, telefon veya access point olabilir" and i.guess and not i.brand
    assert conclude("fc:ff:fe:01:02:03", "", Clues()).kind == ""
    assert conclude(DELL, "", Clues(), poe=True).kind == "Bilgisayar"


def test_replies_are_parsed():
    assert parse_onvif("<d:Scopes>onvif://www.onvif.org/type/video onvif://www.onvif.org/name/Dahua%20IPC onvif://www.onvif.org/hardware/IPC-HDW1230</d:Scopes>") == {"name": "Dahua IPC", "hardware": "IPC-HDW1230"}
    assert parse_onvif("<x/>") == {}
    assert parse_upnp("<manufacturer>LG</manufacturer><modelName>55UK6100</modelName>") == {"manufacturer": "LG", "modelName": "55UK6100"}
    txt = b"\x17ty=HP LaserJet Pro M404" + b"\x09md=Kasa X" + b"\xffmodel=yarim"
    assert parse_txt(txt) == {"ty": "HP LaserJet Pro M404", "md": "Kasa X"}
    names = b"".join(n.ljust(15).encode() + bytes([t]) + struct.pack("!H", f) for n, t, f in (("OFIS", 0, 0x8400), ("MUHASEBE", 0, 0x0400), ("MUHASEBE", 0x20, 0x0400)))
    assert parse_netbios(bytes(56) + b"\x03" + names) == ("MUHASEBE", "OFIS")
    for cut in range(0, 100, 7):
        parse_netbios((bytes(56) + b"\x03" + names)[:cut])


def test_questions_over_real_sockets(monkeypatch):
    """ONVIF ve UPnP yanıtlayan sahte cihaz; tanıtım dosyası yalnızca cihazın kendisinden okunur."""
    web = socket.create_server(("127.0.0.1", 0))
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))

    def serve():
        data, who = udp.recvfrom(9000)
        assert b"ssdp:discover" in data
        udp.sendto(b"HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.1/x.xml\r\n\r\n", who)
        udp.sendto(f"HTTP/1.1 200 OK\r\nLocation: http://127.0.0.1:{web.getsockname()[1]}/d.xml\r\n\r\n".encode(), who)
        c, _ = web.accept()
        c.recv(1000)
        c.sendall(b"HTTP/1.0 200 OK\r\n\r\n<manufacturer>Vestel</manufacturer><modelName>49UB8300</modelName>")
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    real = whois._udp
    monkeypatch.setattr(whois, "_udp", lambda ip, port, data, wait=0.5, many=False: real(ip, udp.getsockname()[1], data, 0.5, many))
    assert whois.ask_upnp("127.0.0.1") == {"manufacturer": "Vestel", "modelName": "49UB8300"}
    assert whois.fetch("127.0.0.1", "http://192.0.2.1/x") == whois.fetch("127.0.0.1", "file:///etc/passwd") == ""
    web.close()
    udp.close()


def test_silent_device_does_not_hold_the_card():
    t = time.monotonic()
    c = whois.ask_all("127.0.0.77", Snmp(1).describe)
    assert time.monotonic() - t < 6 and not c.onvif and not c.upnp and not c.printer


def done(w, macs, **kw):
    end = time.time() + 5
    while time.time() < end:
        got, busy = w.of(macs, **kw)
        if not busy:
            return got
        time.sleep(0.02)
    raise AssertionError("bitmedi")


def test_ip_comes_from_our_own_table_first():
    asked, table = [], {}
    w = PortWho(list, ask=lambda ip, mac: asked.append(ip) or Clues(), arp=lambda: table, stir=lambda: table.update({"192.168.1.40": HIK}), nets=lambda: ["192.168.1.0/24"])
    # Başka tesisin switch'i aynı bloktan bir adres bildiriyor: ona güvenilmez, kendi ağımızda aranır
    assert done(w, [HIK], arp={"192.168.1.99": HIK})[0].ip == "192.168.1.40" and asked == ["192.168.1.40"]
    assert done(w, [DELL], arp={"10.5.0.7": DELL})[0].ip == "10.5.0.7"
    assert done(w, [HP], arp={"8.8.8.8": HP})[0].ip == ""  # genel adrese soru gönderilmez
    done(w, [HIK])
    assert asked.count("192.168.1.40") == 1  # sonuç saklanır
    w.of([HIK], again=True)
    done(w, [HIK])
    assert asked.count("192.168.1.40") == 2


def test_network_is_not_stirred_during_a_loop():
    stirred = []
    w = PortWho(list, ask=lambda ip, mac: Clues(), arp=dict, stir=lambda: stirred.append(1), nets=lambda: ["192.168.1.0/24"])
    i = done(w, [DELL], calm=False)[0]
    assert not stirred and "IP adresi bulunamadığı" in i.note and i.brand == "Dell"


def test_known_switch_and_neighbours():
    d = Device(id="x", name="Kat-2", host="10.0.0.2", port=22, protocol="ssh", profile_id="dlink", username="a", mac="00:11:22:33:44:00", model="DGS-3120-24TC")
    w = PortWho(lambda: [d], ask=lambda ip, mac: Clues(), arp=dict, stir=lambda: None, nets=list)
    i = done(w, ["00:11:22:33:44:05"])[0]
    assert (i.kind, i.brand, i.model, i.name, i.device_id) == ("Switch", "D-Link", "DGS-3120-24TC", "Kat-2", "x")
    n = neighbor(Neighbor(port="1", name="AP-1", chassis="78:8a:20:00:00:01", model="UAP-AC-Pro", ip="10.0.0.9"), [d])
    assert (n.kind, n.brand, n.model, n.guess) == ("Access point", "Ubiquiti", "UAP-AC-Pro", False)
    n = neighbor(Neighbor(port="24", name="DC-SW1", chassis="00:e0:fc:13:65:00", remote_port="10GE1/0/1", model="10GE1/0/1"), [])
    assert (n.kind, n.brand, n.model, n.guess) == ("Switch veya başka bir ağ cihazı", "Huawei", "", True)
    long = "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc3)"
    assert neighbor(Neighbor(port="1", name="sw", chassis="00:e0:fc:13:65:00", model=long), []).model == "C2960X"
    assert neighbor(Neighbor(port="1", name="k2", chassis="00:11:22:33:44:00"), [d]).device_id == "x"


def test_card_shows_the_plugged_device(web):  # noqa: F811
    login(web)
    sim = fleet.procurve()
    i = add(web, sim)
    web.post(f"/cihaz/{i}/baglan")
    assert "takili" not in web.get(f"/cihaz/{i}/port?ad=4").text  # tablolar henüz okunmadı
    card = web.post(f"/cihaz/{i}/port", data={"ad": "4"}).text
    assert f'hx-get="/cihaz/{i}/port/takili"' in card
    end = time.time() + 6
    while "hx-trigger" in (t := web.get(f"/cihaz/{i}/port/takili?ad=4").text) and time.time() < end:
        time.sleep(0.05)
    assert "Hikvision DS-2CD1043G0-I" in t and "IP kamera" in t and "192.168.20." in t and "ONVIF" in t and "Tahmin" not in t, t
    assert web.get(f"/cihaz/{i}/port/takili?ad=<b>").text == ""
    assert web.post(f"/cihaz/{i}/port/takili", data={"ad": "4"}).status_code == 200
