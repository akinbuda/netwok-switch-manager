"""Ağ paketinin özeti: kim, kime, ne. Kütüphanesiz; bozuk paket hata değil, eksik bilgi üretir."""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

from .frames import mac_text, parse, parse_dhcp

ETHER = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x88CC: "LLDP", 0x8809: "LACP", 0x888E: "802.1X", 0x9000: "Loop testi", 0x8899: "Loop testi", 0x8863: "PPPoE", 0x8864: "PPPoE"}
PORTS = {20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS",
         139: "SMB", 143: "IMAP", 161: "SNMP", 162: "SNMP", 179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 514: "Syslog", 554: "RTSP (kamera)", 587: "SMTP", 631: "Yazıcı (IPP)", 853: "DNS", 993: "IMAP",
         1433: "SQL Server", 1883: "MQTT", 1900: "SSDP", 3306: "MySQL", 3389: "Uzak masaüstü", 3702: "WS-Discovery", 5060: "SIP (telefon)", 5353: "mDNS", 5355: "LLMNR", 5678: "MNDP", 8000: "Kamera (8000)",
         8080: "HTTP", 8291: "WinBox", 8443: "HTTPS", 9100: "Yazıcı (9100)", 10001: "UBNT", 37777: "Kamera (Dahua)"}
FLAGS = ((0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"))
DHCP_KIND = {1: "Discover (adres arıyor)", 2: "Offer (adres öneriyor)", 3: "Request (adres istiyor)", 4: "Decline (adres çakışmış)", 5: "Ack (adres verildi)", 6: "Nak (adres reddedildi)", 7: "Release", 8: "Inform"}


@dataclass
class Packet:
    at: float
    size: int
    raw: bytes
    src_mac: str = ""
    dst_mac: str = ""
    vlan: int = 0
    proto: str = "Diğer"
    src: str = ""
    dst: str = ""
    sport: int = 0
    dport: int = 0
    info: str = ""
    no: int = 0
    layers: list[tuple[str, list[tuple[str, str]]]] = field(default_factory=list)

    @property
    def cast(self) -> str:
        """yayin | coklu | tekil"""
        return "yayin" if self.dst_mac == "ff:ff:ff:ff:ff:ff" else "coklu" if self.dst_mac and int(self.dst_mac[:2], 16) & 1 else "tekil"

    @property
    def a(self) -> str:
        return self.src or self.src_mac

    @property
    def b(self) -> str:
        return self.dst or self.dst_mac


def _name(b: bytes, at: int) -> str:
    out: list[str] = []
    for _ in range(40):
        if at >= len(b) or b[at] == 0:
            break
        if b[at] >= 0xC0:
            if at + 1 >= len(b):
                break
            at = (b[at] & 0x3F) << 8 | b[at + 1]
            continue
        out.append(b[at + 1 : at + 1 + b[at]].decode("ascii", "replace"))
        at += 1 + b[at]
    return "".join(c if c.isprintable() else "?" for c in ".".join(out))[:200]


def _sni(b: bytes) -> str:
    """TLS açılışındaki site adı."""
    try:
        if b[0] != 22 or b[5] != 1:
            return ""
        at = 43 + 1 + b[43]
        at += 2 + int.from_bytes(b[at : at + 2])
        at += 1 + b[at]
        end = at + 2 + int.from_bytes(b[at : at + 2])
        at += 2
        while at + 4 <= min(end, len(b)):
            kind, n = struct.unpack("!HH", b[at : at + 4])
            if kind == 0:
                size = int.from_bytes(b[at + 7 : at + 9])
                return "".join(c for c in b[at + 9 : at + 9 + size].decode("ascii", "replace") if c.isprintable())[:200]
            at += 4 + n
    except IndexError:
        pass
    return ""


def _line(b: bytes) -> str:
    first = b.split(b"\r\n", 1)[0][:160].decode("latin-1")
    return first if first.isprintable() else ""


def decode(frame: bytes, at: float, size: int = 0) -> Packet:
    p = Packet(at, size or len(frame), frame)
    if len(frame) < 14:
        return p
    p.dst_mac, p.src_mac = mac_text(frame[:6]), mac_text(frame[6:12])
    kind, body = int.from_bytes(frame[12:14]), frame[14:]
    while kind in (0x8100, 0x88A8) and len(body) >= 4:
        p.vlan, kind, body = int.from_bytes(body[:2]) & 0xFFF, int.from_bytes(body[2:4]), body[4:]
    eth = [("Kaynak MAC", p.src_mac), ("Hedef MAC", p.dst_mac), ("Tür", f"0x{kind:04x}" if kind > 1500 else "802.3")]
    if p.vlan:
        eth.append(("VLAN", str(p.vlan)))
    p.layers.append(("Ethernet", eth))
    if kind <= 1500:
        p.proto = "STP" if body[:2] == b"\x42\x42" else "CDP" if body[3:8] == bytes.fromhex("00000c2000") else "Diğer (802.3)"
        h = parse(frame)
        p.info = {"STP": "Spanning tree duyurusu"}.get(p.proto, " ".join(x for x in (h.name, h.model, h.port) if x) if h else "")
        return p
    p.proto = ETHER.get(kind, f"0x{kind:04x}")
    if kind == 0x0806:
        _arp(p, body)
    elif kind == 0x0800:
        _ip4(p, body)
    elif kind == 0x86DD and len(body) >= 40:
        p.src, p.dst = socket.inet_ntop(socket.AF_INET6, body[8:24]), socket.inet_ntop(socket.AF_INET6, body[24:40])
        p.layers.append(("IPv6", [("Kaynak", p.src), ("Hedef", p.dst), ("Atlama sınırı", str(body[7]))]))
        _inner(p, body[6], body[40:])
    elif kind == 0x88CC and (h := parse(frame)):
        p.info = " · ".join(x for x in (h.name, h.model, f"port {h.port}" if h.port else "", h.ip) if x)
    return p


def _arp(p: Packet, b: bytes) -> None:
    if len(b) < 28:
        return
    op, who, sender, asked = int.from_bytes(b[6:8]), mac_text(b[8:14]), socket.inet_ntoa(b[14:18]), socket.inet_ntoa(b[24:28])
    p.src, p.dst = sender, asked
    p.info = (f"{asked} kendini duyuruyor" if sender == asked else f"{asked} adresi kimde? {sender} soruyor") if op == 1 else f"{sender} adresi {who} cihazında"
    p.layers.append(("ARP", [("İşlem", "soru" if op == 1 else "yanıt"), ("Gönderen", f"{sender} ({who})"), ("Aranan", asked)]))


def _ip4(p: Packet, b: bytes) -> None:
    if len(b) < 20:
        return
    head, total = (b[0] & 15) * 4, int.from_bytes(b[2:4])
    p.src, p.dst = socket.inet_ntoa(b[12:16]), socket.inet_ntoa(b[16:20])
    p.layers.append(("IPv4", [("Kaynak", p.src), ("Hedef", p.dst), ("TTL", str(b[8])), ("Uzunluk", str(total)), ("Kimlik", str(int.from_bytes(b[4:6])))]))
    if int.from_bytes(b[6:8]) & 0x1FFF:
        p.info = "Bölünmüş paketin devamı"
        return
    _inner(p, b[9], b[head:max(total, head)] if total else b[head:])


def _inner(p: Packet, number: int, b: bytes) -> None:
    if number in (1, 58):
        p.proto = "ICMP"
        kind = b[0] if b else -1
        p.info = ({0: "Ping yanıtı", 3: "Hedefe ulaşılamıyor", 5: "Yönlendirme", 8: "Ping", 11: "Süre aşıldı"} if number == 1 else {128: "Ping", 129: "Ping yanıtı", 133: "Yönlendirici soruyor", 134: "Yönlendirici duyurusu",
                  135: "Komşu soruyor", 136: "Komşu yanıtı"}).get(kind, f"tür {kind}")
        p.layers.append(("ICMP", [("Tür", p.info)]))
    elif number == 6 and len(b) >= 20:
        p.sport, p.dport, seq = struct.unpack("!HHI", b[:8])
        flags = " ".join(n for bit, n in FLAGS if b[13] & bit)
        data = b[(b[12] >> 4) * 4 :]
        p.proto = PORTS.get(min(p.sport, p.dport)) or PORTS.get(max(p.sport, p.dport)) or "TCP"
        p.layers.append(("TCP", [("Portlar", f"{p.sport} → {p.dport}"), ("Bayraklar", flags), ("Sıra no", str(seq)), ("Pencere", str(int.from_bytes(b[14:16]))), ("Veri", f"{len(data)} bayt")]))
        site = _sni(data) if data[:1] == b"\x16" else _line(data) if p.proto == "HTTP" and data[:4] in (b"GET ", b"POST", b"HTTP", b"HEAD", b"PUT ") else ""
        p.info = " ".join(x for x in (f"{p.sport} → {p.dport}", flags, f"{len(data)} bayt" if data else "", site) if x)
    elif number == 17 and len(b) >= 8:
        p.sport, p.dport = struct.unpack("!HH", b[:4])
        data = b[8:]
        p.proto = PORTS.get(min(p.sport, p.dport)) or PORTS.get(max(p.sport, p.dport)) or "UDP"
        p.layers.append(("UDP", [("Portlar", f"{p.sport} → {p.dport}"), ("Veri", f"{len(data)} bayt")]))
        p.info = f"{p.sport} → {p.dport} {len(data)} bayt"
        if p.proto in ("DNS", "mDNS", "LLMNR") and len(data) > 12:
            what = _name(data, 12)
            if what:
                p.info = f"{'Yanıt' if data[2] & 0x80 else 'Soru'}: {what}"
                p.layers.append((p.proto, [("Tür", p.info.split(":")[0]), ("Ad", what)]))
        elif p.proto == "DHCP" and (d := parse_dhcp(data)):
            p.info = DHCP_KIND.get(d.type, "")
            rows = [("Mesaj", p.info), ("İstemci", d.mac)]
            for code, label in ((50, "İstenen adres"), (54, "Sunucu"), (3, "Ağ geçidi"), (12, "Cihaz adı")):
                v = d.options.get(code, b"")
                if v:
                    rows.append((label, socket.inet_ntoa(v[:4]) if code != 12 and len(v) >= 4 else v.decode("utf-8", "replace")[:80]))
            p.layers.append(("DHCP", rows))
        elif p.proto == "SSDP":
            p.info = _line(data)
    else:
        p.proto = {2: "IGMP", 47: "GRE", 50: "IPsec", 51: "IPsec", 89: "OSPF", 112: "VRRP"}.get(number, f"IP {number}")


def hexdump(b: bytes, limit: int = 1600) -> str:
    out = []
    for i in range(0, min(len(b), limit), 16):
        part = b[i : i + 16]
        out.append(f"{i:04x}  {part.hex(' '):<47}  {''.join(chr(c) if 32 <= c < 127 else '.' for c in part)}")
    return "\n".join(out) + (f"\n… {len(b) - limit} bayt daha" if len(b) > limit else "")


def pcap(packets: "list[Packet]") -> bytes:
    """Wireshark'ın açtığı dosya biçimi."""
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for p in packets:
        sec = int(p.at)
        out += [struct.pack("<IIII", sec, int((p.at - sec) * 1e6), len(p.raw), max(p.size, len(p.raw))), p.raw]
    return b"".join(out)


def matches(p: Packet, text: str) -> bool:
    """Boşlukla ayrılan her sözcük eşleşmeli: IP, MAC, protokol, port numarası, "vlan 20" ya da açıklamadaki bir sözcük."""
    words = text.lower().replace("vlan ", "vlan:").split()
    for w in words:
        if w.startswith("vlan:"):
            ok = str(p.vlan) == w[5:]
        elif w.isdigit():
            ok = int(w) in (p.sport, p.dport)
        elif w.startswith("!"):
            ok = not matches(p, w[1:]) if len(w) > 1 else True
        else:
            mac = w.replace("-", ":")
            ok = w == p.proto.lower() or w in p.src.lower() or w in p.dst.lower() or mac in p.src_mac or mac in p.dst_mac or len(w) > 2 and w in f"{p.proto} {p.info}".lower()
        if not ok:
            return False
    return True

