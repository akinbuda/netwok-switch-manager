"""Ham Ethernet çerçevesinden cihaz bilgisi çıkarma.

Kütüphanesiz ve saf fonksiyonlardır: Npcap olmadan da test edilebilir. Ağdan
gelen veri güvenilmezdir; bozuk uzunluklar hata değil, eksik bilgi üretir.
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from typing import Iterator, Optional


@dataclass(frozen=True)
class Heard:
    mac: str
    protocol: str  # LLDP | CDP | MNDP | ARP | DHCP | STP
    name: str = ""
    model: str = ""
    ip: str = ""
    wants_dhcp: bool = False
    port: str = ""
    """Duyurunun çıktığı switch portu, yani bilgisayarın takılı olduğu yer."""


def mac_text(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def _text(b: bytes, limit: int = 120) -> str:
    t = b.decode("utf-8", "replace")
    return " ".join("".join(c if c.isprintable() else " " for c in t).split())[:limit]


def _ip(b: bytes) -> str:
    return socket.inet_ntoa(b) if len(b) == 4 and b != b"\0\0\0\0" else ""


def parse(frame: bytes) -> Optional[Heard]:
    if len(frame) < 18:
        return None
    dst, src, kind = frame[:6], frame[6:12], int.from_bytes(frame[12:14])
    body = frame[14:]
    if kind == 0x8100:  # VLAN etiketi
        kind, body = int.from_bytes(body[2:4]), body[4:]
    mac = mac_text(src)
    if kind == 0x88CC:
        return _lldp(mac, body)
    if kind == 0x0806:
        ip = _ip(body[14:18])
        return Heard(mac_text(body[8:14]) if len(body) >= 28 else mac, "ARP", ip=ip)
    if kind == 0x0800:
        return _udp(mac, body)
    if kind <= 1500:
        if dst == bytes.fromhex("01000ccccccc") and body[3:8] == bytes.fromhex("00000c2000"):
            return _cdp(mac, body[8:])
        if body[:2] == b"\x42\x42" or dst == bytes.fromhex("01000ccccccd"):
            return Heard(mac, "STP")
    return None


def _lldp(mac: str, b: bytes) -> Heard:
    name = desc = ip = port = label = ""
    i = 0
    while i + 2 <= len(b):
        head = int.from_bytes(b[i : i + 2])
        t, n = head >> 9, head & 0x1FF
        v = b[i + 2 : i + 2 + n]
        i += 2 + n
        if t == 0:
            break
        if t == 2 and v[:1] in (b"\x05", b"\x07", b"\x01"):
            port = _text(v[1:], 40)
        elif t == 4:
            label = _text(v, 40)
        elif t == 5:
            name = _text(v)
        elif t == 6:
            desc = _text(v)
        elif t == 8 and len(v) >= 6 and v[0] == 5 and v[1] == 1:
            ip = _ip(v[2:6])
    return Heard(mac, "LLDP", name, desc, ip, port=label if label and (not port or port.isdigit() and not label.isdigit()) else port)


def _tlvs(b: bytes, inclusive: bool) -> Iterator[tuple[int, bytes]]:
    i = 0
    while i + 4 <= len(b):
        t, n = struct.unpack_from("!HH", b, i)
        n = n - 4 if inclusive else n
        if n < 0:
            return
        yield t, b[i + 4 : i + 4 + n]
        i += 4 + n


def _cdp(mac: str, b: bytes) -> Heard:
    name = model = ip = port = ""
    for t, v in _tlvs(b[4:], inclusive=True):
        if t == 1:
            name = _text(v)
        elif t == 6:
            model = _text(v)
        elif t == 3:
            port = _text(v, 40)
        elif t in (2, 0x16) and not ip and len(v) >= 13 and v[4:9] == b"\x01\x01\xcc\x00\x04":
            ip = _ip(v[9:13])
    return Heard(mac, "CDP", name, model, ip, port=port)


def _udp(mac: str, b: bytes) -> Optional[Heard]:
    ihl = (b[0] & 15) * 4
    if b[9:10] != b"\x11" or len(b) < ihl + 8:
        return None
    sport, dport = struct.unpack_from("!HH", b, ihl)
    data = b[ihl + 8 :]
    if dport == 5678 and len(data) > 4:
        got = dict(_tlvs(data[4:], inclusive=False))
        model = _text(got.get(12) or got.get(8, b""))
        return Heard(mac, "MNDP", _text(got.get(5, b"")), model, _ip(got.get(17, b"")) or _ip(b[12:16]))
    if sport == 68 and dport == 67:
        p = parse_dhcp(data)
        if p is None:
            return None
        return Heard(p.mac, "DHCP", _text(p.options.get(12, b"")), _text(p.options.get(60, b"")), wants_dhcp=True)
    return None


# --- DHCP (sunucu da kullanır) ---------------------------------------------------
@dataclass(frozen=True)
class DhcpPacket:
    op: int
    xid: bytes
    flags: bytes
    mac: str
    ciaddr: str
    options: dict[int, bytes]

    @property
    def type(self) -> int:
        return (self.options.get(53) or b"\0")[0]


def parse_dhcp(b: bytes) -> Optional[DhcpPacket]:
    if len(b) < 240 or b[236:240] != b"\x63\x82\x53\x63" or b[1] != 1 or b[2] != 6:
        return None
    options: dict[int, bytes] = {}
    i = 240
    while i < len(b) and b[i] != 255:
        if b[i] == 0:
            i += 1
            continue
        if i + 1 >= len(b):
            break
        n = b[i + 1]
        options[b[i]] = b[i + 2 : i + 2 + n]
        i += 2 + n
    return DhcpPacket(b[0], b[4:8], b[10:12], mac_text(b[28:34]), _ip(b[12:16]), options)
