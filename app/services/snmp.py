"""Salt okunur SNMP v2c istemcisi: ağ keşfi ve markadan bağımsız teşhis.

Yalnızca GET, GETNEXT ve GETBULK üretir; SET kodu bilerek yoktur. v2c topluluk
adını şifresiz taşır, bu yüzden yalnızca okuma yetkili bir ad kullanılmalıdır.
"""
from __future__ import annotations

import ipaddress
import os
import select
import socket
import time
from dataclasses import dataclass
from typing import Any, Iterator, Optional, Sequence

from ..core.errors import AppError
from ..core.logging_setup import log
from ..core.models import DeviceState, Diag, MacEntry, Neighbor, Poe, PortErrors
from ..core.names import PortNames
from ..discovery.identify import guess_profile

Oid = tuple[int, ...]
MAX_HOSTS = 4096


class SnmpError(AppError):
    code = "snmp"
    title = "SNMP yanıtı alınamadı"
    hint = "Cihazda SNMP açık mı, topluluk adı doğru mu ve bilgisayarınızın adresine izin var mı kontrol edin."


# --- BER ------------------------------------------------------------------------
def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    size = bytes([n]) if n < 128 else (lambda b: bytes([0x80 | len(b)]) + b)(n.to_bytes((n.bit_length() + 7) // 8))
    return bytes([tag]) + size + body


def enc_int(v: int, tag: int = 2) -> bytes:
    return _tlv(tag, v.to_bytes(max(1, v.bit_length() // 8 + 1), signed=True))


def enc_ip(v: bytes) -> bytes:
    return _tlv(0x40, v)


def enc_oid(oid: Oid) -> bytes:
    out = bytearray([oid[0] * 40 + oid[1]])
    for n in oid[2:]:
        part = [n & 0x7F]
        while n := n >> 7:
            part.append(0x80 | (n & 0x7F))
        out += bytes(reversed(part))
    return _tlv(6, bytes(out))


def _read(b: bytes, i: int) -> tuple[int, bytes, int]:
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i : i + k])
        i += k
    if i + n > len(b):
        raise ValueError("kısa paket")
    return tag, b[i : i + n], i + n


def _dec_oid(b: bytes) -> Oid:
    out, n = [min(b[0] // 40, 2)], 0
    out.append(b[0] - out[0] * 40)
    for x in b[1:]:
        n = n << 7 | x & 0x7F
        if not x & 0x80:
            out.append(n)
            n = 0
    return tuple(out)


def _value(tag: int, b: bytes) -> Any:
    if tag in (2, 0x41, 0x42, 0x43, 0x46, 0x47):
        return int.from_bytes(b, signed=tag == 2)
    if tag == 4:
        return b
    if tag == 6:
        return _dec_oid(b)
    if tag == 0x40:
        return socket.inet_ntoa(b)
    return None  # null, noSuchObject, endOfMibView


GET, GETNEXT, RESPONSE, GETBULK = 0xA0, 0xA1, 0xA2, 0xA5


def encode(community: str, kind: int, rid: int, items: Sequence[tuple[Oid, bytes]], a: int = 0, b: int = 0) -> bytes:
    binds = b"".join(_tlv(0x30, enc_oid(o) + v) for o, v in items)
    pdu = _tlv(kind, enc_int(rid) + enc_int(a) + enc_int(b) + _tlv(0x30, binds))
    return _tlv(0x30, enc_int(1) + _tlv(4, community.encode()) + pdu)


@dataclass
class Message:
    community: str
    kind: int
    rid: int
    a: int
    b: int
    items: list[tuple[Oid, Any]]


def decode(data: bytes) -> Message:
    """Bozuk pakette ValueError."""
    try:
        _, body, _ = _read(data, 0)
        _, _ver, i = _read(body, 0)
        _, comm, i = _read(body, i)
        kind, pdu, _ = _read(body, i)
        nums, j = [], 0
        for _n in range(3):
            _, v, j = _read(pdu, j)
            nums.append(int.from_bytes(v, signed=True))
        _, binds, _ = _read(pdu, j)
        items, k = [], 0
        while k < len(binds):
            _, one, k = _read(binds, k)
            _, oid, m = _read(one, 0)
            tag, val, _ = _read(one, m)
            items.append((_dec_oid(oid), _value(tag, val)))
        return Message(comm.decode("utf-8", "replace"), kind, *nums, items)
    except (IndexError, OSError) as e:
        raise ValueError(str(e)) from e


NULL = b"\x05\x00"


def oid(text: str) -> Oid:
    return tuple(int(x) for x in text.split("."))


POE = oid("1.3.6.1.2.1.105.1.1.1")
SYS_DESCR, SYS_OBJECT, SYS_NAME = oid("1.3.6.1.2.1.1.1.0"), oid("1.3.6.1.2.1.1.2.0"), oid("1.3.6.1.2.1.1.5.0")
IF_DESCR, IF_NAME = oid("1.3.6.1.2.1.2.2.1.2"), oid("1.3.6.1.2.1.31.1.1.1.1")
IF_ERR = {"rx": oid("1.3.6.1.2.1.2.2.1.14"), "tx": oid("1.3.6.1.2.1.2.2.1.20"), "drops": oid("1.3.6.1.2.1.2.2.1.19"), "crc": oid("1.3.6.1.2.1.10.7.2.1.3")}
IF_OCTETS = {"rx": (oid("1.3.6.1.2.1.31.1.1.1.6"), oid("1.3.6.1.2.1.2.2.1.10")), "tx": (oid("1.3.6.1.2.1.31.1.1.1.10"), oid("1.3.6.1.2.1.2.2.1.16"))}
"""64 bit sayaç, yoksa 32 bit."""
BASE_PORT_IF = oid("1.3.6.1.2.1.17.1.4.1.2")
BRIDGE_MAC, BRIDGE_PORTS = oid("1.3.6.1.2.1.17.1.1.0"), oid("1.3.6.1.2.1.17.1.2.0")
FDB, QFDB = oid("1.3.6.1.2.1.17.4.3.1.2"), oid("1.3.6.1.2.1.17.7.1.2.2.1.2")
LLDP, LLDP_LOC, LLDP_MAN = oid("1.0.8802.1.1.2.1.4.1.1"), oid("1.0.8802.1.1.2.1.3.7.1.3"), oid("1.0.8802.1.1.2.1.4.2.1.3")
HR_DEVICE, HR_PRINTER = oid("1.3.6.1.2.1.25.3.2.1"), oid("1.3.6.1.2.1.25.3.1.5")
"""HOST-RESOURCES-MIB: 2. sütun cihaz türü, 3. sütun açıklaması."""
ENTERPRISES = {11: "hp_procurve", 25506: "hp_comware", 2011: "huawei", 171: "dlink", 3320: "bdcom", 9: "cisco_ios", 2636: "juniper", 14988: "mikrotik",
               4881: "ruijie", 11863: "tplink", 674: "dell_os6", 1916: "extreme_exos", 890: "zyxel", 41112: "ubiquiti_edgeswitch", 4413: "ubiquiti_edgeswitch",
               47196: "aruba_aoscx"}


def _text(v: Any) -> str:
    return " ".join(v.replace(b"\0", b"").decode("utf-8", "replace").split()) if isinstance(v, bytes) else ""


@dataclass
class Found:
    host: str
    name: str
    descr: str
    profile_id: str


def parse_range(text: str) -> list[str]:
    """'192.168.1.0/24', '192.168.1.10-50', '192.168.1.10-192.168.2.20' veya tek adres."""
    try:
        t = text.replace(" ", "")
        if "/" in t:
            net = ipaddress.IPv4Network(t, strict=False)
            hosts = [str(h) for h in net.hosts()] if net.num_addresses <= MAX_HOSTS + 2 else None
        elif "-" in t:
            lo, hi = t.split("-", 1)
            a = ipaddress.IPv4Address(lo)
            b = ipaddress.IPv4Address(hi if "." in hi else lo.rsplit(".", 1)[0] + "." + hi)
            hosts = [str(ipaddress.IPv4Address(n)) for n in range(int(a), int(b) + 1)] if int(b) - int(a) < MAX_HOSTS else None
        else:
            hosts = [str(ipaddress.IPv4Address(t))]
    except ValueError as e:
        raise SnmpError("Adres aralığı geçersiz.", hint="Örnek: 192.168.1.0/24 veya 192.168.1.10-50") from e
    if hosts is None:
        raise SnmpError(f"Aralık çok geniş (en çok {MAX_HOSTS} adres).", hint="Daha küçük parçalara bölün.")
    if not hosts:
        raise SnmpError("Aralıkta adres yok.", hint="Başlangıç adresi bitişten küçük olmalı.")
    return hosts


class Snmp:
    def __init__(self, port: int = 161, *, loopback_only: bool = False, timeout: float = 1.5) -> None:
        self.port, self.loopback_only, self.timeout = port, loopback_only, timeout

    def _allowed(self, host: str) -> None:
        if self.loopback_only and not host.startswith("127."):
            raise SnmpError("Simülasyon modunda gerçek ağa SNMP gönderilmez.", hint="127.0.11.10-127.0.22.10 aralığını deneyin.")

    # --- tek cihaz -----------------------------------------------------------
    def _ask(self, s: socket.socket, community: str, kind: int, oids: Sequence[Oid], a: int = 0, b: int = 0) -> list[tuple[Oid, Any]]:
        rid = int.from_bytes(os.urandom(3)) + 1
        packet = encode(community, kind, rid, [(o, NULL) for o in oids], a, b)
        for _try in range(3):
            s.send(packet)
            end = time.monotonic() + self.timeout
            while (left := end - time.monotonic()) > 0:
                s.settimeout(left)
                try:
                    m = decode(s.recv(65535))
                except (ValueError, socket.timeout):
                    continue
                except OSError as e:
                    raise SnmpError("Cihaz SNMP bağlantısını reddetti.") from e
                if m.rid == rid and m.kind == RESPONSE:
                    return m.items if not m.a else []
        raise SnmpError()

    def walk(self, s: socket.socket, community: str, base: Oid, limit: int = 20000) -> Iterator[tuple[Oid, Any]]:
        cur, n = base, 0
        while n < limit:
            items = self._ask(s, community, GETBULK, [cur], 0, 25)
            if not items:
                return
            for o, v in items:
                if o[: len(base)] != base or v is None or o <= cur:  # o <= cur: hatalı ajan döngüsü
                    return
                yield o[len(base) :], v
                cur, n = o, n + 1

    def diag(self, host: str, community: str, state: Optional[DeviceState], sections: Sequence[str]) -> Diag:
        self._allowed(host)
        d = Diag(source="SNMP")
        names = PortNames(state.ports if state else ())
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host, self.port))
            get = lambda base: {k: v for k, v in self.walk(s, community, base)}  # noqa: E731
            ifs = {k[0]: _text(v) for k, v in (get(IF_NAME) or get(IF_DESCR)).items()}
            nice = lambda t: names.find(t) or t  # noqa: E731
            if "errors" in sections:
                cols = {k: get(o) for k, o in IF_ERR.items()}
                rows = [PortErrors(port=names.find(n) or n, **{k: c.get((i,)) for k, c in cols.items()}) for i, n in ifs.items() if not (state and state.ports) or names.find(n)]
                d.errors = [r for r in rows if r.rx is not None]
            if "poe" in sections:  # standart POWER-ETHERNET-MIB, hemen her markada vardır
                cols2: dict[Oid, dict[int, int]] = {}
                for k, v in get(POE).items():
                    if len(k) == 3 and isinstance(v, int):
                        cols2.setdefault(k[1:], {})[k[0]] = v
                order = list(state.ports) if state else []
                for (_unit, i), c in cols2.items():
                    name = names.find(ifs.get(i, "")) or (order[i - 1] if len({k[0] for k in cols2}) == 1 and 0 < i <= len(order) else None)
                    if name:
                        d.poe[name] = Poe(admin=c.get(3) != 2, status={1: "off", 2: "searching", 3: "delivering", 4: "fault", 6: "fault"}.get(c.get(6, 0), "unknown"), cls=str(c[10] - 1) if c.get(10) else "")
            if "macs" in sections:
                base = {k[0]: v for k, v in get(BASE_PORT_IF).items()}
                rows2 = [(k[0], k[1:7], v) for k, v in get(QFDB).items() if len(k) == 7] or [(None, k[:6], v) for k, v in get(FDB).items() if len(k) == 6]
                d.macs = [MacEntry(mac=":".join(f"{x:02x}" for x in m), vlan=vid, port=nice(ifs.get(base.get(p, p), str(p)))) for vid, m, p in rows2 if p]
            if "neighbors" in sections:
                loc = {k[0]: _text(v) for k, v in get(LLDP_LOC).items()}
                rem: dict[Oid, dict[int, str]] = {}
                for k, v in get(LLDP).items():
                    if len(k) == 4 and k[0] in (5, 7, 8, 9, 10):
                        printable = _text(v) if isinstance(v, bytes) and all(32 <= c < 127 for c in v.strip(b"\0")) else ":".join(f"{c:02x}" for c in v) if isinstance(v, bytes) else ""
                        rem.setdefault(k[1:], {})[k[0]] = printable
                man = {k[:3]: ".".join(map(str, k[5:9])) for k, _v in self.walk(s, community, LLDP_MAN) if len(k) == 9 and k[3] == 1}
                d.neighbors = [Neighbor(port=nice(loc.get(k[1]) or ifs.get(k[1], str(k[1]))), name=r.get(9) or r.get(5, ""), remote_port=r.get(7, ""), model=r.get(10, "")[:90],
                                        ip=man.get(k, "")) for k, r in rem.items()]
        return d

    def describe(self, host: str) -> tuple[str, str, str]:
        """(tanım, ad, yazıcı modeli); SNMP `public` okumasına kapalıysa üçü de boş. Kısa sürer."""
        quick = Snmp(self.port, loopback_only=self.loopback_only, timeout=0.6)
        try:
            quick._allowed(host)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((host, self.port))
                v = {o: x for q in (SYS_DESCR, SYS_NAME) for o, x in quick._ask(s, "public", GET, [q])}
                hr = {k: x for k, x in quick.walk(s, "public", HR_DEVICE, 60) if len(k) == 2} if v else {}
        except (SnmpError, OSError):
            return "", "", ""
        printer = next((_text(hr.get((3, k[1]), "")) for k, x in hr.items() if k[0] == 2 and x == HR_PRINTER), "")
        return _text(v.get(SYS_DESCR)), _text(v.get(SYS_NAME)), printer

    def bridge(self, host: str, community: str) -> tuple[str, str, int]:
        """(ad, taban MAC, köprü portu sayısı). Switch olmayan cihazda MAC boş, sayı 0'dır."""
        self._allowed(host)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host, self.port))
            v = {o: x for q in (SYS_NAME, BRIDGE_MAC, BRIDGE_PORTS) for o, x in self._ask(s, community, GET, [q])}
        mac, n = v.get(BRIDGE_MAC), v.get(BRIDGE_PORTS)
        good = isinstance(mac, bytes) and len(mac) == 6 and any(mac)
        return _text(v.get(SYS_NAME)), ":".join(f"{x:02x}" for x in mac) if good else "", n if good and isinstance(n, int) else 0

    def traffic(self, host: str, community: str, state: DeviceState) -> dict[str, tuple[int, int]]:
        """Port -> (gelen, giden) toplam bayt."""
        self._allowed(host)
        names = PortNames(state.ports)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host, self.port))
            get = lambda base: {k[0]: v for k, v in self.walk(s, community, base) if k}  # noqa: E731
            ifs = {i: _text(v) for i, v in (get(IF_NAME) or get(IF_DESCR)).items()}
            rx, tx = (get(big) or get(small) for big, small in IF_OCTETS.values())
        return {n: (rx[i], tx[i]) for i, t in ifs.items() if (n := names.find(t)) and isinstance(rx.get(i), int) and isinstance(tx.get(i), int)}

    # --- ağ keşfi --------------------------------------------------------------
    def discover(self, hosts: Sequence[str], community: str) -> list[Found]:
        """Tüm adreslere aynı soketten sorar; yanıt verenleri döndürür."""
        for h in (hosts[0], hosts[-1]):
            self._allowed(h)
        log.info("SNMP keşfi: %s - %s (%d adres)", hosts[0], hosts[-1], len(hosts))
        rid = int.from_bytes(os.urandom(3)) + 1
        packet = encode(community, GET, rid, [(o, NULL) for o in (SYS_DESCR, SYS_OBJECT, SYS_NAME)])
        wanted, found = set(hosts), {}
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setblocking(False)

            def collect(wait: float) -> None:
                end = time.monotonic() + wait
                while (left := end - time.monotonic()) > 0 and select.select([s], [], [], left)[0]:
                    try:
                        data, (ip, _p) = s.recvfrom(65535)
                        m = decode(data)
                    except (ValueError, OSError):  # Windows: kapalı porttan dönen ICMP hatası
                        continue
                    if ip in wanted and m.rid == rid and m.kind == RESPONSE and ip not in found:
                        v = dict(m.items)
                        found[ip] = _found(ip, v)

            for _round in range(2):
                for n, h in enumerate(hosts):
                    if h in found:
                        continue
                    try:
                        s.sendto(packet, (h, self.port))
                    except OSError:
                        pass
                    if n % 20 == 19:
                        collect(0.02)  # ağı ve tamponu boğmadan
                collect(self.timeout)
        return sorted(found.values(), key=lambda f: ipaddress.IPv4Address(f.host))


def _found(ip: str, v: dict[Oid, Any]) -> Found:
    descr, obj = _text(v.get(SYS_DESCR)), v.get(SYS_OBJECT)
    by_id = ENTERPRISES.get(obj[6], "") if isinstance(obj, tuple) and len(obj) > 6 and obj[:6] == (1, 3, 6, 1, 4, 1) else ""
    return Found(ip, _text(v.get(SYS_NAME)), descr[:160], guess_profile(descr) or by_id)
