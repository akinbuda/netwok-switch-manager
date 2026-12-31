"""Komut satırı olmayan D-Link Smart switch'ler için SNMP v2c ile okuma ve ayar.

Oturum, diğer markaların komut satırı gibi davranır: sürücü okunaklı satırlar gönderir
("port 5 access vlan 10"), burada SNMP isteklerine çevrilir. Böylece önizleme, yedek,
yeniden okuyup doğrulama ve kaydetme akışı bütün markalarda aynı kalır.

Nesne numaraları D-Link'in yayımladığı MIB dosyalarındandır. Gerçek cihazda doğrulanmadı.
"""
from __future__ import annotations

import os
import re
import socket
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator, Optional, Sequence

from ..core.errors import ConnectTimeout, ReadTimeoutError, VendorMismatch
from ..core.logging_setup import log
from ..core.models import DeviceState, Facts, Group, Port, PortMode, Vlan
from ..services import snmp as ber
from ..services.snmp import Oid, enc_int, enc_ip, oid

SET = 0xA3
CABLE_WAIT = 4.0
ASK_SECONDS = 2.5
"""Bir isteğin en çok beklendiği süre; yanıt gelmezse yinelenir."""
SPEEDS = {1: "1000-full", 2: "100-full", 3: "100-half", 4: "10-full", 5: "10-half", 6: "auto"}
OPER = {2: "1000-full", 3: "100-full", 4: "100-half", 5: "10-full", 6: "10-half"}
WIRE = {0: "OK", 1: "Open", 2: "Short", 3: "Open/Short", 4: "Crosstalk"}
"""5 ve sonrası sürüme göre değişir ve "ölçülemedi" anlamına gelebilir, gösterilmez."""
STP_STATE = {1: "Disabled", 2: "Blocking", 3: "Listening", 4: "Learning", 5: "Forwarding", 6: "Broken"}

DLINK = oid("1.3.6.1.4.1.171")
KNOWN = [oid(f"10.76.{n}") for n in ("9", "10", "11", "12", "14", "15", "16", "17", "18.1", "19.1", "20.1", "21.1", "22.1", "32.1", "33.1", "34.1", "45.1", "46.1")] + [
    oid(f"10.75.{n}") for n in ("5", "5.2", "6", "7", "13", "14", "17.1", "18.1", "19.1", "20.1")] + [oid("11.153.1000")] + [oid(f"10.126.{n}.1") for n in range(1, 9)]
"""MIB dosyalarındaki kökler: DGS-1210 (76), DES-1210 (75), DGS-1210 F (11.153), DGS-1500 (126)."""
PRIME, PRIME_V2 = (*DLINK, 15), (*DLINK, 11, 170, 1000)
QBRIDGE = oid("1.3.6.1.2.1.17.7.1.4")
IF = oid("1.3.6.1.2.1.2.2.1")
IFX = oid("1.3.6.1.2.1.31.1.1.1")
UPTIME, BRIDGE_MAC = oid("1.3.6.1.2.1.1.3.0"), oid("1.3.6.1.2.1.17.1.1.0")
STP_PORT = oid("1.3.6.1.2.1.17.2.15.1")
IP_MASK, ROUTE_HOP = oid("1.3.6.1.2.1.4.20.1.3"), oid("1.3.6.1.2.1.4.21.1.7.0.0.0.0")

REFUSED = {2: "nesne yok", 3: "değer geçersiz", 4: "yalnızca okunabilir", 5: "genel hata", 6: "yetki yok", 7: "veri türü yanlış", 8: "uzunluk yanlış", 10: "değer kabul edilmedi",
           11: "satır oluşturulamıyor", 12: "diğer ayarlarla çelişiyor", 13: "yer kalmadı", 14: "uygulanamadı", 16: "topluluk adı yalnızca okuma yetkili", 17: "yazılamıyor", 18: "satır yok"}
READ_ONLY = {4, 6, 16}


class SetRefused(Exception):
    def __init__(self, code: int, what: str) -> None:
        self.code = code
        why = "topluluk adı yalnızca okuma yetkili (RO), yazma yetkili (RW) ad gerekir" if code in READ_ONLY else REFUSED.get(code, f"hata {code}")
        super().__init__(f"{what}: {why}")


class Wrong(Exception):
    """Satır anlaşılmadı veya bu cihazda karşılığı yok."""


def octets(v: bytes) -> bytes:
    return ber._tlv(4, v)


def to_bits(ports: Iterable[int], size: int) -> bytes:
    out = bytearray(size)
    for p in ports:
        if (p - 1) // 8 < size:
            out[(p - 1) // 8] |= 0x80 >> (p - 1) % 8
    return bytes(out)


def from_bits(v: Any) -> set[int]:
    return {i * 8 + b + 1 for i, x in enumerate(v if isinstance(v, bytes) else b"") for b in range(8) if x & 0x80 >> b}


def spans(nums: Iterable[int]) -> str:
    from ..drivers.base import ranges

    return ranges(nums, ",", "-")


def expand(text: str) -> list[int]:
    from ..drivers.base import parse_vlan_ids

    return sorted(parse_vlan_ids(text)) if text != "none" else []


# --- istemci ---------------------------------------------------------------------
class Client:
    def __init__(self, host: str, port: int, community: str, timeout: float) -> None:
        self.community, self.timeout = community, timeout
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.connect((host, port))

    def close(self) -> None:
        self.sock.close()

    def ask(self, kind: int, items: Sequence[tuple[Oid, bytes]], a: int = 0, b: int = 0, tries: int = 3, wait: Optional[float] = None) -> ber.Message:
        """Yanıt gelmezse aynı isteği yineler. SET'lerin hepsi yinelenebilir türdendir."""
        rid = int.from_bytes(os.urandom(3)) + 1
        packet = ber.encode(self.community, kind, rid, items, a, b)
        for _ in range(tries):
            end = time.monotonic() + (wait or self.timeout)
            try:
                self.sock.send(packet)
                while (left := end - time.monotonic()) > 0:
                    self.sock.settimeout(left)
                    try:
                        m = ber.decode(self.sock.recv(65535))
                    except ValueError:
                        continue
                    if m.rid == rid and m.kind == ber.RESPONSE:
                        return m
            except socket.timeout:
                continue
            except OSError:  # kapalı port: ICMP reddi. Cihaz açılıyor olabilir, süre dolunca yeniden denenir.
                time.sleep(max(0.0, min(end - time.monotonic(), 0.5)))
        raise ReadTimeoutError("Switch SNMP isteğine yanıt vermedi.")

    def get(self, *oids: Oid) -> list[Any]:
        """Olmayan nesne None döner."""
        m = self.ask(ber.GET, [(o, ber.NULL) for o in oids])
        if m.a and len(oids) > 1:  # eski ajan tek eksik nesnede bütün isteği reddeder
            return [self.get(o)[0] for o in oids]
        return [None] * len(oids) if m.a else [v for _, v in m.items]

    def walk(self, base: Oid, limit: int = 20000) -> Iterator[tuple[Oid, Any]]:
        cur, n = base, 0
        while n < limit:
            m = self.ask(ber.GETBULK, [(cur, ber.NULL)], 0, 20)
            if m.a or not m.items:
                return
            for o, v in m.items:
                if o[: len(base)] != base or v is None or o <= cur:
                    return
                yield o[len(base):], v
                cur, n = o, n + 1

    def column(self, base: Oid) -> dict[int, Any]:
        """Tek sayıyla numaralanan sütun."""
        return {k[0]: v for k, v in self.walk(base) if len(k) == 1}

    def set(self, what: str, *items: tuple[Oid, bytes], wait: Optional[float] = None, tries: int = 3) -> None:
        if m := self.ask(SET, items, wait=wait, tries=tries).a:
            raise SetRefused(m, what)


def knock(host: str, port: int, community: str, timeout: float = 2.0) -> bool:
    try:
        c = Client(host, port, community, timeout)
    except OSError:
        return False
    try:
        c.ask(ber.GET, [(UPTIME, ber.NULL)], tries=2)
        return True
    except ReadTimeoutError:
        return False
    finally:
        c.close()


# --- cihaz modelleri -----------------------------------------------------------------
@dataclass
class Extra:
    """DeviceState'te yeri olmayan, yedeğe yazılan ayarlar."""

    speed: dict[str, str] = field(default_factory=dict)
    poe: dict[str, bool] = field(default_factory=dict)
    stp: Optional[bool] = None
    loop: Optional[bool] = None
    screen: Optional[list[int]] = None
    dhcp: Optional[bool] = None
    """Yönetim adresini DHCP'den alıyor."""
    waiting: str = ""
    """Yazılmış ama yeniden başlayınca geçerli olacak yönetim adresi."""


class Common:
    """İki ailenin de standart MIB'lerden okunan kısmı."""

    def __init__(self, c: Client, descr: str) -> None:
        self.c, self.descr = c, descr

    def names(self) -> list[int]:
        raise NotImplementedError

    def system(self) -> dict[str, str]:
        mac = self.c.get(BRIDGE_MAC)[0]
        m = re.search(r"\bD[EGX]S-[\w\-/]+", self.descr)
        return {"Vendor": "D-Link", "Device Type": m[0] if m else self.descr[:40] or "D-Link", "Description": self.descr, "MAC Address": ":".join(f"{b:02x}" for b in mac) if isinstance(mac, bytes) else "",
                **self.versions()}

    def versions(self) -> dict[str, str]:
        raise NotImplementedError

    def address(self, st: DeviceState) -> None:
        found = {".".join(map(str, k)): mask for k, mask in self.c.walk(IP_MASK) if len(k) == 4 and isinstance(mask, str)}
        real = {ip: m for ip, m in found.items() if not ip.startswith("127.")} or found  # 127.0.0.1 switch'in kendi iç adresidir
        if real:
            st.svis[self.mgmt_vlan(st)] = [f"{ip}/{int.from_bytes(socket.inet_aton(m)).bit_count()}" for ip, m in real.items()]
        hop = self.c.get(ROUTE_HOP)[0]
        st.gateway = hop if isinstance(hop, str) and hop != "0.0.0.0" else ""

    def mgmt_vlan(self, st: DeviceState) -> int:
        return 1

    def ip_mode(self) -> Optional[int]:
        """1: elle, 2: DHCP, 3: BOOTP. None: bu modelde adres ayarının yeri doğrulanamadı."""
        return None

    def ip_waiting(self, st: DeviceState) -> str:
        return ""

    def ip_dhcp(self) -> None:
        raise Wrong(NO_IP)

    def ip_static(self, ip: str, prefix: int, gateway: str) -> None:
        raise Wrong(NO_IP)

    # --- teşhis tabloları
    def table(self, what: str, limit: Sequence[int]) -> str:
        fn = {"fdb": self._fdb, "lldp": self._lldp, "errors": self._errors, "traffic": self._traffic, "broadcast": self._broadcast, "stp": self._stp, "loopdetect": self._loop, "poe": self._poe}[what]
        return "\n".join(fn(set(limit)))

    def _bridge(self) -> dict[int, int]:
        return self.c.column(ber.BASE_PORT_IF)

    def _fdb(self, ports: set[int]) -> list[str]:
        base = self._bridge()
        rows = [(k[0], k[1:7], v) for k, v in self.c.walk(ber.QFDB) if len(k) == 7] or [(0, k[:6], v) for k, v in self.c.walk(ber.FDB) if len(k) == 6]
        return [f"{vid or '-'} {':'.join(f'{x:02x}' for x in m)} {base.get(p, p)}" for vid, m, p in rows if p and base.get(p, p) in ports]

    def _lldp(self, ports: set[int]) -> list[str]:
        rem: dict[Oid, dict[int, Any]] = {}
        for k, v in self.c.walk(ber.LLDP):
            if len(k) == 4 and k[0] in (5, 7, 9, 10):
                rem.setdefault(k[1:], {})[k[0]] = v
        man = {k[:3]: ".".join(map(str, k[5:9])) for k, _ in self.c.walk(ber.LLDP_MAN) if len(k) == 9 and k[3] == 1}

        def plain(v: Any) -> str:
            if not isinstance(v, bytes):
                return ""
            s = v.strip(b"\0")
            return " ".join(s.decode().split()) if s and all(32 <= x < 127 for x in s) else ":".join(f"{x:02x}" for x in v)
        return [ln for k, r in rem.items() if k[1] in ports for ln in (
            f"Port {k[1]}", f"  Chassis: {plain(r.get(5))}", f"  Remote port: {plain(r.get(7))}", f"  Name: {plain(r.get(9))}", f"  Model: {plain(r.get(10))}", f"  Address: {man.get(k, '')}")]

    def _errors(self, ports: set[int]) -> list[str]:
        cols = [self.c.column(ber.IF_ERR[k]) for k in ("rx", "crc", "tx", "drops")]
        return [f"{p} " + " ".join(str(col.get(p, "-")) for col in cols) for p in sorted(ports)]

    def _traffic(self, ports: set[int]) -> list[str]:
        rx, tx = (self.c.column(big) or self.c.column(small) for big, small in ber.IF_OCTETS.values())
        return [f"{p} {rx[p]} {tx[p]}" for p in sorted(ports) if p in rx and p in tx]

    def _broadcast(self, ports: set[int]) -> list[str]:
        n = self.c.column((*IFX, 9)) or self.c.column((*IFX, 3))
        return [f"{p} {n[p]}" for p in sorted(ports) if p in n]

    def _stp(self, ports: set[int]) -> list[str]:
        if not self.stp_on():
            return []
        state, bridge = self.c.column((*STP_PORT, 3)), self.c.column((*STP_PORT, 8))
        return [f"{p} {STP_STATE.get(v, v)} {bridge[p][-6:].hex(':') if isinstance(bridge.get(p), bytes) else '-'}" for p, v in state.items() if p in ports]

    def stp_on(self) -> Optional[bool]:
        return None

    def _loop(self, ports: set[int]) -> list[str]:
        return []

    def _poe(self, ports: set[int]) -> list[str]:
        return []

    def cable(self, port: int) -> str:
        raise Wrong("bu modelde kablo testi yok")

    def lag(self, num: int, ports: list[int]) -> None:
        raise Wrong("bu modelde port grubu SNMP ile kurulmuyor")

    def screening(self, ports: list[int]) -> None:
        raise Wrong("bu modelde DHCP koruması SNMP ile ayarlanmıyor")

    def speed(self, port: int, value: str) -> None:
        raise Wrong("bu modelde port hızı SNMP ile ayarlanmıyor")


def _is_ip(v: Any) -> bool:
    return isinstance(v, str)


def _is_mask(v: Any) -> bool:
    n = int.from_bytes(socket.inet_aton(v)) if isinstance(v, str) else 0
    return n > 0 and (~n & 0xFFFFFFFF) & ((~n & 0xFFFFFFFF) + 1) == 0


DHCP_FIRST = "switch adresini DHCP'den alıyor ve sabit adresi önceden kabul etmiyor. DHCP kapatılsa fabrika adresine dönüp kaybolabilirdi, bu yüzden dokunulmadı. Modemin ayarlarından bu switch'in MAC adresine sabit IP ayırın ya da web arayüzünden (System, IP) değiştirin"
NO_IP = "bu modelin yazılımında IP ayarı SNMP'de bulunamadı, web arayüzünden (System, IP) değiştirin"


class Smart(Common):
    """DGS-1210 A-F, DES-1210, DGS-1500: kök modele göre değişir, altındaki düzen aynıdır."""

    def __init__(self, c: Client, descr: str, root: Oid) -> None:
        super().__init__(c, descr)
        self.root = root
        self.old1500 = root[:9] == (*DLINK, 10, 126)
        self.two_configs = root[7:9] == (11, 153)
        self.row = 6 if self.old1500 else 5  # DGS-1500'de 5. sütun VLAN duyurusudur
        self.pvid = self.at("30.5.1.2") if self.old1500 else self.at("7.7.1.1")

    def at(self, tail: str) -> Oid:
        return (*self.root, *oid(tail))

    def names(self) -> list[int]:
        return sorted(self.c.column(self.at("1.13.1.2")))

    def versions(self) -> dict[str, str]:
        name, hw, fw = (ber._text(v) for v in self.c.get(self.at("1.1.0"), self.at("1.2.0"), self.at("1.3.0")))
        return {"System Name": name, "Hardware Version": hw, "Firmware Version": fw}

    # --- okuma
    def vlans(self) -> dict[int, tuple[str, set[int], set[int], int]]:
        """VLAN -> ad, üyeler, etiketsizler, port listesinin bayt uzunluğu."""
        base, cols = self.at("7.6.1"), {}
        for k, v in self.c.walk(base):
            if k[0] in (1, 2, 4):
                if len(k) != 2:
                    raise Wrong("Bu yazılım VLAN'ları numarayla değil adla listeliyor. Bu düzen desteklenmiyor.")
                cols.setdefault(k[1], {})[k[0]] = v
        return {vid: (ber._text(r.get(1)), from_bits(r.get(2)), from_bits(r.get(4)), len(r.get(2) or b"") or 8) for vid, r in cols.items()}

    def read(self, st: DeviceState, extra: Extra) -> None:
        self.links(st, extra)
        for n, v in self.c.column(self.at("1.16.1.2")).items():
            if p := st.ports.get(str(n)):
                p.description = ber._text(v)
        rows, real = self.vlans(), {int(n) for n in st.ports}
        for vid, (name, member, untag, _) in sorted(rows.items()):
            st.vlans[vid] = Vlan(id=vid, name=name)
        many = []
        for n, p in st.ports.items():
            native = [v for v, (_, m, u, _s) in rows.items() if int(n) in u and int(n) in m]
            p.pvid, p.tagged = native[0] if native else None, sorted(v for v, (_, m, u, _s) in rows.items() if int(n) in m and int(n) not in u)
            p.mode = PortMode.TRUNK if p.tagged else PortMode.ACCESS
            if len(native) > 1:
                p.special = "birden çok VLAN'da etiketsiz"
                many.append(n)
        if many:
            st.warnings.append(f"Asimetrik VLAN kullanılıyor (port {', '.join(many[:8])}). Bu portların VLAN ayarını web arayüzünden yapın.")
        off = [n for n, v in self.c.column(self.pvid).items() if (q := st.ports.get(str(n))) and q.pvid and not q.special and v != q.pvid]
        if off:
            st.warnings.append(f"PVID, etiketsiz VLAN ile aynı değil: port {spans(off)}. Bu portlara takılan cihaz yanlış VLAN'a düşer. Portun VLAN'ını yeniden verirseniz düzelir.")
        for num, v in self.c.column(self.at("8.1.3.1.2")).items():
            if members := [str(n) for n in sorted(from_bits(v) & real)]:
                first = st.ports[members[0]]
                name = f"Grup {num}"
                st.groups[name] = Group(name=name, num=num, members=members, mode=first.mode, pvid=first.pvid, tagged=list(first.tagged), special="port grubu")
                for n in members:
                    st.ports[n].special = f"port grubu {num}"
        extra.loop, extra.stp = self._flag("17.1.0"), self.stp_on()
        shield = self.c.get(self.at("14.7.1.0"))[0]
        extra.screen = sorted(from_bits(shield) & real) if isinstance(shield, bytes) else None

    def _flag(self, tail: str) -> Optional[bool]:
        v = self.c.get(self.at(tail))[0]
        return v == 1 if v in (1, 2) else None

    def stp_on(self) -> Optional[bool]:
        new = self._flag("51.1.1.0")
        return new if new is not None else self._flag("6.1.1.0")

    def links(self, st: DeviceState, extra: Extra) -> None:
        want, now, kind = (self.c.column(self.at(f"1.13.1.{x}")) for x in (2, 3, 7))
        for n in sorted(want):
            p = st.ports.setdefault(str(n), Port(name=str(n)))
            p.enabled, p.link, p.speed = want[n] != 7, now.get(n, 1) > 1, OPER.get(now.get(n, 1), "")
            extra.speed[str(n)] = SPEEDS.get(want[n], "")

    def mgmt_vlan(self, st: DeviceState) -> int:
        v = self.c.get(self.at("2.2.0"))[0]
        name = ber._text(v) if isinstance(v, bytes) else ""
        return next((i for i, x in st.vlans.items() if name and x.name.lower() == name.lower()), 1)

    # --- yönetim adresi
    IP_PLACES = (("2.5", 1), ("2", 4), ("2", 1))
    """Mod, adres, maske ve geçidin yeri: C sürümleri; E ve F sürümleri ile DGS-1500; A ve B sürümleri."""

    def _ip_home(self, known: bool = True) -> tuple[list[Oid], int, str]:
        """Dört nesnenin yeri, şimdiki mod ve ayarlı adres. Okunanlar bir IP ayarına benzemiyorsa hiçbir yere yazılmaz."""
        real = {".".join(map(str, k)) for k, _ in self.c.walk(IP_MASK) if len(k) == 4}
        seen = []
        for base, first in self.IP_PLACES:
            where = [self.at(f"{base}.{first + n}.0") for n in range(4)]
            mode, ip, mask, hop = got = self.c.get(*where)
            # DHCP'deyken ayarlı adres, switch'in o an kullandığından farklı olabilir.
            if mode in (1, 2, 3) and _is_ip(ip) and _is_ip(hop) and _is_mask(mask) and (ip in real or mode != 1 or not known):
                return where, mode, ip
            seen.append(f"{base}.{first}: " + ("yok" if got == [None] * 4 else ", ".join(str(v)[:20] for v in got)))
        raise Wrong(f"{NO_IP}. Model bilgisi: {self.descr[:60]}, kök {'.'.join(map(str, self.root[7:]))}, {'; '.join(seen)}")

    def ip_mode(self) -> Optional[int]:
        try:
            return self._ip_home()[1]
        except Wrong:
            return None

    def ip_waiting(self, st: DeviceState) -> str:
        """Yazılmış ama switch'in henüz kullanmadığı adres; bazı sürümler yeniden başlayınca geçer."""
        try:
            _, mode, ip = self._ip_home(known=False)
        except Wrong:
            return ""
        return ip if mode == 1 and not any(ip == a.split("/")[0] for v in st.svis.values() for a in v) else ""

    def ip_dhcp(self) -> None:
        where, mode, _ = self._ip_home()
        if mode != 2:
            self.c.set("yönetim adresi", (where[0], enc_int(2)), tries=2)

    def ip_static(self, ip: str, prefix: int, gateway: str) -> None:
        """Hepsi tek istekte: yarım kalan bir adres değişikliği switch'i ulaşılmaz bırakır.

        DHCP kapanınca switch, içinde kayıtlı sabit adrese geçer; o adres fabrika adresi (10.90.90.90) olabilir.
        Bu yüzden önce yeni adres yazılıp geri okunur, DHCP ancak ondan sonra kapatılır.
        """
        where, mode, _ = self._ip_home()
        mask = (0xFFFFFFFF << 32 - prefix & 0xFFFFFFFF).to_bytes(4)
        address = [(where[1], enc_ip(socket.inet_aton(ip))), (where[2], enc_ip(mask))]
        hop = [(where[3], enc_ip(socket.inet_aton(gateway)))] if gateway else []
        try:
            try:
                self.c.set("yönetim adresi", *address, *hop, tries=2)
            except SetRefused as e:
                if e.code in READ_ONLY or not hop:
                    raise
                self.c.set("yönetim adresi", *address, tries=2)  # geçit eksik kalırsa doğrulama bunu bildirir
        except SetRefused as e:
            if mode == 1 or e.code in READ_ONLY:
                raise
            raise Wrong(DHCP_FIRST) from e
        if mode != 1:
            if self.c.get(*where[:3]) != [mode, ip, socket.inet_ntoa(mask)]:
                raise Wrong(DHCP_FIRST)
            self.c.set("yönetim adresi", (where[0], enc_int(1)), tries=2)

    def _loop(self, ports: set[int]) -> list[str]:
        on = self._flag("17.1.0")
        if on is None:
            return []
        each, hit = self.c.column(self.at("17.5.1.2")), self.c.column(self.at("17.5.1.3"))
        return [f"{n} {'enabled' if on and v == 1 else 'disabled'} {'loop' if on and v == 1 and hit.get(n, 1) != 1 else 'normal'}" for n, v in each.items() if n in ports]

    def _poe(self, ports: set[int]) -> list[str]:
        cols: dict[int, dict[int, Any]] = {}
        for k, v in self.c.walk(self.at("22.1.1")):
            if len(k) == 3 and k[1] == 1:
                cols.setdefault(k[2], {})[k[0]] = v
        out = []
        for n, r in sorted(cols.items()):
            if n in ports:
                watt = re.search(r"\d+(?:\.\d+)?", ber._text(r.get(9)))
                raw = ber._text(r.get(99)) or ("POWER ON" if watt and float(watt[0]) else "POWER OFF")
                status = "Delivering" if re.search(r"\bon\b|deliver", raw, re.I) else "Fault" if re.search(r"fail|fault|over|short|den", raw, re.I) else "Searching"
                out.append(f"{n} {'Enabled' if r.get(3) == 1 else 'Disabled'} {status} {watt[0] if watt else 0} {ber._text(r.get(12)).replace(' ', '') or '-'} { {1: 'low', 2: 'normal', 3: 'high'}.get(r.get(5), '-')}")
        return out

    # --- yazma
    def hostname(self, name: str) -> None:
        self.c.set("Cihaz adı", (self.at("1.1.0"), octets(name.encode())))

    def vlan(self, vid: int, name: str) -> None:
        rows, base = self.vlans(), self.at("7.6.1")

        def cell(col: int, v: bytes) -> tuple[Oid, bytes]:
            return (*base, col, vid), v
        if vid in rows:
            return self.c.set(f"VLAN {vid} adı", cell(1, octets(name.encode())))
        empty = octets(bytes(next((s for *_, s in rows.values()), 8)))
        what = f"VLAN {vid}"
        try:  # D-Link belgesindeki sıra: oluştur ve bekle, alanları doldur, etkinleştir
            self.c.set(what, cell(self.row, enc_int(5)))
            self.c.set(what, cell(2, empty))
            self.c.set(what, cell(4, empty))
            self.c.set(what, cell(1, octets(name.encode())))
            self.c.set(what, cell(self.row, enc_int(1)))
        except SetRefused as e:
            if e.code in READ_ONLY:
                raise
            try:
                self.c.set(what, cell(self.row, enc_int(6)))
            except SetRefused:
                pass
            self.c.set(what, cell(1, octets(name.encode())), cell(self.row, enc_int(4)))

    def drop_vlan(self, vid: int) -> None:
        self.c.set(f"VLAN {vid}", ((*self.at("7.6.1"), self.row, vid), enc_int(6)))

    def member(self, port: int, native: int, tagged: list[int]) -> None:
        """Portu tam olarak bu üyeliğe getirir. Yarıda hata olursa eski üyeliğine döndürür."""
        rows = self.vlans()
        if gone := [v for v in (native, *tagged) if v not in rows]:
            raise Wrong(f"VLAN {spans(gone)} yok")
        now = {v: "u" if port in u else "t" for v, (_, m, u, _s) in rows.items() if port in m}
        want = {**{v: "t" for v in tagged}, native: "u"}
        done: list[int] = []
        try:
            # Port aynı anda iki VLAN'da etiketsiz olamaz: önce eskilerinden çıkar.
            for v in sorted(now, key=lambda v: now[v] == "t"):
                if now[v] != want.get(v) and now[v] == "u" or v not in want:
                    done.append(v)
                    self._role(v, port, "t" if want.get(v) == "t" else "", rows)
            for v in sorted(want, key=lambda v: want[v] == "t"):
                if now.get(v) != want[v]:
                    done.append(v)
                    self._role(v, port, want[v], rows)
            self._pvid(port, native)
        except SetRefused:
            for v in sorted(set(done), key=lambda v: now.get(v) == "u"):  # etiketsizi en son geri ver
                try:
                    self._role(v, port, now.get(v, ""), self.vlans())
                except SetRefused as e:
                    log.error("Port %d VLAN %d eski üyeliğine döndürülemedi: %s", port, v, e)
            raise

    def _role(self, vid: int, port: int, role: str, rows: dict[int, tuple[str, set[int], set[int], int]]) -> None:
        _, member, untag, size = rows[vid]
        m2 = member | {port} if role else member - {port}
        u2 = untag | {port} if role == "u" else untag - {port}
        base, what = self.at("7.6.1"), f"Port {port}, VLAN {vid}"
        egress = ((*base, 2, vid), octets(to_bits(m2, size))) if m2 != member else None
        plain = ((*base, 4, vid), octets(to_bits(u2, size))) if u2 != untag else None
        order = [x for x in ((plain, egress) if not role else (egress, plain)) if x]  # etiketsizler hep üyelerin alt kümesi kalsın
        for x in order:
            self.c.set(what, x)
        rows[vid] = (rows[vid][0], m2, u2, size)

    def _pvid(self, port: int, vid: int) -> None:
        cell = (*self.pvid, port)
        now = self.c.get(cell)[0]
        if now is None or now == vid:  # bazı sürümler PVID'yi etiketsiz VLAN'a göre kendisi ayarlar
            return
        try:
            self.c.set(f"Port {port} PVID {vid}", (cell, enc_int(vid)))
        except SetRefused:
            if self.c.get(cell)[0] != vid:
                raise

    def admin(self, port: int, on: bool) -> None:
        cell = (*self.at("1.13.1.2"), port)
        now = self.c.get(cell)[0]
        if now is None:
            raise Wrong(f"{port} portu yok")
        if (now != 7) != on:
            self.c.set(f"Port {port}", (cell, enc_int(6 if on else 7)))

    def speed(self, port: int, value: str) -> None:
        num = next((k for k, v in SPEEDS.items() if v == value), None)
        if num is None:
            raise Wrong(f"{value} hızı bu modelde seçilemez")
        cell = (*self.at("1.13.1.2"), port)
        if self.c.get(cell)[0] == 7:
            raise Wrong("Port kapalı. Bu modelde hız ve kapatma aynı ayardır, önce portu açın")
        self.c.set(f"Port {port} hızı", (cell, enc_int(num)))

    def describe(self, port: int, text: str) -> None:
        cell = (*self.at("1.16.1.2"), port)
        if self.c.get(cell)[0] is None:
            raise Wrong("bu donanım sürümünde port açıklaması yok")
        self.c.set(f"Port {port} açıklaması", (cell, octets(text.encode())))

    def poe(self, port: int, on: bool) -> None:
        self.c.set(f"Port {port} PoE", ((*self.at("22.1.1.3.1"), port), enc_int(1 if on else 2)))

    def loop(self, on: bool, ports: list[int]) -> None:
        if on:
            each = self.c.column(self.at("17.5.1.2"))
            for n in ports:
                if each.get(n) == 2:
                    self.c.set(f"Port {n} loop koruması", ((*self.at("17.5.1.2"), n), enc_int(1)))
        self.c.set("Loop koruması", (self.at("17.1.0"), enc_int(1 if on else 2)))

    def stp(self, on: bool) -> None:
        tail = "51.1.1.0" if self._flag("51.1.1.0") is not None else "6.1.1.0"
        self.c.set("STP", (self.at(tail), enc_int(1 if on else 2)))

    def screening(self, ports: list[int]) -> None:
        cell = self.at("14.7.1.0")
        old = self.c.get(cell)[0]
        if not isinstance(old, bytes):
            raise Wrong("Bu modelde DHCP sunucu süzme yok")
        size = len(old) or next((s for *_, s in self.vlans().values()), 8)
        self.c.set("DHCP koruması", (cell, octets(to_bits(ports, size))))

    def lag(self, num: int, ports: list[int]) -> None:
        cell = (*self.at("8.1.3.1.2"), num)
        old = self.c.get(cell)[0]
        if not isinstance(old, bytes):
            raise Wrong(f"Port grubu {num} bu modelde yok")
        size = len(old) or next((s for *_, s in self.vlans().values()), 8)
        if ports:
            self.c.set("LACP", (self.at("8.1.2.0"), enc_int(1)))
        self.c.set(f"Port grubu {num}", (cell, octets(to_bits(ports, size))))
        if ports:
            self.c.set(f"Port grubu {num} LACP", ((*self.at("8.1.3.1.3"), num), enc_int(1)))

    def cable(self, port: int) -> str:
        self.c.set("Kablo testi", (self.at("37.1.0"), enc_int(port)))
        time.sleep(CABLE_WAIT)
        got = self.c.get(*(self.at(f"37.{x}.0") for x in range(2, 10)))
        if got[0] is None:
            raise Wrong("Bu modelde kablo testi yok")
        return "\n".join(f"Pair {n + 1} {WIRE[got[n * 2]]} {got[n * 2 + 1] or 0} m" for n in range(4) if got[n * 2] in WIRE)

    def save(self) -> None:
        # Kaydetme bellek yazdığı için yanıt birkaç saniye gecikebilir.
        value = 1
        if self.two_configs:
            value = 4 if self.c.get(self.at("1.43.0"))[0] == 2 else 3
        self.c.set("Kaydetme", (self.at("1.11.0" if self.old1500 else "1.10.0"), enc_int(value)), wait=15)

    def reboot(self) -> None:
        self.c.set("Yeniden başlatma", (self.at("1.10.0" if self.old1500 else "1.9.0"), enc_int(1)), tries=1)


class Prime(Common):
    """DGS-1100 (V2, MP, MPP, ME): D-Link'in ortak MIB'i ve standart Q-BRIDGE.

    V2'nin A1 donanımı aynı düzeni başka kökte sunar, birkaç numara farklıdır. Dikkat: MP/ME'de
    yeniden başlatma olan 22.1.5, V2 A1'de fabrika ayarına sıfırlamadır.
    """

    def __init__(self, c: Client, descr: str, base: Oid) -> None:
        super().__init__(c, descr)
        self.base = base
        v2 = base == PRIME_V2
        self.mode, self.native_tagged, self.tag1, self.tag2, self.un1, self.un2 = ((*base, 26, 1, 1, 1, x) for x in (1, 2, 4, 5, 6, 7))
        self.power = (*base, 11, 1, 2 if v2 else 1)
        self.restart = (*base, 22, 1, 7 if v2 else 5, 0)

    pvid = (*QBRIDGE, 5, 1, 1)
    row = (*QBRIDGE, 3, 1)

    def names(self) -> list[int]:
        return sorted(self.c.column(self.mode))

    def versions(self) -> dict[str, str]:
        name, fw, hw, sn = (ber._text(v) for v in self.c.get(ber.SYS_NAME, (*self.base, 3, 1, 4, 0), (*self.base, 3, 1, 5, 0), (*self.base, 3, 1, 6, 0)))
        return {"System Name": name, "Hardware Version": hw, "Firmware Version": fw, "Serial Number": sn}

    def _lists(self, a: Oid, b: Oid) -> dict[int, set[int]]:
        lo, hi = self.c.column(a), self.c.column(b)
        return {n: from_bits(v) | {x + 2048 for x in from_bits(hi.get(n))} for n, v in lo.items()}

    def read(self, st: DeviceState, extra: Extra) -> None:
        self.links(st, extra)
        for n, v in self.c.column((*IFX, 18)).items():
            if p := st.ports.get(str(n)):
                p.description = ber._text(v)
        for vid, v in sorted(self.c.column((*self.row, 1)).items()):
            st.vlans[vid] = Vlan(id=vid, name=ber._text(v))
        mode, pvid, glued = self.c.column(self.mode), self.c.column(self.pvid), self.c.column(self.native_tagged)
        tag, plain = self._lists(self.tag1, self.tag2), self._lists(self.un1, self.un2)
        for name, p in st.ports.items():
            n = int(name)
            kind, native, tagged = mode.get(n, 2), pvid.get(n, 1), (tag.get(n, set()) & set(st.vlans))
            if kind == 1:
                p.pvid, p.tagged = native, []
            elif kind == 3:
                p.pvid, p.tagged = native, sorted(tagged - {native})
                if glued.get(n) == 1:
                    p.special = "yerel VLAN etiketli"
            elif kind == 2:
                own = plain.get(n, set()) & set(st.vlans)
                p.pvid, p.tagged = native if native in own else min(own, default=None), sorted(tagged - own)  # type: ignore[type-var]
                if len(own) > 1:
                    p.special = "birden çok VLAN'da etiketsiz"
            else:
                p.pvid, p.special = native, "özel VLAN modu"
            p.mode = PortMode.TRUNK if p.tagged else PortMode.ACCESS
        extra.loop, extra.stp = self._flag(7, 1, 1), self.stp_on()

    def _flag(self, *tail: int) -> Optional[bool]:
        v = self.c.get((*self.base, *tail, 0))[0]
        return v == 1 if v in (1, 2) else None

    def stp_on(self) -> Optional[bool]:
        return self._flag(18, 1, 1, 1)

    def links(self, st: DeviceState, extra: Extra) -> None:
        admin, oper, rate = self.c.column((*IF, 7)), self.c.column((*IF, 8)), self.c.column((*IFX, 15))
        for n in self.names() if not st.ports else [int(x) for x in st.ports]:
            p = st.ports.setdefault(str(n), Port(name=str(n)))
            p.enabled, p.link = admin.get(n) != 2, oper.get(n) == 1
            p.speed = str(rate.get(n) or "") if p.link else ""

    def _loop(self, ports: set[int]) -> list[str]:
        on, each, hit = self._flag(7, 1, 1), self.c.column((*self.base, 7, 1, 5, 1, 2)), self.c.column((*self.base, 7, 1, 5, 1, 3))
        return [f"{n} {'enabled' if on and v == 1 else 'disabled'} {'loop' if hit.get(n) == 2 else 'normal'}" for n, v in each.items() if n in ports]

    def _poe(self, ports: set[int]) -> list[str]:
        state, now, mw = self.c.column((*self.power, 1, 1, 1)), self.c.column((*self.power, 2, 1, 1, 1)), self.c.column((*self.power, 2, 2, 1, 1))
        words = {1: "Off", 2: "Searching", 3: "Searching", 4: "Delivering", 5: "Fault"}
        return [f"{n} {'Disabled' if v == 2 else 'Enabled'} {words.get(now.get(n), 'Unknown')} {(mw.get(n) or 0) / 1000:g} - -" for n, v in state.items() if n in ports]

    def hostname(self, name: str) -> None:
        self.c.set("Cihaz adı", (ber.SYS_NAME, octets(name.encode())))

    def vlan(self, vid: int, name: str) -> None:
        cell = ((*self.row, 1, vid), octets(name.encode()))
        there = self.c.get((*self.row, 1, vid))[0] is not None
        self.c.set(f"VLAN {vid}", *([cell] if there else [cell, ((*self.row, 5, vid), enc_int(4))]))

    def drop_vlan(self, vid: int) -> None:
        self.c.set(f"VLAN {vid}", ((*self.row, 5, vid), enc_int(6)))

    def member(self, port: int, native: int, tagged: list[int]) -> None:
        have = set(self.c.column((*self.row, 1)))
        if gone := {native, *tagged} - have:
            raise Wrong(f"VLAN {spans(gone)} yok")
        what = f"Port {port}"
        cells = [(*x, port) for x in (self.mode, self.pvid, self.un1, self.un2, self.tag1, self.tag2)]
        old = self.c.get(*cells)

        def halves(v: Iterable[int]) -> tuple[bytes, bytes]:
            v = list(v)
            return octets(to_bits([x for x in v if x <= 2048], 256)), octets(to_bits([x - 2048 for x in v if x > 2048], 256))
        try:
            if not tagged:
                self.c.set(what, (cells[0], enc_int(1)))
                self.c.set(f"{what} VLAN {native}", (cells[1], enc_int(native)))
                return
            self.c.set(what, (cells[0], enc_int(2)))
            none = halves(())
            self.c.set(f"{what} etiketli VLAN'lar", (cells[4], none[0]))
            self.c.set(f"{what} etiketli VLAN'lar", (cells[5], none[1]))
            for cell, v in zip(cells[2:], (*halves([native]), *halves(tagged))):
                self.c.set(f"{what} VLAN listesi", (cell, v))
            self.c.set(f"{what} VLAN {native}", (cells[1], enc_int(native)))
        except SetRefused:
            for cell, v in zip(cells, old):
                if v is not None:
                    try:
                        self.c.set(what, (cell, octets(v) if isinstance(v, bytes) else enc_int(v)))
                    except SetRefused as e:
                        log.error("Port %d eski ayarına döndürülemedi: %s", port, e)
            raise

    def admin(self, port: int, on: bool) -> None:
        self.c.set(f"Port {port}", ((*IF, 7, port), enc_int(1 if on else 2)))

    def describe(self, port: int, text: str) -> None:
        self.c.set(f"Port {port} açıklaması", ((*IFX, 18, port), octets(text.encode())))

    def poe(self, port: int, on: bool) -> None:
        self.c.set(f"Port {port} PoE", ((*self.power, 1, 1, 1, port), enc_int(1 if on else 2)))

    def loop(self, on: bool, ports: list[int]) -> None:
        if on:
            each = self.c.column((*self.base, 7, 1, 5, 1, 2))
            for n in ports:
                if each.get(n) == 2:
                    self.c.set(f"Port {n} loop koruması", ((*self.base, 7, 1, 5, 1, 2, n), enc_int(1)))
        self.c.set("Loop koruması", ((*self.base, 7, 1, 1, 0), enc_int(1 if on else 2)))

    def stp(self, on: bool) -> None:
        self.c.set("STP", ((*self.base, 18, 1, 1, 1, 0), enc_int(1 if on else 2)))

    def save(self) -> None:
        self.c.set("Kaydetme", ((*self.base, 22, 1, 6, 0), enc_int(1)), wait=15)

    def reboot(self) -> None:
        self.c.set("Yeniden başlatma", (self.restart, enc_int(1)), tries=1)


def recognise(c: Client) -> Smart | Prime:
    """Cihaz ailesini kendi verisinden bulur; profil yanlış seçilse de başka düzene yazılmaz."""
    descr_, obj = c.get(ber.SYS_DESCR, ber.SYS_OBJECT)
    descr = ber._text(descr_)
    if not (isinstance(obj, tuple) and obj[:7] == DLINK) and not re.search(r"d-?link|D[EGX]S-\d", descr, re.I):
        raise VendorMismatch(f"Bu cihaz D-Link değil: {descr[:80] or 'tanıtım metni boş'}")
    if re.search(r"/ME\b|-\d+ME\b", descr) and not re.search(r"DGS-1100", descr, re.I):
        raise VendorMismatch(f"{descr[:60]}: bu ME (Metro Ethernet) modeli. Marka listesinden 'DGS-1210/ME, DES-1210/ME' seçeneğini kullanın.")
    roots = []
    if isinstance(obj, tuple) and obj[:7] == DLINK:
        roots = [obj, (*obj, 1), obj[:-1]]
        if len(obj) > 8 and obj[7:9] == (10, 153):
            roots.insert(0, (*DLINK, 11, 153, 1000))
    if isinstance(obj, tuple) and obj[7:9] == (10, 166):
        raise VendorMismatch(f"{descr[:60]}: bu DGS-1210'un R donanımı. Marka listesinden 'DGS-1210 R1 / R2' seçeneğini kullanın.")
    tried: set[Oid] = set()
    for base in (PRIME_V2, PRIME):
        if any(True for _ in c.walk((*base, 26, 1, 1, 1, 1), 1)):
            return Prime(c, descr, base)
    for root in [*roots, *((*DLINK, *k) for k in KNOWN)]:
        if len(root) > 8 and root not in tried:
            tried.add(root)
            if any(True for _ in c.walk((*root, 7, 6, 1, 2), 1)) and any(True for _ in c.walk((*root, 1, 13, 1, 2), 1)):
                if any(len(k) > 1 for k, _ in c.walk((*root, 1, 13, 1, 2), 1)):
                    raise VendorMismatch(f"{descr[:60]}: bu yazılım sürümünün port düzeni farklı, desteklenmiyor (DES-1210-28 5.x ve DES-1210-10 böyledir). Web arayüzünü kullanın.")
                return Smart(c, descr, root)
    raise VendorMismatch(f"Bu modelin SNMP düzeni tanınmadı: {descr[:80]}. Komut satırı olan modellerde (DGS-1210/ME, R1, DGS-1250, DGS-1510 gibi) kendi seçeneğini kullanın.")


# --- oturum ---------------------------------------------------------------------------
class SnmpSession:
    """CliSession ile aynı yüz. `run` bir satırı uygular, sorun olursa "Fail: ..." döndürür."""

    def __init__(self, host: str, port: int, community: str, label: str, timeout: float) -> None:
        self._label, self.prompt, self.console, self.weak_ssh = label, "", False, []  # type: ignore[var-annotated]
        self._c = Client(host, port, community, min(timeout, ASK_SECONDS))
        self._secrets = [community]
        try:
            self._c.ask(ber.GET, [(ber.SYS_DESCR, ber.NULL)], tries=2)
            self.dev = recognise(self._c)
        except ReadTimeoutError as e:
            self.close()
            raise ConnectTimeout("Switch SNMP'ye yanıt vermedi.", hint="Switch'in web arayüzünde SNMP açık mı, topluluk adı (community) doğru mu ve yazma yetkili (Read Write) mi kontrol edin. "
                                 "Yanlış topluluk adında switch hiç yanıt vermez.") from e
        except BaseException:
            self.close()
            raise

    # --- CliSession yüzü
    def add_secret(self, value: str) -> None:
        self._secrets.append(value)

    def mask(self, text: str) -> str:
        return text

    def sync(self) -> None: ...

    def leave_config(self) -> bool:
        return True

    def abandon(self) -> None: ...

    def close(self) -> None:
        self._c.close()

    def run(self, command: str, answers: Sequence[Any] = (), timeout: float = 30, reboots: bool = False, enough: float = 0) -> str:
        if not command:
            self._c.ask(ber.GET, [(UPTIME, ber.NULL)], tries=2)
            return ""
        log.info("[%s] > %s", self._label, command)
        try:
            return self._run(command) or ""
        except (SetRefused, Wrong) as e:
            return f"Fail: {e}"

    def _run(self, cmd: str) -> Optional[str]:
        d = self.dev
        if cmd == "show system":
            return "\n".join(f"{k}: {v}" for k, v in d.system().items())
        if m := re.fullmatch(r"show (fdb|lldp|errors|traffic|broadcast|stp|loopdetect|poe)", cmd):
            return d.table(m[1], d.names())
        for pattern, fn in self._writes():
            if m := re.fullmatch(pattern, cmd):
                fn(*m.groups())
                return "Success"
        if m := re.fullmatch(r"cable test (\d+)", cmd):
            return d.cable(int(m[1]))
        raise Wrong(f"'{cmd}' anlaşılmadı. Bu switch'te komut satırı yok, yalnızca programın kendi işlemleri çalışır")

    def _writes(self) -> list[tuple[str, Any]]:
        d, on = self.dev, lambda v: v == "enable"
        return [
            (r"hostname (\S+)", d.hostname),
            (r"vlan (\d+) name (.+)", lambda v, n: d.vlan(int(v), n)),
            (r"no vlan (\d+)", lambda v: d.drop_vlan(int(v))),
            (r"port (\d+) access vlan (\d+)", lambda p, v: d.member(int(p), int(v), [])),
            (r"port (\d+) trunk native (\d+) tagged ([\d,\-]+)", lambda p, v, t: d.member(int(p), int(v), expand(t))),
            (r"port (\d+) (enable|disable)", lambda p, v: d.admin(int(p), on(v))),
            (r"port (\d+) speed (\S+)", lambda p, v: d.speed(int(p), v)),
            (r"port (\d+) description ?(.*)", lambda p, t: d.describe(int(p), t)),
            (r"port (\d+) poe (enable|disable)", lambda p, v: d.poe(int(p), on(v))),
            (r"loopdetect (enable|disable)", lambda v: d.loop(on(v), d.names())),
            (r"stp (enable|disable)", lambda v: d.stp(on(v))),
            (r"dhcp_screening ports (\S+)", lambda p: d.screening(expand(p))),
            (r"lag (\d+) ports (\S+)", lambda n, p: d.lag(int(n), expand(p))),
            (r"ip address dhcp", d.ip_dhcp),
            (r"ip address ([\d.]+)/(\d+)(?: gateway ([\d.]+))?", lambda ip, n, g: d.ip_static(ip, int(n), g or "")),
            (r"save", d.save),
            (r"reboot", d.reboot),
        ]

    # --- durum
    def snapshot(self) -> tuple[DeviceState, Extra]:
        st, extra = DeviceState(facts=Facts()), Extra()
        try:
            self.dev.read(st, extra)
            self.dev.address(st)
            mode = self.dev.ip_mode()
            extra.waiting = self.dev.ip_waiting(st) if mode is None else ""
            extra.dhcp = None if mode is None else mode != 1
            for ln in self.dev.table("poe", [int(n) for n in st.ports]).splitlines():
                n, admin, *_ = ln.split()
                extra.poe[n] = admin == "Enabled"
        except Wrong as e:
            raise VendorMismatch(str(e)) from e
        return st, extra

    def links(self, st: DeviceState) -> None:
        self.dev.links(st, Extra())


def open_snmp(host: str, port: int, community: str, label: str, timeout: float) -> SnmpSession:
    return SnmpSession(host, port, community, label, timeout)
