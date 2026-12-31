"""Şifresiz loop kontrolünde port bulma: switch SNMP `public` ile okunabiliyorsa portlara gelen broadcast sayılır.

Loop'u oluşturan kablonun iki ucundan da switch'e sürekli yayın girer, diğer portlardan yalnızca çıkar.
Bu yüzden gelen broadcast'i patlayan portlar loop'un parçasıdır. Yalnızca okunur, ayar değişmez.
"""
from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from threading import Event
from typing import Any, Callable, Iterable

from ..core.logging_setup import log
from ..discovery.identify import vendor_of
from ..discovery.looptap import Report
from ..discovery.netscan import arp_table, near_mac
from ..platform_win.adapters import Adapter
from .snmp import IF_DESCR, IF_NAME, SYS_NAME, GET, Oid, Snmp, SnmpError, _text, oid

COMMUNITY = "public"
IF_TYPE = oid("1.3.6.1.2.1.2.2.1.3")
ETHERNET = {6, 62, 69, 117}
"""VLAN, port grubu ve CPU arayüzleri dışarıda kalır."""
RX_BROADCAST = (oid("1.3.6.1.2.1.31.1.1.1.9"), oid("1.3.6.1.2.1.31.1.1.1.3"), oid("1.3.6.1.2.1.2.2.1.12"))
"""64 bit, 32 bit, en eski switch'lerde broadcast ve multicast toplamı."""
GAP = 3.0
"""İki sayaç okuması arası, saniye."""
MIN_RATE, SHARE = 100, 0.2
"""Bir port saniyede en az bu kadar ve en yoğun portun en az bu oranı kadar broadcast alıyorsa şüphelidir."""
MIN_PORTS = 4
"""Yazıcı, kamera ve bilgisayarlar da SNMP'ye yanıt verir; bu kadar portu olmayan switch sayılmaz."""
MAX_SWITCHES = 8
HEAVY = 2000
"""Saniyedeki broadcast. Bundan ağır loop'ta adres taranmaz: tarama paketleri de döngüye girer ve bilgisayarı kilitler."""


@dataclass
class Spot:
    """Bir switch'te loop görünen portlar."""

    host: str
    name: str
    ports: list[tuple[str, int]]  # (port, gelen broadcast/saniye), çoktan aza

    @property
    def certain(self) -> bool:
        """İki uç da bu switch'te. Tek port görünüyorsa loop o portun arkasındadır."""
        return len(self.ports) > 1


@dataclass
class Search:
    state: str = "idle"  # idle | looking | found | quiet | silent | noip
    spots: list[Spot] = field(default_factory=list)
    asked: str = ""
    """Yanıt vermeyen ama kendini duyuran switch'in IP adresi."""


def pick(rates: dict[str, int]) -> list[tuple[str, int]]:
    top = max(rates.values(), default=0)
    hot = [(n, r) for n, r in rates.items() if r >= MIN_RATE and r >= top * SHARE]
    return sorted(hot, key=lambda x: -x[1])


def rate(before: int, after: int, seconds: float) -> int:
    d = after - before
    if d < 0:  # 32 bit sayaç başa döndü ya da sıfırlandı
        d = d + 2**32 if before < 2**32 and d + 2**32 < 2**31 else 0
    return round(d / max(seconds, 0.1))


class Reader:
    """Tek switch'in port sayaçları."""

    def __init__(self, snmp: Snmp, host: str) -> None:
        self.snmp, self.host, self.names, self.name = snmp, host, {}, ""  # type: dict[int, str]
        self._base: Oid = ()
        self._last: tuple[float, dict[int, int]] = (0.0, {})

    def _walk(self, s: socket.socket, base: Oid) -> dict[int, Any]:
        return {o[0]: v for o, v in self.snmp.walk(s, COMMUNITY, base) if len(o) == 1}

    def sample(self) -> dict[str, int]:
        """Önceki okumadan bu yana port başına broadcast/saniye. İlk okumada boştur."""
        self.snmp._allowed(self.host)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((self.host, self.snmp.port))
            if not self._base:
                got = self.snmp._ask(s, COMMUNITY, GET, [SYS_NAME])
                self.name = _text(got[0][1]) if got else ""
                kinds = self._walk(s, IF_TYPE)
                names = {i: _text(v) for i, v in self._walk(s, IF_DESCR).items()}
                names |= {i: t for i, v in self._walk(s, IF_NAME).items() if (t := _text(v))}
                self.names = {i: n for i, n in names.items() if kinds.get(i, 6) in ETHERNET}
                if len(self.names) < MIN_PORTS:
                    raise SnmpError("Bu cihaz switch değil.")
                self._base = next((b for b in RX_BROADCAST if any(self._walk(s, b).values())), RX_BROADCAST[0])
            now, count = time.monotonic(), {i: v for i, v in self._walk(s, self._base).items() if i in self.names and isinstance(v, int)}
        at, old = self._last
        self._last = (now, count)
        return {self.names[i]: rate(old[i], v, now - at) for i, v in count.items() if i in old}


class PortFinder:
    """Loop sürerken switch'leri bulup sayaçlarını okur. Ağa yayın göndermemek için önce bilinen adresler sorulur."""

    def __init__(self, snmp: Snmp, arp: Callable[[], dict[str, str]] = arp_table, saved: Callable[[], list[str]] = list) -> None:
        self.snmp, self.arp, self.saved = snmp, arp, saved
        self.readers: dict[str, Reader] = {}
        self._swept = False

    def _nets(self, a: Adapter) -> list[IPv4Network]:
        nets = [i.network if i.network.prefixlen >= 24 else IPv4Network(f"{i.ip}/24", strict=False) for i in a.real_ips]
        return [n for n in nets if n.prefixlen <= 30]

    def _locate(self, a: Adapter, r: Report) -> None:
        known = [r.switch.ip] if r.switch and _is_ip(r.switch.ip) else []
        nets, arp = self._nets(a), self.arp()
        local = [ip for ip in arp if any(IPv4Address(ip) in n for n in nets)]
        macs = [m for m in (r.bridge.mac if r.bridge else "",) if m]
        local.sort(key=lambda ip: (not any(near_mac(arp[ip], m) for m in macs), not vendor_of(arp[ip])))
        listed = [ip for ip in self.saved() if _is_ip(ip) and any(IPv4Address(ip) in n for n in nets)]
        self._ask(known + listed + local)
        if not self.readers and not self._swept and nets and r.broadcast < HEAVY:
            self._swept = True  # her adresi yoklamak ağa ek yayın katar, bir kez yapılır
            self._ask([str(h) for n in nets for h in n.hosts()][:1024])

    def _ask(self, hosts: Iterable[str]) -> None:
        todo = [h for h in dict.fromkeys(hosts) if h not in self.readers]
        if not todo:
            return
        try:
            for f in self.snmp.discover(todo, COMMUNITY):
                if len(self.readers) < MAX_SWITCHES:
                    self.readers[f.host] = Reader(self.snmp, f.host)
        except SnmpError as e:
            log.info("Loop portu aranırken SNMP sorulamadı: %s", e.detail or e.title)

    def look(self, a: Adapter, r: Report, stop: Event) -> Search:
        if not self.readers:
            self._locate(a, r)
        asked = r.switch.ip if r.switch and _is_ip(r.switch.ip) else ""
        if not self.readers:
            return Search("silent" if a.real_ips or asked else "noip", asked=asked)
        spots: list[Spot] = []
        for again in range(3):  # bazı switch'ler sayaçlarını birkaç saniyede bir tazeler
            if again and stop.wait(GAP):
                break
            spots = []
            for host, reader in list(self.readers.items()):
                try:
                    hot = pick(reader.sample())
                except SnmpError as e:
                    if not reader.names:
                        del self.readers[host]  # yazıcı gibi switch olmayan ya da artık susan cihaz
                    log.info("%s sayaçları okunamadı: %s", host, e.detail or e.title)
                    continue
                if hot:
                    spots.append(Spot(host, reader.name, hot))
            if spots:
                break
        if any(s.certain for s in spots):  # komşu switch'lerde yalnızca aradaki port görünür, loop orada değildir
            spots = [s for s in spots if s.certain]
        if not self.readers:
            return Search("silent", asked=asked)
        return Search("found" if spots else "quiet", spots)


def _is_ip(text: str) -> bool:
    try:
        return not IPv4Address(text).is_unspecified
    except ValueError:
        return False
