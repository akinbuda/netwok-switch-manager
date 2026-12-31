"""Port kartındaki "Takılı cihaz": MAC adresinden IP'ye, IP'den cihazın kendi tanıtımına."""
from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv4Network
from typing import Callable, Optional, Sequence

import psutil

from ..core.logging_setup import log
from ..core.models import Device, Neighbor
from ..core.names import mac_hex, mac_norm
from ..discovery.identify import vendor_of
from ..discovery.netscan import arp_table, local_networks, near_mac, wake
from ..discovery.whois import Clues, Identity, ask_all, brand_of, conclude
from .snmp import Snmp

MOST = 6
"""Bundan çok cihaz görünen portun arkasında switch ya da access point vardır; hepsine tek tek sorulmaz."""
KEEP, RETRY, REST = 900, 60, 60
"""Sonucun geçerliliği, IP'si bulunamayan cihaz için yeniden deneme ve ağ yoklamaları arası, saniye."""


class PortWho:
    def __init__(self, saved: Callable[[], Sequence[Device]], snmp: Optional[Snmp] = None, *, ask: Optional[Callable[[str, str], Clues]] = None,
                 arp: Callable[[], dict[str, str]] = arp_table, stir: Optional[Callable[[], None]] = None, nets: Callable[[], list[str]] = local_networks) -> None:
        """ask(ip, mac): simülasyonda sahte cihazlar yanıtlar. stir: ARP tablosu dolsun diye yerel ağa dokunur."""
        self.saved, self.arp, self.nets = saved, arp, nets
        look = snmp or Snmp()
        self.ask = ask or (lambda ip, mac: ask_all(ip, look.describe))
        self.stir = stir or (lambda: wake([str(h) for n in self.nets()[:3] for h in IPv4Network(n).hosts()][:1024]))
        self._known: dict[str, tuple[float, Identity]] = {}
        self._busy: set[str] = set()
        self._lock, self._stir_gate = threading.Lock(), threading.Lock()
        self._stirred = -1e9
        self._pool = ThreadPoolExecutor(8, thread_name_prefix="port-who")

    def of(self, macs: Sequence[str], *, arp: Optional[dict[str, str]] = None, poe: bool = False, calm: bool = True, again: bool = False, lldp: str = "") -> tuple[list[Identity], bool]:
        """(bilinenler, hâlâ soruluyor mu). arp: switch'lerin bildirdiği IP -> MAC. calm: ağda loop yok, yerel ağ yoklanabilir."""
        out, now, busy = [], time.monotonic(), False
        for mac in list(dict.fromkeys(m for x in macs if (m := mac_norm(x))))[:MOST]:
            with self._lock:
                at, one = self._known.get(mac, (0.0, None))
                old = one is None or again or now - at > (KEEP if one.ip or one.device_id else RETRY)
                if old and mac not in self._busy:
                    self._busy.add(mac)
                    self._pool.submit(self._go, mac, dict(arp or {}), poe, calm, lldp)
                waiting = mac in self._busy
                busy |= waiting  # sonradan bakılırsa, arada biten cihaz boş görünür ve sayfa sormayı bırakır
            out.append(one if one and not (again and waiting) else Identity(mac, vendor=vendor_of(mac), note="wait" if waiting else ""))
        return out, busy

    def forget(self, mac: str) -> None:
        with self._lock:
            self._known.pop(mac_norm(mac) or "", None)

    def get(self, mac: str) -> Optional[Identity]:
        with self._lock:
            return self._known.get(mac_norm(mac) or "", (0.0, None))[1]

    def _go(self, mac: str, arp: dict[str, str], poe: bool, calm: bool, lldp: str) -> None:
        try:
            who = self.look(mac, arp, poe, calm, lldp)
        except Exception:
            log.exception("Takılı cihaz tanınamadı: %s", mac)
            who = conclude(mac, "", Clues(lldp=lldp), poe)
        with self._lock:
            self._known[mac] = (time.monotonic(), who)
            self._busy.discard(mac)
            for k in sorted(self._known, key=lambda k: self._known[k][0])[:-2000]:
                del self._known[k]

    def look(self, mac: str, arp: dict[str, str], poe: bool = False, calm: bool = True, lldp: str = "") -> Identity:
        if any(mac_norm(x.address.replace("-", ":")) == mac for a in psutil.net_if_addrs().values() for x in a if x.family == psutil.AF_LINK):
            return Identity(mac, kind="Bu bilgisayar", vendor=vendor_of(mac), guess=False, how=["programın çalıştığı bilgisayar"])
        if d := next((d for d in self.saved() if d.mac and near_mac(d.mac, mac)), None):
            brand = brand_of(d.model, vendor_of(mac), d.profile_id)[0]
            return Identity(mac, d.host if not d.serial else "", "Switch", brand, d.model, d.name, vendor_of(mac), False, ["cihaz listeniz"], d.id)
        ip = self._ip(mac, arp, calm)
        c = self.ask(ip, mac) if ip else Clues()
        c.lldp = lldp
        out = conclude(mac, ip, c, poe)
        if not ip and not out.note:
            out.note = "IP adresi bulunamadığı için cihaza sorulamadı. Başka bir VLAN'da ya da kapalı olabilir."
        elif ip and c == Clues(lldp=lldp):
            out.note = "Cihaz hiçbir soruya yanıt vermedi, güvenlik duvarı kapalı tutuyor olabilir."
        return out

    def _ip(self, mac: str, arp: dict[str, str], calm: bool) -> str:
        def mine() -> str:
            return next((ip for ip, m in self.arp().items() if mac_hex(m) == mac_hex(mac) and _private(ip)), "")

        if ip := mine():
            return ip
        # Başka tesisteki switch aynı IP bloğunu kullanıyor olabilir: kendi ağımızdaki adres yalnızca kendi tablomuzdan doğrulanır.
        nets = [IPv4Network(n) for n in self.nets()]
        far = next((ip for ip, m in arp.items() if mac_hex(m) == mac_hex(mac) and _private(ip) and not any(IPv4Address(ip) in n for n in nets)), "")
        if far:
            return far
        if calm:
            with self._stir_gate:  # yan yana sorulan cihazlar aynı yoklamayı paylaşır
                if time.monotonic() - self._stirred > REST:
                    self.stir()
                    self._stirred = time.monotonic()
            return mine()
        return ""


def _private(ip: str) -> bool:
    try:
        a = IPv4Address(ip)
    except ValueError:
        return False
    return a.is_private and not a.is_unspecified


def neighbor(n: Neighbor, saved: Sequence[Device]) -> Identity:
    """LLDP/CDP ile kendini tanıtan switch, access point ya da telefon; ek soru gerekmez."""
    d = next((d for d in saved if n.ip and d.host == n.ip or d.mac and mac_norm(n.chassis) and near_mac(d.mac, n.chassis)), None)
    mac = mac_norm(n.chassis) or ""
    model = "" if n.model == n.remote_port or re.fullmatch(r"\S*\d+(?:/\d+)+", n.model) else n.model  # bazı switch'ler model yerine port adı yollar
    out = conclude(mac or "00:00:00:00:00:00", n.ip, Clues(lldp=model or n.name))
    out.mac, out.vendor, out.name = mac, vendor_of(mac) if mac else "", n.name
    out.model = (d.model if d and d.model else out.model) if model or d else ""
    if d:
        out.device_id, out.kind, out.guess, out.name = d.id, "Switch", False, d.name
        out.brand = out.brand or brand_of(d.model, d.profile_id)[0]
    if not out.kind or out.guess:
        out.kind, out.guess, out.how = out.kind or "Switch veya başka bir ağ cihazı", True, []
    out.how = [f"{n.protocol} duyurusu"] if not out.guess else [*out.how, f"{n.protocol} duyurusu"]
    return out

