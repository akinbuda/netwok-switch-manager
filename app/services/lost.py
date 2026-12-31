"""Ulaşılamayan switch'i bulma: kablodaki herkese "bu adres kimde?" diye sorulur, yanıt MAC adresinden tanınır.

Bilgisayarın o ağda adresi olması gerekmez ve hiçbir ayar değişmez. Yanlış IP'de kalan, DHCP'den
başka adres alan ya da fabrika adresine dönen switch böyle bulunur.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from typing import Optional, Sequence

from ..core.errors import AppError
from ..core.logging_setup import log
from ..core.models import Device
from ..core.names import mac_hex
from ..discovery.factory_ips import FACTORY
from ..discovery.netscan import near_mac
from ..platform_win.adapters import Adapter
from ..provisioning.lab import Lab

COMMON = ("192.168.0.0/24", "192.168.1.0/24")
MOST = 4000
"""Bir kartta sorulan en çok adres."""


@dataclass
class Seen:
    device: Device
    ip: str
    mac: str
    card: Adapter
    factory: bool = False
    shared: bool = False
    """Aynı adresi iki cihaz kullanıyor; önce birinin kablosu çıkarılmalı."""
    reachable: bool = False
    """Bilgisayarın bu ağda zaten adresi var."""


@dataclass
class Hunt:
    running: bool = True
    note: str = "Başlıyor"
    seen: list[Seen] = field(default_factory=list)
    missing: list[Device] = field(default_factory=list)
    unknown: list[Device] = field(default_factory=list)
    """MAC adresi hiç okunmamış cihazlar: tanınamaz."""
    strangers: list[tuple[str, str]] = field(default_factory=list)
    """Fabrika adresinde duran ama listeden tanınmayan cihazlar (ip, mac)."""
    error: Optional[AppError] = None


def _net(ip: str) -> Optional[IPv4Network]:
    try:
        return IPv4Network(f"{IPv4Address(ip)}/24", strict=False)
    except ValueError:
        return None


def candidates(devices: Sequence[Device], card: Adapter, extra: Sequence[str] = ()) -> list[str]:
    """Önce en olası adresler: kayıtlı, bekleyen ve fabrika adresleri; sonra o ağların tamamı."""
    first = [ip for d in devices for ip in (d.pending.host if d.pending else "", d.host) if _net(ip)] + [f.ip for f in FACTORY]
    nets = [_net(ip) for d in devices for ip in (d.pending.host if d.pending else "", d.host)]
    nets += [IPv4Network(f"{i.ip}/24", strict=False) for i in card.real_ips] + [_net(ip) for ip in extra] + [IPv4Network(n) for n in COMMON]
    return list(dict.fromkeys([*first, *(str(h) for n in dict.fromkeys(nets) if n for h in n.hosts())]))[:MOST]


def match(devices: Sequence[Device], answers: Sequence[tuple[str, str]], card: Adapter) -> list[Seen]:
    """Her yanıtı MAC'i en yakın cihaza verir. Aynı seriden iki switch'in MAC'i yakın olabilir, birebir eşleşen önce gelir."""
    out: dict[str, tuple[int, Seen]] = {}
    pairs = sorted((abs(int(mac_hex(d.mac), 16) - int(mac_hex(mac), 16)), n, d.id, ip, mac) for n, (ip, mac) in enumerate(answers) for d in devices if d.mac and near_mac(d.mac, mac))
    by_id, used = {d.id: d for d in devices}, set()
    factory = {f.ip for f in FACTORY}
    for gap, _, did, ip, mac in pairs:
        if did in out or mac in used:
            continue
        used.add(mac)
        out[did] = (gap, Seen(by_id[did], ip, mac, card, ip in factory, len({m for i, m in answers if i == ip}) > 1, any(IPv4Address(ip) in i.network for i in card.ips)))
    return [s for _, s in out.values()]


class LostFinder:
    def __init__(self, lab: Lab) -> None:
        self.lab = lab
        self.last: Optional[Hunt] = None
        self._lock = threading.Lock()

    def start(self, devices: Sequence[Device], extra: Sequence[str] = ()) -> Hunt:
        with self._lock:
            if self.last and self.last.running:
                return self.last
            hunt = self.last = Hunt()
        threading.Thread(target=self._go, args=(hunt, list(devices), extra), daemon=True, name="lost").start()
        return hunt

    def _go(self, hunt: Hunt, devices: list[Device], extra: Sequence[str]) -> None:
        try:
            self.look(hunt, devices, extra)
        except AppError as e:
            hunt.error = e
        except Exception as e:
            log.exception("Kayıp switch aranıyor")
            hunt.error = AppError(f"Arama durdu: {type(e).__name__}")
        finally:
            hunt.running = False

    def look(self, hunt: Hunt, devices: list[Device], extra: Sequence[str] = ()) -> Hunt:
        devices = [d for d in devices if not d.serial]
        hunt.unknown = [d for d in devices if not mac_hex(d.mac)]
        left = [d for d in devices if d not in hunt.unknown]
        if why := self.lab.blocked("listen"):
            raise why
        cards = [a for a in self.lab.adapters(quick=True) if a.up]
        if not cards:
            raise AppError("Kablolu bağlantı bulunamadı.", hint="Bilgisayarı ağ kablosuyla switch'e takıp yeniden arayın.")
        factory = {f.ip for f in FACTORY}
        for card in cards:
            hunt.note = f"{card.name} kartında adresler soruluyor"
            answers = self.lab.who_has(card, candidates(devices, card, extra))
            got = match(left, answers, card)
            hunt.seen += got
            left = [d for d in left if d.id not in {s.device.id for s in got}]
            known = {s.mac for s in hunt.seen}
            hunt.strangers += [(ip, mac) for ip, mac in answers if ip in factory and mac not in known]
        hunt.missing = left
        log.info("Kayıp switch araması: %s", ", ".join(f"{s.device.name} {s.ip}" for s in hunt.seen) or "bulunan yok")
        return hunt

    def spot(self, device: Device) -> str:
        """Tek cihaz için sessiz deneme; bulunan adres ya da boş."""
        try:
            hunt = self.look(Hunt(), [device])
        except Exception as e:
            log.info("%s kabloda aranamadı: %s", device.name, e)
            return ""
        return hunt.seen[0].ip if hunt.seen else ""
