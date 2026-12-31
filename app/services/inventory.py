"""IP ve cihaz listesi: ağdaki cihazların IP, MAC, üretici ve takılı olduğu switch/port bilgisi.

MAC adresleri switch'lerin tablosundan, IP adresleri switch'lerin ve bu bilgisayarın ARP
tablosundan gelir. Hiçbir ayar değişmez.
"""
from __future__ import annotations

import socket
import threading
from concurrent.futures import ThreadPoolExecutor, TimeoutError as Late
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import IPv4Address
from typing import Callable, Iterable, Mapping, Optional, Sequence

from ..core.errors import AppError
from ..core.logging_setup import log
from ..core.models import Device, DeviceState, Diag
from ..core.names import mac_hex
from ..discovery.identify import vendor_of
from . import sheets
from .diagnostics import DiagService, Hit, rank

HEADER = ["IP adresi", "Ad", "MAC adresi", "Üretici", "Switch", "Yer", "Port", "Port açıklaması", "VLAN"]


@dataclass
class Row:
    mac: str
    ips: list[str]
    name: str = ""
    vendor: str = ""
    device_id: str = ""
    device: str = ""
    site: str = ""
    port: str = ""
    port_text: str = ""
    vlan: Optional[int] = None
    shared: int = 1
    """Aynı portun arkasında görünen adres sayısı; 1'den büyükse arada başka bir switch veya access point vardır."""


@dataclass
class Job:
    total: int
    done: int = 0
    running: bool = True
    rows: list[Row] = field(default_factory=list)
    problems: list[tuple[str, str]] = field(default_factory=list)
    at: datetime = field(default_factory=datetime.now)
    error: str = ""


Seen = tuple[Device, Optional[DeviceState], Diag]


def merge(seen: Iterable[Seen], pc: Mapping[str, str], names: Mapping[str, str] = {}) -> list[Row]:
    seen = list(seen)
    own = {mac_hex(m) for d, st, _ in seen for m in (d.mac, st.facts.mac if st else "") if m}
    ips: dict[str, set[str]] = {}
    for table in (pc, *(g.arp for _, _, g in seen)):
        for ip, mac in table.items():
            ips.setdefault(mac, set()).add(ip)
    where = places(seen)
    out = []
    for mac in {*where, *ips}:
        if mac_hex(mac) in own or int(mac[:2], 16) & 1:
            continue  # switch'lerin kendisi ve çoklu yayın adresleri
        mine = sorted(ips.get(mac, ()), key=IPv4Address)
        r = Row(mac, mine, next((names[i] for i in mine if names.get(i)), ""), vendor_of(mac))
        if at := where.get(mac):
            d, h = at
            r.device_id, r.device, r.site, r.port, r.port_text, r.vlan, r.shared = d.id, d.name, d.site, h.port, h.description, h.vlan, h.on_port
        out.append(r)
    return sorted(out, key=lambda r: (not r.ips, IPv4Address(r.ips[0]) if r.ips else IPv4Address(0), r.mac))


def places(seen: Sequence[Seen]) -> dict[str, tuple[Device, Hit]]:
    """MAC -> takılı olduğu yer. Aynı MAC birçok switch'te görünür; asıl yeri arkasında en az cihaz bulunan porttur."""
    out: dict[str, tuple[Device, Hit]] = {}
    hits: list[Hit] = []
    by_id = {d.id: d for d, _, _ in seen}
    for d, st, g in seen:
        count: dict[str, set[str]] = {}
        for m in g.macs or []:
            count.setdefault(m.port, set()).add(m.mac)
        links = {n.port for n in g.neighbors or [] if not n.endpoint}
        for m in g.macs or []:
            p = st.find(m.port) if st else None
            far = m.port in links or p is not None and (p.mode.value == "trunk" or bool(p.tagged))
            hits.append(Hit(d.id, d.name, m.mac, m.vlan, m.port, p.description if p else "", far, len(count[m.port])))
    rank(hits)
    for h in hits:
        if h.edge:
            out.setdefault(h.mac, (by_id[h.device_id], h))
    return out


def host_names(ips: Sequence[str], limit: float = 6) -> dict[str, str]:
    """Yerel DNS'ten ad; yanıt vermeyen sunucu listeyi bekletmesin."""
    def one(ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except OSError:
            return ""

    ex = ThreadPoolExecutor(32)
    jobs = {ip: ex.submit(one, ip) for ip in ips[:512]}
    out, end = {}, datetime.now().timestamp() + limit
    for ip, j in jobs.items():
        try:
            if n := j.result(max(0.0, end - datetime.now().timestamp())):
                out[ip] = n.split(".")[0] if not n.replace(".", "").isdigit() else ""
        except Late:
            pass
    ex.shutdown(wait=False, cancel_futures=True)
    return out


def to_rows(rows: Sequence[Row]) -> list[list[str]]:
    return [[", ".join(r.ips), r.name, r.mac, r.vendor, r.device, r.site, r.port, r.port_text, str(r.vlan or "")] for r in rows]


def to_xlsx(job: Job) -> bytes:
    return sheets.workbook([("IP ve cihazlar", HEADER, to_rows(job.rows))])


class InventoryService:
    def __init__(self, diag: DiagService, arp: Callable[[], dict[str, str]], wake: Callable[[], None], lookup: Callable[[Sequence[str]], dict[str, str]] = host_names) -> None:
        """wake: bilgisayarın ARP tablosu dolsun diye yerel ağdaki adreslere dokunur."""
        self.diag, self.devices, self._arp, self._wake, self._names = diag, diag.devices, arp, wake, lookup
        self.job: Optional[Job] = None
        self._lock = threading.Lock()

    def start(self) -> Job:
        with self._lock:
            if self.job and self.job.running:
                return self.job
            devices = self.devices.store.list()
            job = self.job = Job(len(devices))
        threading.Thread(target=self._run, args=(devices, job), daemon=True, name="inventory").start()
        return job

    def _run(self, devices: list[Device], job: Job) -> None:
        def one(d: Device) -> Optional[Seen]:
            try:
                if d.pending:
                    raise AppError("Yeni IP adresi henüz doğrulanmadı.")
                g = self.diag.read(d, ("macs", "neighbors", "arp"))
                if g.macs is None:
                    raise AppError("MAC tablosu okunamadı.")
                return self.devices.store.get(d.id) or d, self.devices.live(d.id).state, g
            except AppError as e:
                job.problems.append((d.name, e.detail or e.title))
            except Exception as e:  # tek cihaz listeyi durdurmasın
                log.exception("Cihaz listesi: %s", d.name)
                job.problems.append((d.name, type(e).__name__))
            finally:
                job.done += 1
            return None

        try:
            with ThreadPoolExecutor(8) as ex:
                wake = ex.submit(self._wake)
                seen = [x for x in ex.map(one, devices) if x]
                wake.result()
            pc = self._arp()
            ips = sorted({*pc, *(ip for _, _, g in seen for ip in g.arp)}, key=IPv4Address)
            job.rows = merge(seen, pc, self._names(ips))
            log.info("Cihaz listesi: %d kayıt, %d switch okunamadı", len(job.rows), len(job.problems))
        except Exception:
            log.exception("Cihaz listesi")
            job.error = "Liste hazırlanamadı. Ayrıntısı Kayıtlar sayfasında."
        finally:
            job.running = False
