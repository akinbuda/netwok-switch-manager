"""Keşif ekranının durumu: dinleme, tarama ve DHCP işleri arka planda yürür."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from ipaddress import IPv4Address
from typing import Callable, Optional

from ..core.errors import AppError
from ..core.logging_setup import log
from ..discovery.factory_ips import Found
from ..discovery.frames import Heard
from ..discovery.identify import guess_profile, vendor_of
from ..platform_win.adapters import Adapter
from .dhcp import Lease
from .lab import DhcpHandle, Lab, Stoppable

LISTEN_SECONDS = 65
"""LLDP ve CDP duyuruları 30-60 saniyede bir gelir."""


@dataclass
class Neighbor:
    mac: str
    vendor: str = ""
    name: str = ""
    model: str = ""
    ips: list[str] = field(default_factory=list)
    protocols: list[str] = field(default_factory=list)
    wants_dhcp: bool = False
    services: dict[str, int] = field(default_factory=dict)
    profile_id: str = ""


@dataclass
class View:
    """Arayüze verilen anlık görüntü."""

    adapter: str = ""
    busy: str = ""  # "" | listen | scan
    note: str = ""
    left: int = 0
    neighbors: list[Neighbor] = field(default_factory=list)
    found: list[Found] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    done: list[str] = field(default_factory=list)
    """Tamamlanan araçlar: 'listen', 'scan'"""
    dhcp: str = ""  # "" | on | off
    dhcp_note: str = ""
    dhcp_left: int = 0
    leases: list[Neighbor] = field(default_factory=list)
    error: Optional[AppError] = None


class Discovery:
    def __init__(self, lab: Lab) -> None:
        self.lab = lab
        self._lock = threading.RLock()
        self._v = View()
        self._job = 0
        self._capture: Optional[Stoppable] = None
        self._dhcp: Optional[DhcpHandle] = None
        self._listen_until = 0.0

    def view(self) -> View:
        with self._lock:
            v = self._v
            v.left = max(0, int(self._listen_until - time.time())) if v.busy == "listen" else 0
            if self._dhcp:
                if self._dhcp.running:
                    v.dhcp, v.dhcp_left = "on", max(0, int(self._dhcp.until - time.time()))
                else:
                    v.dhcp, v.dhcp_note = "off", self._dhcp.stopped_because
                    self._dhcp = None
                    self._quiet_clean("firewall")
            return v

    def adapter(self, adapter_id: str) -> Adapter:
        a = next((x for x in self.lab.adapters() if x.id == adapter_id), None)
        if a is None:
            raise AppError("Ağ kartı bulunamadı.", hint="Kart çıkarılmış olabilir. Listeyi yenileyip tekrar seçin.")
        return a

    def _begin(self, tool: str, adapter_id: str) -> tuple[Adapter, int]:
        """Araçları denetler; sorun varsa View.error'a yazıp AppError fırlatır."""
        with self._lock:
            self._v.error = None
        if why := self.lab.blocked(tool):
            raise why
        a = self.adapter(adapter_id)
        with self._lock:
            if self._v.busy:
                raise AppError("Başka bir keşif işlemi sürüyor.", hint="Bitmesini bekleyin veya durdurun.")
            if self._v.adapter != a.name:
                self._v = View(adapter=a.name, dhcp=self._v.dhcp, leases=self._v.leases)
            self._job += 1
            return a, self._job

    def _guarded(self, fn: Callable[[], None]) -> None:
        """Hiçbir araç hatası uygulamayı düşürmez; ekranda açıklamaya dönüşür."""
        try:
            fn()
        except AppError as e:
            log.warning("Keşif: %s %s", e.title, e.detail)
            with self._lock:
                self._v.error, self._v.busy = e, ""
        except Exception as e:
            log.exception("Keşif sırasında beklenmeyen hata")
            with self._lock:
                self._v.error, self._v.busy = AppError(type(e).__name__), ""

    # --- dinleme ---
    def listen(self, adapter_id: str, seconds: float = LISTEN_SECONDS) -> None:
        def go() -> None:
            a, job = self._begin("listen", adapter_id)
            capture = self.lab.listen(a, self._heard)
            with self._lock:
                self._capture, self._v.busy, self._v.neighbors = capture, "listen", []
                self._listen_until = time.time() + seconds
            threading.Thread(target=self._guarded, args=(lambda: self._watch(job),), daemon=True).start()
        self._guarded(go)

    def _watch(self, job: int) -> None:
        while time.time() < self._listen_until and job == self._job and self._v.busy == "listen":
            time.sleep(0.2)
            if failure := getattr(self._capture, "failure", ""):
                self.stop()
                raise AppError(f"Dinleme durdu: {failure}", hint="Npcap kurulumunu kontrol edin veya diğer yöntemleri deneyin.")
        if job == self._job:
            self.stop()

    def stop(self) -> None:
        with self._lock:
            capture, self._capture = self._capture, None
            was = self._v.busy
            if was == "listen":
                self._v.busy = ""
                self._v.done = sorted({*self._v.done, "listen"})
        if capture:
            capture.stop()

    def _heard(self, h: Heard) -> None:
        with self._lock:
            n = next((x for x in self._v.neighbors if x.mac == h.mac), None)
            if n is None:
                if len(self._v.neighbors) >= 200:
                    return
                n = Neighbor(h.mac, vendor_of(h.mac))
                self._v.neighbors.append(n)
            n.name, n.model = h.name or n.name, h.model or n.model
            if h.ip and h.ip not in n.ips:
                n.ips.append(h.ip)
            if h.protocol not in n.protocols:
                n.protocols.append(h.protocol)
            n.wants_dhcp = n.wants_dhcp or h.wants_dhcp
            n.profile_id = guess_profile(n.model, n.vendor, n.name)

    def reach(self, adapter_id: str, ip: str) -> Optional[Found]:
        """Dinlemeyle bulunan adrese ulaşmayı dener; olmazsa nedenini ekrana yazar."""
        found: list[Found] = []

        def go() -> None:
            f = self.lab.reach(self.adapter(adapter_id), str(IPv4Address(ip)))
            if f is None:
                raise AppError(f"{ip} adresinde SSH, Telnet veya web servisi yanıt vermedi.", hint="Yönetim erişimi kapalı olabilir. Konsol kablosuyla kurulum yapın.")
            found.append(f)
        with self._lock:
            self._v.error = None
        self._guarded(go)
        return found[0] if found else None

    # --- fabrika adresi taraması ---
    def scan(self, adapter_id: str) -> None:
        def go() -> None:
            a, _ = self._begin("scan", adapter_id)
            with self._lock:
                self._v.busy, self._v.found, self._v.skipped, self._v.note = "scan", [], [], "Hazırlanıyor"
            threading.Thread(target=self._guarded, args=(lambda: self._scan(a),), daemon=True).start()
        self._guarded(go)

    def _scan(self, a: Adapter) -> None:
        def progress(text: str) -> None:
            self._v.note = text

        found, skipped = self.lab.scan(a, progress)
        for f in found:
            f.profile_id = guess_profile(f.banner, f.vendor)
        with self._lock:
            self._v.found, self._v.skipped, self._v.busy, self._v.note = found, skipped, "", ""
            self._v.done = sorted({*self._v.done, "scan"})

    # --- DHCP ---
    def start_dhcp(self, adapter_id: str) -> None:
        def go() -> None:
            a, _ = self._begin("dhcp", adapter_id)
            with self._lock:
                if self._dhcp and self._dhcp.running:
                    raise AppError("DHCP zaten çalışıyor.")
                self._v.leases, self._v.dhcp_note = [], ""
            handle = self.lab.start_dhcp(a, self._leased)
            with self._lock:
                self._dhcp, self._v.dhcp = handle, "on"
        self._guarded(go)

    def _leased(self, lease: Lease) -> None:
        def go() -> None:
            n = Neighbor(lease.mac, vendor_of(lease.mac), lease.name, lease.model, [lease.ip], ["DHCP"])
            with self._lock:
                self._v.leases = [x for x in self._v.leases if x.mac != n.mac] + [n]
            time.sleep(1)  # cihaz adresi arayüzüne yazsın
            for _ in range(5):
                if f := self.lab.probe(lease.ip):
                    n.services, banner = f.services, f.banner
                    n.profile_id = guess_profile(n.model, banner, n.vendor)
                    return
                time.sleep(1)
        threading.Thread(target=self._guarded, args=(go,), daemon=True).start()

    def stop_dhcp(self) -> None:
        with self._lock:
            d, self._dhcp = self._dhcp, None
            if d:
                self._v.dhcp, self._v.dhcp_note = "off", "Durduruldu."
        if d:
            d.stop()
            self._quiet_clean("firewall")

    def _quiet_clean(self, only: str = "") -> None:
        """DHCP bitince yalnızca güvenlik duvarı izni kalkar; geçici adres, cihazla
        çalışmaya devam edebilmek için kullanıcı temizleyene ya da çıkışa kadar durur."""
        try:
            self.lab.clean(only)
        except AppError as e:
            log.warning("Geçici ağ ayarı temizlenemedi: %s", e.detail)

    def clean(self) -> None:
        self.stop_dhcp()

        def go() -> None:
            if left := self.lab.clean():
                raise AppError(f"Geri alınamayan geçici ayar: {', '.join(left)}", hint="Bilgisayarı yeniden başlatınca kendiliğinden silinir.")
        self._guarded(go)

    def shutdown(self) -> None:
        self.stop()
        self.stop_dhcp()
        self._quiet_clean()
