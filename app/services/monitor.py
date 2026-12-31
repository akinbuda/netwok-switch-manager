"""Arka plan izlemesi: ulaşılamayan switch, düşen önemli port, loop. Yalnızca okur.

Ayarlardan açılmadıkça hiçbir switch'e kendiliğinden bağlanmaz.
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from ..core.errors import AppError, ConnectTimeout
from ..core.logging_setup import log
from ..core.models import Device, DeviceState, PortMode, Protocol, Status
from ..transport.connect import reachable
from .alerts import Alerts
from .autobackup import AutoBackup
from .changes import ChangeService
from .devices import Live
from .diagnostics import DiagService
from .live import LiveService
from .settings import Settings


def watched(d: Device, st: Optional[DeviceState]) -> list[str]:
    """Kopunca haber verilecek portlar; seçilmediyse trunk portlar."""
    if d.watch is not None:
        return d.watch
    return [p.name for p in st.ports.values() if p.mode is PortMode.TRUNK or p.tagged] if st else []


@dataclass
class _Seen:
    misses: int = 0
    down: bool = False
    links: dict[str, bool] = field(default_factory=dict)
    loop: str = ""
    loop_at: float = 0.0


class Monitor:
    tick = 5.0
    loop_every = 600.0
    connect_timeout = 3.0

    def __init__(self, changes: ChangeService, diag: DiagService, live: LiveService, settings: Settings, alerts: Alerts, backup: AutoBackup) -> None:
        self.changes, self.devices, self.diag, self.live = changes, changes.devices, diag, live
        self.settings, self.alerts, self.backup = settings, alerts, backup
        self._seen: dict[str, _Seen] = {}
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.last_round: Optional[datetime] = None

    # --- yaşam döngüsü -------------------------------------------------------------
    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, daemon=True, name="monitor")
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(8)

    def _loop(self) -> None:
        at = 0.0
        while not self._stop.wait(self.tick):
            try:
                if self.backup.due(datetime.now()):
                    self.backup.start(auto=True)
                if self.settings["notify"] and time.monotonic() >= at:
                    self.round()
                    at = time.monotonic() + self.settings["every"] * 60
                elif not self.settings["notify"]:
                    at = 0.0
                    self._seen.clear()
            except Exception:
                log.exception("Arka plan izlemesi")

    # --- bir tur ---------------------------------------------------------------------
    def round(self) -> None:
        devices = [d for d in self.devices.store.list() if not d.serial and not d.pending and d.status is not Status.UNKNOWN]
        with ThreadPoolExecutor(4) as ex:
            list(ex.map(self._safe, devices))
        self.last_round = datetime.now()

    def _safe(self, d: Device) -> None:
        if self._stop.is_set():
            return
        try:
            self.check(d)
        except Exception:
            log.exception("İzleme: %s", d.name)

    def check(self, d: Device) -> None:
        seen = self._seen.setdefault(d.id, _Seen())
        if self.live.watching(d.id):
            self._reachable(d, seen, True)
        else:
            lock = self.devices.lock(d.id)
            if not lock.acquire(timeout=2, quiet=True):
                return  # program bu cihazda çalışıyor (yeniden başlatma, firmware...): yanlış alarm verme
            lock.release()
            if not self._reachable(d, seen, self._knock(d)):
                return
        if d.status is Status.AUTH:  # yanlış şifreyle ısrar hesabı kilitler; kullanıcı Bağlan deyince sürer
            return
        if self.settings["notify_loop"] and time.monotonic() - seen.loop_at >= self.loop_every and "loop" not in self._skip(d):
            seen.loop_at = time.monotonic()
            self._loops(d, seen)
        elif self.settings["notify_port"] and not self.live.watching(d.id):
            self._links(d)
        if self.settings["notify_port"] and (st := self.devices.live(d.id).state):
            self._compare(d, seen, st)

    def _skip(self, d: Device) -> tuple[str, ...]:
        p = self.devices.registry.profiles.get(d.profile_id)
        return () if p and (p.loop.counters or p.loop.guard or p.loop.log) else ("loop",)

    def _knock(self, d: Device) -> bool:
        """Oturum açmadan yalnızca kapıyı çalar."""
        try:
            self.devices.ensure_allowed(d)
            return reachable(d, self.devices.secrets(d)[0] if d.protocol is Protocol.SNMP else "", self.connect_timeout)
        except AppError:
            return False

    def _reachable(self, d: Device, seen: _Seen, ok: bool) -> bool:
        if ok:
            seen.misses = 0
            if seen.down:
                seen.down = False
                self.alerts.add("up", f"{d.name} yeniden ulaşılabilir", f"{d.address} yanıt veriyor.", d.id)
            return True
        seen.misses += 1
        if seen.misses == 1:  # tek kayıp paket alarm olmasın
            time.sleep(min(self.tick, 5))
            if self._knock(d):
                seen.misses = 0
                return True
            seen.misses = 2
        if not seen.down:
            seen.down = True
            self.devices.mark(d.id, ConnectTimeout(), None)
            self.alerts.add("down", f"{d.name} yanıt vermiyor", f"{d.address} adresine ulaşılamıyor. Elektriğini ve ağ bağlantısını kontrol edin.", d.id)
        return False

    def _links(self, d: Device) -> None:
        live = self.devices.live(d.id)
        if live.state is None:
            self.devices.refresh(d)
            return
        lock = self.devices.lock(d.id)
        if not lock.acquire(timeout=5):
            return
        try:
            driver = self.changes._driver(d)
            with self.changes._open(d, driver) as s:
                self.devices.set_live(d.id, Live(state=driver.read_links(s, live.state), weak_ssh=live.weak_ssh))
        except AppError as e:
            self.devices.mark(d.id, e, None)
            log.info("%s: izleme okuyamadı: %s", d.name, e.title)
        finally:
            lock.release()

    def _loops(self, d: Device, seen: _Seen) -> None:
        try:
            report = self.diag.refresh(d, loop_only=True).loop
        except AppError as e:
            log.info("%s: loop kontrolü yapılamadı: %s", d.name, e.title)
            return
        now = ", ".join(p for p, v in report.ports.items() if v in ("loop", "suspect")) if report and report.verdict in ("loop", "suspect") else ""
        if now and now != seen.loop and report:
            word = "loop var" if report.verdict == "loop" else "loop olabilir"
            self.alerts.add("loop", f"{d.name}: {word}", f"Şüpheli portlar: {now}. Teşhis ve loop sekmesine bakın.", d.id)
        seen.loop = now

    def _compare(self, d: Device, seen: _Seen, st: DeviceState) -> None:
        for name in watched(d, st):
            p = st.ports.get(name)
            if p is None or p.link is None:
                continue
            was, now = seen.links.get(name), p.link
            seen.links[name] = now
            what = f"Port {name}" + (f" ({p.description})" if p.description else "")
            if was and not now and p.enabled:  # kullanıcının kapattığı port alarm değildir
                self.alerts.add("port", f"{d.name}: port {name} düştü", f"{what} bağlantısı kesildi.", d.id)
            elif was is False and now:
                self.alerts.add("port_up", f"{d.name}: port {name} yeniden bağlı", f"{what} bağlantısı geri geldi.", d.id)
