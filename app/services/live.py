"""Cihaz sayfası açıkken port durumunu kendiliğinden tazeler.

Tek oturum açık tutulur; aynı cihazda başka bir iş başlayınca oturum hemen kapanır
ve iş bitince yeniden açılır. Sayfa kapanınca izleme de kısa sürede durur.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from contextlib import ExitStack
from typing import Iterable, Optional

from netmiko.exceptions import ReadException

from ..core.errors import AppError, AuthError, ConnectTimeout
from ..core.logging_setup import log
from ..core.models import Device, DeviceState
from ..drivers.base import SwitchDriver
from ..drivers.diag import DiagReader
from ..transport.connect import open_session
from ..transport.session import CliSession
from .devices import DeviceService, Live
from .diagnostics import DiagService
from .snmp import SnmpError


class _Watch:
    def __init__(self) -> None:
        self.asked = time.monotonic()
        self.at = 0.0
        self.error: Optional[AppError] = None
        self.stack: Optional[ExitStack] = None  # type: ignore[type-arg]
        self.session: Optional[CliSession] = None
        self.running = True
        self.traffic_asked = 0.0
        self.samples: deque[tuple[float, dict[str, tuple[int, int]]]] = deque(maxlen=151)
        """(an, port -> toplam gelen/giden bayt)"""
        self.traffic_error = ""


class LiveService:
    every = 4.0
    detail_every = 20.0
    """MAC, komşu ve hata tabloları daha ağırdır, seyrek okunur."""
    idle = 20.0

    def __init__(self, devices: DeviceService, diag: DiagService) -> None:
        self.devices, self.diag = devices, diag
        self._watches: dict[str, _Watch] = {}
        self._lock = threading.Lock()
        devices.on_take = self.drop

    def watching(self, device_id: str) -> bool:
        """İzleme sürüyor ve son okuma taze."""
        w = self._watches.get(device_id)
        return bool(w and w.running and w.at and time.time() - w.at < 30)

    def traffic(self, device: Device) -> _Watch:
        w = self.ask(device)
        w.traffic_asked = time.monotonic()
        return w

    def ask(self, device: Device) -> _Watch:
        """Sayfa her sorduğunda çağrılır; izleme yoksa başlatır."""
        with self._lock:
            w = self._watches.get(device.id)
            if w and (w.running or w.error):  # hata sonrası yalnızca kullanıcı Yenile deyince yeniden başlar
                w.asked = time.monotonic()
                return w
            w = self._watches[device.id] = _Watch()
        threading.Thread(target=self._run, args=(device.id, w), daemon=True, name="live").start()
        return w

    def reset(self, device_id: str) -> None:
        with self._lock:
            if (w := self._watches.get(device_id)) and not w.running:
                del self._watches[device_id]

    def drop(self, device_id: str) -> None:
        """Kilidi alan çağırır: izleme oturumu kapanmadan başka oturum açılmaz."""
        w = self._watches.get(device_id)
        if w:
            self._close(w)

    @staticmethod
    def _close(w: _Watch) -> None:
        stack, w.stack, w.session = w.stack, None, None
        if stack:
            stack.close()

    def close(self) -> None:
        for i, w in list(self._watches.items()):
            w.asked = 0
            lock = self.devices.lock(i)
            if lock.acquire(timeout=5):  # kapatma işini on_take yapar
                lock.release()

    def _run(self, device_id: str, w: _Watch) -> None:
        lock, detail, fails = self.devices.lock(device_id), 0.0, 0
        links: dict[str, bool] = {}
        again = 0.0
        try:
            while time.monotonic() - w.asked < self.idle:
                device = self.devices.store.get(device_id)
                if device is None:
                    return
                if device.pending or not lock.acquire(timeout=0, quiet=True):
                    time.sleep(0.5)
                    continue
                try:
                    want = time.monotonic() - detail > self.detail_every or 0 < again < time.monotonic()
                    self._read(device, w, want)
                    detail, fails = time.monotonic() if want else detail, 0
                    again = 0.0 if want else again
                    state = self.devices.live(device_id).state
                    now = {p.name: p.link for p in state.links()} if state else {}
                    if links and now != links:  # kablo oynadı: cihazın adresi birkaç saniyede öğrenilir
                        again = time.monotonic() + 3
                    links = now
                except (AppError, OSError, EOFError, ReadException) as e:
                    self._close(w)
                    fails += 1
                    err = e if isinstance(e, AppError) else ConnectTimeout(str(e))
                    if fails > 2 or isinstance(err, AuthError):  # yanlış şifreyle ısrar hesabı kilitler
                        w.error = err
                        return
                finally:
                    lock.release()
                end = time.monotonic() + self.every
                while time.monotonic() < end and time.monotonic() - w.asked < self.idle:
                    time.sleep(0.1)
        except Exception as e:
            log.exception("Canlı izleme")
            w.error = AppError(type(e).__name__)
        finally:
            if lock.acquire(timeout=30, quiet=True):
                self._close(w)
                lock.release()
            w.running = False

    def _read(self, device: Device, w: _Watch, detail: bool) -> None:
        live = self.devices.live(device.id)
        if live.state is None:
            raise AppError("Cihaz henüz okunmadı.")
        driver = self.devices.registry.driver(device.profile_id, device.options)
        if w.session is None:
            self.devices.ensure_allowed(device)
            password, enable = self.devices.secrets(device)
            stack = ExitStack()
            w.session = stack.enter_context(open_session(device, driver.profile, password, enable, self.devices.paths.known_hosts))
            w.stack = stack
        state = driver.read_links(w.session, live.state)
        self.devices.set_live(device.id, Live(state=state, weak_ssh=live.weak_ssh))
        if detail:
            self.diag.store_ports(device.id, DiagReader(driver, state).read(w.session))
        if time.monotonic() - w.traffic_asked < self.idle:
            self._count(device, w, driver, state)
        w.at = time.time()

    def _count(self, device: Device, w: _Watch, driver: SwitchDriver, state: DeviceState) -> None:
        """Port sayaçları: topluluk adı varsa SNMP (switch'i az yorar), yoksa komutla."""
        got: dict[str, tuple[int, int]] = {}
        if (community := self.devices.community(device)) and not device.serial:
            try:
                got = self.diag.snmp.traffic(device.host, community, state)
            except SnmpError as e:
                log.info("%s: trafik SNMP ile okunamadı: %s", device.name, e.detail)
        if not got:
            if driver.profile.diag.traffic is None:
                w.traffic_error = "Bu markada trafik yalnızca SNMP ile okunur. Cihazı düzenleyip SNMP topluluk adını girin."
                return
            try:
                assert w.session
                got = DiagReader(driver, state).traffic(w.session)
            except LookupError as e:
                w.traffic_error = f"Switch sayaç komutunu kabul etmedi ({e}). Cihazı düzenleyip SNMP topluluk adını girerseniz oradan okunur."
                return
        w.traffic_error = "" if got else "Switch'in çıktısında sayaç bulunamadı."
        if got and (not w.samples or w.samples[-1][1] != got):  # bazı switch'ler sayacı seyrek yeniler
            w.samples.append((time.time(), got))


def rates(samples: "Iterable[tuple[float, dict[str, tuple[int, int]]]]", port: str) -> list[tuple[float, float, float]]:
    """(an, gelen bit/sn, giden bit/sn). Sayaç sıfırlandıysa o aralık atlanır."""
    out, items = [], list(samples)
    for (t0, a), (t1, b) in zip(items, items[1:]):
        if port in a and port in b and t1 > t0:
            rx, tx = b[port][0] - a[port][0], b[port][1] - a[port][1]
            if rx >= 0 and tx >= 0:
                out.append((t1, rx * 8 / (t1 - t0), tx * 8 / (t1 - t0)))
    return out
