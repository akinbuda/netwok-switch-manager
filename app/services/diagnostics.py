"""Saha teşhisi: komşular, hata sayaçları ve "bu MAC hangi portta?" araması. Yalnızca okur."""
from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional, Sequence

from ..core.errors import AppError, Unsupported
from ..core.logging_setup import log
from ..core.models import Device, Diag, LoopReport, PortMode
from ..core.names import mac_hex
from ..drivers.diag import SECTIONS, DiagReader
from ..drivers.loop import LoopReader
from ..drivers.profile import Answer
from ..transport.connect import open_session
from .devices import DeviceService, Live
from .snmp import Snmp, SnmpError

CLEAR_ANSWERS = [Answer(expect=r"\[confirm\]", send=""), Answer(expect=r"[\[(]y(?:es)?/no?[\])]\s*(?:\[\w\])?\s*[?:]?", send="y")]

LABELS = {"macs": "MAC tablosu", "neighbors": "Komşular", "errors": "Hata sayaçları"}


@dataclass
class Hit:
    device_id: str
    device: str
    mac: str
    vlan: Optional[int]
    port: str
    description: str
    trunk: bool
    on_port: int
    """Aynı portun arkasında görülen toplam MAC sayısı."""
    edge: bool = False
    """Büyük olasılıkla fiziksel olarak takılı olduğu yer."""


@dataclass
class Search:
    query: str
    total: int = 0
    done: int = 0
    running: bool = True
    hits: list[Hit] = field(default_factory=list)
    problems: list[tuple[str, str]] = field(default_factory=list)


class DiagService:
    def __init__(self, devices: DeviceService, snmp: Snmp) -> None:
        self.devices, self.snmp = devices, snmp
        self._diag: dict[str, Diag] = {}
        self.search: Optional[Search] = None
        self._lock = threading.Lock()
        self._ports: dict[str, tuple[float, Diag]] = {}
        self._gates: dict[str, threading.Lock] = {}

    def loop_of(self, device_id: str) -> Optional[LoopReport]:
        """Rapordan sonra şüpheli portlardan biri kapatıldıysa rapor eskimiştir, gösterilmez."""
        d, state = self._diag.get(device_id), self.devices.live(device_id).state
        if d is None or d.loop is None:
            return None
        if state and any(p in state.ports and not state.ports[p].enabled for p in d.loop.was_open):
            d.loop = None
        return d.loop

    def forget_loop(self, device_id: str) -> None:
        if d := self._diag.get(device_id):
            d.loop = None

    def last(self, device_id: str) -> Optional[Diag]:
        return self._diag.get(device_id)

    def read(self, device: Device, sections: Sequence[str] = SECTIONS, loop: bool = False, state_too: bool = False) -> Diag:
        """Önce CLI; profilde olmayan ya da reddedilen bölümler SNMP ile tamamlanır."""
        lock = self.devices.lock(device.id)
        if not lock.acquire(timeout=30):
            raise AppError("Bu cihazda başka bir işlem sürüyor.", hint="Bitmesini bekleyip tekrar deneyin.")
        try:
            self.devices.ensure_allowed(device)
            password, enable = self.devices.secrets(device)
            driver = self.devices.registry.driver(device.profile_id, device.options)
            with open_session(device, driver.profile, password, enable, self.devices.paths.known_hosts) as s:
                state = self.devices.live(device.id).state
                if state is None or loop or state_too:  # loop için hangi portta kablo olduğu güncel olmalı
                    try:
                        state = driver.read_links(s, state) if state and loop else driver.read_state(s)
                    except Unsupported:
                        state = driver.read_state(s)
                    self.devices.set_live(device.id, Live(state=state, weak_ssh=s.weak_ssh))
                    self.devices.mark(device.id, None, state)
                diag = DiagReader(driver, state).read(s, sections)
                if loop:
                    diag.loop = LoopReader(driver, state, ignore=self._ignored(device.id)).read(s, diag.neighbors)
                    diag.loop.was_open = [p for p in diag.loop.ports if state.ports[p].enabled]
        finally:
            lock.release()
        community = self.devices.community(device)
        missing = [x for x in sections if x != "arp" and getattr(diag, x) is None]
        if missing and community and not device.serial:
            try:
                extra = self.snmp.diag(device.host, community, state, missing)
                for x in missing:
                    setattr(diag, x, getattr(extra, x))
                diag.source = "CLI ve SNMP"
                diag.notes = [f"{LABELS[x]} SNMP ile okundu." for x in missing if getattr(diag, x) is not None]
            except SnmpError as e:
                diag.notes.append(f"SNMP: {e.detail}")
        elif missing and not device.serial:
            diag.notes.append("Eksik bölümler için cihaz bilgilerine SNMP topluluk adı girebilirsiniz.")
        return diag

    def ports(self, device: Device, max_age: float = 60) -> Diag:
        """Port kartı için canlı okuma. Tablolar bütün portları içerdiğinden diğer portlar beklemeden açılır."""
        with self._lock:
            gate = self._gates.setdefault(device.id, threading.Lock())
        with gate:  # art arda tıklanan portlar aynı okumayı paylaşır
            if d := self.port_data(device.id, max_age):
                return d
            d = self.read(device, state_too=True)
            state, community = self.devices.live(device.id).state, self.devices.community(device)
            if state and not state.poe and community and not device.serial:
                try:
                    state.poe = self.snmp.diag(device.host, community, state, ("poe",)).poe
                except SnmpError as e:
                    log.info("%s: PoE SNMP ile okunamadı: %s", device.name, e.detail)
            self._ports[device.id] = (time.monotonic(), d)
            return d

    def port_data(self, device_id: str, max_age: float = 60) -> Optional[Diag]:
        at, d = self._ports.get(device_id, (0.0, None))
        return d if d and time.monotonic() - at < max_age else None

    def arp(self) -> dict[str, str]:
        """Switch'lerin son okumalarda bildirdiği IP -> MAC."""
        return {ip: mac for d in [*self._diag.values(), *(d for _, d in self._ports.values())] for ip, mac in d.arp.items()}

    def store_ports(self, device_id: str, d: Diag) -> None:
        """Canlı izlemenin okuduğu tablolar; port kartı bunları kullanır."""
        self._ports[device_id] = (time.monotonic(), d)

    def forget_ports(self, device_id: str) -> None:
        self._ports.pop(device_id, None)

    # --- cihaz kayıtları ----------------------------------------------------
    def _seen_file(self) -> Path:
        return self.devices.paths.root / "yok-sayilan-kayitlar.json"

    def _all_ignored(self) -> dict[str, list[str]]:
        try:
            data = json.loads(self._seen_file().read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _ignored(self, device_id: str) -> set[str]:
        return set(self._all_ignored().get(device_id, ()))

    def clear_log(self, device: Device) -> str:
        """Switch'in kayıtlarını siler; önce bir kopyası bilgisayara yazılır. Cihaz komutu almıyorsa
        eski loop satırları programda yok sayılır. Ayarlara ve çalışan trafiğe dokunmaz."""
        lock = self.devices.lock(device.id)
        if not lock.acquire(timeout=30):
            raise AppError("Bu cihazda başka bir işlem sürüyor.", hint="Bitmesini bekleyip tekrar deneyin.")
        try:
            self.devices.ensure_allowed(device)
            password, enable = self.devices.secrets(device)
            driver = self.devices.registry.driver(device.profile_id, device.options)
            state = self.devices.live(device.id).state
            if state is None:
                raise Unsupported("Cihazın güncel durumu gerekli.", hint="Önce Bağlan düğmesine basın.")
            with open_session(device, driver.profile, password, enable, self.devices.paths.known_hosts) as s:
                reader = LoopReader(driver, state)
                text = reader.log_text(s)
                if text is None:
                    raise Unsupported("Bu switch'in kayıtları okunamadı.")
                folder = self.devices.paths.root / "switch-kayitlari"
                folder.mkdir(exist_ok=True)
                copy = folder / f"{datetime.now():%Y%m%d-%H%M%S}_{device.id[:8]}.log"
                copy.write_text(text, encoding="utf-8")
                cleared = False
                cmds = [] if driver.profile.read_only else driver.profile.loop.clear_log
                for cmd in [cmds] if isinstance(cmds, str) else cmds:
                    out = s.run(cmd, [*CLEAR_ANSWERS, *driver.profile.answers], timeout=60)
                    if not driver.find_error(out):
                        cleared = True
                        break
                left = reader.log_lines(reader.log_text(s) or "") if cleared else reader.log_lines(text)
        finally:
            lock.release()
        log.warning("%s: switch kayıtları %s, kopyası: %s", device.name, "silindi" if cleared else "silinemedi, eski loop satırları yok sayılacak", copy.name)
        with self._lock:
            data = self._all_ignored()
            data[device.id] = left
            self._seen_file().write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        if (d := self._diag.get(device.id)) and d.loop:
            d.loop.findings = [f for f in d.loop.findings if f.signal != "Cihaz kaydı"]
        return ("Switch'in kayıtları silindi." if cleared else "Switch silme komutunu kabul etmedi, bu yüzden eski loop kayıtları programda gizlendi.") + f" Kopyası: {copy}"

    def refresh(self, device: Device, loop_only: bool = False) -> Diag:
        """loop_only: loop'la ilgisi olmayan uzun tablolar okunmaz, son okunanlar kalır."""
        d = self.read(device, ("neighbors",) if loop_only else SECTIONS, loop=True)
        if loop_only:
            old = self._diag.get(device.id)
            if old:
                d.macs, d.errors = old.macs, old.errors
            else:
                d.notes.append("MAC tablosu ve hata sayaçları loop kontrolünde okunmadı. Görmek için Yeniden oku düğmesine basın.")
        if d.loop and d.loop.ports:
            log.warning("%s: loop kontrolü: %s", device.name, ", ".join(f"port {p} ({v})" for p, v in d.loop.ports.items()))
        self._diag[device.id] = d
        return d

    # --- MAC arama ---------------------------------------------------------
    def find_mac(self, text: str, devices: Sequence[Device]) -> Search:
        query = mac_hex(text)
        if len(query) < 4 or len(query) > 12 or set(text) - set("0123456789abcdefABCDEF:-. "):
            raise Unsupported("MAC adresi geçersiz.", hint="Tam adresi ya da en az son 4 hanesini yazın. Örnek: 44:19:b6:12:34:56 veya 3456")
        with self._lock:
            if self.search and self.search.running:
                raise AppError("Bir arama zaten sürüyor.", hint="Bitmesini bekleyin.")
            search = Search(query, total=len(devices), running=bool(devices))
            self.search = search
        log.info("MAC araması: %s, %d cihaz", query, len(devices))
        if devices:
            threading.Thread(target=self._search, args=(search, list(devices)), daemon=True).start()
        return search

    def _search(self, search: Search, devices: list[Device]) -> None:
        def one(d: Device) -> None:
            try:
                diag = self.read(d, ("macs",))
                if diag.macs is None:
                    raise AppError(diag.notes[0] if diag.notes else "MAC tablosu okunamadı.")
                self._collect(search, d, diag)
            except AppError as e:
                search.problems.append((d.name, e.detail or e.title))
            except Exception as e:  # tek cihaz aramayı durdurmasın
                log.exception("MAC araması: %s", d.name)
                search.problems.append((d.name, type(e).__name__))
            finally:
                with self._lock:
                    search.done += 1

        with ThreadPoolExecutor(8) as ex:
            list(ex.map(one, devices))
        rank(search.hits)
        search.running = False

    def _collect(self, search: Search, d: Device, diag: Diag) -> None:
        state = self.devices.live(d.id).state
        count: dict[str, set[str]] = {}
        for m in diag.macs or []:
            count.setdefault(m.port, set()).add(m.mac)
        found = []
        for m in diag.macs or []:
            if search.query not in m.mac.replace(":", ""):
                continue
            p = state.ports.get(m.port) if state else None
            found.append(Hit(d.id, d.name, m.mac, m.vlan, m.port, p.description if p else "", p is None or p.mode is PortMode.TRUNK, len(count[m.port])))
        with self._lock:
            search.hits += found


def rank(hits: list[Hit]) -> None:
    """Bir MAC, yol üstündeki her switch'in uplink'inde de görünür. Asıl yeri, arkasında
    en az MAC bulunan (ve trunk olmayan) porttur."""
    best: dict[str, tuple[bool, int]] = {}
    for h in hits:
        k = (h.trunk, h.on_port)
        best[h.mac] = min(best.get(h.mac, k), k)
    for h in hits:
        h.edge = (h.trunk, h.on_port) == best[h.mac]
    hits.sort(key=lambda h: (h.mac, not h.edge, h.trunk, h.on_port, h.device))
