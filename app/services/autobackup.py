"""Zamanlanmış yedek. Ayarı değişmemiş switch için yeni dosya yazılmaz.

Program kapalıyken kaçan yedek, program açılınca alınır.
"""
from __future__ import annotations

import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Optional

from ..core.logging_setup import log
from ..core.models import Device
from .alerts import Alerts
from .changes import ChangeService
from .settings import Settings

_NOISE = re.compile(r"^(?:[!#]+\s*(?:Last (?:configuration change|commit|modify)|NVRAM config|Time\b|Generated|Saved)|ntp clock-period|Current configuration :|Building configuration)", re.I)
"""Ayar değişmese de her okumada farklı çıkan satırlar."""
LABELS = {"same": "Değişmemiş", "first": "İlk yedek alındı", "changed": "Ayar değişmiş, yedek alındı", "error": "Alınamadı", "skipped": "Atlandı"}


def core_lines(config: str) -> list[str]:
    return [ln.rstrip() for ln in config.splitlines() if ln.strip() and not _NOISE.match(ln.strip())]


@dataclass
class Row:
    device_id: str
    name: str
    result: str
    note: str = ""
    backup: str = ""
    before: str = ""

    @property
    def label(self) -> str:
        return LABELS[self.result]


@dataclass
class Run:
    at: str
    total: int
    auto: bool = False
    running: bool = True
    rows: list[Row] = field(default_factory=list)

    @property
    def when(self) -> str:
        return datetime.fromisoformat(self.at).strftime("%d.%m.%Y %H:%M")

    def count(self, *results: str) -> int:
        return sum(r.result in results for r in self.rows)


def last_due(settings: Settings, now: datetime) -> Optional[datetime]:
    """Şu ana kadar gelmiş son zamanlanmış an."""
    if settings["backup"] == "off":
        return None
    h, m = map(int, settings["backup_time"].split(":"))
    at = now.replace(hour=h, minute=m, second=0, microsecond=0)
    if settings["backup"] == "daily":
        return at if at <= now else at - timedelta(days=1)
    at -= timedelta(days=(at.weekday() - settings["backup_day"]) % 7)
    return at if at <= now else at - timedelta(days=7)


class AutoBackup:
    def __init__(self, changes: ChangeService, settings: Settings, alerts: Alerts) -> None:
        self.changes, self.settings, self.alerts = changes, settings, alerts
        self._path = changes.devices.paths.root / "oto-yedek.json"
        self._lock = threading.Lock()
        self.run: Optional[Run] = None
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            self.run = Run(**{**raw, "running": False, "rows": [Row(**r) for r in raw["rows"]]})
        except (OSError, ValueError, TypeError, KeyError):
            pass

    def due(self, now: datetime) -> bool:
        at, last = last_due(self.settings, now), self.settings["backup_last"]
        return at is not None and (not last or datetime.fromisoformat(last) < at)

    def schedule(self, mode: str, time: str, day: int) -> bool:
        """Ayar değişince hemen değil, bir sonraki saatte çalışsın."""
        return self.settings.save(backup=mode, backup_time=time, backup_day=day, backup_last=datetime.now().isoformat(timespec="seconds"))

    def start(self, auto: bool = False) -> bool:
        with self._lock:
            if self.run and self.run.running:
                return False
            devices = [d for d in self.changes.devices.store.list() if not d.serial]
            run = self.run = Run(datetime.now().isoformat(timespec="seconds"), len(devices), auto)
            if auto:
                self.settings.save(backup_last=run.at)
        threading.Thread(target=self._go, args=(run, devices), daemon=True, name="autobackup").start()
        return True

    def _go(self, run: Run, devices: list[Device]) -> None:
        def one(d: Device) -> None:
            try:
                row = self._one(d)
            except Exception as e:  # tek cihaz diğerlerini durdurmasın
                log.exception("Otomatik yedek: %s", d.name)
                row = Row(d.id, d.name, "error", type(e).__name__)
            with self._lock:
                run.rows.append(row)

        with ThreadPoolExecutor(4) as ex:
            list(ex.map(one, devices))
        order = {k: i for i, k in enumerate(("error", "changed", "first", "skipped", "same"))}
        run.rows.sort(key=lambda r: (order[r.result], r.name.lower()))
        run.running = False
        try:
            self._path.write_text(json.dumps(asdict(run), ensure_ascii=False), encoding="utf-8")
        except OSError as e:
            log.warning("Yedek sonucu yazılamadı: %s", e)
        log.info("Toplu yedek bitti: %d cihaz, %d değişmiş, %d alınamadı", run.total, run.count("changed"), run.count("error"))
        for r in run.rows:
            if r.result == "changed":
                self.alerts.add("config", f"{r.name}: ayar değişmiş", "Son yedekten bu yana ayarı değişmiş. Farkı Otomatik yedek sayfasında görebilirsiniz.", r.device_id)
        if run.auto and (bad := [r.name for r in run.rows if r.result == "error"]):
            self.alerts.add("backup", f"{len(bad)} switch yedeklenemedi", ", ".join(bad[:6]) + (" ve diğerleri" if len(bad) > 6 else ""))

    def _one(self, d: Device) -> Row:
        ch = self.changes
        if d.pending:
            return Row(d.id, d.name, "skipped", "Yeni IP adresi henüz doğrulanmadı.")
        live = ch.devices.refresh(d)
        if live.error or live.state is None:
            return Row(d.id, d.name, "error", live.error.title if live.error else "Okunamadı")
        if not (config := live.state.config).strip():
            return Row(d.id, d.name, "error", "Bu cihazın yapılandırması okunamadı.")
        old = next((b for b in ch.backups.list(d.id) if b.reason != "Dosyadan yüklendi"), None)
        if old and core_lines(ch.backups.read(d.id, old.name)) == core_lines(config):
            return Row(d.id, d.name, "same", f"Son yedek {old.taken:%d.%m.%Y %H:%M}", old.name)
        name = ch.backups.write(d.id, live.state.facts.hostname, config, "otomatik")
        return Row(d.id, d.name, "changed" if old else "first", "", name, old.name if old else "")
