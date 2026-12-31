"""Uyarı geçmişi ve Windows bildirimi."""
from __future__ import annotations

import json
import threading
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable

from ..core.errors import AppError
from ..core.logging_setup import log
from .settings import Settings

KINDS = {"down": "notify_down", "up": "notify_down", "port": "notify_port", "port_up": "notify_port", "loop": "notify_loop", "config": "notify_config", "backup": "notify_config"}
GOOD = ("up", "port_up")
KEEP = 300


@dataclass
class Alert:
    kind: str
    title: str
    text: str
    device_id: str = ""
    at: str = ""

    @property
    def when(self) -> str:
        return datetime.fromisoformat(self.at).strftime("%d.%m.%Y %H:%M")

    @property
    def good(self) -> bool:
        return self.kind in GOOD


class Alerts:
    def __init__(self, folder: Path, settings: Settings, show: Callable[[str, str], None]) -> None:
        self._path, self.settings, self.show = folder / "uyarilar.json", settings, show
        self._lock = threading.Lock()
        self.last_error = ""
        """Son Windows bildirimi gösterilemediyse nedeni."""
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            self.unread = int(raw["unread"])
            self._items = [Alert(**x) for x in raw["items"]]
        except (OSError, ValueError, TypeError, KeyError):
            self.unread, self._items = 0, []

    def list(self) -> list[Alert]:
        return self._items[::-1]

    def add(self, kind: str, title: str, text: str, device_id: str = "") -> None:
        log.warning("Uyarı: %s | %s", title, text)
        with self._lock:
            self._items = [*self._items, Alert(kind, title, text, device_id, datetime.now().isoformat(timespec="seconds"))][-KEEP:]
            self.unread = min(self.unread + 1, KEEP)
            self._write()
        if self.settings["notify"] and self.settings[KINDS[kind]]:
            threading.Thread(target=self._toast, args=(title, text), daemon=True).start()

    def _toast(self, title: str, text: str) -> None:
        try:
            self.show(title, text)
            self.last_error = ""
        except AppError as e:
            self.last_error = e.detail or e.title
            log.warning("Windows bildirimi gösterilemedi: %s", self.last_error)

    def seen(self) -> None:
        with self._lock:
            if self.unread:
                self.unread = 0
                self._write()

    def clear(self) -> None:
        with self._lock:
            self.unread, self._items = 0, []
            self._write()

    def _write(self) -> None:
        try:
            tmp = self._path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"unread": self.unread, "items": [asdict(x) for x in self._items]}, ensure_ascii=False), encoding="utf-8")
            tmp.replace(self._path)
        except OSError as e:
            log.warning("Uyarı geçmişi yazılamadı: %s", e)
