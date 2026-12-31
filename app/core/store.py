"""Cihaz listesi (SQLite). Şifre burada TUTULMAZ."""
from __future__ import annotations

import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from typing import Optional

from .models import Device


class DeviceStore:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._rows: Optional[dict[str, str]] = None
        self._mark: tuple[int, int] = (0, 0)
        self._lock = threading.RLock()
        with closing(self._open()) as c, c:
            c.execute("CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, data TEXT NOT NULL)")

    def _open(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=10)

    def list(self) -> list[Device]:
        return sorted((Device.model_validate_json(x) for x in self._read().values()), key=lambda d: d.name.lower())

    def _read(self) -> dict[str, str]:
        """Dosya değişmediyse bellekten: her sayfa listeyi birkaç kez ister, Windows'ta dosya açmak yavaştır."""
        with self._lock:
            st = self._path.stat()
            if self._rows is None or self._mark != (st.st_mtime_ns, st.st_size):
                self._mark = (st.st_mtime_ns, st.st_size)
                with closing(self._open()) as c:
                    self._rows = dict(c.execute("SELECT id, data FROM devices").fetchall())
            return dict(self._rows)

    def _write(self, sql: str, args: tuple[str, ...]) -> None:
        with self._lock:
            self._rows = None
            with closing(self._open()) as c, c:
                c.execute(sql, args)

    def get(self, device_id: str) -> Optional[Device]:
        row = self._read().get(device_id)
        return Device.model_validate_json(row) if row else None

    def save(self, d: Device) -> None:
        self._write("INSERT OR REPLACE INTO devices VALUES (?,?)", (d.id, d.model_dump_json()))

    def delete(self, device_id: str) -> None:
        self._write("DELETE FROM devices WHERE id=?", (device_id,))
