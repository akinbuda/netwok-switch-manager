"""Yapılandırma yedekleri: %LOCALAPPDATA%\\SwitchAraci\\yedekler\\<cihaz>\\*.cfg

Yedekler ham metindir (geri yüklemede işe yaraması için gizlenmez) ve cihazdaki
parola özetlerini içerebilir. Ekranda gösterilirken gizlenir.
"""
from __future__ import annotations

import difflib
import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ..core.errors import AppError
from ..core.logging_setup import log

_NAME = re.compile(r"^(\d{8}-\d{6}-\d{3})_([\w\-.]*)_(elle|degisiklik-oncesi|kayit-sonrasi|sifirlama-oncesi|firmware-oncesi|dosyadan|otomatik)\.cfg$")
REASONS = {"otomatik": "Otomatik yedek", "dosyadan": "Dosyadan yüklendi", "elle": "Elle alındı", "degisiklik-oncesi": "Değişiklik öncesi", "kayit-sonrasi": "Kalıcı kayıt sonrası", "firmware-oncesi": "Firmware güncellemesi öncesi", "sifirlama-oncesi": "Fabrika ayarına sıfırlama öncesi"}


@dataclass(frozen=True)
class Backup:
    name: str
    taken: datetime
    hostname: str
    reason: str
    size: int


class BackupStore:
    def __init__(self, root: Path) -> None:
        self.root = root

    def _dir(self, device_id: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{32}", device_id):
            raise AppError("Geçersiz cihaz kimliği.")
        return self.root / device_id

    def write(self, device_id: str, hostname: str, config: str, reason: str) -> str:
        """Önce geçici dosyaya yazar; yarım kalmış yedek asla yedek gibi görünmez."""
        folder = self._dir(device_id)
        safe = re.sub(r"[^\w\-.]", "-", hostname, flags=re.ASCII)[:40]
        name = f"{datetime.now().strftime('%Y%m%d-%H%M%S-%f')[:-3]}_{safe}_{reason}.cfg"
        try:
            folder.mkdir(parents=True, exist_ok=True)
            tmp = folder / (name + ".tmp")
            with tmp.open("w", encoding="utf-8", newline="\n") as f:
                f.write(config.rstrip() + "\n")
                f.flush()
                os.fsync(f.fileno())
            tmp.replace(folder / name)
        except OSError as e:
            raise AppError(f"Yedek yazılamadı: {e.strerror}", hint="Disk alanını ve klasör iznini kontrol edin. Cihaza hiçbir değişiklik gönderilmedi.") from e
        log.info("Yedek alındı: %s", name)
        return name

    def list(self, device_id: str) -> list[Backup]:
        folder = self._dir(device_id)
        out = []
        for f in folder.glob("*.cfg") if folder.is_dir() else ():
            if m := _NAME.match(f.name):
                out.append(Backup(f.name, datetime.strptime(m[1], "%Y%m%d-%H%M%S-%f"), m[2], REASONS[m[3]], f.stat().st_size))
        return sorted(out, key=lambda b: b.name, reverse=True)

    def path(self, device_id: str, name: str) -> Path:
        if not _NAME.match(name):
            raise AppError("Geçersiz yedek adı.")
        p = self._dir(device_id) / name
        if not p.is_file():
            raise AppError("Yedek dosyası bulunamadı.")
        return p

    def read(self, device_id: str, name: str) -> str:
        return self.path(device_id, name).read_text(encoding="utf-8")


def diff_lines(before: str, after: str) -> list[tuple[str, str]]:
    """[(tür, satır)]; tür: add | del | ctx | gap"""
    out: list[tuple[str, str]] = []
    for ln in list(difflib.unified_diff(before.splitlines(), after.splitlines(), lineterm="", n=3))[2:]:
        if ln.startswith("@@"):
            if out:
                out.append(("gap", ""))
        else:
            out.append(({"+": "add", "-": "del"}.get(ln[0], "ctx"), ln[1:]))
    return out
