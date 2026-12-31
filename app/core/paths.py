"""Veri klasörleri. Simülasyon verisi gerçek veriden tamamen ayrıdır."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

RESOURCE_ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2]))
"""PyInstaller paketinde de kaynakta da 'app/...' klasörünün bulunduğu kök."""


def default_data_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    return Path(base) / "SwitchAraci" if base else Path.home() / ".switch-araci"


@dataclass(frozen=True)
class DataPaths:
    root: Path

    def __post_init__(self) -> None:
        for d in (self.root, self.profiles, self.logs):
            d.mkdir(parents=True, exist_ok=True)

    @property
    def db(self) -> Path:
        return self.root / "cihazlar.db"

    @property
    def known_hosts(self) -> Path:
        return self.root / "bilinen_ssh_anahtarlari"

    @property
    def profiles(self) -> Path:
        return self.root / "profiles"

    @property
    def firmware(self) -> Path:
        return self.root / "firmware"

    @property
    def backups(self) -> Path:
        return self.root / "yedekler"

    @property
    def logs(self) -> Path:
        return self.root / "logs"

    @property
    def log_file(self) -> Path:
        return self.logs / "uygulama.log"
