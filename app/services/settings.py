"""Program ayarları. Pencere her açılışta boş bir tarayıcı profiliyle başladığı için
tarayıcı deposunda değil, veri klasöründe tutulur."""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any

from ..core.logging_setup import log

THEMES = ("auto", "light", "dark")
EVERY = (1, 2, 5, 10)
DEFAULTS: dict[str, Any] = {
    "theme": "auto", "notify": False, "notify_down": True, "notify_port": True, "notify_loop": True, "notify_config": True, "every": 2,
    "backup": "off", "backup_time": "12:30", "backup_day": 0, "backup_last": "", "company": "",
}
CHOICES: dict[str, tuple[Any, ...]] = {"theme": THEMES, "every": EVERY, "backup": ("off", "daily", "weekly"), "backup_day": tuple(range(7))}


class Settings:
    def __init__(self, folder: Path) -> None:
        self._path = folder / "ayarlar.json"
        self._lock = threading.Lock()
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raw = {}
        self._data: dict[str, Any] = {k: v for k, v in raw.items() if self._valid(k, v)} if isinstance(raw, dict) else {}

    @staticmethod
    def _valid(key: str, value: Any) -> bool:
        if key not in DEFAULTS or type(value) is not type(DEFAULTS[key]):
            return False
        if key == "backup_time":
            return bool(re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", value))
        return key not in CHOICES or value in CHOICES[key]

    def __getitem__(self, key: str) -> Any:
        return self._data.get(key, DEFAULTS[key])

    def save(self, **values: Any) -> bool:
        """Geçersiz değer varsa hiçbirini yazmaz."""
        if not all(self._valid(k, v) for k, v in values.items()):
            return False
        with self._lock:
            self._data.update(values)
            try:
                tmp = self._path.with_suffix(".tmp")
                tmp.write_text(json.dumps(self._data, ensure_ascii=False), encoding="utf-8")
                tmp.replace(self._path)
            except OSError as e:  # kaydedilemese de bu oturumda geçerli
                log.warning("Ayarlar kaydedilemedi: %s", e)
        return True

    @property
    def theme(self) -> str:
        return str(self["theme"])

    def set_theme(self, value: str) -> None:
        self.save(theme=value)
