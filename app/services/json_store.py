"""Küçük, elle düzenlenebilir JSON listeleri (port profilleri, komut şablonları)."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Generic, Optional, Sequence, TypeVar

from pydantic import BaseModel, ValidationError

from ..core.logging_setup import log


class Named(BaseModel):
    id: str
    name: str


T = TypeVar("T", bound=Named)


class JsonStore(Generic[T]):
    def __init__(self, path: Path, model: type[T], defaults: Sequence[T]) -> None:
        self._path, self._model, self._defaults = path, model, list(defaults)
        self._lock = threading.Lock()

    def list(self) -> list[T]:
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            return [self._model.model_validate(x) for x in raw]
        except FileNotFoundError:
            return list(self._defaults)
        except (OSError, ValueError, TypeError, ValidationError) as e:
            log.warning("%s okunamadı, hazır liste kullanılıyor: %s", self._path.name, e)
            return list(self._defaults)

    def get(self, item_id: str) -> Optional[T]:
        return next((x for x in self.list() if x.id == item_id), None)

    def save(self, item: T) -> None:
        with self._lock:
            items = self.list()
            at = next((n for n, x in enumerate(items) if x.id == item.id), None)
            if at is None:
                items.append(item)
            else:
                items[at] = item
            self._write(items)

    def delete(self, item_id: str) -> None:
        with self._lock:
            self._write([x for x in self.list() if x.id != item_id])

    def _write(self, items: list[T]) -> None:
        if self._path.exists():
            try:
                json.loads(self._path.read_text(encoding="utf-8"))
            except ValueError:  # elle bozulmuş dosyayı ezmeden önce sakla
                self._path.replace(self._path.with_suffix(".bozuk.json"))
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps([x.model_dump(mode="json") for x in items], ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self._path)
