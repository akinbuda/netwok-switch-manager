"""Toplu işlem: hazırla -> TEK cihazda dene -> onay -> kalanlar sırayla -> ilk hatada dur.

Kurallar:
- Önce bir deneme cihazı seçilir; kullanıcı sonucu onaylamadan diğerlerine dokunulmaz.
- Cihazlar sırayla işlenir. Beklenmeyen ilk sonuçta kalanlar atlanır.
- Her cihazda uygulama, sıfırdan yeniden bağlanıp doğrulama ve kaydetme
  ChangeService'ten geçer; doğrulanmayan cihaz kalıcı kaydedilmez.
"""
from __future__ import annotations

import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Optional, Sequence

from ..core.errors import AppError, Unsupported
from ..core.intents import Intent
from ..core.logging_setup import log
from ..core.models import Device, DeviceState
from .changes import ChangeService, Outcome, Plan

Builder = Callable[[Device, DeviceState], list[Intent]]

ITEM_LABELS = {"waiting": "Hazırlanıyor", "ready": "Hazır", "same": "Zaten böyle", "blocked": "Uygun değil", "running": "Uygulanıyor", "applied": "Doğrulandı, kaydedilmedi",
               "saving": "Kaydediliyor", "saved": "Tamam", "failed": "Hata", "skipped": "Dokunulmadı"}


@dataclass
class Item:
    device_id: str
    name: str
    status: str = "waiting"
    note: str = ""
    intents: list[Intent] = field(default_factory=list)
    plan: Optional[Plan] = None
    outcome: Optional[Outcome] = None

    @property
    def label(self) -> str:
        return ITEM_LABELS[self.status]


@dataclass
class Job:
    title: str
    build: Builder
    items: list[Item]
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    stage: str = "preparing"  # preparing | ready | canary | review | running | done | stopped
    canary: str = ""
    message: str = ""
    created: datetime = field(default_factory=datetime.now)
    cancel: bool = False
    moves: bool = False
    """Yönetim IP adresleri değişir; yalnızca adres sıralama sayfası kullanır."""

    def count(self, *status: str) -> int:
        return sum(i.status in status for i in self.items)

    @property
    def canary_name(self) -> str:
        return next((i.name for i in self.items if i.device_id == self.canary), "")

    @property
    def busy(self) -> bool:
        return self.stage in ("preparing", "canary", "running")


class BulkService:
    KEEP = 20

    def __init__(self, changes: ChangeService) -> None:
        self.changes, self.devices = changes, changes.devices
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def jobs(self) -> list[Job]:
        return sorted(self._jobs.values(), key=lambda j: j.created, reverse=True)

    def get(self, job_id: str) -> Optional[Job]:
        return self._jobs.get(job_id)

    # --- hazırlama (cihazlara yazmaz) -----------------------------------------
    def prepare(self, title: str, devices: Sequence[Device], build: Builder, moves: bool = False) -> Job:
        if not devices:
            raise Unsupported("Cihaz seçmediniz.")
        job = Job(title, build, [Item(d.id, d.name) for d in devices], moves=moves)
        with self._lock:
            for old in self.jobs()[self.KEEP - 1 :]:
                if not old.busy:
                    self._jobs.pop(old.id)
            self._jobs[job.id] = job
        threading.Thread(target=self._prepare, args=(job,), daemon=True).start()
        return job

    def _prepare(self, job: Job) -> None:
        with ThreadPoolExecutor(8) as ex:
            list(ex.map(lambda i: self._prepare_one(job, i), job.items))
        ready = [i for i in job.items if i.status == "ready"]
        job.canary = ready[0].device_id if ready else ""
        job.stage = "ready" if ready else "done"
        if not ready:
            job.message = "Uygulanacak cihaz yok."

    def _prepare_one(self, job: Job, item: Item) -> None:
        try:
            d = self.devices.store.get(item.device_id)
            if d is None:
                raise Unsupported("Cihaz listeden silinmiş.")
            self._check_free(d)
            live = self.devices.refresh(d)
            if live.error or live.state is None:
                raise live.error or AppError("Cihaz okunamadı.")
            intents = self.changes.needed(d, job.build(d, live.state), live.state)
            if not intents:
                item.status, item.note = "same", "Değiştirilecek bir şey yok."
                return
            if not job.moves and any(i.kind in ("mgmt_ip", "mgmt_dhcp") for i in intents):
                raise Unsupported("Yönetim IP adresi toplu işlemde değiştirilemez.")
            item.plan = self.changes.plan(d, intents, live.state)
            item.intents = intents
            item.status = "ready" if item.plan.commands else "same"
        except AppError as e:
            item.status, item.note = "blocked", " ".join(x.rstrip(".") + ("" if x[-1:] == "?" else ".") for x in (e.detail or e.title, e.hint) if x)
        except Exception as e:  # tek cihaz hazırlığı durdurmasın
            log.exception("Toplu hazırlık: %s", item.name)
            item.status, item.note = "blocked", type(e).__name__

    def _check_free(self, d: Device) -> None:
        """Toplu işlem sonunda kaydeder; başka yarım işleri yanlışlıkla kalıcı yapmamalı."""
        if d.serial:
            raise Unsupported("Konsol bağlantıları toplu işleme alınmaz.")
        if d.pending or d.unsaved:
            raise Unsupported("Cihazda kalıcı kaydedilmemiş başka bir değişiklik var.", hint="Önce cihaz sayfasından sonuçlandırın.")
        if self.changes.draft(d.id):
            raise Unsupported("Cihaz sayfasında bekleyen değişiklik listesi var.", hint="Önce uygulayın veya temizleyin.")

    # --- çalıştırma --------------------------------------------------------------
    def start(self, job: Job, canary: str) -> None:
        """Yalnızca deneme cihazına uygular."""
        with self._lock:
            item = next((i for i in job.items if i.device_id == canary and i.status == "ready"), None)
            if job.stage != "ready" or item is None:
                raise Unsupported("Bu işlem şu an başlatılamaz.", hint="Sayfayı yenileyin.")
            self._one_at_a_time()
            job.stage, job.canary = "canary", canary
        log.info("Toplu işlem denemesi: %s | %s", job.title, item.name)
        self._spawn(job, lambda: self._canary(job, item))

    def proceed(self, job: Job) -> None:
        """Kullanıcı deneme sonucunu onayladı: onu kaydet, kalanlara geç."""
        with self._lock:
            if job.stage != "review":
                raise Unsupported("Bu işlem şu an sürdürülemez.", hint="Sayfayı yenileyin.")
            self._one_at_a_time()
            job.stage = "running"
        log.info("Toplu işlem onaylandı: %s", job.title)
        self._spawn(job, lambda: self._rest(job))

    def cancel(self, job: Job) -> None:
        """Çalışan cihaz bitirilir, sonrakine geçilmez."""
        job.cancel = True
        with self._lock:
            waiting = job.stage in ("ready", "review")
            if waiting:
                review, job.stage = job.stage == "review", "stopped"
        if waiting:
            self._halt(job, "Siz durdurdunuz." + (" Deneme cihazındaki değişiklik çalışıyor ama kalıcı kaydedilmedi." if review else ""))

    def again(self, job: Job) -> Job:
        """Dokunulmamış cihazlar için aynı işlemi baştan hazırlar (yine önce tek cihaz)."""
        left = [d for i in job.items if i.status == "skipped" and (d := self.devices.store.get(i.device_id))]
        if job.busy or not left:
            raise Unsupported("Yeniden hazırlanacak cihaz yok.")
        return self.prepare(job.title, left, job.build, job.moves)

    def _one_at_a_time(self) -> None:
        if any(j.stage in ("canary", "running") for j in self._jobs.values()):
            raise Unsupported("Başka bir toplu işlem sürüyor.", hint="Bitmesini bekleyin.")

    def _spawn(self, job: Job, fn: Callable[[], None]) -> None:
        def go() -> None:
            try:
                fn()
            except Exception as e:
                log.exception("Toplu işlem: %s", job.title)
                self._halt(job, f"Beklenmeyen hata: {type(e).__name__}")
        threading.Thread(target=go, daemon=True).start()

    def _canary(self, job: Job, item: Item) -> None:
        if not self._apply(item):
            self._halt(job, f"Deneme cihazında ({item.name}) sorun çıktı. Diğer cihazlara dokunulmadı.")
        elif job.cancel:
            self._halt(job, "Siz durdurdunuz. Deneme cihazındaki değişiklik çalışıyor ama kalıcı kaydedilmedi.")
        else:
            job.stage = "review"

    def _rest(self, job: Job) -> None:
        first = next(i for i in job.items if i.device_id == job.canary)
        if not self._save(first):
            return self._halt(job, f"{first.name} kalıcı kaydedilemedi. Diğer cihazlara dokunulmadı.")
        for item in job.items:
            if item.status != "ready":
                continue
            if job.cancel:
                return self._halt(job, "Siz durdurdunuz.")
            if not (self._apply(item) and self._save(item)):
                return self._halt(job, f"{item.name} cihazında sorun çıktı, işlem durduruldu.")
        job.stage = "done"
        log.info("Toplu işlem bitti: %s, %d cihaz", job.title, job.count("saved"))

    def _halt(self, job: Job, why: str) -> None:
        for i in job.items:
            if i.status in ("ready", "waiting"):
                i.status = "skipped"
        job.stage, job.message = "stopped", why
        log.warning("Toplu işlem durdu: %s | %s", job.title, why)

    def _apply(self, item: Item) -> bool:
        item.status = "running"
        try:
            d = self.devices.store.get(item.device_id)
            if d is None:
                raise Unsupported("Cihaz listeden silinmiş.")
            self._check_free(d)
            assert item.plan
            self.changes.add(d, item.intents)
            # Onaylanan önizlemenin özeti: cihaz bu arada değiştiyse apply() hiçbir şey göndermez.
            item.outcome = self.changes.apply(d, item.plan.digest)
            ok = item.outcome.kind == "ok"
            item.status, item.note = ("applied", "") if ok else ("failed", f"{item.outcome.title}. {item.outcome.text}".strip())
        except AppError as e:
            ok, item.status, item.note = False, "failed", e.detail or e.title
        if not ok and (d := self.devices.store.get(item.device_id)):
            self.changes.discard(d.id)
        return ok

    def _save(self, item: Item) -> bool:
        item.status = "saving"
        d = self.devices.store.get(item.device_id)
        if d is None:
            item.status, item.note = "failed", "Cihaz listeden silinmiş."
            return False
        if not d.unsaved:  # "zaten istenen durumda": komut gitmedi, kaydedilecek şey yok
            item.status = "saved"
            return True
        try:
            out = self.changes.save(d)
        except AppError as e:
            out = Outcome("failed", e.title, e.detail)
        item.status, item.note = ("saved", "") if out.kind == "saved" else ("failed", f"{out.title}. {out.text}")
        return out.kind == "saved"
