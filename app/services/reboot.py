"""Switch'i kullanıcının isteğiyle yeniden başlatma ve geri gelmesini bekleme."""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from typing import Optional

from netmiko.exceptions import ReadException

from ..core.errors import AppError, CommandRejected, Refused, Unsupported
from ..core.models import Device, DeviceState
from ..drivers.base import SwitchDriver
from ..transport.session import ReadTimeoutError
from .changes import ChangeService, _same_device

log = logging.getLogger(__name__)


@dataclass
class RebootJob:
    stage: str = "running"  # running | done | failed
    step: str = "Bağlanılıyor"
    text: str = ""
    backup: str = ""


class RebootService:
    boot_seconds = 8 * 60.0
    settle_seconds = 60.0
    """Kapandığı hiç görülmediyse, bu süreden önceki yanıt kapanmadan önceki yanıt sayılır."""
    poll_seconds = 5.0

    def __init__(self, changes: ChangeService) -> None:
        self.changes = changes
        self._jobs: dict[str, RebootJob] = {}
        self._guard = threading.Lock()

    def job(self, device_id: str) -> Optional[RebootJob]:
        return self._jobs.get(device_id)

    def dismiss(self, device_id: str) -> None:
        if (j := self._jobs.get(device_id)) and j.stage != "running":
            self._jobs.pop(device_id, None)

    def start(self, device: Device, *, lose: bool) -> RebootJob:
        driver = self.changes._driver(device)
        if driver.profile.reboot is None:
            raise Unsupported(f"{driver.profile.label} için yeniden başlatma komutu tanımlı değil.")
        if device.pending:
            raise Refused("Yeni IP adresi henüz doğrulanmadı. Önce onu tamamlayın.")
        if device.unsaved and not lose:
            raise Refused("Kaydedilmemiş değişiklikler var. Önce kalıcı kaydedin veya silineceklerini onaylayın.")
        with self._guard:
            if (old := self._jobs.get(device.id)) and old.stage == "running":
                return old
            job = self._jobs[device.id] = RebootJob()
        threading.Thread(target=self._run, args=(device, driver, job), daemon=True).start()
        return job

    def _run(self, device: Device, driver: SwitchDriver, job: RebootJob) -> None:
        try:
            with self.changes._busy(device):
                self._go(self.changes._fresh(device), driver, job)
        except (AppError, OSError, EOFError, ReadException) as e:
            job.stage, job.step = "failed", "Switch yeniden başlatılamadı"
            job.text = (e.detail or e.title) if isinstance(e, AppError) else str(e)
        except Exception:
            log.exception("Yeniden başlatma")
            job.stage, job.step, job.text = "failed", "Beklenmeyen hata", "Ayrıntısı Kayıtlar sayfasında."

    def _go(self, device: Device, driver: SwitchDriver, job: RebootJob) -> None:
        ch, spec = self.changes, driver.profile.reboot
        assert spec
        with ch._open(device, driver) as s:
            before = driver.read_state(s)
            if device.unsaved and before.config.strip():
                job.backup = ch.backups.write(device.id, before.facts.hostname, before.config, "elle")
            job.step = "Yeniden başlatma komutu gönderiliyor"
            log.warning("Yeniden başlatılıyor: %s", device.name)
            dropped = False
            try:
                text = s.run(spec.command, spec.answers, timeout=60, reboots=True)
            except (ReadTimeoutError, OSError, EOFError, ReadException) as e:
                if "tanınmayan" in (getattr(e, "detail", "") or str(e)):
                    raise
                dropped, text = not isinstance(e, ReadTimeoutError), ""  # oturum koptu: yeniden başlıyor
            if err := driver.find_error(text):
                raise CommandRejected(f"Yeniden başlatma komutu reddedildi: {err}")
            if not dropped:
                try:
                    s.run("", timeout=4)  # hâlâ istem veriyorsa kapanmamıştır, kararı _wait verir
                except (AppError, ReadTimeoutError, OSError, EOFError, ReadException):
                    dropped = True
            s.abandon()
        self._wait(device, driver, job, before, dropped)

    def _wait(self, device: Device, driver: SwitchDriver, job: RebootJob, before: DeviceState, down: bool) -> None:
        ch, start = self.changes, time.monotonic()
        job.step = "Switch'in açılması bekleniyor"
        while (spent := time.monotonic() - start) < self.boot_seconds:
            time.sleep(self.poll_seconds)
            try:
                with ch._open(device, driver) as s:
                    if not down and spent < self.settle_seconds:
                        continue
                    st = driver.read_state(s)
                    if not _same_device(before, st):
                        raise CommandRejected("Bu adreste farklı bir cihaz yanıt verdi.")
                    ch._store_live(device, st, s)
            except CommandRejected:
                raise
            except AppError:
                down = True
                continue
            if down:
                ch._update(device, unsaved=False)
                job.stage, job.step, job.text = "done", "Switch yeniden başladı", "Kayıtlı ayarlarıyla açıldı."
            else:
                job.stage, job.step = "failed", "Switch yeniden başlamadı"
                job.text = "Komut gönderildi ama switch hiç kapanmadı. Ayarlarında değişiklik yok, çalışmaya devam ediyor."
            return
        job.stage, job.step = "failed", "Switch geri gelmedi"
        job.text = "Beklenen sürede bağlanılamadı. Birkaç dakika sonra Bağlan düğmesine basın. Hâlâ yanıt yoksa konsol kablosuyla ekrana bakın."
