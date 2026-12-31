"""Firmware kataloğu ve kontrollü güncelleme.

Tamamen çevrimdışıdır: dosyayı kullanıcı üreticinin sitesinden indirip kataloğa ekler.
İki ayrı onay vardır. Birincisi dosyayı switch'e yükler; switch eski sürümle çalışmayı
sürdürür. İkincisi yeni sürümü seçip yeniden başlatır.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Callable, Optional

from netmiko.exceptions import ReadException
from pydantic import BaseModel, Field, field_validator

from ..core.errors import AppError, CommandRejected, ConnectTimeout, ReadTimeoutError, Refused, Unsupported
from ..core.logging_setup import log
from ..core.models import Device, DeviceState
from ..drivers.base import SwitchDriver, render_lines
from ..drivers.profile import FirmwareSpec
from ..transport.session import CliSession
from .backups import diff_lines
from .changes import ChangeService, _same_device
from .tftp import TftpHost

_BAD = re.compile(r"\berror\b|\bfail(?:ed|ure)?\b|timed? ?out|no (?:enough )?space|not enough|insufficient|denied|corrupt|invalid|not found|unable|cannot|mismatch|incompatible", re.I)
_OK = re.compile(r"\b0 (?:errors?|failures?)|no errors?", re.I)


class Image(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    profile_id: str
    models: str
    """Virgülle ayrılmış model parçaları: J9145A, J9146A"""
    version: str
    needs: str = ""
    """Bu sürümden önce kurulu olması gereken en düşük sürüm."""
    file: str
    size: int
    sha256: str
    md5: str
    vendor_checked: bool = False
    """Üreticinin yayımladığı özetle karşılaştırıldı."""
    note: str = ""

    @field_validator("version", "models")
    @classmethod
    def _filled(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("boş bırakılamaz")
        return " ".join(v.split())

    def fits(self, model: str) -> bool:
        have = re.sub(r"[\s\-_]", "", model).lower()
        return bool(have) and any((p := re.sub(r"[\s\-_]", "", x).lower()) and p in have for x in self.models.split(","))


def _tokens(v: str) -> tuple[str, list[int]]:
    v = v.strip()
    lead = re.match(r"[A-Za-z]*", v)
    return (lead[0].upper() if lead else ""), [int(x) for x in re.findall(r"\d+", v)]


def compare(a: str, b: str) -> Optional[int]:
    """a, b'den yeniyse 1, aynıysa 0, eskiyse -1. Biçimleri farklıysa None (HP'de harf, donanım ailesidir)."""
    (la, na), (lb, nb) = _tokens(a), _tokens(b)
    if la != lb or not na or not nb:
        return None
    return (na > nb) - (na < nb)


class Catalog:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self._index = folder / "katalog.json"
        self._lock = threading.Lock()

    def list(self) -> list[Image]:
        try:
            return [Image.model_validate(x) for x in json.loads(self._index.read_text(encoding="utf-8"))]
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as e:
            log.warning("Firmware kataloğu okunamadı: %s", e)
            return []

    def get(self, image_id: str) -> Optional[Image]:
        return next((x for x in self.list() if x.id == image_id), None)

    def path(self, image: Image) -> Path:
        return self.folder / image.id / image.file

    def _save(self, items: list[Image]) -> None:
        tmp = self._index.with_suffix(".tmp")
        tmp.write_text(json.dumps([x.model_dump() for x in items], ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(self._index)

    def add(self, stream: BinaryIO, filename: str, *, profile_id: str, models: str, version: str, needs: str = "", digest: str = "", note: str = "",
            allowed: tuple[str, ...] = ()) -> Image:
        name = re.split(r"[\\/]", filename)[-1].strip()
        if not re.fullmatch(r"[A-Za-z0-9][\w.\-]{0,62}", name, re.ASCII):
            raise Refused("Dosya adında yalnızca İngilizce harf, rakam, nokta, tire ve alt çizgi olabilir (en çok 63 karakter).")
        if allowed and not name.lower().endswith(allowed):
            raise Refused(f"Bu marka için dosya uzantısı {' veya '.join(allowed)} olmalı. ZIP indirdiyseniz önce içinden çıkarın.")
        want = re.sub(r"[\s:]", "", digest).lower()
        if want and not re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{64}", want):
            raise Refused("Özet (hash) MD5 için 32, SHA-256 için 64 karakter olmalı.")
        sha, md5, size, uid = hashlib.sha256(), hashlib.md5(usedforsecurity=False), 0, uuid.uuid4().hex
        target = self.folder / uid / name
        target.parent.mkdir(parents=True)
        try:
            with target.open("wb") as out:
                while chunk := stream.read(1 << 20):
                    sha.update(chunk)
                    md5.update(chunk)
                    size += len(chunk)
                    out.write(chunk)
            if size < 1024:
                raise Refused("Dosya boş veya firmware olamayacak kadar küçük.")
            if want and want not in (sha.hexdigest(), md5.hexdigest()):
                raise Refused("Dosyanın özeti yazdığınız değerle uyuşmuyor. Dosya bozuk veya yanlış, kataloğa eklenmedi.")
            if any(x.sha256 == sha.hexdigest() and x.profile_id == profile_id for x in self.list()):
                raise Refused("Bu dosya katalogda zaten var.")
            image = Image(id=uid, profile_id=profile_id, models=models, version=version, needs=needs.strip(), file=name, size=size, sha256=sha.hexdigest(), md5=md5.hexdigest(),
                          vendor_checked=bool(want), note=note.strip())
            with self._lock:
                self._save([*self.list(), image])
        except BaseException:
            target.unlink(missing_ok=True)
            target.parent.rmdir()
            raise
        log.info("Firmware eklendi: %s (%s, %d bayt)", name, image.version, size)
        return image

    def remove(self, image_id: str) -> None:
        with self._lock:
            items = self.list()
            image = next((x for x in items if x.id == image_id), None)
            if image is None:
                return
            self._save([x for x in items if x.id != image_id])
        self.path(image).unlink(missing_ok=True)
        try:
            self.path(image).parent.rmdir()
        except OSError:
            pass

    def intact(self, image: Image) -> bool:
        h = hashlib.sha256()
        try:
            with self.path(image).open("rb") as f:
                while chunk := f.read(1 << 20):
                    h.update(chunk)
        except OSError:
            return False
        return h.hexdigest() == image.sha256


@dataclass
class Offer:
    image: Image
    state: str  # new | same | old | step | other
    text: str = ""


@dataclass
class Job:
    device_id: str
    image: Image
    current: str
    stage: str = "upload"  # upload | ready | reboot | done | failed
    step: str = "Başlıyor"
    sent: int = 0
    text: str = ""
    backup: str = ""
    slot: str = ""
    error: Optional[AppError] = None
    diff: list[tuple[str, str]] = field(default_factory=list)

    @property
    def running(self) -> bool:
        return self.stage in ("upload", "reboot")

    @property
    def percent(self) -> int:
        return min(100, self.sent * 100 // max(1, self.image.size))


class FirmwareService:
    boot_seconds = 15 * 60.0
    settle_seconds = 90.0
    """Cihaz komuttan sonra hemen kapanmaz; bu süre içinde eski sürüm görülürse beklenir."""
    poll_seconds = 5.0

    def __init__(self, changes: ChangeService, host: TftpHost, folder: Path) -> None:
        self.changes, self.host = changes, host
        folder.mkdir(parents=True, exist_ok=True)
        self.catalog = Catalog(folder)
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def job(self, device_id: str) -> Optional[Job]:
        return self._jobs.get(device_id)

    def dismiss(self, device_id: str) -> None:
        with self._lock:
            if (j := self._jobs.get(device_id)) and not j.running:
                del self._jobs[device_id]

    @property
    def busy(self) -> bool:
        return any(j.running for j in self._jobs.values())

    # --- seçim ---------------------------------------------------------------
    def spec(self, device: Device) -> Optional[FirmwareSpec]:
        p = self.changes.devices.registry.profiles.get(device.profile_id)
        return p.firmware if p else None

    def offers(self, device: Device) -> list[Offer]:
        st = self.changes.devices.live(device.id).state
        if st is None or self.spec(device) is None:
            return []
        out = []
        for im in self.catalog.list():
            if im.profile_id != device.profile_id or not im.fits(st.facts.model):
                continue
            c = compare(im.version, st.facts.version)
            if c is None:
                out.append(Offer(im, "other", f"Sürüm biçimi switch'tekinden ({st.facts.version or 'okunamadı'}) farklı. Başka bir donanım ailesinin dosyası olabilir."))
            elif c == 0:
                out.append(Offer(im, "same", "Switch zaten bu sürümde."))
            elif c < 0:
                out.append(Offer(im, "old", "Switch'teki sürüm daha yeni. Eski sürüme dönüş desteklenmez."))
            elif im.needs and (compare(st.facts.version, im.needs) or 0) < 0:
                out.append(Offer(im, "step", f"Önce en az {im.needs} sürümüne geçilmeli."))
            else:
                out.append(Offer(im, "new"))
        return sorted(out, key=lambda o: (o.state != "new", [-x for x in _tokens(o.image.version)[1]]))

    def _check(self, device: Device, image_id: str) -> tuple[Image, FirmwareSpec, DeviceState]:
        st = self.changes.devices.live(device.id).state
        if st is None:
            raise Unsupported("Cihazın güncel durumu gerekli.", hint="Önce Bağlan düğmesine basın.")
        spec = self.spec(device)
        if spec is None:
            raise Unsupported("Bu marka için güncelleme desteklenmiyor.")
        if device.serial:
            raise Refused("Firmware dosyası konsol kablosundan gönderilemez. Switch'e önce yönetim IP'si verip ağdan bağlanın.")
        if device.unsaved or device.pending or self.changes.draft(device.id):
            raise Refused("Kaydedilmemiş veya bekleyen değişiklik var. Yeniden başlatma bunları siler; önce kalıcı kaydedin veya listeyi temizleyin.")
        offer = next((o for o in self.offers(device) if o.image.id == image_id), None)
        if offer is None:
            raise Refused("Bu dosya bu switch modeli için eklenmemiş.")
        if offer.state != "new":
            raise Refused(offer.text)
        return offer.image, spec, st

    def preview(self, device: Device, image_id: str) -> tuple[Image, list[str], list[str]]:
        """(imaj, yükleme komutları, yeniden başlatma komutları)"""
        image, spec, _ = self._check(device, image_id)
        ctx = self._ctx(image, "<bilgisayarın-IP-adresi>", "<boştaki-alan>" if spec.slots else "")
        show = lambda c: _render(c, ctx)[0]  # noqa: E731
        return image, [show(spec.upload)], [*(show(c) for c in spec.activate), show(spec.reboot)]

    @staticmethod
    def _ctx(image: Image, server: str, slot: str) -> dict[str, str]:
        size = str(image.size)
        return {"server": server, "file": image.file, "slot": slot, "version": image.version, "md5": image.md5, "re_file": re.escape(image.file), "re_version": re.escape(image.version),
                "re_size": r",?".join(size)}

    # --- yükleme ---------------------------------------------------------------
    def upload(self, device: Device, image_id: str) -> Job:
        image, spec, st = self._check(device, image_id)
        job = Job(device.id, image, st.facts.version)
        return self._start(job, lambda: self._upload(device, job, spec))

    def _start(self, job: Job, work: Callable[[], None], stage: str = "upload") -> Job:
        with self._lock:
            if any(j.running for j in self._jobs.values()):
                raise Refused("Başka bir firmware işlemi sürüyor. Aynı anda tek switch güncellenir.")
            job.stage, job.error = stage, None
            self._jobs[job.device_id] = job

        def go() -> None:
            try:
                work()
            except (AppError, OSError, EOFError, ReadException) as e:
                job.error = e if isinstance(e, AppError) else ConnectTimeout(str(e))
                job.stage = "failed"
            except Exception as e:
                log.exception("Firmware işi")
                job.error, job.stage = AppError(type(e).__name__), "failed"
            if job.stage == "failed":
                log.warning("Firmware %s: %s", job.step, job.error.detail if job.error else job.text)

        threading.Thread(target=go, daemon=True, name="firmware").start()
        return job

    def _upload(self, device: Device, job: Job, spec: FirmwareSpec) -> None:
        ch, image = self.changes, job.image
        try:
            self.host.permit(device.host)  # yönetici yetkisi yoksa burada, cihaza dokunmadan durur
            job.step = "Dosya bilgisayarda denetleniyor"
            if not self.catalog.intact(image):
                raise Refused("Katalogdaki dosya bozulmuş veya değişmiş. Silip üreticiden yeniden indirin.")
            with ch._busy(device):
                device = ch._fresh(device)
                driver = ch._driver(device)
                with ch._open(device, driver) as s:
                    job.step = "Switch okunuyor ve yedek alınıyor"
                    st = driver.read_state(s)
                    if not image.fits(st.facts.model) or compare(image.version, st.facts.version) != 1:
                        raise Refused("Switch'in modeli veya sürümü ekrandakinden farklı. Yenileyip tekrar deneyin.")
                    if not st.config.strip():
                        raise Refused("Yapılandırma okunamadı, yedek alınamadığı için başlanmadı.")
                    job.backup = ch.backups.write(device.id, st.facts.hostname, st.config, "firmware-oncesi")
                    self._space(s, driver, spec, image)
                    job.slot = self._slot(s, driver, spec)
                    job.step = "Dosya switch'e gönderiliyor"
                    self._send(s, driver, spec, device, job)
                    job.step = "Switch'teki dosya denetleniyor"
                    self._verify(s, driver, spec, self._ctx(image, "", job.slot))
            job.step, job.stage = "Dosya yüklendi ve denetlendi", "ready"
        finally:
            self.host.revoke()

    def _space(self, s: CliSession, driver: SwitchDriver, spec: FirmwareSpec, image: Image) -> None:
        if not spec.space:
            return
        text = s.run(spec.space.command, timeout=60)
        m = re.search(spec.space.regex, text, re.M | re.I)
        if m is None:
            log.info("Boş alan okunamadı: %s", spec.space.command)
            return
        free = int(re.sub(r"\D", "", m[1])) * spec.space.unit
        if free < image.size:
            raise Refused(f"Switch'te yer yok: {free / 1e6:.0f} MB boş, dosya {image.size / 1e6:.0f} MB. Eski firmware dosyalarını switch'ten silip tekrar deneyin.")

    @staticmethod
    def _slot(s: CliSession, driver: SwitchDriver, spec: FirmwareSpec) -> str:
        """Çalışan imajın üstüne asla yazılmaz: hedef her zaman diğer alandır."""
        if not spec.slots:
            return ""
        m = re.search(spec.slots.running, s.run(spec.slots.command, timeout=60), re.M | re.I)
        now = m[1].lower() if m else ""
        if now not in spec.slots.names:
            if spec.slots.optional:
                return ""
            raise Refused("Switch'in şu an hangi imajdan çalıştığı okunamadı. Çalışan sürümün üstüne yazma riski olduğu için başlanmadı.")
        return next(x for x in spec.slots.names if x != now)

    def _send(self, s: CliSession, driver: SwitchDriver, spec: FirmwareSpec, device: Device, job: Job) -> None:
        with self.host.open(self.catalog.path(job.image), job.image.file, device.host) as srv:
            watching = threading.Event()

            def watch() -> None:
                while not watching.wait(0.3):
                    job.sent = srv.sent
            threading.Thread(target=watch, daemon=True).start()
            try:
                text = self._any(s, driver, spec.upload, spec, self._ctx(job.image, srv.bind, job.slot), 60 * 60)
            finally:
                watching.set()
                job.sent = srv.sent
            if bad := _problem(text):
                raise CommandRejected(f"Switch dosyayı kabul etmedi: {bad}")
            if not srv.complete:
                raise CommandRejected(srv.refused or ("Dosya yarıda kaldı." if srv.sent else "Switch dosyayı istemedi. Bilgisayarın güvenlik duvarı TFTP'yi (UDP 69) engelliyor olabilir."))

    @staticmethod
    def _any(s: CliSession, driver: SwitchDriver, commands: str, spec: FirmwareSpec, ctx: dict[str, str], timeout: float) -> str:
        """'a || b': sürüme göre değişen yazımlar. Yalnızca cihazın tanımadığı komutta sonrakine geçilir."""
        err = text = ""
        for cmd in _render(commands, ctx):
            text = s.run(cmd, [*spec.answers, *driver.profile.answers], timeout=timeout)
            err = driver.find_error(text)
            if not err:
                return text
        raise CommandRejected(err)

    def _verify(self, s: CliSession, driver: SwitchDriver, spec: FirmwareSpec, ctx: dict[str, str]) -> None:
        text = self._any(s, driver, spec.verify, spec, ctx, 600)
        if not re.search(_render(spec.verified, ctx)[0], text, re.M | re.I):
            raise CommandRejected("Yüklenen dosya switch'te doğrulanamadı. Yeniden başlatma açılmadı.")

    # --- yeniden başlatma --------------------------------------------------------
    def reboot(self, device: Device) -> Job:
        job, spec = self._jobs.get(device.id), self.spec(device)
        if job is None or spec is None or job.stage != "ready":
            raise Refused("Yüklenip denetlenmiş bir dosya yok.")
        if device.unsaved or device.pending or self.changes.draft(device.id):
            raise Refused("Kaydedilmemiş veya bekleyen değişiklik var. Önce kalıcı kaydedin veya listeyi temizleyin.")
        return self._start(job, lambda: self._reboot(device, job, spec), "reboot")

    def _reboot(self, device: Device, job: Job, spec: FirmwareSpec) -> None:
        ch, ctx = self.changes, self._ctx(job.image, "", job.slot)
        job.step = "Yeni sürüm seçiliyor"
        with ch._busy(device):
            device = ch._fresh(device)
            driver = ch._driver(device)
            with ch._open(device, driver) as s:
                before = driver.read_state(s)
                if before.facts.version != job.current or not job.image.fits(before.facts.model):
                    raise Refused("Switch, dosya yüklendikten sonra değişmiş. Yeniden başlatılmadı, işlemi baştan başlatın.")
                self._verify(s, driver, spec, ctx)  # yüklemeyle onay arasında dosya silinmiş veya değişmiş olabilir
                for c in spec.activate:
                    if _render(c, ctx) and (bad := _problem(self._any(s, driver, c, spec, ctx, 300))):
                        raise CommandRejected(f"Yeni sürüm seçilemedi: {bad}. Switch yeniden başlatılmadı.")
                job.step = "Yeniden başlatma komutu gönderiliyor"
                log.warning("Firmware için yeniden başlatılıyor: %s", device.name)
                try:
                    text = s.run(_render(spec.reboot, ctx)[0], [*spec.answers, *driver.profile.answers], timeout=60, reboots=True)
                except (ReadTimeoutError, OSError, EOFError, ReadException) as e:
                    if "tanınmayan" in (getattr(e, "detail", "") or str(e)):
                        raise
                    text = ""  # bağlantı koptu: yeniden başlıyor
                if err := driver.find_error(text):
                    raise CommandRejected(f"Yeniden başlatma komutu reddedildi: {err}")
                s.abandon()
            self._wait(device, driver, job, before)

    def _wait(self, device: Device, driver: SwitchDriver, job: Job, before: DeviceState) -> None:
        ch, start = self.changes, time.monotonic()
        job.step = "Switch'in açılması bekleniyor"
        while (spent := time.monotonic() - start) < self.boot_seconds:
            time.sleep(self.poll_seconds)
            try:
                with ch._open(device, driver) as s:
                    st = driver.read_state(s)
                    if not _same_device(before, st):
                        raise CommandRejected("Bu adreste farklı bir cihaz yanıt verdi.")
                    if st.facts.version == job.current and spent < self.settle_seconds:
                        continue  # henüz kapanmamış olabilir
                    ch._store_live(device, st, s)
            except CommandRejected:
                raise
            except AppError:
                continue
            job.diff = diff_lines(ch._safe(before.config), ch._safe(st.config))
            if compare(st.facts.version, job.image.version) == 0:
                job.stage, job.step = "done", "Güncelleme tamamlandı"
                job.text = f"Switch {st.facts.version} sürümüyle açıldı."
                log.info("Firmware tamam: %s %s -> %s", device.name, job.current, st.facts.version)
            elif st.facts.version and st.facts.version != job.current:
                job.stage, job.step = "done", "Switch farklı bir sürümle açıldı"
                job.text = f"Switch {st.facts.version} sürümüyle açıldı, katalogda {job.image.version} yazıyor. Katalogdaki sürüm adını kontrol edin."
            else:
                job.stage, job.step = "failed", "Switch eski sürümle açıldı"
                job.text = f"Çalışan sürüm: {st.facts.version or 'okunamadı'}. Yeni dosya açılmamış olabilir; switch çalışmaya devam ediyor."
            return
        job.stage, job.step = "failed", "Switch geri gelmedi"
        job.text = ("Beklenen sürede bağlanılamadı. Bazı güncellemeler daha uzun sürer; elektriğini kesmeyin, 10 dakika daha bekleyip Bağlan düğmesine basın. "
                    "Hâlâ yanıt yoksa konsol kablosuyla ekrana bakın.")


def _render(commands: str, ctx: dict[str, str]) -> list[str]:
    return [ln for part in commands.split("||") for ln in render_lines(part, ctx)[:1]]


def _problem(text: str) -> str:
    return next((ln.strip() for ln in text.splitlines() if _BAD.search(ln) and not _OK.search(ln)), "")
