"""Tek port üzerinde kısa süren saha işleri: PoE kapat/aç ve kablo testi. İkisi de kalıcı ayar değiştirmez."""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

from netmiko.exceptions import ReadException

from ..core.errors import AppError, CommandRejected, Refused, Unsupported
from ..core.intents import PortPoe
from ..core.logging_setup import log
from ..core.models import Device, DeviceState, PortMode
from ..drivers.base import SwitchDriver, render_lines
from ..drivers.profile import CableSpec
from .changes import ChangeService

_LOST = (AppError, OSError, EOFError, ReadException)
PAIRS = {"a": "1", "b": "2", "c": "3", "d": "4", "1-2": "1", "3-6": "2", "4-5": "3", "7-8": "4"}


@dataclass
class Wire:
    """Kablonun içindeki bir tel çifti."""

    pair: str
    status: str  # ok | open | short | mix | unknown
    length: Optional[int] = None
    raw: str = ""


@dataclass
class PortJob:
    kind: str  # poe | cable
    port: str
    stage: str = "running"  # running | done | failed
    step: str = "Bağlanılıyor"
    text: str = ""
    wires: list[Wire] = field(default_factory=list)
    danger: bool = False
    """PoE kapalı kalmış olabilir."""


def wire_status(raw: str) -> str:
    t = raw.lower()
    if re.search(r"\b(?:ok|normal|good|passed)\b", t) and "abnormal" not in t:
        return "ok"
    return "open" if re.search(r"open|no cable", t) else "short" if "short" in t else "mix" if re.search(r"cross|coupl|mismatch", t) else "unknown"


def parse_cable(spec: CableSpec, text: str) -> list[Wire]:
    """Marka çıktısını çiftlere ayırır. Uzunluk ve durum ayrı satırlardaysa birleştirir."""
    got: dict[str, Wire] = {}
    last = ""
    for ln in text.splitlines():
        if not (m := re.search(spec.row, ln, re.I)):
            continue
        g = {k: v.strip() for k, v in m.groupdict().items() if v}
        last = g.get("pair", last)
        w = got.setdefault(last, Wire(PAIRS.get(last.lower(), last), "unknown"))
        if raw := g.get("status") or g.get("status2"):
            w.status, w.raw = wire_status(raw), raw
        n = g.get("length") or g.get("length2", "")
        if n.isdigit():
            w.length = int(n)
    return list(got.values())


def verdict(wires: list[Wire]) -> str:
    if not wires:
        return "Switch test sonucu vermedi. Port bakır (RJ45) olmayabilir veya bu model kablo testini desteklemiyor."
    bad = [w for w in wires if w.status in ("open", "short", "mix")]
    if not bad:
        return "Kabloda sorun görünmüyor." if any(w.status == "ok" for w in wires) else "Switch sonuç verdi ama kablo durumu anlaşılamadı."
    at = sorted({w.length for w in bad if w.length})
    where = f"Sorun switch'ten yaklaşık {at[0]} metre uzakta." if at else "Sorunun yeri ölçülemedi."
    if len(wires) > 1 and len(bad) == len(wires) and all(w.status == "open" for w in bad):
        return f"Kablonun ucu boşta veya tamamen kopuk. {where}"
    words = {"open": "kopuk", "short": "kısa devre", "mix": "birbirine karışmış"}
    if len(wires) == 1 and not wires[0].pair:
        return f"Kablo {words[bad[0].status]}. {where}"
    return ", ".join(f"{w.pair}. çift {words[w.status]}" for w in bad) + f". {where} Konnektörü ve kabloyu kontrol edin."


class PortJobService:
    reconnect_seconds = 90.0

    def __init__(self, changes: ChangeService) -> None:
        self.changes = changes
        self._jobs: dict[str, PortJob] = {}
        self._guard = threading.Lock()

    def job(self, device_id: str) -> Optional[PortJob]:
        return self._jobs.get(device_id)

    def dismiss(self, device_id: str) -> None:
        with self._guard:
            if (j := self._jobs.get(device_id)) and j.stage != "running":
                self._jobs.pop(device_id)

    # --- önizleme ---------------------------------------------------------------
    def commands(self, device: Device, kind: str, port: str) -> list[str]:
        """Gönderilecek komutlar; uygun değilse nedenini söyler."""
        driver, st = self._ready(device, kind, port)
        if kind == "cable":
            return self._cable_lines(driver, port, st)
        return [*driver.plan([PortPoe(port=port, enabled=False)], st), *driver.plan([PortPoe(port=port, enabled=True)], st)]

    def cautions(self, device: Device, kind: str, port: str) -> list[str]:
        st = self.changes.devices.live(device.id).state
        p = st.ports.get(port) if st else None
        out = []
        if p and (p.mode is PortMode.TRUNK or p.tagged) and p.link:
            out.append("Bu port trunk. Arkasında başka bir switch veya access point varsa ona bağlı herkes de kesilir.")
        out.append("Switch'e bu port üzerinden bağlıysanız işlem yarıda kalabilir.")
        return out

    def _ready(self, device: Device, kind: str, port: str) -> tuple[SwitchDriver, DeviceState]:
        driver, st = self.changes._driver(device), self.changes.devices.live(device.id).state
        if st is None or port not in st.ports:
            raise Unsupported("Port bulunamadı.", hint="Cihaz sayfasında Bağlan düğmesine basın.")
        if device.pending:
            raise Refused("Yeni IP adresi henüz doğrulanmadı. Önce onu tamamlayın.")
        if kind == "cable":
            if driver.profile.cable is None:
                raise Unsupported(f"{driver.profile.label} için kablo testi komutu tanımlı değil.")
            if st.ports[port].combo and st.ports[port].media == "S":
                raise Unsupported("Bu portta SFP modülü kullanılıyor. Test yalnızca bakır kabloda çalışır.")
            return driver, st
        if "port_poe" not in driver.profile.commands:
            raise Unsupported(f"{driver.profile.label} için PoE komutu tanımlı değil.")
        if (poe := st.poe.get(port)) and poe.status == "off":
            raise Unsupported("Bu portta PoE zaten kapalı.", hint="Açmak için Portu düzenle düğmesini kullanın.")
        if driver.profile.rollback_minutes and device.unsaved:
            raise Refused("Bu markada PoE'yi yeniden başlatmak bekleyen değişiklikleri de kalıcı yapar. Önce onları kaydedin.")
        return driver, st

    def _cable_lines(self, driver: SwitchDriver, port: str, st: DeviceState) -> list[str]:
        spec = driver.profile.cable
        assert spec
        ctx = {"port": port, "opt": driver.options(st)}
        return [*(driver.profile.session.config_enter if spec.config else []), *(render_lines(c, ctx)[0] for c in spec.start), *(render_lines(spec.show, ctx) if spec.show else [])]

    # --- çalıştırma ---------------------------------------------------------------
    def start(self, device: Device, kind: str, port: str, seconds: int = 8) -> PortJob:
        driver, _ = self._ready(device, kind, port)
        with self._guard:
            if (old := self._jobs.get(device.id)) and old.stage == "running":
                raise Refused(f"{old.port} portundaki işlem sürüyor. Bitmesini bekleyin.")
            job = self._jobs[device.id] = PortJob(kind, port)
        fn = (lambda: self._cable(device, driver, job)) if kind == "cable" else (lambda: self._cycle(device, driver, job, min(max(seconds, 3), 60)))
        threading.Thread(target=self._run, args=(device, job, fn), daemon=True, name="portjob").start()
        return job

    def _run(self, device: Device, job: PortJob, fn) -> None:  # type: ignore[no-untyped-def]
        try:
            with self.changes._busy(device):
                fn()
        except _LOST as e:
            job.stage, job.step = "failed", "İşlem tamamlanamadı"
            job.text = " ".join(x for x in (e.detail or e.title, e.hint) if x) if isinstance(e, AppError) else str(e)
        except Exception:
            log.exception("Port işlemi")
            job.stage, job.step, job.text = "failed", "Beklenmeyen hata", "Ayrıntısı Kayıtlar sayfasında."

    def _cycle(self, device: Device, driver: SwitchDriver, job: PortJob, seconds: int) -> None:
        ch, off, on = self.changes, PortPoe(port=job.port, enabled=False), PortPoe(port=job.port, enabled=True)
        log.warning("%s: %s portunda PoE kapatılıp açılacak", device.name, job.port)
        sent = back = False
        first: Optional[BaseException] = None
        before: Optional[DeviceState] = None
        try:
            with ch._open(device, driver) as s:
                before = driver.read_state(s)
                if job.port not in before.ports:
                    raise Unsupported(f"Cihazda '{job.port}' portu yok.")
                if (poe := before.poe.get(job.port)) and poe.status == "off":
                    raise Unsupported("Bu portta PoE zaten kapalı.")
                sent = True
                job.step = "Elektrik kesildi, bekleniyor"
                driver.send(s, driver.plan([off], before))
                time.sleep(seconds)
                job.step = "Elektrik yeniden veriliyor"
                driver.send(s, driver.plan([on], before))
                back = True
                self._settle(s, driver, device, job, before)
        except _LOST as e:
            if not sent:
                raise
            first = e
        if back and first is None:
            return
        assert before
        # Açma komutu gitmedi ya da yanıtı görülmedi: cihaz elektriksiz kalmasın diye ısrarla denenir.
        job.step, end = "Bağlantı koptu, PoE yeniden açılıyor", time.monotonic() + self.reconnect_seconds
        while time.monotonic() < end:
            try:
                with ch._open(device, driver) as s:
                    driver.send(s, driver.plan([on], before))
                    self._settle(s, driver, device, job, before)
                if isinstance(first, CommandRejected):
                    job.stage, job.step, job.text = "failed", "Switch PoE komutunu kabul etmedi", first.detail
                return
            except CommandRejected as e:
                first = e
                break
            except _LOST as e:
                first = e
                time.sleep(2)
        job.stage, job.danger, job.step = "failed", True, "PoE kapalı kalmış olabilir"
        job.text = (f"{job.port} portunda PoE'yi yeniden açma komutu doğrulanamadı. Cihaz sayfasında Yenile düğmesine basıp porttan PoE'yi açın. "
                    "Switch'e ulaşılamıyorsa elektriğini kapatıp açın, kapatma kalıcı kaydedilmedi.")
        log.error("%s: %s portunda PoE kapalı kalmış olabilir (%s)", device.name, job.port, first)

    def _settle(self, s, driver: SwitchDriver, device: Device, job: PortJob, before: DeviceState) -> None:  # type: ignore[no-untyped-def]
        if driver.profile.rollback_minutes:
            driver.save(s, before)  # Junos: onaylanmazsa bir önceki ayara, yani PoE kapalıya döner
        after = driver.read_state(s)
        self.changes._store_live(device, after, s)
        if (poe := after.poe.get(job.port)) and poe.status == "off":
            raise CommandRejected("PoE açılmadı.")

        def lines(st: DeviceState) -> list[str]:
            return sorted(ln.strip() for ln in st.config.splitlines() if re.search(r"\bpoe\b|power", ln, re.I))
        note = ""
        if lines(before) != lines(after):
            self.changes._update(device, unsaved=True)
            note = " Portun PoE ayarının yazımı değişti (örneğin sabit güç yerine otomatik). Kontrol edip kalıcı kaydedin."
        job.stage, job.step = "done", "Elektrik yeniden verildi"
        job.text = f"{job.port} portundaki cihazın açılması 1-2 dakika sürebilir.{note}"

    def _cable(self, device: Device, driver: SwitchDriver, job: PortJob) -> None:
        spec, ch = driver.profile.cable, self.changes
        assert spec
        with ch._open(device, driver) as s:
            job.step = "Kablo ölçülüyor"
            log.info("%s: %s portunda kablo testi", device.name, job.port)
            st = ch.devices.live(device.id).state
            assert st
            lines = self._cable_lines(driver, job.port, st)
            last, out = lines[-1] if spec.show else "", []
            try:
                for cmd in lines:
                    if cmd == last:
                        time.sleep(0 if ch.simulation else spec.wait)
                    text = s.run(cmd, spec.answers, timeout=60)
                    if err := driver.find_error(text):
                        raise CommandRejected(f"'{cmd}' -> {err}", hint="Bu model kablo testini desteklemiyor olabilir.")
                    out.append(text)
            finally:
                if spec.config:
                    s.leave_config()
        job.wires = parse_cable(spec, out[-1])
        job.stage, job.step, job.text = "done", "Kablo testi bitti", verdict(job.wires)
