"""Şifresiz loop kontrolü: laptop'u switch'e takıp dinler ve deneme paketi gönderir. Switch'e girilmez."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Optional

import psutil

from ..core.errors import AppError
from ..core.logging_setup import log
from ..discovery.looptap import Analyzer, Report
from ..platform_win.adapters import Adapter
from ..provisioning.lab import Lab
from .loopports import PortFinder, Search
from .snmp import Snmp

MINUTES = 15
PROBE_EVERY = 1.0
FIRST_PROBES, FIRST_EVERY = 5, 0.25
"""Başta ve loop bitince deneme paketleri sık gider ki sonuç 1-2 saniyede çıksın."""
UNSEEN = 90.0
"""Sayfası kapanan kontrol bu kadar saniye sonra kendiliğinden durur."""
BUSY_PACKETS = 5000
"""Npcap yokken karttaki toplam paket/saniye için uyarı sınırı."""
SETTLE = 5.0
"""Kablo çıkınca sonucun değişmesi için beklenen süre. Son 3 saniyenin paketleri hâlâ sayıldığından daha kısa olamaz."""
SETTLE_MAX = 25.0
LOOK_EVERY = 8.0


@dataclass
class Pull:
    """Kullanıcının çıkardığı kablo."""

    port: str
    at: str
    since: float
    result: str = "wait"  # wait | loop (sürüyor) | found (loop bitti) | unknown


@dataclass
class Run:
    adapter: Adapter
    exact: bool
    """Npcap var: deneme paketi gönderilebiliyor."""
    running: bool = True
    cable: bool = True
    report: Report = field(default_factory=Report)
    rate: int = 0
    error: Optional[AppError] = None
    log: list[tuple[str, str, str]] = field(default_factory=list)  # (saat, tür, metin)
    until: float = 0.0
    since: float = field(default_factory=time.time)
    pulls: list[Pull] = field(default_factory=list)
    """En yenisi başta."""
    ports: Search = field(default_factory=Search)
    looped: bool = False
    """Bu kontrolde en az bir kez loop görüldü."""
    ended: float = 0.0
    """Loop'un bittiği an; loop sürüyorsa ya da hiç görülmediyse 0."""

    seen: float = field(default_factory=time.monotonic)
    """Sayfanın sonucu son sorduğu an."""
    culprit: str = ""
    """Çıkarılınca loop'u bitiren port. Loop yeniden başlarsa silinir."""

    @property
    def stp_silent(self) -> bool:
        """STP duyurusu 2 saniyede bir gelir; 10 saniye dinlemeden 'yok' denmez."""
        return self.exact and self.report.bridge is None and time.time() - self.since > 10

    @property
    def verdict(self) -> str:
        return "nocable" if self.running and not self.cable else self.report.verdict

    def note(self, kind: str, text: str) -> None:
        self.log.insert(0, (datetime.now().strftime("%H:%M:%S"), kind, text))
        del self.log[30:]


def _packets(name: str) -> int:
    c = psutil.net_io_counters(pernic=True).get(name)
    return c.packets_recv if c else 0


def _where(s: Search) -> list[tuple[str, list[str]]]:
    return [(x.host, sorted(n for n, _ in x.ports)) for x in s.spots]


def _cable(name: str) -> bool:
    s = psutil.net_if_stats().get(name)
    return bool(s and s.isup)


class QuickLoop:
    def __init__(self, lab: Lab, snmp: Optional[Snmp] = None, saved: Callable[[], list[str]] = list) -> None:
        self.lab, self.snmp, self.saved = lab, snmp, saved
        self.run: Optional[Run] = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._finder: Optional[threading.Thread] = None
        self.packets: Callable[[str], int] = _packets
        self.cable: Callable[[str], bool] = (lambda name: True) if lab.simulated else _cable

    def start(self, adapter_id: str) -> Run:
        """Kart verilmezse kablosu takılı ilk kart seçilir."""
        with self._lock:
            self._halt()
            cards = self.lab.adapters(quick=True)
            a = next((x for x in cards if x.id == adapter_id), None) or next((x for x in cards if x.up), None)
            if a is None:
                raise AppError("Kablolu bağlantı bulunamadı.", hint="Laptop'u ağ kablosuyla switch'e takın, birkaç saniye bekleyip yeniden deneyin. Wi-Fi üzerinden kontrol yapılamaz.")
            self._stop = threading.Event()
            run = Run(a, self.lab.blocked("listen") is None, until=time.time() + MINUTES * 60)
            seen = Analyzer(a.mac) if run.exact else None
            tap = self.lab.tap(a, seen.feed, on_flood=seen.flood) if seen else None
            self.run = run
            self._thread = threading.Thread(target=self._go, args=(run, seen, tap, self._stop), daemon=True, name="quick-loop")
            self._thread.start()
            if self.snmp:
                self._finder = threading.Thread(target=self._find, args=(run, PortFinder(self.snmp, saved=self.saved), self._stop), daemon=True, name="loop-ports")
                self._finder.start()
        log.info("Şifresiz loop kontrolü başladı: %s (%s)", a.name, "Npcap" if run.exact else "yalnızca paket sayısı")
        return run

    def stop(self) -> None:
        with self._lock:
            self._halt()

    def _halt(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(4)
        if self._finder:
            self._finder.join(0.5)  # SNMP yanıtı bekliyor olabilir; bitince kendisi durur
        self._thread = self._finder = None

    def pulled(self, port: str) -> None:
        """Kullanıcı `port`taki kabloyu çıkardığını bildirdi. Sonuç izleme sırasında yazılır."""
        port = " ".join(port.split())[:24]
        with self._lock:
            run = self.run
            if run is None or not run.running:
                raise AppError("Kontrol çalışmıyor.", hint="Önce kontrolü başlatın.")
            if not port:
                raise AppError("Port numarası boş.", hint="Çıkardığınız kablonun switch'teki port numarasını yazın.")
            if not run.looped:
                raise AppError("Henüz loop görülmedi.", hint="Kabloları çıkarmaya, sonuç Loop var olduktan sonra başlayın.")
            if run.pulls and run.pulls[0].result == "wait":
                raise AppError(f"{run.pulls[0].port} portunun sonucu bekleniyor.", hint="Aynı anda iki kablo çıkarırsanız hangisi olduğu anlaşılmaz.")
            p = Pull(port, datetime.now().strftime("%H:%M:%S"), time.time())
            run.until = max(run.until, time.time() + MINUTES * 60)
            if run.ended and run.verdict == "clean":  # kablo çıktı, yazılana kadar loop zaten bitti
                self._settle(run, p, "unknown" if run.culprit else "found")
            run.pulls.insert(0, p)
            if self.lab.simulated and p.result == "wait":
                self.lab.pull(port)  # type: ignore[attr-defined]

    @staticmethod
    def _settle(run: Run, p: Pull, result: str) -> None:
        text = {"found": f"Loop bu porttaydı: {p.port}. Kablosu çıkınca bitti.", "loop": f"{p.port} çıkarıldı, loop sürüyor.",
                "unknown": f"{p.port} çıkarıldı, sonuç anlaşılamadı."}[result]
        p.result = result
        if result == "found":
            run.culprit = p.port
        run.note({"found": "clean", "loop": "loop", "unknown": "info"}[result], text)
        log.info("Şifresiz loop kontrolü: %s", text)

    def _judge(self, run: Run) -> None:
        """Bekleyen kablonun sonucunu yazar."""
        p = run.pulls[0] if run.pulls else None
        if not p or p.result != "wait":
            return
        waited, v = time.time() - p.since, run.verdict
        if v == "clean" and run.ended:
            self._settle(run, p, "found")
        elif waited >= SETTLE and v in ("loop", "suspect"):
            self._settle(run, p, "loop")
        elif waited >= SETTLE_MAX:
            self._settle(run, p, "unknown")

    def _find(self, run: Run, finder: PortFinder, stop: threading.Event) -> None:
        """Loop sürdükçe portları SNMP ile arar."""
        while run.running and not stop.is_set():
            if run.report.verdict in ("loop", "suspect") and run.cable:
                if run.ports.state == "idle":
                    run.ports = Search("looking")
                try:
                    card = next((c for c in self.lab.adapters(quick=True) if c.id == run.adapter.id), run.adapter)  # IP sonradan gelmiş olabilir
                    got = finder.look(card, run.report, stop)
                except Exception:
                    log.exception("Loop portu aranıyor")
                    got = Search("silent")
                if got.state == "found" and _where(got) != _where(run.ports):
                    log.info("Loop görünen portlar: %s", "; ".join(f"{s.name or s.host}: {', '.join(n for n, _ in s.ports)}" for s in got.spots))
                if got.state == "found" or not run.ports.spots:  # loop biterken alınan boş sonuç, bulunanı silmesin
                    run.ports = got
                stop.wait(LOOK_EVERY if finder.readers else 2)  # switch kendini 30 saniyede bir duyurur, adresi birazdan gelebilir
            else:
                stop.wait(0.5)

    def _go(self, run: Run, seen: Optional[Analyzer], tap: object, stop: threading.Event) -> None:
        last, was, before, at = 0.0, "", self.packets(run.adapter.name), time.time()
        calm = quick = 0
        try:
            while not stop.is_set() and time.time() < run.until and time.monotonic() - run.seen < UNSEEN:
                now = time.time()
                cable = self.cable(run.adapter.name)
                if cable != run.cable:
                    run.cable = cable
                    run.note("info", "Laptop'un kablosu takıldı." if cable else "Laptop'un kablosu çıktı.")
                if now - at >= 1:
                    n = self.packets(run.adapter.name)
                    run.rate, before, at = max(0, round((n - before) / (now - at))), n, now
                    calm = calm + 1 if run.rate < BUSY_PACKETS else 0
                if seen and tap:
                    # Loop varken yeni paket eklenmez: dönen paketler zaten sayılıyor, fırtına büyütülmez.
                    storm = run.report.verdict == "loop" or tap.resting  # type: ignore[attr-defined]
                    if storm or not cable:
                        quick = 0
                    elif now - last >= (FIRST_EVERY if quick < FIRST_PROBES else PROBE_EVERY) and not seen.looping(now):
                        tap.send(seen.probe(now))  # type: ignore[attr-defined]
                        last, quick = now, quick + 1
                    run.report = seen.report(now)
                    if tap.failure and cable:  # type: ignore[attr-defined]
                        run.error = AppError("Ağ kartı dinlenirken hata oluştu.", hint="Kabloyu kontrol edip yeniden başlatın.")
                        break
                else:
                    busy = run.rate >= BUSY_PACKETS
                    run.report = Report("suspect", [f"Laptop'a saniyede {run.rate} paket geliyor. Siz büyük bir dosya indirmiyorsanız bu, loop belirtisidir."]) if busy else Report("unsure" if calm >= 5 else "checking")
                was = self._history(run, was)
                self._judge(run)
                stop.wait(0.2)
        except Exception as e:
            log.exception("Şifresiz loop kontrolü")
            run.error = AppError(f"Kontrol durdu: {type(e).__name__}")
        finally:
            if tap:
                tap.stop()  # type: ignore[attr-defined]
            run.running = False
            if run.pulls and run.pulls[0].result == "wait":
                run.pulls[0].result = "unknown"
            log.info("Şifresiz loop kontrolü bitti: %s", run.report.verdict)

    @staticmethod
    def _history(run: Run, was: str) -> str:
        v = run.report.verdict
        if v in ("checking", "unsure", "deaf") or v == was or not run.cable:
            return was
        if v == "clean":
            run.ended = time.time() if run.looped else 0.0
        else:
            run.looped, run.ended, run.culprit = True, 0.0, ""
        text = {"loop": "Loop görüldü.", "suspect": "Loop olabilir.", "clean": "Çalışan loop yok."}[v]
        if v == "clean" and was in ("loop", "suspect"):
            text = "Loop bitti. En son çıkardığınız kablo ya da kapattığınız port loop'un parçasıydı."
        run.note(v, text)
        log.info("Şifresiz loop kontrolü: %s", text)
        return v
