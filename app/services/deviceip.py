"""Porta takılı kameranın IP adresini değiştirme: oku, önizle, onayla, yaz, yeni adreste MAC'inden doğrula."""
from __future__ import annotations

import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from typing import Callable, Optional

from ..core.errors import AppError
from ..core.intents import ManagementIp
from ..core.logging_setup import log
from ..core.names import mac_hex
from ..discovery.netscan import wake
from ..discovery.whois import Identity
from ..transport.camera import Dropped, Net, NotHere, Way, connect
from .portwho import PortWho

KEEP = 600
"""Önizleme bu kadar saniye geçerlidir; kameranın şifresi yalnızca bu sürede ve yalnızca bellekte durur."""


@dataclass
class Job:
    mac: str
    who: Identity
    way: Optional[Way]
    now: Net
    new: Net
    warnings: list[str] = field(default_factory=list)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    at: float = field(default_factory=time.monotonic)
    stage: str = "ready"
    """ready | running | reboot (kamera yeniden başlamalı) | ok | unsure | failed"""
    text: str = ""

    @property
    def busy(self) -> bool:
        return self.stage == "running"


class IpChanger:
    def __init__(self, who: PortWho, *, opener: Callable[..., tuple[Way, Net]] = connect, touch: Callable[[list[str]], None] = wake, seconds: float = 45) -> None:
        self.who, self.opener, self.touch, self.seconds = who, opener, touch, seconds
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def get(self, mac: str) -> Optional[Job]:
        """Süresi dolan önizleme şifresiyle birlikte unutulur."""
        with self._lock:
            for k in [k for k, j in self._jobs.items() if not j.busy and time.monotonic() - j.at > KEEP]:
                del self._jobs[k]
            return self._jobs.get(mac_hex(mac))

    def drop(self, mac: str) -> None:
        with self._lock:
            if (j := self._jobs.get(mac_hex(mac))) and not j.busy:
                del self._jobs[mac_hex(mac)]

    def _near(self, ip: str) -> bool:
        return any(IPv4Address(ip) in IPv4Network(n) for n in self.who.nets())

    def _owner(self, ip: str) -> str:
        self.touch([ip])
        return mac_hex(self.who.arp().get(ip, ""))

    def prepare(self, who: Identity, user: str, password: str, want: Optional[ManagementIp]) -> Job:
        """want yoksa DHCP. Hiçbir şey yazmaz."""
        if not who.ip:
            raise AppError("Cihazın şu anki IP'si bilinmiyor.", hint="Bilgisayarı cihazla aynı ağa bağlayıp Yeniden tanı düğmesine basın.")
        if (j := self.get(who.mac)) and j.busy:
            raise AppError("Bu cihazda bir değişiklik sürüyor.", hint="Bitmesini bekleyin.")
        if not user or not password:
            raise AppError("Cihazın kullanıcı adını ve şifresini yazın.")
        if re.search(r'["\\\x00-\x1f]', user):
            raise AppError("Kullanıcı adında geçersiz karakter var.")
        notes: list[str] = []
        if self._near(who.ip) and self._owner(who.ip) != mac_hex(who.mac):
            raise AppError(f"{who.ip} adresinde artık bu cihaz yok.", hint="Yeniden tanı düğmesine basın.")
        if want:
            ip = str(want.address.ip)
            if ip != who.ip:
                if self._near(ip):
                    if (m := self._owner(ip)) and m != mac_hex(who.mac):
                        raise AppError(f"{ip} adresini başka bir cihaz kullanıyor.", hint="Boş bir adres seçin.")
                else:
                    notes.append(f"Bilgisayarınız {want.address.network} ağında değil. Adresin boş olduğu denetlenemedi, sonuç da doğrulanamayacak.")
            if want.gateway is None:
                notes.append("Ağ geçidi yazmadınız, cihazdaki eski değer kalır.")
        else:
            notes.append("Yeni adresi modem belirler. Kayıt cihazı kamerayı eski IP'sinde arıyorsa görüntü kesilir.")
        way, now = self.opener(who.ip, user, password, who.brand)
        if now.ip != who.ip:
            raise AppError("Cihazın bildirdiği ağ ayarı bağlanılan adresle uyuşmuyor, hiçbir şey yazılmadı.", hint="Cihazın birden çok ağ kartı olabilir. Web arayüzünden değiştirin.")
        new = Net(str(want.address.ip), want.address.network.prefixlen, str(want.gateway or "") or now.gateway) if want else Net(now.ip, now.prefix, now.gateway, True)
        if new == now:
            raise AppError("Cihaz zaten bu ayarda.")
        if want and new.gateway and IPv4Address(new.gateway) not in want.address.network:
            notes.append(f"Cihazdaki ağ geçidi {new.gateway} yeni ağın dışında kalıyor. Uzaktan izleme için yeni ağ geçidini yazın.")
        if who.kind != "Kayıt cihazı (NVR/DVR)":
            notes.append("Kamera bir kayıt cihazına (NVR) bağlıysa yeni IP'yi kayıt cihazında da yazmanız gerekir, yoksa kayıt durur.")
        job = Job(who.mac, who, way, now, new, notes)
        with self._lock:
            self._jobs[mac_hex(who.mac)] = job
        return job

    def _take(self, mac: str, job_id: str, stage: str) -> Job:
        job = self.get(mac)
        with self._lock:
            if job is None or job.id != job_id or job.stage != stage or job.way is None:
                raise AppError("Önizlemenin süresi doldu.", hint="Bilgileri yeniden yazın.")
            job.stage = "running"
        return job

    def apply(self, mac: str, job_id: str) -> Job:
        job = self._take(mac, job_id, "ready")
        threading.Thread(target=self._guard, args=(job, self._apply), daemon=True, name="device-ip").start()
        return job

    def reboot(self, mac: str, job_id: str) -> Job:
        """Kullanıcı ayrıca onayladı."""
        job = self._take(mac, job_id, "reboot")
        threading.Thread(target=self._guard, args=(job, self._reboot), daemon=True, name="device-ip").start()
        return job

    def _guard(self, job: Job, fn: Callable[[Job], None]) -> None:
        try:
            fn(job)
        except AppError as e:
            job.stage, job.text = "failed", " ".join(x for x in (e.detail or e.title, e.hint) if x)
        except Exception as e:
            log.exception("Takılı cihazın IP'si değiştiriliyor")
            job.stage, job.text = "unsure", f"Beklenmeyen hata: {type(e).__name__}. Cihazın IP'sini Yeniden tanı ile kontrol edin."
        finally:
            job.at = time.monotonic()
            if job.stage != "reboot":
                job.way = None  # şifre bellekte kalmasın
            self.who.forget(job.mac)
        log.info("Takılı cihaz IP sonucu: %s, %s", job.mac, job.stage)

    def _apply(self, job: Job) -> None:
        assert job.way
        try:
            now = job.way.read()
        except (NotHere, Dropped) as e:
            raise AppError("Cihaza ulaşılamadı, hiçbir şey yazılmadı.") from e
        if now != job.now:
            raise AppError("Cihazın ayarı önizlemeden sonra değişmiş, hiçbir şey yazılmadı.", hint="Yeniden hazırlayın.")
        log.info("Takılı cihazın IP'si değiştiriliyor (%s): %s, eski %s, yeni %s", job.way.name, job.mac, job.now.text, "DHCP" if job.new.dhcp else job.new.text)
        again = False
        try:
            again = job.way.write(job.new, job.now)
        except (Dropped, NotHere):
            pass  # adres değişince yanıt gelmeyebilir; sonuç aşağıda aranır
        if again:
            job.stage, job.text = "reboot", "Cihaz yeni ayarı aldı ama yeniden başlayınca kullanacak."
            return
        self._confirm(job)

    def _reboot(self, job: Job) -> None:
        assert job.way
        log.info("Takılı cihaz yeniden başlatılıyor: %s", job.mac)
        job.way.reboot()
        self._confirm(job, 3)

    def _confirm(self, job: Job, times: int = 1) -> None:
        end = time.monotonic() + self.seconds * times
        while True:
            if job.new.dhcp:
                self.who.stir()
                got = [ip for ip, m in self.who.arp().items() if mac_hex(m) == mac_hex(job.mac)]
                ip = next((x for x in got if x != job.now.ip), "")
            else:
                ip = job.new.ip if self._near(job.new.ip) and self._owner(job.new.ip) == mac_hex(job.mac) else ""
            if ip:
                job.stage, job.text = "ok", f"Cihaz {ip} adresinde yanıt veriyor."
                return
            if not job.new.dhcp and not self._near(job.new.ip) or time.monotonic() > end:
                break
            time.sleep(1)
        job.stage = "unsure"
        job.text = ("DHCP açıldı. Cihaz aynı adresi almış ya da henüz adres almamış olabilir, Yeniden tanı düğmesiyle bakın." if job.new.dhcp
                    else f"Ayar gönderildi ama {job.new.ip} adresinde cihaz görülemedi. Bilgisayarınız o ağda değilse bu normaldir. Eski adresi {job.now.ip} idi.")
