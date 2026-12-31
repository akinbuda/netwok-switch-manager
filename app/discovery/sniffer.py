"""Npcap üzerinden pasif dinleme. Scapy yalnızca burada ve gerektiğinde yüklenir."""
from __future__ import annotations

import socket
import sys
import threading
import time
from ipaddress import IPv4Address
from typing import Any, Callable, Optional, Sequence

from ..core.errors import AppError, NpcapMissing
from ..core.logging_setup import log
from ..platform_win.adapters import Adapter
from ..platform_win.checks import has_npcap
from .frames import Heard, mac_text, parse

BPF = ("ether proto 0x88cc or ether proto 0x0806 or ether dst 01:00:0c:cc:cc:cc or ether dst 01:80:c2:00:00:00 "
       "or udp port 5678 or udp port 67 or udp port 68")


def _iface(adapter: Adapter) -> Any:
    """Npcap'in gördüğü kart. Scapy'yi de burada yükler."""
    if not has_npcap():
        raise NpcapMissing()
    try:
        from scapy.config import conf
        from scapy.interfaces import get_working_ifaces
        from scapy.sendrecv import AsyncSniffer  # noqa: F401
    except Exception as e:  # sürücü/DLL sorunları Scapy içinde çeşitli türlerde çıkar
        log.exception("Scapy yüklenemedi")
        raise NpcapMissing("Npcap kurulu görünüyor ama yüklenemedi.", hint="Npcap'i yeniden kurup bilgisayarı yeniden başlatın.") from e
    conf.verb = 0
    iface = next((i for i in get_working_ifaces() if (i.mac or "").lower() == adapter.mac or i.name == adapter.name), None)
    if iface is None:
        raise AppError(f"Npcap '{adapter.name}' kartını görmüyor.", hint="Npcap kurulumunda kart seçiliyse bilgisayarı yeniden başlatmayı deneyin.")
    return iface


class Capture:
    def __init__(self, adapter: Adapter, on_heard: Callable[[Heard], None]) -> None:
        iface = _iface(adapter)
        from scapy.sendrecv import AsyncSniffer

        def handle(pkt: object) -> None:
            try:
                h = parse(bytes(pkt))  # type: ignore[call-overload]
            except Exception:  # tek bozuk paket dinlemeyi durdurmasın
                return
            if h and h.mac != adapter.mac:
                on_heard(h)

        self._s = AsyncSniffer(iface=iface, filter=BPF, prn=handle, store=False)
        self._s.start()

    def stop(self) -> None:
        try:
            self._s.stop()
        except Exception as e:  # dinleme başlarken hata aldıysa stop da hata verir
            log.warning("Dinleme durdurulurken: %s", e)

    @property
    def failure(self) -> str:
        e = getattr(self._s, "exception", None)
        return str(e) if e else ""


class Tap:
    """Paketleri ham okur ve deneme paketi gönderir.

    Loop'ta saniyede yüz binlerce paket gelir; hepsini okumak bilgisayarı kilitler ve sonucu geciktirir.
    Bir saniyede `limit` paket görülünce kart `rest` saniye hiç dinlenmez. Kapatıp açmak, biriken eski paketleri de atar.
    """

    def __init__(self, adapter: Adapter, on_frame: Callable[[bytes, float], None], every: bool = False,
                 on_flood: Optional[Callable[[float, float], None]] = None) -> None:
        """every: yalnızca yayın değil, karta ulaşan bütün paketler. on_flood(süre, an): okunan paketler yalnızca bu kadar süreye aittir."""
        from scapy.error import Scapy_Exception

        iface = _iface(adapter)
        from scapy.config import conf

        self._open = lambda: conf.L2socket(iface=iface, filter=None if every else "ether broadcast or ether multicast", promisc=True)
        self.limit, self.rest = (10000, 0.5) if every else (1500, 1.0)
        self.resting = False
        """Kart şu an dinlenmiyor; gönderilen deneme paketinin dönüşü görülmez."""
        self._flood, self._gate = on_flood, threading.Lock()
        try:
            self._sock = self._open()
        except (Scapy_Exception, OSError) as e:
            raise AppError(f"Ağ kartı dinlenemedi: {e}", hint="Programı sağ tıklayıp Yönetici olarak çalıştırın ve yeniden deneyin.") from e
        self._on, self._stop, self.failure = on_frame, threading.Event(), ""
        self._thread = threading.Thread(target=self._go, daemon=True, name="loop-tap")
        self._thread.start()

    def _go(self) -> None:
        batch = 500 if sys.platform == "win32" else 1  # Npcap'te kuyruk boşalana kadar okunur
        began, count = time.monotonic(), 0
        try:
            while not self._stop.is_set():
                if time.monotonic() - began >= 1:
                    began, count = time.monotonic(), 0
                if count >= self.limit:
                    self._pause(max(time.monotonic() - began, 0.001))
                    began, count = time.monotonic(), 0
                    continue
                if not type(self._sock).select([self._sock], 0.2):
                    continue
                for _ in range(min(batch, self.limit - count)):
                    data = self._sock.recv_raw()[1]
                    if data is None:
                        break
                    count += 1
                    self._on(bytes(data), time.time())
        except Exception as e:  # kart çıkarılınca sürücü çeşitli türlerde hata verir
            if not self._stop.is_set():
                log.warning("Paket dinlemesi kesildi: %s", e)
                self.failure = str(e) or type(e).__name__
        finally:
            with self._gate:
                if not self.resting:
                    self._sock.close()

    def _pause(self, took: float) -> None:
        if self._flood:
            self._flood(took, time.time())
        with self._gate:
            self.resting = True
            self._sock.close()
        if not self._stop.wait(self.rest):
            fresh = self._open()
            with self._gate:
                self._sock, self.resting = fresh, False

    def send(self, frame: bytes) -> None:
        from scapy.packet import Raw

        try:
            with self._gate:
                if not self.resting:
                    self._sock.send(Raw(frame))
        except Exception as e:
            self.failure = str(e) or type(e).__name__

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(2)


def ask_arp(adapter: Adapter, ips: Sequence[str], wait: float = 1.5) -> dict[str, str]:
    """IP -> MAC. Bilgisayarın adresi o ağda olmasa da aynı kablodaki cihaz yanıt verir; hiçbir ayar değişmez."""
    return dict(who_has(adapter, ips, wait))


def who_has(adapter: Adapter, ips: Sequence[str], wait: float = 1.5) -> list[tuple[str, str]]:
    """(IP, MAC) çiftleri; bir adresi iki cihaz kullanıyorsa ikisi de gelir."""
    iface = _iface(adapter)
    from scapy.config import conf
    from scapy.packet import Raw

    mac, wanted, got = bytes.fromhex(adapter.mac.replace(":", "")), set(ips), dict[tuple[str, str], None]()
    sock = conf.L2socket(iface=iface, filter="arp", promisc=False)

    def collect(seconds: float) -> None:
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            if not type(sock).select([sock], left):
                continue
            data = sock.recv_raw()[1]
            if data and len(data) >= 42 and data[12:14] == b"\x08\x06" and data[20:22] == b"\0\x02" and data[32:38] == mac:
                ip = socket.inet_ntoa(data[28:32])
                if ip in wanted:
                    got[ip, mac_text(data[22:28])] = None
    try:
        for n, ip in enumerate(ips, 1):
            # Bilgisayarın o ağda adresi varsa o yazılır, yoksa 0.0.0.0: kimsenin ARP tablosu yanlış değişmez.
            me = next((i.ip.packed for i in adapter.real_ips if IPv4Address(ip) in i.network), bytes(4))
            sock.send(Raw(b"\xff" * 6 + mac + b"\x08\x06\0\x01\x08\0\x06\x04\0\x01" + mac + me + bytes(6) + socket.inet_aton(ip) + bytes(18)))
            if n % 64 == 0:
                collect(0.03)  # ağı ve tamponu boğmadan
        collect(wait)
    finally:
        sock.close()
    return list(got)
