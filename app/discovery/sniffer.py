"""Npcap üzerinden pasif dinleme. Scapy yalnızca burada ve gerektiğinde yüklenir."""
from __future__ import annotations

import socket
import sys
import threading
import time
from typing import Any, Callable, Sequence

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
    """Yayın paketlerini ham okur ve deneme paketi gönderir. Fırtınada paket çözümlemeye vakit yoktur."""

    def __init__(self, adapter: Adapter, on_frame: Callable[[bytes, float], None], every: bool = False) -> None:
        """every: yalnızca yayın değil, karta ulaşan bütün paketler."""
        from scapy.error import Scapy_Exception

        iface = _iface(adapter)
        from scapy.config import conf

        try:
            self._sock = conf.L2socket(iface=iface, filter=None if every else "ether broadcast or ether multicast", promisc=True)
        except (Scapy_Exception, OSError) as e:
            raise AppError(f"Ağ kartı dinlenemedi: {e}", hint="Programı sağ tıklayıp Yönetici olarak çalıştırın ve yeniden deneyin.") from e
        self._on, self._stop, self.failure = on_frame, threading.Event(), ""
        self._thread = threading.Thread(target=self._go, daemon=True, name="loop-tap")
        self._thread.start()

    def _go(self) -> None:
        batch = 500 if sys.platform == "win32" else 1  # Npcap'te kuyruk boşalana kadar okunur
        try:
            while not self._stop.is_set():
                if not type(self._sock).select([self._sock], 0.2):
                    continue
                for _ in range(batch):
                    data = self._sock.recv_raw()[1]
                    if data is None:
                        break
                    self._on(bytes(data), time.time())
        except Exception as e:  # kart çıkarılınca sürücü çeşitli türlerde hata verir
            if not self._stop.is_set():
                log.warning("Paket dinlemesi kesildi: %s", e)
                self.failure = str(e) or type(e).__name__
        finally:
            self._sock.close()

    def send(self, frame: bytes) -> None:
        from scapy.packet import Raw

        try:
            self._sock.send(Raw(frame))
        except Exception as e:
            self.failure = str(e) or type(e).__name__

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(2)


def ask_arp(adapter: Adapter, ips: Sequence[str], wait: float = 1.5) -> dict[str, str]:
    """IP -> MAC. Bilgisayarın adresi o ağda olmasa da aynı kablodaki cihaz yanıt verir; hiçbir ayar değişmez."""
    iface = _iface(adapter)
    from scapy.config import conf
    from scapy.packet import Raw

    mac, got = bytes.fromhex(adapter.mac.replace(":", "")), {}
    sock = conf.L2socket(iface=iface, filter="arp", promisc=False)
    try:
        for ip in ips:  # gönderen adresi 0.0.0.0: kimsenin ARP tablosu değişmez
            sock.send(Raw(b"\xff" * 6 + mac + b"\x08\x06\0\x01\x08\0\x06\x04\0\x01" + mac + bytes(10) + socket.inet_aton(ip) + bytes(18)))
        end = time.monotonic() + wait
        while (left := end - time.monotonic()) > 0:
            if not type(sock).select([sock], left):
                continue
            data = sock.recv_raw()[1]
            if data and len(data) >= 42 and data[12:14] == b"\x08\x06" and data[20:22] == b"\0\x02" and data[32:38] == mac:
                got[socket.inet_ntoa(data[28:32])] = mac_text(data[22:28])
    finally:
        sock.close()
    return {ip: m for ip, m in got.items() if ip in ips}
