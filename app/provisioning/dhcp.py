"""Tek kablo ucundaki switch'e geçici IP veren küçük, izole DHCP sunucusu.

Güvenlik: kısa kira, 8 adreslik havuz, ağ geçidi/DNS dağıtmaz, süre dolunca
kapanır ve hatta BAŞKA bir DHCP sunucusu sezerse kendini hemen durdurur.
"""
from __future__ import annotations

import os
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface
from typing import Callable, Optional

import psutil

from ..core.errors import AppError, NetworkToolError
from ..core.logging_setup import log
from ..discovery.frames import DhcpPacket, _text, parse_dhcp

DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE = 1, 2, 3, 4, 5, 6, 7


@dataclass
class Lease:
    mac: str
    ip: str
    name: str = ""
    model: str = ""
    confirmed: bool = False
    at: float = 0


def build_reply(p: DhcpPacket, kind: int, yiaddr: str, server: IPv4Interface, seconds: int) -> bytes:
    ip = socket.inet_aton
    head = struct.pack("!4B", 2, 1, 6, 0) + p.xid + b"\0\0" + p.flags + ip("0.0.0.0") + ip(yiaddr) + ip(str(server.ip)) + ip("0.0.0.0")
    head += bytes.fromhex(p.mac.replace(":", "")) + b"\0" * 10 + b"\0" * 192 + b"\x63\x82\x53\x63"
    opts = bytes([53, 1, kind, 54, 4]) + ip(str(server.ip))
    if kind != NAK:
        opts += bytes([51, 4]) + struct.pack("!I", seconds) + bytes([1, 4]) + ip(str(server.netmask))
    return (head + opts + b"\xff").ljust(300, b"\0")


def dhcp_request(mac: str, kind: int, vendor: str = "", xid: bytes = b"SIM1", want: str = "", server: str = "") -> bytes:
    o = bytes([53, 1, kind]) + (bytes([60, len(vendor)]) + vendor.encode() if vendor else b"")
    if want:
        o += b"\x32\x04" + socket.inet_aton(want)
    if server:
        o += b"\x36\x04" + socket.inet_aton(server)
    return b"\x01\x01\x06\0" + xid + b"\0\0\x80\0" + b"\0" * 16 + bytes.fromhex(mac.replace(":", "")) + b"\0" * 202 + b"\x63\x82\x53\x63" + o + b"\xff"


@dataclass(frozen=True)
class Offer:
    """Ağdaki bir DHCP sunucusunun önerdiği ayarlar. Öneri kabul edilmez."""

    server: str
    address: str
    mask: str = ""
    router: str = ""


def find_other_server(source: str, if_index: int = 0, *, wait: float = 3, port: int = 68, to: tuple[str, int] = ("255.255.255.255", 67)) -> str:
    """Hatta DHCP isteği yayınlar; yanıt veren bir sunucu varsa adresini döndürür."""
    return next((o.server for o in ask_offers(source, if_index, wait=wait, port=port, to=to, first=True)), "")


def ask_offers(source: str, if_index: int = 0, *, wait: float = 3, port: int = 68, to: tuple[str, int] = ("255.255.255.255", 67), first: bool = False) -> list[Offer]:
    """Yanıt veren bütün DHCP sunucuları; adresleri bilgisayarın ağından farklı olabilir."""
    out: dict[str, Offer] = {}
    mac, xid = "02:" + ":".join(f"{b:02x}" for b in os.urandom(5)), os.urandom(4)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # 68'i Windows'un DHCP istemcisi de kullanır
        if sys.platform == "win32" and if_index:
            s.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", if_index))
        try:
            s.bind((source, port))
            for _ in range(2):
                s.sendto(dhcp_request(mac, DISCOVER, xid=xid), to)
            end = time.monotonic() + wait
            while (left := end - time.monotonic()) > 0:
                s.settimeout(left)
                data, addr = s.recvfrom(2048)
                p = parse_dhcp(data)
                if p and p.op == 2 and p.xid == xid:
                    def ip(code: int, got: DhcpPacket = p) -> str:
                        v = got.options.get(code, b"")
                        return socket.inet_ntoa(v[:4]) if len(v) >= 4 else ""
                    out.setdefault(str(addr[0]), Offer(str(addr[0]), socket.inet_ntoa(data[16:20]), ip(1), ip(3)))
                    if first:
                        break
        except socket.timeout:
            pass
        except OSError as e:  # denetlenemedi; çalışırken yapılan yabancı sunucu denetimi yine etkin
            log.warning("DHCP ön denetimi yapılamadı: %s", e)
    return list(out.values())


class LeasePool:
    """Ağdan bağımsız DHCP mantığı."""

    def __init__(self, server: IPv4Interface, size: int = 8, seconds: int = 600) -> None:
        self.server, self.seconds = server, seconds
        hosts = [IPv4Address(int(server.network.network_address) + 100 + n) for n in range(size)]
        self._free = [str(h) for h in hosts if h in server.network and h != server.ip]
        self.leases: dict[str, Lease] = {}
        self.foreign = ""
        """Hatta sezilen başka DHCP sunucusunun adresi."""

    def handle(self, data: bytes) -> Optional[bytes]:
        p = parse_dhcp(data)
        if p is None:
            return None
        if p.op == 2:  # başka bir sunucunun yanıtını duyduk
            sid = p.options.get(54, b"")
            if len(sid) == 4 and socket.inet_ntoa(sid) != str(self.server.ip):
                self.foreign = socket.inet_ntoa(sid)
            return None
        lease = self.leases.get(p.mac)
        if p.type == DISCOVER:
            lease = lease or self._new(p)
            return build_reply(p, OFFER, lease.ip, self.server, self.seconds) if lease else None
        if p.type == REQUEST:
            sid = p.options.get(54, b"")
            if len(sid) == 4 and socket.inet_ntoa(sid) != str(self.server.ip):
                self.foreign = socket.inet_ntoa(sid)
                return None
            want = p.options.get(50, b"")
            asked = socket.inet_ntoa(want) if len(want) == 4 else p.ciaddr
            if lease is None and not sid:
                lease = self._new(p)  # önceki ağından kalma adresi istiyor: NAK alıp baştan başlasın
            if lease is None or asked != lease.ip:
                return build_reply(p, NAK, "0.0.0.0", self.server, 0)
            lease.confirmed, lease.at = True, time.time()
            return build_reply(p, ACK, lease.ip, self.server, self.seconds)
        if p.type == DECLINE and lease:  # adres çakışmış: bu adresi bir daha verme
            del self.leases[p.mac]
        return None

    def _new(self, p: DhcpPacket) -> Optional[Lease]:
        if not self._free:
            return None
        lease = Lease(p.mac, self._free.pop(0), _text(p.options.get(12, b"")), _text(p.options.get(60, b"")))
        self.leases[p.mac] = lease
        return lease


def port_owner(port: int = 67) -> str:
    """UDP 67'yi tutan program (ör. Internet Bağlantı Paylaşımı)."""
    try:
        for c in psutil.net_connections("udp4"):
            if c.laddr and c.laddr.port == port:
                return psutil.Process(c.pid).name() if c.pid else "bilinmeyen program"
    except (psutil.Error, OSError):
        pass
    return ""


class DhcpServer:
    def __init__(self, pool: LeasePool, if_index: int = 0, *, minutes: float = 15, port: int = 67, client_port: int = 68,
                 on_lease: Callable[[Lease], None] = lambda _l: None) -> None:
        self.pool, self._client, self._on_lease = pool, client_port, on_lease
        self.stopped_because = ""
        self.until = time.time() + minutes * 60
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if sys.platform == "win32":
                # Başka program 67'yi sessizce paylaşamasın; yayın yalnızca seçili karttan çıksın.
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)  # type: ignore[attr-defined]
                if if_index:
                    s.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", if_index))  # IP_UNICAST_IF
            s.bind((str(pool.server.ip), port))
        except OSError as e:
            s.close()
            owner = port_owner(port)
            raise NetworkToolError(
                f"DHCP portu (UDP {port}) kullanılamıyor" + (f": {owner} tutuyor." if owner else "."),
                hint="Internet Bağlantı Paylaşımı, Hyper-V veya başka bir DHCP/TFTP programı açıksa kapatın.") from e
        s.settimeout(0.5)
        self._s = s
        self.port = s.getsockname()[1]
        self._run = True
        self._t = threading.Thread(target=self._loop, daemon=True, name="mini-dhcp")
        self._t.start()
        log.info("Mini DHCP başladı: %s", pool.server)

    @property
    def running(self) -> bool:
        return self._t.is_alive() and self._run

    def _loop(self) -> None:
        try:
            while self._run:
                if time.time() > self.until:
                    self.stopped_because = "Süre doldu."
                    break
                try:
                    data, _addr = self._s.recvfrom(2048)
                except socket.timeout:
                    continue
                except ConnectionResetError:  # Windows: önceki gönderime gelen ICMP
                    continue
                before = {m for m, x in self.pool.leases.items() if x.confirmed}
                reply = self.pool.handle(data)
                if self.pool.foreign:
                    self.stopped_because = f"Bu hatta başka bir DHCP sunucusu var ({self.pool.foreign}). Çakışmayı önlemek için durduruldu."
                    log.warning(self.stopped_because)
                    break
                if reply:
                    self._s.sendto(reply, ("255.255.255.255", self._client))
                for mac, lease in self.pool.leases.items():
                    if lease.confirmed and mac not in before:
                        log.info("DHCP kirası: %s -> %s %s", mac, lease.ip, lease.model)
                        self._on_lease(lease)
        except OSError as e:
            if self._run:
                self.stopped_because = "Ağ kartı bağlantısı kesildi."
                log.warning("Mini DHCP durdu: %s", e)
        finally:
            self._run = False
            self._s.close()
            log.info("Mini DHCP kapandı")

    def stop(self) -> None:
        self._run = False
        self._t.join(3)


def refuse_if_real_network(gateway: bool, dhcp_ip: bool, name: str) -> None:
    """Kart zaten çalışan bir ağa bağlıysa DHCP başlatmak o ağı bozar."""
    if gateway or dhcp_ip:
        raise AppError(f"'{name}' kartı çalışan bir ağa bağlı görünüyor.",
                       hint="DHCP yalnızca switch'e doğrudan takılı kartta başlatılabilir. Kabloyu ağdan çıkarıp doğrudan switch'e takın.")
