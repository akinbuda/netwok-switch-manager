"""Bilgisayarın bağlı olduğu ağdaki switch'leri bulur. Yalnızca bağlantı dener, şifre göndermez, ayar değiştirmez."""
from __future__ import annotations

import re
import socket
import ssl
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path
from typing import Callable, Optional, Sequence

from ..core.errors import AppError
from ..core.logging_setup import log
from ..core.names import mac_hex, mac_norm
from ..platform_win.adapters import _from_psutil
from .factory_ips import Found
from .identify import guess_profile, vendor_of

_COMPUTER = re.compile(r"ubuntu|debian|raspbian|windows|freebsd|dropbear|synology|qnap", re.I)
_OTHER = re.compile(r"laserjet|officejet|deskjet|designjet|jetdirect|printer|pagewide|bizhub|ecosys|camera|webcam|hikvision|dahua|\bnvr\b|\bdvr\b|\bphone|yealink|grandstream|integrated lights|\bilo\b|idrac", re.I)
"""HP yazıcı gibi, üreticisi switch de yapan başka cihazlar."""
_SWITCH = re.compile(r"aruba|netgear|zyxel|ubiquiti|allied|tl-sg|jetstream|smart managed|managed switch|extreme|brocade|arista|ruckus|mikrotik|routerboard|fiberhome|planet", re.I)


def local_networks() -> list[str]:
    """Kartların ağları; /24'ten büyükse yalnızca bilgisayarın bulunduğu /24."""
    out: list[str] = []
    for a in _from_psutil():
        for i in a.ips if a.up else []:
            if i.ip.is_loopback or i.ip.is_link_local or i.network.prefixlen > 30:
                continue
            net = i.network if i.network.prefixlen >= 24 else IPv4Interface(f"{i.ip}/24").network
            if str(net) not in out:
                out.append(str(net))
    return out


def arp_table() -> dict[str, str]:
    """IP -> MAC. Windows çıktısı dile göre değiştiği için yalnızca adres biçimlerine bakılır."""
    try:
        if sys.platform == "win32":
            text = subprocess.run(["arp.exe", "-a"], capture_output=True, timeout=10, creationflags=0x08000000, check=False).stdout.decode("oem", "replace")
        else:
            text = Path("/proc/net/arp").read_text()
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_arp(text)


def wake(hosts: Sequence[str]) -> None:
    """Her adrese boş bir UDP paketi: bilgisayar karşıdakinin MAC adresini öğrenip ARP tablosuna yazar."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        for n, h in enumerate(hosts):
            try:
                s.sendto(b"", (h, 9))
            except OSError:
                pass
            if n % 64 == 63:
                time.sleep(0.05)
    time.sleep(1.5)


def parse_arp(text: str) -> dict[str, str]:
    out = {}
    for ln in text.splitlines():
        if m := re.search(r"(\d+\.\d+\.\d+\.\d+)\s.*?((?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})", ln, re.I):
            mac = mac_norm(m[2])
            if mac and mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                out[m[1]] = mac
    return out


def _knock(ip: str, port: int, timeout: float) -> Optional[str]:
    """Kapalıysa None, açıksa karşılama metni (olmayabilir)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(1.2)
            data = b""
            try:
                while len(data) < 600 and (got := s.recv(300)):
                    data += got
                    if port == 22:
                        break
            except OSError:
                pass
            data = re.sub(rb"\xff[\xfb-\xfe].", b"", data)
            text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", " ", data.decode("ascii", "replace"))
            return " ".join("".join(c if 32 <= ord(c) < 127 else " " for c in text).split())[:200]
    except OSError:
        return None


def _page(ip: str, port: int, timeout: float) -> Optional[str]:
    """Web arayüzünün başlığı. Kapalıysa None. Yalnızca açılış sayfası istenir, giriş denenmez."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            raw.settimeout(2)
            s = raw
            if port == 443:  # switch sertifikaları kendi imzalıdır; yalnızca başlık okunur, bilgi gönderilmez
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname, ctx.verify_mode, ctx.minimum_version = False, ssl.CERT_NONE, ssl.TLSVersion.MINIMUM_SUPPORTED
                s = ctx.wrap_socket(raw)
            data = b""
            try:
                s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                while len(data) < 20000 and (got := s.recv(4096)):
                    data += got
            except OSError:
                pass
    except (OSError, ValueError):
        return None
    text = data.decode("utf-8", "replace")
    parts = [m[1] for p in (r"<title[^>]*>([^<]{1,120})", r"^Server: ([^\r\n]{1,80})", r'realm="([^"]{1,80})"') if (m := re.search(p, text, re.I | re.M))]
    parts += re.findall(r"\b(?:D[EGX]S-\d{4}[\w\-/]*|TL-SG\w+|GS\d{3,4}\w*|SG\d{3}\w*)", text)[:2]
    return " ".join(dict.fromkeys(" ".join("".join(c if 32 <= ord(c) else " " for c in p).split()) for p in parts))[:200]


def scan(hosts: Sequence[str], progress: Callable[[int], None] = lambda n: None, timeout: float = 0.8, web: bool = False) -> list[Found]:
    """SSH veya Telnet'i (web ise web arayüzü) açık adresler. Marka; karşılama metni, sonra MAC üreticisinden tahmin edilir."""
    done, lock = 0, threading.Lock()

    def one(ip: str) -> Optional[Found]:
        nonlocal done
        ssh, tel = _knock(ip, 22, timeout), _knock(ip, 23, timeout)
        site: dict[int, Optional[str]] = {}
        if web and ssh is None and tel is None:
            site = {80: _page(ip, 80, timeout)}
            if not site[80]:
                site[443] = _page(ip, 443, timeout)
        with lock:
            done += 1
            progress(done)
        if ssh is None and tel is None:
            port = next((p for p in (443, 80) if site.get(p) is not None), 0)
            return Found(ip, services={"Web": port}, banner=" ".join(x for x in site.values() if x)) if port else None
        return Found(ip, services={k: p for k, p, v in (("SSH", 22, ssh), ("Telnet", 23, tel)) if v is not None}, banner=" ".join(x for x in (tel, ssh) if x))

    with ThreadPoolExecutor(96) as ex:
        found = [f for f in ex.map(one, hosts) if f]
    arp = arp_table()
    for f in found:
        f.mac = arp.get(f.ip, "")
        f.vendor = vendor_of(f.mac) if f.mac else ""
        f.profile_id = "" if _COMPUTER.search(f.banner) else guess_profile(f.banner, f.vendor)
    return found


def is_switch(f: Found) -> bool:
    if _OTHER.search(f.banner):
        return False
    return bool(f.profile_id) or not _COMPUTER.search(f.banner) and bool(_SWITCH.search(f"{f.vendor} {f.banner}"))


def surely_switch(f: Found) -> bool:
    """Harita için: yalnızca kartın üreticisine bakıp HP bilgisayara switch denmez, tanıtım metni ya da SSH/Telnet aranır."""
    return is_switch(f) and (bool({"SSH", "Telnet"} & set(f.services)) or bool(guess_profile(f.banner) or _SWITCH.search(f.banner)))


def near_mac(a: str, b: str) -> bool:
    """Yönetim arayüzünün MAC'i, cihazın taban MAC'inden birkaç sayı farklı olabilir."""
    x, y = mac_hex(a), mac_hex(b)
    return len(x) == len(y) == 12 and abs(int(x, 16) - int(y, 16)) <= 128


def find_by_mac(mac: str, near: str) -> list[str]:
    """Adresi değişen switch'i eski ağında ve bilgisayarın diğer ağlarında arar; MAC'i en yakın olan önce."""
    nets = local_networks()
    try:
        old = str(IPv4Network(f"{IPv4Address(near)}/24", strict=False))
        nets = [*(n for n in nets if IPv4Network(n).overlaps(IPv4Network(old))), *(n for n in nets if not IPv4Network(n).overlaps(IPv4Network(old)))]
    except ValueError:
        pass
    hosts = [str(h) for n in nets for h in IPv4Network(n).hosts()][:1024]
    wake(hosts)
    far = {ip: abs(int(mac_hex(m), 16) - int(mac_hex(mac), 16)) for ip, m in arp_table().items() if near_mac(m, mac)}
    return sorted(set(far) & set(hosts), key=far.__getitem__)


@dataclass
class Sweep:
    text: str
    total: int
    done: int = 0
    running: bool = True
    found: list[Found] = field(default_factory=list)
    error: Optional[AppError] = None


class NetScan:
    def __init__(self, scanner: Callable[..., list[Found]] = scan) -> None:
        self.scanner = scanner
        self.last: Optional[Sweep] = None
        self._lock = threading.Lock()

    def start(self, text: str, hosts: Sequence[str]) -> Sweep:
        with self._lock:
            if self.last and self.last.running:
                raise AppError("Bir tarama zaten sürüyor.", hint="Bitmesini bekleyin.")
            job = self.last = Sweep(text, len(hosts))

        def go() -> None:
            try:
                job.found = sorted(self.scanner(hosts, lambda n: setattr(job, "done", n)), key=lambda f: (not is_switch(f), IPv4Address(f.ip)))
            except Exception as e:
                log.exception("Ağ taraması")
                job.error = e if isinstance(e, AppError) else AppError("Tarama yarıda kaldı.")
            job.running = False
        log.info("Ağ taraması: %s (%d adres)", text, len(hosts))
        threading.Thread(target=go, daemon=True, name="netscan").start()
        return job
