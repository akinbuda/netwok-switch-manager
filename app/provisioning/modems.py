"""Ağdaki modem ve yönlendiricileri bulma.

Dört yol birleştirilir: bilgisayarın ağ geçidi, DHCP sunucularının yanıtı (modem başka bir IP bloğunda
olsa da yanıt verir), UPnP duyurusu ve Npcap varsa yaygın modem adreslerine ARP sorusu. Hiçbir ayar değiştirilmez.
"""
from __future__ import annotations

import re
import socket
import time
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface
from typing import Callable, Optional, Sequence
from urllib.parse import urlsplit

from ..core.errors import AppError
from ..core.logging_setup import log
from ..discovery.identify import vendor_of
from ..platform_win.adapters import Adapter
from .dhcp import Offer, ask_offers

COMMON = ("192.168.1.1", "192.168.0.1", "192.168.2.1", "192.168.1.254", "192.168.0.254", "192.168.3.1", "192.168.4.1", "192.168.5.1", "192.168.8.1", "192.168.10.1", "192.168.11.1", "192.168.16.1", "192.168.20.1",
          "192.168.31.1", "192.168.50.1", "192.168.55.1", "192.168.68.1", "192.168.71.1", "192.168.86.1", "192.168.88.1", "192.168.100.1", "192.168.123.254", "192.168.178.1", "192.168.254.254",
          "10.0.0.1", "10.0.0.2", "10.0.0.138", "10.1.1.1", "10.10.0.1", "10.10.10.1", "10.90.90.1", "172.16.0.1", "172.16.1.1")


@dataclass
class Modem:
    ip: str
    net: str
    """Modemin adresi ve ağın uzunluğu, ör. 192.168.1.1/24"""
    mac: str = ""
    vendor: str = ""
    name: str = ""
    how: list[str] = field(default_factory=list)
    offers: str = ""
    """DHCP ile dağıttığı adreslerden biri."""
    reachable: bool = True
    """Bilgisayarın bu ağda adresi var."""
    sure: bool = False
    """Ağın büyüklüğü modemin kendisinden öğrenildi; değilse /24 varsayıldı."""

    @property
    def network(self) -> str:
        return str(IPv4Interface(self.net).network)


def merge(cards: Sequence[Adapter], offers: Sequence[tuple[Adapter, Offer]], upnp: dict[str, str], heard: dict[str, str], arp: dict[str, str], names: Callable[[str], str]) -> list[Modem]:
    """Dört yolun sonucu -> modem listesi; bilgisayarın kullandığı modem önce."""
    out: dict[str, Modem] = {}
    mine = [i for a in cards if a.up for i in a.real_ips]

    def note(ip: str, how: str, mask: str = "") -> Optional[Modem]:
        try:
            addr = IPv4Address(ip)
            if addr.is_multicast or addr.is_unspecified:
                return None
            home = next((i for i in mine if addr in i.network), None)
            net = IPv4Interface(f"{ip}/{mask}") if mask else IPv4Interface(f"{ip}/{home.network.prefixlen if home else 24}")
        except ValueError:
            return None
        m = out.setdefault(ip, Modem(ip, str(net), reachable=home is not None))
        if mask:
            m.net = str(net)
        m.sure = m.sure or bool(mask) or home is not None
        if how not in m.how:
            m.how.append(how)
        return m

    for a in cards:
        if a.up and a.router:
            note(a.router, "Bu bilgisayar internete bundan çıkıyor")
    for _, o in offers:
        if m := note(o.router or o.server, "Bu ağa IP dağıtıyor" if (o.router or o.server) == o.server else f"IP dağıtan sunucu: {o.server}", o.mask):
            m.offers = o.address
    for ip in upnp:
        note(ip, "Kendini modem olarak duyuruyor (UPnP)")
    for ip in heard:
        note(ip, "Farklı IP bloğunda, kablodan bulundu" if not any(IPv4Address(ip) in i.network for i in mine) else "Yaygın modem adresinde yanıt veriyor")
    own = {str(i.ip) for i in mine}
    for ip, m in out.items():
        m.mac = heard.get(ip) or arp.get(ip, "")
        m.vendor = vendor_of(m.mac) if m.mac else ""
        m.name = upnp.get(ip) or (names(ip) if m.reachable else "")
    return [m for ip, m in out.items() if ip not in own]


def search(cards: Sequence[Adapter], progress: Callable[[str], None], arp: bool) -> list[Modem]:
    from ..discovery.netscan import _page, arp_table, wake
    from ..discovery.sniffer import ask_arp

    cards = [a for a in cards if a.up]
    if not cards:
        raise AppError("Kablolu ağ kartında bağlantı yok.", hint="Bilgisayarı ağ kablosuyla switch'e ya da modeme takın.")
    offers: list[tuple[Adapter, Offer]] = []
    upnp: dict[str, str] = {}
    heard: dict[str, str] = {}
    for a in cards:
        source = next((str(i.ip) for i in a.ips), "")
        if source and a.id.isdigit():
            progress(f"{a.name}: DHCP sunucuları soruluyor")
            offers += [(a, o) for o in ask_offers(source, int(a.id), wait=4)]
        if source:
            progress(f"{a.name}: UPnP duyuruları dinleniyor")
            upnp |= ssdp(source)
        if arp and a.mac:
            progress(f"{a.name}: yaygın modem adresleri deneniyor")
            try:
                heard |= ask_arp(a, COMMON)
            except (AppError, OSError) as e:
                log.warning("Modem araması, ARP: %s", e)
            except Exception as e:  # sürücü hataları çeşitli türlerde gelir
                log.warning("Modem araması, Npcap: %s", e)
    progress("Modemlerin adları okunuyor")
    near = [ip for ip in {*(a.router for a in cards), *(o.router or o.server for _, o in offers), *upnp} if ip]
    wake(near)
    return merge(cards, offers, upnp, heard, arp_table(), lambda ip: _page(ip, 80, 1.5) or "")


def ssdp(source: str, wait: float = 2.5) -> dict[str, str]:
    """UPnP ile kendini internet geçidi olarak tanıtan cihazlar: IP -> ad."""
    ask = "\r\n".join(["M-SEARCH * HTTP/1.1", "HOST: 239.255.255.250:1900", 'MAN: "ssdp:discover"', "MX: 1", "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1", "", ""]).encode()
    where: dict[str, str] = {}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(source))
            s.bind((source, 0))
            for _ in range(2):
                s.sendto(ask, ("239.255.255.250", 1900))
            end = time.monotonic() + wait
            while (left := end - time.monotonic()) > 0:
                s.settimeout(left)
                data, addr = s.recvfrom(4096)
                text = data.decode("latin-1")
                if "InternetGatewayDevice" in text and (m := re.search(r"^location:\s*(\S+)", text, re.I | re.M)):
                    where.setdefault(str(addr[0]), m[1])
    except socket.timeout:
        pass
    except OSError as e:
        log.info("UPnP araması yapılamadı: %s", e)
    return {ip: _title(ip, url) for ip, url in where.items()}


def _title(ip: str, url: str) -> str:
    """Modemin tanıtım dosyasındaki adı. Yalnızca yanıtı veren cihazın kendisine sorulur."""
    try:
        u = urlsplit(url)
        if u.scheme != "http" or u.hostname != ip:
            return ""
        with socket.create_connection((ip, u.port or 80), timeout=2) as s:
            s.settimeout(2)
            s.sendall(f"GET {u.path or '/'} HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode("ascii", "ignore"))
            data = b""
            while len(data) < 40000 and (got := s.recv(4096)):
                data += got
    except (OSError, ValueError):
        return ""
    text = data.decode("utf-8", "replace")
    parts = [m[1].strip() for k in ("manufacturer", "friendlyName", "modelName") if (m := re.search(rf"<{k}>([^<]{{1,80}})</{k}>", text))]
    return " ".join("".join(c for c in " ".join(dict.fromkeys(parts)) if c.isprintable()).split())[:120]


def first_free(m: Modem, count: int) -> str:
    """Switch'ler için başlangıç adresi: modemin DHCP ile dağıttığı bölgenin dışı."""
    net = IPv4Interface(m.net)
    base = int(net.network.network_address)
    size = net.network.num_addresses
    given = int(IPv4Address(m.offers)) - base if m.offers else 100
    low, high = 10, max(2, size - count - 10)
    return str(IPv4Address(base + (min(200, high) if given < 100 and size > 128 and given < 60 else low if low + count < size - 1 else 2)))


def lay_out(current: Sequence[tuple[str, str]], net: IPv4Interface, start: str, taken: set[str]) -> dict[str, str]:
    """(cihaz, şimdiki adres) -> yeni adres. Zaten aralıkta olan yerinde kalır, dolu adres atlanır."""
    first = IPv4Address(start)
    if first not in net.network:
        raise AppError("Başlangıç adresi modemin ağında değil.", hint=f"{net.network} ağından bir adres yazın.")
    n, out = len(current), {}
    span = [IPv4Address(int(first) + k) for k in range(net.network.num_addresses) if IPv4Address(int(first) + k) in net.network]
    span = [a for a in span if a not in (net.ip, net.network.network_address, net.network.broadcast_address)]
    used = {ip for _, ip in current}
    free = [str(a) for a in span if str(a) not in taken or str(a) in used]
    window = set(free[:n])
    for key, ip in current:
        if ip in window:
            out[key] = ip
    rest = [a for a in free if a not in out.values() and a not in used]
    for key, _ in current:
        if key not in out:
            if not rest:
                raise AppError("Bu ağda yeterli boş adres yok.", hint="Daha küçük bir başlangıç adresi yazın.")
            out[key] = rest.pop(0)
    return out
