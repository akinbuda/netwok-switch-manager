"""Bilinen fabrika çıkış adresleri ve hızlı erişim denetimi.

Bir adres birden çok markada ortaktır; buradaki marka yalnızca ipucudur.
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface


@dataclass(frozen=True)
class FactoryIp:
    ip: str
    vendors: str


FACTORY: tuple[FactoryIp, ...] = (
    FactoryIp("10.90.90.90", "D-Link"),
    FactoryIp("192.168.0.1", "D-Link, TP-Link, BDCOM"),
    FactoryIp("192.168.1.1", "Huawei, Zyxel, BDCOM"),
    FactoryIp("192.168.1.253", "Huawei"),
    FactoryIp("192.168.1.254", "Cisco SB"),
    FactoryIp("192.168.1.20", "Ubiquiti"),
    FactoryIp("192.168.1.200", "Ruijie"),
    FactoryIp("192.168.88.1", "MikroTik"),
    FactoryIp("192.168.0.239", "Netgear"),
    FactoryIp("10.0.0.1", "Çeşitli"),
)
PORTS: dict[int, str] = {22: "SSH", 23: "Telnet", 80: "Web", 443: "Web (HTTPS)"}


@dataclass
class Found:
    ip: str
    vendors: str = ""
    services: dict[str, int] = field(default_factory=dict)
    """'SSH' -> port"""
    banner: str = ""
    mac: str = ""
    vendor: str = ""
    profile_id: str = ""


def helper_ip(net_hosts: list[str]) -> IPv4Interface:
    """Bilgisayara verilecek geçici adres: aynı /24'te, fabrika adresleriyle çakışmayan."""
    base = net_hosts[0].rsplit(".", 1)[0]
    used = {f.ip for f in FACTORY} | set(net_hosts)
    last = next(n for n in (247, 246, 245, 244) if f"{base}.{n}" not in used)
    return IPv4Interface(f"{base}.{last}/24")


def groups() -> dict[str, list[FactoryIp]]:
    out: dict[str, list[FactoryIp]] = {}
    for f in FACTORY:
        out.setdefault(f.ip.rsplit(".", 1)[0], []).append(f)
    return out


def probe(ip: str, source: str = "", timeout: float = 1.2) -> Found | None:
    """Kaynak adres verilir ki istek yanlış karttan (ör. Wi-Fi) çıkmasın."""
    def one(port: int) -> tuple[int, str] | None:
        try:
            with socket.create_connection((ip, port), timeout=timeout, source_address=(source, 0) if source else None) as s:
                text = ""
                if port == 22:
                    s.settimeout(1.5)
                    try:
                        text = s.recv(120).decode("ascii", "replace").strip()
                    except OSError:
                        pass
                return port, "".join(c for c in text if c.isprintable())
        except OSError:
            return None

    with ThreadPoolExecutor(len(PORTS)) as ex:
        hits = [h for h in ex.map(one, PORTS) if h]
    if not hits:
        return None
    return Found(ip, services={PORTS[p]: p for p, _ in hits}, banner=next((t for _, t in hits if t), ""))


def overlaps(a: IPv4Interface, others: list[IPv4Interface]) -> bool:
    return any(a.network.overlaps(o.network) for o in others if o.ip != IPv4Address("127.0.0.1"))
