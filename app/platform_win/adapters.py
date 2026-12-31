"""Ağ kartları ve COM portları."""
from __future__ import annotations

import re
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from ipaddress import IPv4Interface
from typing import Any, Optional

import psutil
from serial.tools import list_ports

from ..core.errors import AppError
from ..core.logging_setup import log
from .shell import powershell_json


@dataclass
class Adapter:
    id: str
    """Windows arayüz numarası (ifIndex) ya da Windows dışında ad."""
    name: str
    description: str = ""
    mac: str = ""
    up: bool = False
    wired: bool = True
    ips: list[IPv4Interface] = field(default_factory=list)
    dhcp: bool = False
    gateway: bool = False
    """Varsayılan ağ geçidi var: bu kart gerçek bir ağa bağlı demektir."""
    router: str = ""
    """Ağ geçidinin (modemin) adresi."""

    @property
    def real_ips(self) -> list[IPv4Interface]:
        return [i for i in self.ips if not i.ip.is_link_local]


@dataclass(frozen=True)
class ComPort:
    name: str
    description: str
    chip: str = ""


_SOFT = re.compile(r"loopback|bluetooth|vethernet|vmware|virtualbox|hyper-v|tap-|tun|vpn|wireguard|docker|wi-?fi|wireless|kablosuz|wlan", re.I)
_CHIPS = {0x1A86: "CH340", 0x0403: "FTDI", 0x067B: "Prolific", 0x10C4: "CP210x"}


def _from_psutil() -> list[Adapter]:
    stats = psutil.net_if_stats()
    out = []
    for name, addrs in psutil.net_if_addrs().items():
        a = Adapter(id=name, name=name, up=bool(stats.get(name) and stats[name].isup), wired=not _SOFT.search(name) and name != "lo")
        for x in addrs:
            if x.family == socket.AF_INET and x.netmask:
                a.ips.append(IPv4Interface(f"{x.address}/{x.netmask}"))
            elif x.family == psutil.AF_LINK:
                a.mac = x.address.replace("-", ":").lower()
        out.append(a)
    return out


_known: dict[str, Any] = {"names": None, "rows": [], "at": 0.0}
_asking = threading.Lock()
FRESH = 60
"""Saniye. Bundan eski ayrıntı yine gösterilir ama arka planda yenilenir."""


def _ask() -> list[dict[str, Any]]:
    names = set(psutil.net_if_addrs())
    try:
        rows = _query()
    except (AppError, OSError, ValueError):
        _known.update(names=names, rows=None, at=time.monotonic())  # her sayfada yeniden beklenmesin
        raise
    _known.update(names=names, rows=rows, at=time.monotonic())
    return rows


def _details(quick: bool) -> list[dict[str, Any]]:
    if not quick:
        return _ask()
    with _asking:  # program açılışındaki ilk sorgu sürüyorsa onun sonucu beklenir
        if _known["names"] != set(psutil.net_if_addrs()):  # ilk soruş ya da yeni takılan USB kart
            return _ask()
    if time.monotonic() - _known["at"] > FRESH:
        warm()
    if (rows := _known["rows"]) is None:
        raise AppError("PowerShell yanıt vermedi")
    return rows  # type: ignore[no-any-return]


def warm() -> None:
    """Ayrıntıları arka planda okur. Windows'ta bu sorgu birkaç saniye sürebilir."""
    def go() -> None:
        with _asking:
            if _known["names"] is None or time.monotonic() - _known["at"] > FRESH:
                try:
                    _ask()
                except (AppError, OSError, ValueError) as e:
                    log.warning("Ağ kartı bilgisi alınamadı: %s", e)

    if sys.platform == "win32":
        threading.Thread(target=go, daemon=True, name="adapters").start()


def _query() -> list[dict[str, Any]]:
    return powershell_json("Get-NetAdapter | ForEach-Object { $i=$_; [pscustomobject]@{ Name=$i.Name; Desc=$i.InterfaceDescription; "
                                   "Index=$i.ifIndex; Virtual=[bool]$i.Virtual; Media=[string]$i.NdisPhysicalMedium; "
                                   "Dhcp=[string](Get-NetIPInterface -InterfaceIndex $i.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp; "
                                   "Gw=[string](Get-NetRoute -InterfaceIndex $i.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop } }")


def list_adapters(quick: bool = False) -> list[Adapter]:
    """Kablolu kartlar önce. PowerShell çalışmazsa psutil bilgisiyle yetinir.

    quick: sayfa açarken. Kart adı, IP ve kablo durumu yine günceldir; yavaş okunan ayrıntılar bellekten gelir.
    """
    items = _from_psutil()
    if sys.platform == "win32":
        try:
            rows = _details(quick)
            by_name = {r["Name"]: r for r in rows}
            for a in items:
                if r := by_name.get(a.name):
                    a.id, a.description = str(r["Index"]), r["Desc"] or ""
                    a.dhcp, a.gateway = r["Dhcp"] == "Enabled", bool(r["Gw"])
                    a.router = r["Gw"] if isinstance(r["Gw"], str) and r["Gw"] != "0.0.0.0" else ""
                    a.wired = not (r["Virtual"] or _SOFT.search(f"{a.name} {a.description}"))
            items = [a for a in items if a.name in by_name]
        except (AppError, KeyError, TypeError, ValueError) as e:
            log.warning("Ayrıntılı ağ kartı bilgisi alınamadı: %s", e)
    return sorted((a for a in items if a.wired), key=lambda a: (not a.up, a.name))


def list_com_ports() -> list[ComPort]:
    out = []
    for p in list_ports.comports():
        if "bluetooth" in f"{p.description} {p.hwid}".lower() or "bthenum" in (p.hwid or "").lower():
            continue  # Bluetooth sanal COM'ları konsol kablosu değildir, açılınca da takılır
        desc = re.sub(rf"\s*\({re.escape(p.device)}\)$", "", p.description or "")
        out.append(ComPort(p.device, "" if desc == "n/a" else desc, _CHIPS.get(p.vid or 0, "")))
    return sorted(out, key=lambda c: (not c.chip, c.name))
