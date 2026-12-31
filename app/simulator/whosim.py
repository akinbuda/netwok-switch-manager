"""Simülasyonda portlara takılı uç cihazlar: kendilerini tanıtır, kameraların IP'si değiştirilebilir."""
from __future__ import annotations

from typing import Sequence

from ..core.models import MacEntry
from ..discovery.whois import Clues
from ..transport.camera import Net, Way, WrongLogin
from .netview import host_ip


class World:
    def __init__(self) -> None:
        self.at: dict[str, Net] = {}

    def seen(self, macs: Sequence[MacEntry]) -> None:
        for m in macs:
            ip = host_ip(m.vlan or 1, m.mac)
            self.at.setdefault(m.mac, Net(ip, 24, ip.rsplit(".", 1)[0] + ".1"))

    def arp(self) -> dict[str, str]:
        return {n.ip: mac for mac, n in list(self.at.items())}

    def nets(self) -> list[str]:
        return ["192.168.0.0/16"]

    def answer(self, ip: str, mac: str) -> Clues:
        if mac.startswith("44:19:b6"):
            return Clues(ports={80, 554, 8000}, web="index App-webs/", onvif={"name": "HIKVISION DS-2CD1043G0-I", "hardware": "DS-2CD1043G0-I"})
        if mac.startswith("f8:b1:56"):
            return Clues(ports={139, 445, 3389}, netbios=f"MUHASEBE-{int(mac[-2:], 16)}", workgroup="OFIS")
        if mac.startswith("78:8a:20"):
            return Clues(ports={22, 80}, snmp="UAP-AC-Lite 6.5.28.14491", snmp_name="AP-Koridor")
        return Clues()

    def open(self, ip: str, user: str, password: str, brand: str = "") -> tuple[Way, Net]:
        """Sahte kameraların girişi: admin / admin"""
        if (user, password) != ("admin", "admin"):
            raise WrongLogin()
        mac = self.arp()[ip]
        return SimCamera(self, mac), self.at[mac]


class SimCamera(Way):
    name = "Simülasyon"

    def __init__(self, world: World, mac: str) -> None:
        self.world, self.mac = world, mac

    def read(self) -> Net:
        return self.world.at[self.mac]

    def write(self, new: Net, now: Net) -> bool:
        self.world.at[self.mac] = Net(now.ip.rsplit(".", 1)[0] + ".201", 24, now.gateway, True) if new.dhcp else new
        return False

    def reboot(self) -> None: ...
