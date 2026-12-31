"""Keşif için gereken ortamın arayüzü ve gerçek (Windows) uygulaması.

Simülasyon aynı arayüzü sahte bir laboratuvarla uygular (app/simulator/netlab.py).
"""
from __future__ import annotations

import sys
from dataclasses import replace
from ipaddress import IPv4Address, IPv4Interface
from pathlib import Path
from typing import Callable, Optional, Protocol, Sequence

from ..core.errors import AppError, NeedsAdmin, NetworkToolError
from ..core.models import Device
from ..discovery.factory_ips import FactoryIp, Found, groups, helper_ip, overlaps, probe
from ..discovery.frames import Heard
from ..discovery.sniffer import Capture, Tap, who_has
from ..platform_win.adapters import Adapter, ComPort, list_adapters, list_com_ports
from ..platform_win.checks import has_npcap, is_admin
from ..platform_win.temp_net import TempNet
from . import modems
from .dhcp import DhcpServer, Lease, LeasePool, find_other_server, refuse_if_real_network
from .modems import Modem


class Stoppable(Protocol):
    def stop(self) -> None: ...


class LoopTap(Protocol):
    resting: bool
    failure: str

    def send(self, frame: bytes) -> None: ...
    def stop(self) -> None: ...


class DhcpHandle(Protocol):
    until: float
    stopped_because: str

    @property
    def running(self) -> bool: ...
    def stop(self) -> None: ...


class Lab(Protocol):
    simulated: bool

    def adapters(self, quick: bool = False) -> list[Adapter]: ...
    def com_ports(self) -> list[ComPort]: ...
    def blocked(self, tool: str) -> Optional[AppError]:
        """tool: listen | scan | dhcp. Kullanılamıyorsa nedeni, kullanılabilirse None."""
    def listen(self, adapter: Adapter, on_heard: Callable[[Heard], None]) -> Stoppable: ...
    def tap(self, adapter: Adapter, on_frame: Callable[[bytes, float], None], every: bool = False,
            on_flood: Optional[Callable[[float, float], None]] = None) -> LoopTap: ...
    def modems(self, progress: Callable[[str], None]) -> list[Modem]: ...
    def who_has(self, adapter: Adapter, ips: Sequence[str]) -> list[tuple[str, str]]:
        """Bu adresler kimde? (IP, MAC); bilgisayarın o ağda adresi olması gerekmez."""
    def in_reach(self, net: IPv4Interface) -> bool:
        """Bilgisayarın kablolu kartlarından birinin bu ağda adresi var mı?"""
    def scan(self, adapter: Adapter, progress: Callable[[str], None]) -> tuple[list[Found], list[str]]: ...
    def start_dhcp(self, adapter: Adapter, on_lease: Callable[[Lease], None]) -> DhcpHandle: ...
    def probe(self, ip: str) -> Optional[Found]: ...
    def reach(self, adapter: Adapter, ip: str) -> Optional[Found]:
        """Gerekirse karta geçici adres verip cihazın servislerini yoklar."""
    def leftovers(self) -> list[str]: ...
    def clean(self, only: str = "") -> list[str]: ...
    def join(self, near: str, target: IPv4Interface) -> str:
        """Bilgisayara, `near` adresine giden karttan `target` ağında geçici adres verir."""
    def network_port(self, device: Device, protocol: str) -> int: ...


class WindowsLab:
    simulated = False
    DHCP_NETS = ("192.168.250.1/24", "172.31.250.1/24", "10.250.250.1/24")

    def __init__(self, data_dir: Path) -> None:
        self.net = TempNet(data_dir / "gecici-ag.json")

    def adapters(self, quick: bool = False) -> list[Adapter]:
        return list_adapters(quick)

    def com_ports(self) -> list[ComPort]:
        return list_com_ports()

    def blocked(self, tool: str) -> Optional[AppError]:
        from ..core.errors import NpcapMissing

        if sys.platform != "win32":
            return NetworkToolError("Bu özellik yalnızca Windows'ta çalışır.", hint="Konsol yöntemini veya simülasyonu kullanabilirsiniz.")
        if tool == "listen":
            return None if has_npcap() else NpcapMissing()
        return None if is_admin() else NeedsAdmin()

    def listen(self, adapter: Adapter, on_heard: Callable[[Heard], None]) -> Stoppable:
        return Capture(adapter, on_heard)

    def tap(self, adapter: Adapter, on_frame: Callable[[bytes, float], None], every: bool = False,
            on_flood: Optional[Callable[[float, float], None]] = None) -> LoopTap:
        return Tap(adapter, on_frame, every, on_flood)

    def who_has(self, adapter: Adapter, ips: Sequence[str]) -> list[tuple[str, str]]:
        got = who_has(adapter, ips)
        # Fabrika adresindeki bazı switch'ler 0.0.0.0'dan soranı yanıtlamaz; onlara o ağdan bir adresle yeniden sorulur.
        helpers = [helper_ip([f.ip for f in items]) for items in groups().values()]
        away = [h for h in helpers if not any(h.network.overlaps(i.network) for i in adapter.ips) and not any(IPv4Address(ip) in h.network for ip, _ in got)]
        for h in away:
            asked = [ip for ip in ips if IPv4Address(ip) in h.network and any(f.ip == ip for x in groups().values() for f in x)]
            if asked:
                got += who_has(replace(adapter, ips=[h]), asked, 0.4)
        return got

    def modems(self, progress: Callable[[str], None]) -> list[Modem]:
        return modems.search(self.adapters(), progress, arp=self.blocked("listen") is None)

    def in_reach(self, net: IPv4Interface) -> bool:
        return any(i.network.overlaps(net.network) for a in self.adapters() if a.up for i in a.ips)

    def _others(self, adapter: Adapter) -> list[IPv4Interface]:
        return [i for a in _all_ips() if a[0] != adapter.name for i in a[1]]

    def scan(self, adapter: Adapter, progress: Callable[[str], None]) -> tuple[list[Found], list[str]]:
        if not adapter.up:
            raise AppError("Bu kartta bağlantı yok.", hint="Kabloyu switch'e takın ve switch'in açık olduğundan emin olun.")
        others, found, skipped = self._others(adapter), [], []
        for prefix, items in groups().items():
            hosts = [f.ip for f in items]
            progress(f"{prefix}.x deneniyor")
            mine = next((i for i in adapter.ips if IPv4Address(hosts[0]) in i.network), None)
            helper = helper_ip(hosts)
            if mine is None and overlaps(helper, others):
                skipped.append(f"{prefix}.x atlandı: bilgisayarın başka bir ağ bağlantısı (Wi-Fi olabilir) bu ağı kullanıyor. Onu kapatıp yeniden tarayın.")
                continue
            if mine is None:
                self.net.add_ip(adapter, helper)
            source = str((mine or helper).ip)
            hits = [h for f in items if (h := _named(probe(f.ip, source), f))]
            found += hits
            if mine is None and not hits:
                self._drop(helper)
        return found, skipped

    def _drop(self, ip: IPv4Interface) -> None:
        """Yanıt çıkmayan ağ için eklenen adresi hemen geri al; bulunanınki bağlanmak için kalır."""
        self.net.drop_ip(str(ip))

    def start_dhcp(self, adapter: Adapter, on_lease: Callable[[Lease], None]) -> DhcpServer:
        if not adapter.up:
            raise AppError("Bu kartta bağlantı yok.", hint="Kabloyu switch'e takın ve switch'in açık olduğundan emin olun.")
        refuse_if_real_network(adapter.gateway, adapter.dhcp and any(str(i.ip) not in self.net.own_ips() for i in adapter.real_ips), adapter.name)
        others = self._others(adapter)
        server = next((IPv4Interface(n) for n in self.DHCP_NETS if not overlaps(IPv4Interface(n), others)), None)
        if server is None:
            raise AppError("Geçici DHCP için boş bir ağ aralığı bulunamadı.")
        if server not in adapter.ips:
            self.net.add_ip(adapter, server)
        if other := find_other_server(str(server.ip), int(adapter.id)):
            self.net.drop_ip(str(server))
            raise AppError(f"Bu hatta zaten bir DHCP sunucusu var ({other}).", hint="Kart çalışan bir ağa bağlı. Kabloyu doğrudan switch'e takın. Switch zaten o sunucudan adres almış olabilir.")
        try:
            self.net.allow_dhcp()
            return DhcpServer(LeasePool(server), int(adapter.id), on_lease=on_lease)
        except AppError:
            self.net.clean("firewall")
            raise

    def probe(self, ip: str) -> Optional[Found]:
        return probe(ip)

    def reach(self, adapter: Adapter, ip: str) -> Optional[Found]:
        if not any(IPv4Address(ip) in i.network for i in adapter.ips):
            if why := self.blocked("scan"):
                raise why
            helper = helper_ip([ip])  # maske bilinmiyor; bir switch'e ulaşmak için /24 yeterli
            if overlaps(helper, self._others(adapter)):
                raise AppError(f"{helper.network} ağı bilgisayarın başka bir bağlantısında kullanılıyor.", hint="Wi-Fi'yi kapatıp tekrar deneyin.")
            self.net.add_ip(adapter, helper)
        return probe(ip)

    def leftovers(self) -> list[str]:
        return self.net.leftovers()

    def clean(self, only: str = "") -> list[str]:
        return self.net.clean(only)

    def join(self, near: str, target: IPv4Interface) -> str:
        ip = IPv4Address(near)
        adapter = next((a for a in self.adapters() if any(ip in i.network for i in a.ips)), None)
        if adapter is None:
            raise NetworkToolError("Cihaza hangi ağ kartından ulaşıldığı bulunamadı.")
        if overlaps(target, self._others(adapter)):
            raise NetworkToolError(f"{target.network} ağı bilgisayarın başka bir bağlantısında kullanılıyor.", hint="Wi-Fi'yi kapatıp tekrar deneyin.")
        net = target.network
        # Ağın sonlarından, cihazla çakışmayan bir adres; doluysa Windows kabul etmez, sıradaki denenir.
        last: Optional[AppError] = None
        for back in (6, 9, 12):
            cand = IPv4Interface(f"{IPv4Address(int(net.broadcast_address) - back)}/{net.prefixlen}")
            if cand.ip not in net or cand.ip == target.ip:
                continue
            try:
                self.net.add_ip(adapter, cand)
                return str(cand)
            except NeedsAdmin:
                raise
            except AppError as e:
                last = e
        raise last or NetworkToolError("Bu ağda bilgisayara verilecek boş adres yok.")

    def network_port(self, device: Device, protocol: str) -> int:
        return 23 if protocol == "telnet" else 22


def _named(found: Optional[Found], f: FactoryIp) -> Optional[Found]:
    if found:
        found.vendors = f.vendors
    return found


def _all_ips() -> list[tuple[str, list[IPv4Interface]]]:
    from ..platform_win.adapters import _from_psutil

    return [(a.name, a.ips) for a in _from_psutil() if a.up]
