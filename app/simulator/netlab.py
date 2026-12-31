"""Sahte kurulum laboratuvarı: tek ağ kartı, iki COM kablosu, dört fabrika çıkışlı switch.

Paketler gerçek biçimde üretilir ve gerçek ayrıştırıcı/DHCP mantığından geçer;
yalnızca kablo sahtedir. Adresler 127.x.x.x'tir, gerçek ağa hiçbir şey çıkmaz.
"""
from __future__ import annotations

import copy
import struct
import socket
import threading
import time
from dataclasses import replace
from ipaddress import IPv4Interface
from typing import Callable, Optional, Sequence

from ..core.errors import AppError
from ..core.models import Device
from ..discovery.factory_ips import Found
from ..discovery.frames import Heard, parse, parse_dhcp
from ..platform_win.adapters import Adapter, ComPort
from ..provisioning.modems import Modem
from ..provisioning.dhcp import ACK, DISCOVER, OFFER, REQUEST, Lease, LeasePool, dhcp_request
from ..transport.serial_link import VIRTUAL
from .devices import SimDevice, make_config
from .netview import Loop
from .server import SimServer
from .vendors import BdcomSim, DlinkSim, HuaweiSim, ProcurveSim

DLINK_MAC, BDCOM_MAC = "fc:75:16:0a:0b:0c", "00:e0:0f:0a:0b:0c"
DLINK_IP = "127.90.90.90"
"""Gerçekte 10.90.90.90; simülasyonda ilk hane 127 olur."""


def _factory(dev: SimDevice, svis: dict[int, list[str]], users: dict[str, str]) -> SimDevice:
    dev.running.svis, dev.running.users = svis, users
    dev.commit_startup()
    dev.factory = copy.deepcopy(dev.startup)
    dev.save_count = 0
    return dev


def _mac(m: str) -> bytes:
    return bytes.fromhex(m.replace(":", ""))


def lldp_frame(mac: str, name: str, desc: str, ip: str) -> bytes:
    def tlv(t: int, v: bytes) -> bytes:
        return struct.pack("!H", t << 9 | len(v)) + v
    return (bytes.fromhex("0180c200000e") + _mac(mac) + b"\x88\xcc" + tlv(1, b"\x04" + _mac(mac)) + tlv(2, b"\x051") + tlv(3, b"\0\x78")
            + tlv(5, name.encode()) + tlv(6, desc.encode()) + tlv(8, b"\x05\x01" + socket.inet_aton(ip) + b"\x02\0\0\0\x01\0") + b"\0\0")


def udp_frame(mac: str, sport: int, dport: int, data: bytes, src: str = "0.0.0.0") -> bytes:
    udp = struct.pack("!4H", sport, dport, 8 + len(data), 0) + data
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton(src), b"\xff" * 4)
    return b"\xff" * 6 + _mac(mac) + b"\x08\0" + ip + udp


class _Task:
    """Durdurulabilir zamanlanmış adımlar."""

    def __init__(self, steps: list[tuple[float, Callable[[], None]]], minutes: float = 15) -> None:
        self._stop = threading.Event()
        self.until, self.stopped_because = time.time() + minutes * 60, ""
        threading.Thread(target=self._go, args=(steps,), daemon=True).start()

    def _go(self, steps: list[tuple[float, Callable[[], None]]]) -> None:
        for wait, fn in steps:
            if self._stop.wait(wait):
                return
            fn()

    @property
    def running(self) -> bool:
        return not self._stop.is_set()

    def stop(self) -> None:
        self._stop.set()


def bpdu_frame(mac: str, root: str, port: int, changed: bool = False) -> bytes:
    prio = b"\x80\0"
    return (bytes.fromhex("0180c2000000") + _mac(mac) + b"\0\x27\x42\x42\x03\0\0\x02\x02" + bytes([0x3C | changed]) + prio + _mac(root) + b"\0\0\x4e\x20"
            + prio + _mac(mac) + struct.pack("!H", 0x8000 | port) + b"\0\0\x14\0\x02\0\x0f\0\0")


class SimTap:
    """Loop'lu bir switch'in laptop'a gösterdikleri. 3 ya da 15 çıkarılınca (pull) ya da LOOP_SECONDS sonra biter."""

    LOOP_SECONDS = 60.0
    resting = False

    def __init__(self, adapter: Adapter, on_frame: Callable[[bytes, float], None], dev: Optional[SimDevice] = None) -> None:
        self.failure, self._on, self._stop, self._round = "", on_frame, threading.Event(), []
        self._end = time.time() + self.LOOP_SECONDS
        self.dev = dev
        if dev:
            dev.loop = Loop("3", "15")
        threading.Thread(target=self._go, daemon=True).start()

    def send(self, frame: bytes) -> None:
        self._on(frame, time.time())  # Npcap kendi gönderdiğimizi de gösterir
        if time.time() < self._end:
            self._round = [*self._round[-20:], frame]

    def _go(self) -> None:
        arp = b"\xff" * 6 + _mac(BDCOM_MAC) + b"\x08\x06" + bytes(46)
        beat = 0
        while not self._stop.wait(0.1):
            now, beat = time.time(), beat + 1
            if now < self._end:
                for f in (*self._round, arp):
                    for _ in range(15):
                        self._on(f, now)
            elif self.dev:
                self.dev.loop = None
            if beat % 20 == 5:
                self._on(lldp_frame(DLINK_MAC, "Kat-1", "DGS-1210-28", min(self.dev.running.addresses) if self.dev else "10.0.0.5"), now)

    def stop(self) -> None:
        self._stop.set()


class SimTraffic:
    """Küçük bir ofisin trafiği; paket izleme sayfası için gerçek biçimde paketler."""

    resting = False

    def __init__(self, on_frame: Callable[[bytes, float], None]) -> None:
        self.failure, self._on, self._stop = "", on_frame, threading.Event()
        threading.Thread(target=self._go, daemon=True).start()

    def send(self, frame: bytes) -> None: ...

    def _go(self) -> None:
        me, modem, camera, nvr = "02:00:00:00:00:01", "50:c7:bf:11:22:33", "3c:ef:8c:01:02:03", "3c:ef:8c:0a:0b:0c"
        hello = b"\x16\x03\x01\0\x57\x01\0\0\x53\x03\x03" + bytes(32) + b"\0\0\x02\x13\x01\x01\0\0\x28\0\0\0\x0f\0\x0d\0\0\x0awww.meb.tr" + b"\0\x15\0\x11" + bytes(17)
        dns = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x03www\x03meb\x02tr\0\0\x01\0\x01"
        quiet = [
            ip_frame(me, modem, "10.10.0.50", "10.10.0.1", 17, struct.pack("!4H", 51000, 53, 8 + len(dns), 0) + dns),
            ip_frame(me, modem, "10.10.0.50", "192.0.2.10", 6, tcp(51001, 443, 0x18, hello)),
            arp_frame("00:1b:78:31:32:33", "10.10.0.30", "10.10.0.1"),
            arp_frame("00:21:5a:41:42:43", "10.10.0.30", "10.10.0.1"),
            lldp_frame(DLINK_MAC, "Kat-1", "DGS-1210-28", "10.10.0.22"),
            udp_frame(BDCOM_MAC, 68, 67, dhcp_request(BDCOM_MAC, DISCOVER, "BDCOM S2900")),
            ip_frame(me, modem, "10.10.0.50", "10.10.0.1", 1, b"\x08\0\0\0\0\x01\0\x01" + bytes(32)),
            bpdu_frame(DLINK_MAC, DLINK_MAC, 1),
        ]
        beat = 0
        while not self._stop.wait(0.05):
            now, beat = time.time(), beat + 1
            for n in range(3 + beat // 20 % 5):  # kamera görüntüsü, dalgalı
                self._on(ip_frame(camera, nvr, "10.10.0.40", "10.10.0.41", 6, tcp(554, 40000, 0x10, bytes(1200)), beat * 8 + n), now)
            if beat % 6 == 0:
                self._on(quiet[beat // 6 % len(quiet)], now)

    def stop(self) -> None:
        self._stop.set()


def tcp(sport: int, dport: int, flags: int, data: bytes) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 0x50, flags, 64240, 0, 0) + data


def ip_frame(src: str, dst: str, a: str, b: str, proto: int, data: bytes, ident: int = 1) -> bytes:
    return _mac(dst) + _mac(src) + b"\x08\0" + struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(data), ident & 0xFFFF, 0, 64, proto, 0, socket.inet_aton(a), socket.inet_aton(b)) + data


def arp_frame(mac: str, ip: str, asked: str) -> bytes:
    return b"\xff" * 6 + _mac(mac) + b"\x08\x06\0\x01\x08\0\x06\x04\0\x01" + _mac(mac) + socket.inet_aton(ip) + bytes(6) + socket.inet_aton(asked) + bytes(18)


class SimLab:
    simulated = True

    def __init__(self) -> None:
        one = {1: "default"}
        self.dlink = _factory(DlinkSim("dlink", "Fabrika D-Link", make_config("", [f"1:{i}" for i in range(1, 25)], one),
                                       model="DGS-3120-24TC", version="4.00.R010", traits=("v4",)), {1: [f"{DLINK_IP}/24"]}, {"": ""})
        self.bdcom = _factory(BdcomSim("bdcom", "Fabrika BDCOM", make_config("Switch", [f"GigaEthernet0/{i}" for i in range(1, 25)], one),
                                       model="S2900-24T4X", version="2.2.0C"), {1: []}, {"admin": "admin"})
        self.huawei = _factory(HuaweiSim("huawei", "Fabrika Huawei", make_config("HUAWEI", [f"GigabitEthernet0/0/{i}" for i in range(1, 29)], one),
                                         model="S5720-28X-SI-AC", version="V200R019C10SPC500", traits=("first_save", "console_password", "ssh_off")), {}, {})
        self.hp = _factory(ProcurveSim("hp_procurve", "Fabrika HP", make_config("HP-2530-24G", [str(i) for i in range(1, 29)], {1: "DEFAULT_VLAN"}),
                                       model="J9776A 2530-24G Switch", version="YA.16.08.0002", traits=("console_open", "ssh_off")), {1: []}, {"": ""})
        self.loopy = _factory(DlinkSim("dlink", "Loop'lu switch", make_config("Kat-1", [str(i) for i in range(1, 29)], one), model="DGS-1210-28", version="6.10.B010"),
                              {1: ["127.0.90.5/24"]}, {})
        """Şifresiz loop kontrolünün gördüğü switch; yalnızca SNMP'ye yanıt verir."""
        self.net = {d.kind: self._serve(d, p) for d, p in ((self.dlink, "telnet"), (self.bdcom, "telnet"), (self.huawei, "ssh"), (self.hp, "ssh"))}
        self.consoles = {"SIM-COM7": self._serve(self.huawei, "console"), "SIM-COM8": self._serve(self.hp, "console")}
        for name, srv in self.consoles.items():
            VIRTUAL[name] = f"socket://127.0.0.1:{srv.port}"
            other = self.net[srv.dev.kind]
            srv.peers, other.peers = [other], [srv]
        self.servers = [*self.net.values(), *self.consoles.values()]
        self._joined: list[str] = []
        self.modem_wait = 0.5
        self.fleet: list[SimDevice] = []

    @staticmethod
    def _serve(dev: SimDevice, protocol: str) -> SimServer:
        return SimServer(dev, protocol)

    def close(self) -> None:
        for s in self.servers:
            s.close()
        for name in self.consoles:
            VIRTUAL.pop(name, None)

    # --- Lab arayüzü ---
    def adapters(self, quick: bool = False) -> list[Adapter]:
        return [Adapter("1", "Ethernet (simülasyon)", "Sahte kart, switch'e doğrudan bağlı", "02:00:00:00:00:01", up=True)]

    def com_ports(self) -> list[ComPort]:
        return [ComPort("SIM-COM7", "Fabrika ayarında Huawei", "CH340"), ComPort("SIM-COM8", "Fabrika ayarında HP ProCurve", "FTDI")]

    def blocked(self, tool: str) -> Optional[AppError]:
        return None

    def listen(self, adapter: Adapter, on_heard: Callable[[Heard], None]) -> _Task:
        def hear(frame: bytes) -> Callable[[], None]:
            def go() -> None:
                if h := parse(frame):
                    on_heard(h)
            return go

        ip = next(iter(self.dlink.running.addresses))
        return _Task([(1.0, hear(udp_frame(BDCOM_MAC, 68, 67, dhcp_request(BDCOM_MAC, DISCOVER, "BDCOM S2900")))),
                      (1.0, hear(lldp_frame(DLINK_MAC, "", "DGS-3120-24TC Gigabit Ethernet Switch", ip)))])

    def tap(self, adapter: Adapter, on_frame: Callable[[bytes, float], None], every: bool = False,
            on_flood: Optional[Callable[[float, float], None]] = None) -> "SimTap | SimTraffic":
        if every:
            return SimTraffic(on_frame)
        self._tap = SimTap(adapter, on_frame, self.loopy)
        return self._tap

    def who_has(self, adapter: Adapter, ips: Sequence[str]) -> list[tuple[str, str]]:
        from .netview import base_mac

        time.sleep(self.modem_wait)
        return [(ip, str(base_mac(d))) for ip in ips for d in self.fleet if ip in d.running.addresses]

    def join_fleet(self, devices: list[SimDevice]) -> None:
        """Listede olmayan switch'i ağ haritasında görünsün diye filodaki bir switch'e takar."""
        from .fleet import Wire

        self.fleet = devices
        far = next(d for d in devices if d.kind == "cisco_ios")
        port = next(p for p in far.running.ports.values() if not p.link)
        port.link = True
        w = Wire(self.loopy, "28", far, port.name)
        self.loopy.wires.append(w)
        far.wires.append(w)

    def pull(self, port: str) -> None:
        """Kablo yardımcısında yazılan port: loop'un iki ucundan biriyse sahte loop biter."""
        if port in ("3", "15"):
            self._tap._end = 0.0

    def scan(self, adapter: Adapter, progress: Callable[[str], None]) -> tuple[list[Found], list[str]]:
        for net in ("127.90.90", "192.168.0", "192.168.1"):
            progress(f"{net}.x deneniyor")
            time.sleep(0.5)
        if DLINK_IP not in self.dlink.running.addresses:
            return [], []
        return [Found(DLINK_IP, "D-Link", {"Telnet": self.net["dlink"].port}, mac=DLINK_MAC, vendor="D-Link International")], []

    def start_dhcp(self, adapter: Adapter, on_lease: Callable[[Lease], None]) -> _Task:
        pool = LeasePool(IPv4Interface("127.0.200.1/24"))

        def exchange() -> None:
            if self.bdcom.running.svis.get(1):
                return  # zaten IP almış veya sabit IP'li
            offer = parse_dhcp(pool.handle(dhcp_request(BDCOM_MAC, DISCOVER, "BDCOM S2900")) or b"")
            assert offer and offer.type == OFFER
            ip = pool.leases[BDCOM_MAC].ip
            ack = parse_dhcp(pool.handle(dhcp_request(BDCOM_MAC, REQUEST, "BDCOM S2900", want=ip, server=str(pool.server.ip))) or b"")
            assert ack and ack.type == ACK
            self.bdcom.running.svis = {1: [f"{ip}/24"]}
            self.net["bdcom"].sync()
            on_lease(replace(pool.leases[BDCOM_MAC]))

        return _Task([(2.0, exchange)])

    def probe(self, ip: str) -> Optional[Found]:
        for s in self.net.values():
            if ip in s.dev.running.addresses and s.host:
                return Found(ip, services={"SSH" if s.protocol == "ssh" else "Telnet": s.port})
        return None

    def reach(self, adapter: Adapter, ip: str) -> Optional[Found]:
        return self.probe(ip)

    def leftovers(self) -> list[str]:
        return list(self._joined)

    def clean(self, only: str = "") -> list[str]:
        if only != "firewall":
            self._joined.clear()
        return []

    def modems(self, progress: Callable[[str], None]) -> list[Modem]:
        for text in ("Bilgisayarın ağ geçidine bakılıyor", "Ağdaki DHCP sunucuları soruluyor", "Modemlerin adları okunuyor"):
            progress(text)
            time.sleep(self.modem_wait)
        return [Modem("127.0.210.1", "127.0.210.1/24", "50:c7:bf:11:22:33", "TP-Link", "Archer C6 (simülasyon)", ["Bu ağa IP dağıtıyor"], "127.0.210.100", reachable=True, sure=True),
                Modem("192.168.1.1", "192.168.1.1/24", "88:5d:fb:44:55:66", "Zte Corporation", "", ["Farklı IP bloğunda, kablodan bulundu"], "", reachable=False)]

    def in_reach(self, net: IPv4Interface) -> bool:
        return net.ip.is_loopback

    def join(self, near: str, target: IPv4Interface) -> str:
        text = f"Ethernet (simülasyon): {target.network.network_address + 200}/{target.network.prefixlen}"
        self._joined.append(text)
        return text

    def network_port(self, device: Device, protocol: str) -> int:
        srv = self.consoles.get(device.host)
        return self.net[srv.dev.kind].port if srv else 22
