"""Simülasyon modunun hazır cihaz filosu."""
from __future__ import annotations

import copy
import socket
import uuid
from typing import Callable

from ..core.credentials import CredentialStore
from ..core.models import Device, Protocol
from ..core.store import DeviceStore
from .devices import SimDevice, make_config
from .server import SimServer
from .smartsim import PrimeSim, SmartServer, SmartSim
from .netview import Wire
from .vendors2 import CiscoSim, JunosSim
from .vendors import AosCxSim, BdcomSim, ComwareSim, DlinkIosSim, DlinkMeSim, DlinkSim, HuaweiCeSim, HuaweiSim, ProcurveSim

VLANS = {1: "default", 10: "OFIS", 20: "KAMERA", 30: "MISAFIR"}


TITLES = ["D-Link DES-3200 (Telnet)", "D-Link DGS-3120 (eski SSH)", "D-Link DGS-1510", "Huawei S5720", "Huawei CloudEngine",
          "HPE 5130 (Comware)", "HP 2910al (ProCurve)", "Aruba 6200F (AOS-CX)", "BDCOM S2900 (switchport pvid)", "BDCOM S3900 (switchport access vlan)", "Cisco Catalyst 2960X", "Juniper EX3400"]
ADDRESSES = {t: f"127.0.{11 + i}.10/24" for i, t in enumerate(TITLES)}
"""Her sahte cihaz ayrı bir /24'te; 127.x.x.x adresleri yalnızca bu bilgisayarda geçerlidir."""


def _edge(dev: SimDevice, native_mode: str = "access") -> SimDevice:
    """Gerçekçi başlangıç: 2-3 ofis, 4 kamera, 5 kapalı, son port uplink trunk."""
    ports = list(dev.running.ports.values())
    for i, v in ((1, 10), (2, 10), (3, 20)):
        ports[i].mode, ports[i].access, ports[i].untagged = native_mode, v, v
    ports[3].description = "Kamera-Giris"
    ports[4].enabled = False
    up = ports[-1]
    up.mode, up.allowed, up.tagged, up.description = "trunk", {1, 10, 20, 30}, {10, 20, 30}, "UPLINK"
    dev.running.svis = {1: [ADDRESSES[dev.title]]}
    dev.startup = copy.deepcopy(dev.running)
    return dev


def _n(fmt: str, count: int) -> list[str]:
    return [fmt.format(i) for i in range(1, count + 1)]


def dlink_old() -> SimDevice:
    return _edge(DlinkSim("dlink", "D-Link DES-3200 (Telnet)", make_config("DEPO-SW1", _n("{}", 28), VLANS), model="DES-3200-28", version="1.30.B018"))


def dlink_new() -> SimDevice:
    return _edge(DlinkSim("dlink", "D-Link DGS-3120 (eski SSH)", make_config("DEPO-SW2", _n("1:{}", 24), VLANS), model="DGS-3120-24TC",
                          version="4.00.R010", legacy_ssh=True, traits=("v4",)))


def dlink_ios() -> SimDevice:
    return _edge(DlinkIosSim("dlink_ios", "D-Link DGS-1510", make_config("LAB-SW1", _n("eth1/0/{}", 28), VLANS), model="DGS-1510-28X", version="1.70.008"))


SMART = {"D-Link DGS-1210 Smart": "127.0.41.10/24", "D-Link DGS-1100 Smart": "127.0.42.10/24", "D-Link DGS-1210 F1": "127.0.43.10/24", "D-Link DES-1210": "127.0.44.10/24", "D-Link DGS-1500": "127.0.45.10/24",
         "D-Link DGS-1100 V2 A1": "127.0.48.10/24", "D-Link DGS-1210/ME": "127.0.46.10/24", "D-Link DGS-1210 R1": "127.0.47.10/24"}
ADDRESSES |= SMART


def _as(dev: SimDevice, profile: str) -> SimDevice:
    dev.profile = profile
    return dev


def _smart(title: str, host: str, count: int, cls: type[SmartSim] = SmartSim, profile: str = "", **kw: str | tuple[str, ...]) -> SmartSim:
    dev = cls(title, make_config(host, _n("{}", count), VLANS), **kw)  # type: ignore[arg-type]
    _edge(dev)
    dev.profile = profile or dev.kind
    if "dgs1500" in dev.traits:
        for cfg in (dev.running, dev.startup):
            for p in cfg.ports.values():
                p.description = ""
    return dev


def dlink_smart() -> SmartSim:
    return _smart("D-Link DGS-1210 Smart", "OFIS-SW1", 28, model="DGS-1210-28P", version="4.21.B008", root="10.76.21.1", traits=("poe",))


def dlink_smart_f() -> SmartSim:
    return _smart("D-Link DGS-1210 F1", "OFIS-SW3", 28, model="DGS-1210-28", version="6.10.007", root="11.153.1000", product="10.153.5", traits=("two",))


def dlink_des1210() -> SmartSim:
    return _smart("D-Link DES-1210", "OFIS-SW4", 28, profile="dlink_smart_des1210", model="DES-1210-28", version="4.10.B009", root="10.75.19.1", product="10.75.19")


def dlink_dgs1500() -> SmartSim:
    return _smart("D-Link DGS-1500", "OFIS-SW5", 28, profile="dlink_smart_dgs1500", model="DGS-1500-28", version="2.51.008", root="10.126.2.1", traits=("dgs1500",))


def dlink_dgs1100() -> SmartSim:
    return _smart("D-Link DGS-1100 Smart", "OFIS-SW2", 10, PrimeSim, model="DGS-1100-10MPP", version="1.01.B012", root="10.134.16", kind="dlink_smart_dgs1100")


def dlink_dgs1100_v2() -> SmartSim:
    return _smart("D-Link DGS-1100 V2 A1", "OFIS-SW6", 10, PrimeSim, model="DGS-1100-10MPV2", version="4.00.019", root="10.170.4.1", kind="dlink_smart_dgs1100", traits=("v2",))


def dlink_me() -> SimDevice:
    return _as(_edge(DlinkMeSim("dlink", "D-Link DGS-1210/ME", make_config("SITE-SW1", _n("{}", 28), VLANS), model="DGS-1210-28MP/ME", version="6.11.R022", traits=("v4", "me"))), "dlink_1210me")


def dlink_r() -> SimDevice:
    return _as(_edge(DlinkMeSim("dlink", "D-Link DGS-1210 R1", make_config("SITE-SW2", _n("{}", 28), VLANS), model="DGS-1210-28MP", version="1.00.R010", traits=("v4", "me", "r"))), "dlink_1210r")


def huawei() -> SimDevice:
    return _edge(HuaweiSim("huawei", "Huawei S5720", make_config("KAT1-SW1", _n("GigabitEthernet0/0/{}", 28), VLANS), model="S5720-28X-SI-AC",
                           version="V200R019C10SPC500", traits=("first_save",)))


def huawei_ce() -> SimDevice:
    return _edge(HuaweiCeSim("huawei_ce", "Huawei CloudEngine", make_config("DC-SW1", _n("10GE1/0/{}", 24), VLANS, mode="access"), model="CE6851-48S6Q-HI",
                             version="V200R005C10SPC800", traits=("vlan_name", "terse")))


def comware() -> SimDevice:
    return _edge(ComwareSim("hp_comware", "HPE 5130 (Comware)", make_config("KAT2-SW1", _n("GigabitEthernet1/0/{}", 24) + ["Ten-GigabitEthernet1/0/25"], VLANS, mode="access"),
                            model="5130-24G-4SFP+ EI Switch", version="7.1.045, Release 3208P03"))


def procurve() -> SimDevice:
    dev = _edge(ProcurveSim("hp_procurve", "HP 2910al (ProCurve)", make_config("KAT3-SW1", _n("{}", 24), VLANS | {1: "DEFAULT_VLAN"}), model="J9146A 2910al-24G-PoE+ Switch",
                            version="W.15.14.0018"))
    for cfg in (dev.running, dev.startup):
        cfg.ports["24"].sfp = "1000SX"  # uplink fiberden, 24S yuvasında
    return dev


def aoscx() -> SimDevice:
    return _edge(AosCxSim("aruba_aoscx", "Aruba 6200F (AOS-CX)", make_config("KAT4-SW1", _n("1/1/{}", 28), VLANS), model="JL726A 6200F 48G 4SFP+ Swch",
                          version="ML.10.11.1010"), native_mode="")


def bdcom() -> SimDevice:
    return _edge(BdcomSim("bdcom", "BDCOM S2900 (switchport pvid)", make_config("SAHA-SW1", _n("GigaEthernet0/{}", 24) + _n("TGigaEthernet0/{}", 4), VLANS),
                          model="S2900-24T4X", version="2.2.0C"))


def bdcom_cisco() -> SimDevice:
    return _edge(BdcomSim("bdcom", "BDCOM S3900 (switchport access vlan)", make_config("SAHA-SW2", _n("GigaEthernet0/{}", 24), VLANS),
                          model="S3900-24T4X", version="2.2.0F", traits=("cisco_vlan",)))


def cisco() -> SimDevice:
    return _edge(CiscoSim("cisco_ios", "Cisco Catalyst 2960X", make_config("KAT5-SW1", _n("GigabitEthernet1/0/{}", 28), VLANS, mode="access"), model="WS-C2960X-24PS-L",
                          version="15.2(7)E3"))


def juniper() -> SimDevice:
    return _edge(JunosSim("juniper", "Juniper EX3400", make_config("KAT6-SW1", [f"ge-0/0/{i}" for i in range(24)], VLANS, mode="access"), model="ex3400-24p", version="20.4R3.8"))


def wire(devices: list[SimDevice]) -> None:
    """Yıldız topoloji: her cihazın son portu çekirdekteki (CloudEngine) bir porta takılı."""
    core = next(d for d in devices if d.kind == "huawei_ce")
    free = list(core.running.ports.values())[9:-1]
    for d, port in zip([x for x in devices if x is not core], free):
        port.mode, port.allowed, port.link, port.description = "trunk", {1, 10, 20, 30}, True, d.running.hostname
        w = Wire(d, list(d.running.ports)[-1], core, port.name)
        d.wires.append(w)
        core.wires.append(w)
    core.startup = copy.deepcopy(core.running)


FLEET: list[tuple[Callable[[], SimDevice], Protocol]] = [
    (dlink_old, Protocol.TELNET), (dlink_new, Protocol.SSH), (dlink_ios, Protocol.SSH), (huawei, Protocol.SSH),
    (huawei_ce, Protocol.SSH), (comware, Protocol.SSH), (procurve, Protocol.SSH), (aoscx, Protocol.SSH),
    (bdcom, Protocol.TELNET), (bdcom_cisco, Protocol.SSH), (cisco, Protocol.SSH), (juniper, Protocol.SSH),
]


def seed(store: DeviceStore, creds: CredentialStore) -> list[SimServer]:
    """Cihazları başlatır ve listeye ekler. İki kayıt bilerek hatalıdır."""
    servers: list[SimServer] = []

    def add(name: str, host: str, host_port: int, proto: Protocol, profile: str, password: str) -> None:
        d = Device(id=uuid.uuid4().hex, name=name, host=host, port=host_port, protocol=proto, profile_id=profile, username="admin")
        creds.set(d.id, password)
        store.save(d)

    built = [(make(), proto) for make, proto in FLEET]
    smart = [dlink_smart(), dlink_dgs1100()]
    wire([d for d, _ in built])
    for dev, proto in built:
        srv = SimServer(dev, proto.value)
        servers.append(srv)
        add(dev.title, srv.host, srv.port, proto, dev.kind, dev.password)
    for x in smart:
        end = SmartServer(x)
        servers.append(end)  # type: ignore[arg-type]
        add(x.title, end.host, end.port, Protocol.SNMP, x.kind, x.password)
    add("Örnek: yanlış şifre", servers[3].host, servers[3].port, Protocol.SSH, "huawei", "yanlis")
    with socket.socket() as s:  # boş bir port: bağlantı reddedilir
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    add("Örnek: ulaşılamayan cihaz", "127.0.0.1", dead, Protocol.SSH, "bdcom", "x")
    return servers
