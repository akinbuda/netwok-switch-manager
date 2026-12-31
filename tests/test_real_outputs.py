"""Gerçek cihazlardan alınmış açık örneklerle ayrıştırıcı denetimi (fixtures/ntc/KAYNAK.txt)."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.core.errors import Unsupported
from app.core.intents import CreateVlan
from app.core.models import DeviceState, Port
from app.drivers.diag import DiagReader
from conftest import REG

DIR = Path(__file__).parent / "fixtures" / "ntc"


def raw(name):
    return (DIR / (name + ".raw")).read_text(encoding="utf-8", errors="replace")


def reader(profile, *ports):
    return DiagReader(REG.driver(profile), DeviceState(ports={n: Port(name=n) for n in ports}))


@pytest.mark.parametrize("profile,name,count,first", [
    ("cisco_ios", "cisco_ios_show_mac-address-table8", 46, None),
    ("huawei", "huawei_vrp_display_mac-address", 2, None),
    ("hp_comware", "hp_comware_display_mac-address", 4, None),
    ("hp_procurve", "hp_procurve_show_mac-address", None, None),
    ("juniper", "juniper_junos_show_ethernet-switching_table", 3, None),
    ("extreme_exos", "extreme_exos_show_fdb", 7, ("00:0c:29:4b:34:cf", 101, "1:2")),
    ("mikrotik", "interface_bridge_host_print_terse_without-paging", 8, ("11:22:33:44:55:01", None, "ether4")),
])
def test_mac_tables(profile, name, count, first):
    macs = reader(profile).macs(raw(name))
    assert len(macs) == count if count else macs
    assert all(len(m.mac) == 17 and m.port for m in macs)
    if first:
        assert (macs[0].mac, macs[0].vlan, macs[0].port) == first


@pytest.mark.parametrize("profile,kind,name,count", [
    ("cisco_ios", "cdp", "cisco_ios_show_cdp_neighbors_detail", 4), ("cisco_ios", "lldp", "cisco_ios_show_lldp_neighbors_detail_02", 1),
    ("huawei", "lldp", "huawei_vrp_display_lldp_neighbor6", 6), ("hp_comware", "lldp", "hp_comware_display_lldp_neighbor-information_verbose", 4),
    ("juniper", "lldp", "juniper_junos_show_lldp_neighbors", 2), ("extreme_exos", "lldp", "extreme_exos_show_lldp_neighbors_5320_stack", None),
    ("mikrotik", "lldp", "mikrotik_routeros_ip_neighbor_print_detail", 1)])
def test_neighbors(profile, kind, name, count):
    got = reader(profile).neighbors(kind, raw(name))
    assert len(got) == count if count else got
    assert all(n.port for n in got) and any(n.name for n in got)


def test_interface_counters():
    r = reader("cisco_ios", "GigabitEthernet0/0", "GigabitEthernet0/1").errors(raw("cisco_ios_show_interfaces"))
    assert r and all(e.rx is not None and e.crc is not None for e in r)


class Replay:
    weak_ssh: list[str] = []

    def __init__(self, answers):
        self.answers = answers

    def run(self, command, *a, **k):
        return raw(self.answers[command]) if command in self.answers else ""


@pytest.mark.parametrize("profile,answers,facts", [
    ("mikrotik", {"/system identity print": "mikrotik_routeros_system_identity_print", "/system resource print": "mikrotik_routeros_system_resource_print_1",
                  "/system routerboard print": "mikrotik_routeros_system_routerboard_print"}, ("Mikrotik-Device_Name", "hEX PoE lite", "6.48.6", "CC210E592C82")),
    ("extreme_exos", {"show switch": "extreme_exos_show_switch_5320_stack", "show version": "extreme_exos_show_version_5320_stack"},
     ("exos-stack-01", "5320-48P-8XE", "31.7.1.4", "TB0000000-00001")),
    ("ubiquiti_edgeswitch", {"show version": "ubiquiti_edgeswitch_show_version"}, ("", "ES-48-500W", "1.9.1", "18E8292278F5")),
])
def test_read_only_brands(profile, answers, facts):
    drv = REG.driver(profile)
    st = drv.read_state(Replay(answers))
    f = st.facts
    assert (f.hostname, f.model, f.version, f.serial) == facts
    with pytest.raises(Unsupported):
        drv.plan([CreateVlan(vlan=5, name="A")], st)


def test_every_profile_loads():
    assert REG.warnings == [] and len(REG.profiles) >= 19
    for p in REG.profiles.values():
        assert p.read_only == (not p.commands) and (p.read_only or p.save.command)
