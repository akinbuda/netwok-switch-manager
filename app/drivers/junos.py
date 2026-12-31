"""Juniper Junos: yapılandırma `display set` satırlarından okunur.

Junos'ta ayar "commit confirmed" ile etkinleşir: program yeniden bağlanıp
kaydetmezse cihaz değişikliği kendisi geri alır.
"""
from __future__ import annotations

import re
from typing import Any

from ..core.models import DeviceState, Group, Port, PortMode, Vlan
from ..transport.session import CliSession
from .base import SwitchDriver, parse_vlan_ids

_PORT = r"(?:ge|xe|et|fe|mge)-\d+/\d+/\d+"


class JunosDriver(SwitchDriver):
    def _read(self, s: CliSession, facts_text: str) -> DeviceState:
        state = DeviceState()
        self._links(s, state)
        state.config = s.run("show configuration | display set | no-more", timeout=90)
        self.parse_set(state)
        return state

    def _links(self, s: CliSession, state: DeviceState) -> None:
        for ln in s.run("show interfaces terse | no-more").splitlines():
            if m := re.match(rf"^({_PORT})\s+(up|down)\s+(up|down)", ln):
                p = state.ports.setdefault(m[1], Port(name=m[1]))
                p.enabled, p.link = m[2] == "up", m[3] == "up"

    def _parse_backup(self, text: str, now: DeviceState) -> DeviceState:
        st = DeviceState(config=text, ports={n: Port(name=n) for n in now.ports})
        self.parse_set(st)
        return st

    def parse_set(self, state: DeviceState) -> None:
        text = state.config
        for m in re.finditer(r"^set vlans (\S+) vlan-id (\d+)", text, re.M):
            state.vlans[int(m[2])] = Vlan(id=int(m[2]), name=m[1])
        state.vlans.setdefault(1, Vlan(id=1, name="default"))
        by_name = {v.name: v.id for v in state.vlans.values()}
        irb: dict[str, list[str]] = {}
        members: dict[str, set[int]] = {}
        native: dict[str, int] = {}
        for m in re.finditer(rf"^set interfaces ({_PORT}|irb|vlan|ae\d+)\s+(.+)$", text, re.M):
            name, rest = m[1], m[2]
            if name in ("irb", "vlan"):
                if a := re.match(r"unit (\d+) family inet address (\S+)", rest):
                    irb.setdefault(f"{name}.{a[1]}", []).append(a[2])
                continue
            port: Port = state.groups.setdefault(name, Group(name=name, num=int(name[2:]))) if name.startswith("ae") else state.ports.setdefault(name, Port(name=name))
            if a := re.match(r"description (.+)", rest):
                port.description = a[1].strip('"')
            elif rest == "disable":
                port.enabled = False
            elif a := re.search(r"(?:interface-mode|port-mode) (access|trunk)", rest):
                port.mode = PortMode(a[1])
            elif a := re.search(r"native-vlan-id (\d+)", rest):
                native[name] = int(a[1])
            elif a := re.search(r"family ethernet-switching vlan members (\S+)", rest):
                ids = set(state.vlans) if a[1] == "all" else {by_name[a[1]]} if a[1] in by_name else parse_vlan_ids(a[1])
                members.setdefault(name, set()).update(ids)
            elif re.match(r"(?:ether-options|gigether-options) .*802\.3ad|unit 0 family inet", rest):
                port.special = rest
                if a := re.search(r"802\.3ad (ae\d+)", rest):
                    state.groups.setdefault(a[1], Group(name=a[1], num=int(a[1][2:]))).members.append(name)
        for name, port in [*state.ports.items(), *state.groups.items()]:
            ids = members.get(name, set())
            if port.mode is PortMode.TRUNK:
                port.pvid = native.get(name)
                port.tagged = sorted(ids - {port.pvid})
            else:
                port.pvid = min(ids) if ids else 1
        for m in re.finditer(r"^set vlans (\S+) l3-interface (\S+)", text, re.M):
            if m[1] in by_name and irb.get(m[2]):
                state.svis[by_name[m[1]]] = irb[m[2]]
        if g := re.search(r"^set routing-options static route 0\.0\.0\.0/0 next-hop (\d\S+)", text, re.M):
            state.gateway = g[1]

    def extra_context(self, state: DeviceState) -> dict[str, Any]:
        count = re.search(r"aggregated-devices ethernet device-count (\d+)", state.config)
        return {"vref": lambda vid: state.vlans[vid].name or str(vid), "lag_count": int(count[1]) if count else 0}
