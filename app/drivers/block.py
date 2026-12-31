"""Girintili blok yapılı running-config okuyan sürücü.

Huawei, Comware, AOS-CX, BDCOM ve yeni nesil D-Link aynı sınıfı kullanır;
aradaki bütün farklar YAML'dadır.
"""
from __future__ import annotations

import re

from ..core.errors import ProfileError
from ..core.models import DeviceState, Group, Port, PortMode, Vlan
from ..transport.session import CliSession
from .base import SwitchDriver, parse_vlan_ids, prefix_len, render_lines


def split_blocks(text: str) -> list[tuple[str, list[str]]]:
    blocks: list[tuple[str, list[str]]] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.strip() in ("#", "!"):
            continue
        if line[0].isspace() and blocks:
            blocks[-1][1].append(line.strip())
        else:
            blocks.append((line.strip(), []))
    return blocks


class BlockConfigDriver(SwitchDriver):
    def _read(self, s: CliSession, facts_text: str) -> DeviceState:
        p = self.profile.parse
        if p is None:
            raise ProfileError(f"{self.profile.id}: 'parse' bölümü eksik")
        cmd = render_lines(p.config, {"opt": self.options(DeviceState())})[0]
        text = s.run(cmd, timeout=90)
        state = self.parse_config("" if self.find_error(text[:400]) else text)
        if not state.config:
            state.warnings.append(f"'{cmd}' komutundan yapılandırma okunamadı; yedek alınamaz ve ayar gönderilemez.")
        if p.vlan_table:
            for ln in s.run(p.vlan_table).splitlines():
                if m := re.search(p.vlan_row, ln):
                    state.vlans[int(m["id"])] = Vlan(id=int(m["id"]), name=m["name"])
        if p.status:
            self.merge_status(state, s.run(p.status))
        return state

    def _links(self, s: CliSession, state: DeviceState) -> None:
        if not (self.profile.parse and self.profile.parse.status):
            return super()._links(s, state)
        self.merge_status(state, s.run(self.profile.parse.status))

    def _parse_backup(self, text: str, now: DeviceState) -> DeviceState:
        st = self.parse_config(text, now.vlans if self.profile.parse and self.profile.parse.vlan_table else None)
        for n in now.ports:  # varsayılan ayardaki port yapılandırmada hiç geçmeyebilir
            if n not in st.ports and self.profile.parse:
                st.ports[n] = Port(name=n, mode=PortMode(self.profile.parse.default_mode), pvid=1)
        return st

    def _short(self, name: str) -> str:
        """Uzun arayüz adını durum tablosundaki kısa ada çevirir."""
        assert self.profile.parse
        for long, short in sorted(self.profile.parse.port_alias.items(), key=lambda kv: -len(kv[0])):
            if name.startswith(long):
                return short + name[len(long):]
        return name

    def parse_config(self, text: str, known: dict[int, Vlan] | None = None) -> DeviceState:
        """known: yapılandırma metninde yazmayan VLAN'lar (Cisco bunları ayrı dosyada tutar)."""
        p = self.profile.parse
        assert p
        state = DeviceState(config=text)
        state.vlans[1] = Vlan(id=1, name="")
        for v in (known or {}).values():
            state.vlans[v.id] = v.model_copy()
        pending_all: list[Port] = []
        for header, body in split_blocks(text):
            if p.vlan_list and (m := re.search(p.vlan_list, header)):
                for v in parse_vlan_ids(m[1]):
                    state.vlans.setdefault(v, Vlan(id=v))
            if p.vlan_header and (m := re.search(p.vlan_header, header)):
                vlan = state.vlans.setdefault(int(m[1]), Vlan(id=int(m[1])))
                for ln in body:
                    if p.vlan_name and (n := re.search(p.vlan_name, ln)):
                        vlan.name = n[1].strip().strip('"')
            elif p.svi_header and (m := re.search(p.svi_header, header)):
                state.svis[int(m[1])] = [f"{ip[1]}/{prefix_len(ip[2])}" for ln in body if (ip := re.search(p.svi_ip, ln))]
            elif p.interface_header and (m := re.search(p.interface_header, header)):
                port, open_trunk = self._parse_port(p.port_format.format(*m.groups()), body)
                state.ports[port.name] = port
                if open_trunk:
                    pending_all.append(port)
            elif self.profile.lag and self.profile.lag.header and (m := re.search(self.profile.lag.header, header)):
                name = self.profile.lag.name.format(m[1])
                port, open_trunk = self._parse_port(name, body)
                group = state.groups[name] = Group(**port.model_dump() | {"special": ""}, num=int(m[1]))
                if open_trunk:
                    pending_all.append(group)
        if p.gateway and (m := re.search(p.gateway, text, re.M)):
            state.gateway = m[1]
        if self.profile.lag and self.profile.lag.member:
            for port in state.ports.values():
                if m := re.search(self.profile.lag.member, port.special):
                    if g := state.groups.get(self.profile.lag.name.format(m[1])):
                        g.members.append(port.name)
        for port in pending_all:
            port.tagged = sorted(set(state.vlans) - {port.pvid})
        return state

    def _parse_port(self, name: str, body: list[str]) -> tuple[Port, bool]:
        p = self.profile.parse
        assert p

        def last(pattern: str) -> str | None:
            hits = [m for ln in body if pattern and (m := re.search(pattern, ln))]
            return (hits[-1][1] if hits[-1].groups() else hits[-1][0]).strip() if hits else None

        port = Port(name=name, description=(last(p.description) or "").strip('"'), enabled=last(p.shutdown) is None)
        mode = (last(p.mode) or "").lower()
        allowed_lines = [parse_vlan_ids(m[1]) for ln in body if p.trunk_allowed and (m := re.search(p.trunk_allowed, ln))]
        allow_all = any(re.search(p.trunk_allowed, ln) and re.search(r"\ball\b", ln) for ln in body) if p.trunk_allowed else False
        if mode in ("access", "trunk", "hybrid"):
            port.mode = PortMode(mode)
        elif allowed_lines:
            port.mode = PortMode.TRUNK  # AOS-CX'te ayrı "mode" satırı yok
        else:
            port.mode = PortMode(p.default_mode)
        port.special = last(p.special) or ""
        if port.mode is not PortMode.TRUNK:
            port.pvid = int(last(p.access_vlan) or 1)
            return port, False
        port.pvid = int(last(p.trunk_native) or 1)
        if allow_all or (p.trunk_default == "all" and not allowed_lines):
            return port, True
        allowed = set().union(*allowed_lines) | ({1} if p.trunk_default == "one" else set())
        for ln in body:
            if p.trunk_removed and (m := re.search(p.trunk_removed, ln)):
                allowed -= parse_vlan_ids(m[1])
        port.tagged = sorted(allowed - {port.pvid})
        return port, False

    def merge_status(self, state: DeviceState, text: str) -> None:
        p = self.profile.parse
        assert p
        by_short = {self._short(n).replace(" ", "").lower(): port for n, port in state.ports.items()}
        for line in text.splitlines():
            m = re.search(p.status_row, line.strip(), re.I)
            if not m:
                continue
            name = self._short(m["port"]).replace(" ", "")
            port = by_short.get(name.lower())
            if port is None:
                # Bazı cihazlar varsayılan ayardaki portu running-config'te göstermez.
                # Yalnızca fiziksel port adları eklenir (Vlanif1 gibi sanal arayüzler değil).
                if p.port_alias or not re.search(p.interface_header, f"interface {name}"):
                    continue
                port = state.ports.setdefault(name, Port(name=name, mode=PortMode(p.default_mode)))
            port.link = m["link"].lower() in ("up", "connected", "linkup", "r", "a")
            port.speed = " ".join((m.groupdict().get("speed") or "").split()) if port.link else ""
            if (admin := m.groupdict().get("admin")) is not None:
                port.enabled = admin.lower() in ("yes", "up", "enabled")
