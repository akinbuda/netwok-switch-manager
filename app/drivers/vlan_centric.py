"""Port üyeliğinin VLAN üzerinden tanımlandığı markalar: klasik D-Link ve ProCurve.

Bu cihazlarda "porta VLAN ver" diye bir komut yoktur; port eski VLAN'dan
çıkarılıp yenisine eklenir. O yüzden cihazın anlık durumuna ihtiyaç var.
"""
from __future__ import annotations

import re
from typing import Any

from ..core.models import DeviceState, Facts, Group, Port, PortMode, Vlan
from ..transport.session import CliSession
from .base import SwitchDriver, prefix_len
from .block import split_blocks


def expand_ports(text: str, order: list[str]) -> list[str]:
    """'1-4,7' / 'A1-A4' / '1:1-1:4' aralığını cihazın gerçek port sırasına göre açar."""
    index = {p.lower(): i for i, p in enumerate(order)}
    out: list[str] = []
    for part in re.split(r"[,\s]+", text.strip()):
        if part.lower() in index:
            out.append(order[index[part.lower()]])
            continue
        lo, _, hi = part.partition("-")
        a, b = index.get(lo.lower()), index.get(hi.lower())
        if a is None and b is None or not hi:
            continue
        if b is None and ":" in lo:  # '1:1-4' yazımı
            b = index.get(f"{lo.split(':')[0]}:{hi}".lower())
        if a is not None and b is not None:
            out.extend(order[a : b + 1])
    return out


def _finish(state: DeviceState, untagged: dict[str, int], tagged: dict[str, set[int]]) -> None:
    for name, port in [*state.ports.items(), *state.groups.items()]:
        port.pvid = untagged.get(name)
        port.tagged = sorted(tagged.get(name, ()))
        port.mode = PortMode.TRUNK if port.tagged else PortMode.ACCESS


class DlinkDriver(SwitchDriver):
    """DES/DGS klasik CLI (`config vlan ... add untagged`)."""

    def _read(self, s: CliSession, facts_text: str) -> DeviceState:
        state = DeviceState(facts=Facts())
        self._parse_ports(state, s.run("show ports"))
        self._parse_descriptions(state, s.run("show ports description"))
        self._parse_vlans(state, s.run("show vlan"))
        def field(name: str) -> str:
            m = re.search(rf"^\s*{name}\s*:[ \t]*(\S*)", facts_text, re.M | re.I)
            return m[1] if m else ""

        ip, mask, vname = field("IP Address"), field("Subnet Mask"), field("VLAN Name")
        if ip and mask:
            vid = next((v.id for v in state.vlans.values() if v.name == vname), 1)
            state.svis[vid] = [f"{ip}/{prefix_len(mask)}"]
        state.gateway = "" if field("Default Gateway") == "0.0.0.0" else field("Default Gateway")
        # 'show config' çeşitleri sürüme göre değişir; yapılandırma okunamasa da cihaz yönetilebilir.
        cmd = "show config " + self.options(self._with_facts(state, facts_text))["config_cmd"]
        text = s.run(cmd, timeout=90)
        if err := self.find_error(text):
            state.warnings.append(f"'{cmd}' reddedildi ({err}). Komut Lehçesi'nden diğer seçeneği deneyin.")
        else:
            state.config = text
            self._groups(state)
            self._more_ips(state)
        return state

    @staticmethod
    def _more_ips(state: DeviceState) -> None:
        """System dışındaki IP arayüzleri yalnızca yapılandırmada yazar."""
        ids = {v.name: v.id for v in state.vlans.values()}
        for m in re.finditer(r'^\s*create ipif (\S+) (\d[\d.]+/\d+) "?([^\s"]+)', state.config, re.M | re.I):
            if m[1].lower() != "system" and m[3] in ids:
                state.svis.setdefault(ids[m[3]], []).append(m[2])

    @staticmethod
    def _groups(state: DeviceState) -> None:
        for m in re.finditer(r"^\s*(?:config|create) link_aggregation group_id (\d+) .*?\bports (\S+)", state.config, re.M | re.I):
            members = expand_ports(m[2], list(state.ports))
            if not members:
                continue
            first = state.ports[members[0]]
            state.groups[f"Grup {m[1]}"] = Group(name=f"Grup {m[1]}", num=int(m[1]), members=members, mode=first.mode, pvid=first.pvid, tagged=list(first.tagged), special="port grubu")
            for n in members:
                state.ports[n].special = f"port grubu {m[1]}"

    def _links(self, s: CliSession, state: DeviceState) -> None:
        fresh = DeviceState()
        self._parse_ports(fresh, s.run("show ports"))
        for n, p in fresh.ports.items():
            if n in state.ports:
                state.ports[n].enabled, state.ports[n].link, state.ports[n].media = p.enabled, p.link, p.media

    def _parse_backup(self, text: str, now: DeviceState) -> DeviceState:
        st = DeviceState(ports={n: Port(name=n) for n in now.ports}, vlans={1: Vlan(id=1, name=now.vlans[1].name if 1 in now.vlans else "default")})
        order = list(st.ports)
        untagged: dict[str, int] = {n: 1 for n in order}
        tagged: dict[str, set[int]] = {}

        def vid(ref: str) -> int | None:
            if ref.startswith("vlanid "):
                return int(ref.split()[1])
            return next((v.id for v in st.vlans.values() if v.name.lower() == ref.strip('"').lower()), 1 if ref.lower() == "default" else None)

        def names(t: str) -> list[str]:
            return order if t == "all" else expand_ports(t, order)

        for raw in text.splitlines():
            ln = raw.strip()
            if m := re.match(r'^create vlan (?:vlanid )?("[^"]+"|\S+)(?: tag (\d+))?', ln, re.I):
                v = int(m[2] or m[1]) if m[2] or m[1].isdigit() else 0
                if v:
                    st.vlans[v] = Vlan(id=v, name=m[1].strip('"') if m[2] else "")
            elif m := re.match(r'^config vlan (vlanid \d+|"[^"]+"|\S+) (?:add (tagged|untagged)|(delete)) (\S+)', ln, re.I):
                v2 = vid(m[1])
                for p in names(m[4]) if v2 else []:
                    if m[3]:
                        tagged.get(p, set()).discard(v2)
                        if untagged.get(p) == v2:
                            del untagged[p]
                    elif m[2].lower() == "untagged":
                        untagged[p] = v2
                    else:
                        tagged.setdefault(p, set()).add(v2)
                        if untagged.get(p) == v2:
                            del untagged[p]
            elif m := re.match(r"^config ports (\S+)\s+(.+)$", ln, re.I):
                for p in names(m[1]):
                    if x := re.search(r"\bstate (enable|disable)", m[2], re.I):
                        st.ports[p].enabled = x[1].lower() == "enable"
                    if x := re.search(r'\bdescription "?(.+?)"?$', m[2], re.I):
                        st.ports[p].description = x[1]
            elif m := re.match(r"^config ipif System .*?ipaddress (\d[\d.]+)/(\S+)(?:.*? vlan (\S+))?", ln, re.I):
                st.svis = {(vid(m[3]) if m[3] else 1) or 1: [f"{m[1]}/{prefix_len(m[2])}"]}
            elif m := re.match(r"^create iproute default (\d[\d.]+)", ln, re.I):
                st.gateway = m[1]
        _finish(st, untagged, tagged)
        st.config = text
        self._groups(st)
        self._more_ips(st)
        return st

    def _parse_ports(self, state: DeviceState, text: str) -> None:
        for ln in text.splitlines():
            m = re.match(r"^\s*(\d+(?::\d+)?)(?:\s*\([A-Z]\))?\s+(Enabled|Disabled)\s+(\S+)\s+(.+)$", ln, re.I)
            if not m:
                continue
            link = not re.search(r"link\s*down|err-disabled", m[4], re.I)
            side = re.match(r"^\s*[\d:]+\s*\(([CF])\)", ln, re.I)
            port = state.ports.setdefault(m[1], Port(name=m[1], link=False))
            port.enabled = m[2].lower() == "enabled"
            port.link = bool(port.link) or link  # combo portlar iki satır (C)/(F)
            if side:
                port.combo = True
                if link:
                    port.media = "S" if side[1].upper() == "F" else "T"

    def _parse_descriptions(self, state: DeviceState, text: str) -> None:
        current: Port | None = None
        for ln in text.splitlines():
            if m := re.match(r"^\s*(\d+(?::\d+)?)(?:\s*\([A-Z]\))?\s+(?:Enabled|Disabled)\b", ln, re.I):
                current = state.ports.get(m[1])
            elif (m := re.match(r"^\s*Desc(?:ription)?\s*:\s*(.*)$", ln, re.I)) and current:
                current.description = m[1].strip()

    def _parse_vlans(self, state: DeviceState, text: str) -> None:
        order = list(state.ports)
        untagged: dict[str, int] = {}
        tagged: dict[str, set[int]] = {}
        vid = 0
        member: list[str] = []
        for ln in text.splitlines():
            if m := re.match(r"^\s*VID\s*:\s*(\d+)\s+VLAN Name\s*:\s*(.*)$", ln, re.I):
                vid, member = int(m[1]), []
                state.vlans[vid] = Vlan(id=vid, name=m[2].strip())
            elif vid and (m := re.match(r"^\s*(?:Static|Current) (Tagged|Untagged) Ports\s*:\s*(.*)$", ln, re.I)):
                for p in expand_ports(m[2], order):
                    if m[1].lower() == "untagged":
                        untagged[p] = vid
                        tagged.get(p, set()).discard(vid)
                    else:
                        tagged.setdefault(p, set()).add(vid)
            elif vid and (m := re.match(r"^\s*(Member|Untagged) Ports\s*:\s*(.*)$", ln, re.I)):  # DGS-1210 ME ve R: etiketliler yazılmaz, üyelerden çıkarılır
                if m[1].lower() == "member":
                    member = expand_ports(m[2], order)
                    for p in member:
                        tagged.setdefault(p, set()).add(vid)
                else:
                    for p in expand_ports(m[2], order):
                        if p in member:
                            untagged[p] = vid
                            tagged[p].discard(vid)
        _finish(state, untagged, tagged)

    def _with_facts(self, state: DeviceState, text: str) -> DeviceState:
        probe = state.model_copy(deep=True)
        for name in ("model", "version"):
            if m := re.search(getattr(self.profile.facts, name), text, re.M):
                setattr(probe.facts, name, m[1].strip())
        return probe

    def extra_context(self, state: DeviceState) -> dict[str, Any]:
        by_id = self.options(state)["vlan_ref"] == "vlanid"

        def vref(vid: int) -> str:
            name = state.vlans[vid].name
            return f"vlanid {vid}" if by_id or not name else name

        return {"vref": vref}


class ProcurveDriver(SwitchDriver):
    """HP ProCurve / ArubaOS-Switch (`vlan 10` altında `untagged 1-5`)."""

    def _read(self, s: CliSession, facts_text: str) -> DeviceState:
        state = DeviceState()
        self._brief(state, s.run("show interfaces brief"))
        state.config = s.run("show running-config", timeout=90)
        self._parse_config(state)
        return state

    def _brief(self, state: DeviceState, text: str) -> None:
        for ln in text.splitlines():
            m = re.match(r"^\s*([A-Z]?\d+(?:/[A-Z]?\d+)?)(-Trk\d+)?\*?\s+(.*?)\s*\|\s*(?:Yes|No)\s+(Yes|No)\s+(Up|Down)\b(?:\s+(\S+))?", ln, re.I)
            if m:
                state.ports[m[1]] = Port(name=m[1], enabled=m[4].lower() == "yes", link=m[5].lower() == "up", speed=m[6] if m[6] and m[5].lower() == "up" else "",
                                         media="" if not m[3] else "T" if m[3].upper().endswith("T") else "S",
                                         special=m[2][1:] + " üyesi" if m[2] else "")

    def _links(self, s: CliSession, state: DeviceState) -> None:
        fresh = DeviceState()
        self._brief(fresh, s.run("show interfaces brief"))
        for n, p in fresh.ports.items():
            if n in state.ports:
                q = state.ports[n]
                q.enabled, q.link, q.speed = p.enabled, p.link, p.speed
                if q.combo:
                    q.media = p.media

    def _parse_backup(self, text: str, now: DeviceState) -> DeviceState:
        st = DeviceState(ports={n: Port(name=n) for n in now.ports}, vlans={1: Vlan(id=1, name="DEFAULT_VLAN")}, config=text)
        self._parse_config(st)
        for header, body in split_blocks(text):
            if (m := re.match(r"^interface (\S+)$", header)) and "disable" in body:
                for p in expand_ports(m[1], list(st.ports)):
                    st.ports[p].enabled = False
        return st

    def _parse_config(self, state: DeviceState) -> None:
        for m in re.finditer(r"^trunk (\S+) trk(\d+)", state.config, re.M | re.I):
            state.groups[f"Trk{m[2]}"] = Group(name=f"Trk{m[2]}", num=int(m[2]), members=expand_ports(m[1], list(state.ports)))
        order = [*state.ports, *state.groups]
        untagged: dict[str, int] = {}
        tagged: dict[str, set[int]] = {}
        for header, body in split_blocks(state.config):
            if m := re.match(r"^interface (\S+)$", header):
                for p in expand_ports(m[1], list(state.ports)):
                    for ln in body:
                        if n := re.match(r'^name "?(.*?)"?$', ln):
                            state.ports[p].description = n[1]
            elif m := re.match(r"^vlan (\d+)$", header):
                vid = int(m[1])
                vlan = state.vlans.setdefault(vid, Vlan(id=vid))
                for ln in body:
                    if n := re.match(r'^name "?(.*?)"?$', ln):
                        vlan.name = n[1]
                    elif n := re.match(r"^ip address (\d\S+)\s+(\d\S+)$", ln):
                        state.svis.setdefault(vid, []).append(f"{n[1]}/{prefix_len(n[2])}")
                    elif n := re.match(r"^untagged (.+)$", ln):
                        self._each(n[1], order, lambda p: untagged.__setitem__(p, vid))
                    elif n := re.match(r"^tagged (.+)$", ln):
                        self._each(n[1], order, lambda p: tagged.setdefault(p, set()).add(vid))
            elif m := re.match(r"^ip default-gateway (\S+)", header):
                state.gateway = m[1]
            elif m := re.match(r"^trunk (\S+) (trk\d+)", header, re.I):
                for p in expand_ports(m[1], list(state.ports)):
                    state.ports[p].special = f"{m[2]} üyesi"
        _finish(state, untagged, tagged)

    @staticmethod
    def _each(text: str, order: list[str], fn: Any) -> None:
        for p in expand_ports(text, order):
            fn(p)
