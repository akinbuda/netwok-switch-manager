"""D-Link Smart (web yönetimli) modeller. Komutları transport/snmp_link.py SNMP'ye çevirir."""
from __future__ import annotations

import re
from typing import Any

from ..core.errors import Unsupported
from ..core.models import DeviceState, Facts, Group, Port, PortMode, Vlan
from ..transport.session import CliSession
from .base import SwitchDriver, parse_vlan_ids, ranges

WAITING = "yeniden başlatınca geçecek yönetim adresi"
HEAD = "# D-Link Smart ayar dökümü. SNMP ile okunan ayarları içerir, web arayüzünün yedek dosyası değildir."


def config_text(st: DeviceState, extra: Any, name: str) -> str:
    """Okunan durum, programın kendi komut yazımıyla. Yedek, fark ve geri yükleme bunu kullanır."""
    out = [HEAD, f"hostname {name}" if name else "# cihaz adı boş"]
    if extra.stp is not None:
        out.append(f"stp {'enable' if extra.stp else 'disable'}")
    if extra.loop is not None:
        out.append(f"loopdetect {'enable' if extra.loop else 'disable'}")
    out += [f"vlan {v.id} name {v.name}" for v in st.vlans.values()]
    for n, p in st.ports.items():
        if "etiketsiz" in p.special or p.pvid is None:
            out.append(f"# port {n}: VLAN üyeliği özel (etiketsiz {p.pvid or 'yok'}, etiketli {ranges(p.tagged, ',', '-') or 'yok'})")
        elif p.tagged:
            out.append(f"port {n} trunk native {p.pvid} tagged {ranges(p.tagged, ',', '-')}")
        else:
            out.append(f"port {n} access vlan {p.pvid}")
        if p.description:
            out.append(f"port {n} description {p.description}")
        if extra.speed.get(n):
            out.append(f"port {n} speed {extra.speed[n]}")
        if not p.enabled:
            out.append(f"port {n} disable")
        if n in extra.poe:
            out.append(f"port {n} poe {'enable' if extra.poe[n] else 'disable'}")
    out += [f"lag {g.num} ports {ranges((int(m) for m in g.members), ',', '-')}" for g in st.groups.values()]
    if extra.screen is not None:
        out.append(f"dhcp_screening ports {ranges(extra.screen, ',', '-') or 'none'}")
    if extra.dhcp:
        out.append("ip address dhcp")
    if extra.waiting:
        out.append(f"# {WAITING} {extra.waiting}")
    out += [f"# yönetim adresi {ip} vlan {v}" for v, ips in st.svis.items() for ip in ips]
    if st.gateway:
        out.append(f"# ağ geçidi {st.gateway}")
    return "\n".join(out)


class DlinkSmartDriver(SwitchDriver):
    def _read(self, s: CliSession, facts_text: str) -> DeviceState:
        st, extra = s.snapshot()  # type: ignore[attr-defined]
        m = re.search(self.profile.facts.hostname, facts_text, re.M)
        st.config = config_text(st, extra, m[1] if m else "")
        return st

    def _links(self, s: CliSession, state: DeviceState) -> None:
        s.links(state)  # type: ignore[attr-defined]

    def _parse_backup(self, text: str, now: DeviceState) -> DeviceState:
        st = DeviceState(facts=Facts(), ports={n: Port(name=n) for n in now.ports})
        for ln in text.splitlines():
            if m := re.fullmatch(r"vlan (\d+) name ?(.*)", ln):
                st.vlans[int(m[1])] = Vlan(id=int(m[1]), name=m[2])
            elif m := re.fullmatch(r"# yönetim adresi (\S+) vlan (\d+)", ln):
                st.svis.setdefault(int(m[2]), []).append(m[1])
            elif m := re.fullmatch(r"# ağ geçidi (\S+)", ln):
                st.gateway = m[1]
            elif m := re.fullmatch(r"# port (\d+): VLAN üyeliği özel \(etiketsiz (\S+), etiketli (\S+)\)", ln):
                p = st.ports.setdefault(m[1], Port(name=m[1]))
                p.pvid, p.tagged, p.special = int(m[2]) if m[2].isdigit() else None, sorted(parse_vlan_ids(m[3])), "birden çok VLAN'da etiketsiz" if m[2].isdigit() else ""
                p.mode = PortMode.TRUNK if p.tagged else PortMode.ACCESS
            elif m := re.fullmatch(r"port (\d+) (access vlan (\d+)|trunk native (\d+) tagged (\S+)|description (.+)|disable)", ln):
                p = st.ports.setdefault(m[1], Port(name=m[1]))
                if m[2] == "disable":
                    p.enabled = False
                elif m[6]:
                    p.description = m[6]
                else:
                    p.pvid, p.tagged = int(m[3] or m[4]), sorted(parse_vlan_ids(m[5] or ""))
                    p.mode = PortMode.TRUNK if p.tagged else PortMode.ACCESS
        for m in re.finditer(r"^lag (\d+) ports (\S+)$", text, re.M):
            members = [str(n) for n in sorted(parse_vlan_ids(m[2])) if str(n) in st.ports]
            if members:
                first, name = st.ports[members[0]], f"Grup {m[1]}"
                st.groups[name] = Group(name=name, num=int(m[1]), members=members, mode=first.mode, pvid=first.pvid, tagged=list(first.tagged), special="port grubu")
                for n in members:
                    st.ports[n].special = f"port grubu {m[1]}"
        return st

    def _render_text(self, template: str, intent: Any, state: DeviceState) -> list[str]:
        if intent.kind == "mgmt_ip" and state.svis and intent.vlan not in state.svis:
            raise Unsupported("Smart modellerde yönetim VLAN'ı buradan değiştirilemez.", hint=f"VLAN {next(iter(state.svis))} seçili kalsın.")
        for text in (getattr(intent, "name", ""), getattr(intent, "text", "")):
            limit = {"hostname": 20, "vlan_create": 20, "port_description": 32}.get(intent.kind, 0)
            if limit and len(text) > limit:
                raise Unsupported(f"Bu model en çok {limit} karakter kabul eder: '{text}'")
        return super()._render_text(template, intent, state)
