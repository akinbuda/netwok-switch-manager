"""Gelişmiş ayarlar ve port kopyalama: formu niyetlere çevirir."""
from __future__ import annotations

import re
from typing import Collection, Mapping, Optional, Sequence

from ..core.errors import Unsupported
from ..core.extras import EXTRAS, GROUPS, About
from ..core.intents import Extra, Intent, PortAccess, PortAdmin, PortDescription, PortPoe, PortSecurity, PortSpeed, PortTrunk
from ..core.models import DeviceState, Port, PortMode
from ..core.names import PortNames
from ..drivers.extras import flat_lines
from ..drivers.profile import Profile

PORT_EXTRAS = tuple(a.id for a in EXTRAS.values() if "port" in a.key)
COPY = {"vlan": "VLAN ayarı", "enabled": "Açık / kapalı", "poe": "PoE", "speed": "Hız ayarı", "secure": "Port güvenliği", "extras": "Telefon VLAN'ı, yalıtım, uç port gibi gelişmiş ayarlar", "text": "Açıklama"}


def plain_voice(brand: Profile) -> bool:
    """Telefon VLAN komutu olmayan modelde VLAN, porta etiketli eklenir."""
    return not brand.extras.get("voice") and "port_trunk" in brand.commands


def auto_routing(brand: Profile) -> bool:
    """Bu markalarda yönlendirme ayrı bir ayar değildir; VLAN'lara IP verilince başlar."""
    return bool(brand.extras.get("svi")) and not brand.extras.get("routing")


def offered(brand: Profile) -> tuple[list[tuple[str, str, list[About]]], list[str]]:
    """(grup adı, açıklaması, özellikler) ve bu modelde olmayanların adları."""
    have = {k for k, s in brand.extras.items() if s} | ({"voice"} if plain_voice(brand) else set())
    groups = [(title, text, [a for a in EXTRAS.values() if a.group == g and a.id in have]) for g, (title, text) in GROUPS.items()]
    return [g for g in groups if g[2]], [a.title for a in EXTRAS.values() if a.id not in have and not (a.id == "routing" and auto_routing(brand))]


def extra_save(st: DeviceState, brand: Profile, what: str, values: Mapping[str, str], ports: Sequence[str], secret: str = "") -> list[Intent]:
    about = EXTRAS.get(what)
    if about is None or not (brand.extras.get(what) or what == "voice" and plain_voice(brand)):
        raise Unsupported(f"{brand.label} bu özelliği desteklemiyor.")
    if not any(f.many for f in about.fields):
        return [Extra.model_validate({"what": what, "values": dict(values), "secret": secret})]
    if not ports:
        raise Unsupported("En az bir port seçin.")
    if what == "voice" and plain_voice(brand):
        vlan = str(values.get("vlan", ""))
        if not vlan.isdigit() or int(vlan) not in st.vlans:
            raise Unsupported(f"Cihazda VLAN {vlan} yok.", hint="Önce VLAN'ı ekleyin.")
        return [_tagged(st, n, int(vlan)) for n in ports]
    return [Extra.model_validate({"what": what, "values": {**values, "port": n}}) for n in ports]


def _tagged(st: DeviceState, name: str, vlan: int) -> Intent:
    p = st.find(name)
    if p is None or p.special:
        raise Unsupported(f"{name}: bu portun VLAN'ı buradan değiştirilemez.")
    if (p.pvid or 1) == vlan:
        raise Unsupported(f"{name}: VLAN {vlan} bu portta zaten bilgisayarın VLAN'ı.", hint="Telefon için ayrı bir VLAN seçin.")
    return PortTrunk(port=name, native=p.pvid or 1, tagged=sorted({*p.tagged, vlan}))


# --- port kopyalama -----------------------------------------------------------------
def set_speed(st: DeviceState, name: str) -> str:
    """Yapılandırmadaki hız ayarı (bağlantının o anki hızı değil); yazmıyorsa 'auto'."""
    speed = duplex = ""
    names = PortNames(st.ports)
    for ln in flat_lines(st.config):
        m = re.match(r"interface (.+?) > (.+)$", ln, re.I)
        if m and names.find(m[1].strip('"')) == name:
            if x := re.match(r"speed(?:-duplex)? (10|100)(?:[ -](?:duplex )?(full|half))?\b", m[2], re.I):
                speed, duplex = x[1], (x[2] or duplex).lower()
            elif x := re.match(r"duplex (full|half)", m[2], re.I):
                duplex = x[1].lower()
        elif (x := re.match(r"config ports (\S+) .*\bspeed (10|100)_(full|half)", ln, re.I)) and _in(name, x[1], st):
            speed, duplex = x[2], x[3].lower()
        elif (x := re.match(r"config ports (\S+) .*\bspeed auto", ln, re.I)) and _in(name, x[1], st):
            speed = ""
    return f"{speed}-{duplex or 'full'}" if speed else "auto"


def _in(name: str, listed: str, st: DeviceState) -> bool:
    from ..drivers.vlan_centric import expand_ports

    return listed == "all" or name in expand_ports(listed, list(st.ports))


def port_copy(st: DeviceState, brand: Profile, source: str, targets: Sequence[str], what: Collection[str]) -> list[Intent]:
    src = _usable(st, source)
    targets = [n for n in dict.fromkeys(targets) if n != src.name]
    if not targets:
        raise Unsupported("Ayarların kopyalanacağı en az bir port seçin.")
    if not what:
        raise Unsupported("Neyin kopyalanacağını seçin.")
    out: list[Intent] = []
    for name in targets:
        p = _usable(st, name)
        if "vlan" in what:
            if i := shape(src, name):
                out.append(i)
        if "text" in what and "port_description" in brand.commands:
            out.append(PortDescription(port=name, text=src.description))
        if "speed" in what and "port_speed" in brand.commands and set_speed(st, src.name) != set_speed(st, name):
            out.append(PortSpeed(port=name, speed=set_speed(st, src.name)))  # type: ignore[arg-type]
        if "poe" in what and "port_poe" in brand.commands and src.name in st.poe and name in st.poe:
            want = st.poe[src.name].status != "off"
            if want != (st.poe[name].status != "off"):
                out.append(PortPoe(port=name, enabled=want))
        if "secure" in what and "port_security" in brand.commands and src.secure != p.secure:
            out.append(PortSecurity(port=name, enabled=src.secure is not None, max=src.secure or 1))
        if "extras" in what:
            out += _extras(st, src.name, name)
        if "enabled" in what and "port_admin" in brand.commands and src.enabled != p.enabled:
            out.append(PortAdmin(port=name, enabled=src.enabled))
    return out


def _usable(st: DeviceState, name: str) -> Port:
    p = st.ports.get(name)
    if p is None:
        raise Unsupported(f"Cihazda '{name}' portu yok.")
    if p.special:
        raise Unsupported(f"{name} port grubu üyesi veya özel ayarlı, kopyalamada kullanılamaz.")
    return p


def shape(p: Port, name: str) -> Optional[Intent]:
    """p portunun VLAN ayarını `name` portuna veren işlem."""
    if p.mode is PortMode.TRUNK or p.tagged:
        return PortTrunk(port=name, native=p.pvid or 1, tagged=p.tagged) if p.tagged else None
    return PortAccess(port=name, vlan=p.pvid or 1)


def _extras(st: DeviceState, source: str, name: str) -> list[Intent]:
    out: list[Intent] = []
    for w in PORT_EXTRAS:
        keys = {f.key for f in EXTRAS[w].fields}
        a, b = (next((x for x in st.extras.get(w, []) if x["port"] == n), None) for n in (source, name))
        if a is None and b:
            out.append(Extra(what=w, values={"port": name}, remove=True))
        elif a:
            want = {k: v for k, v in a.items() if k in keys} | {"port": name}
            if want.get("uplink") == name:
                raise Unsupported(f"{name}, {source} portunun erişebildiği uplink. Yalıtım bu porta kopyalanamaz.")
            if want != {k: v for k, v in (b or {}).items() if k in keys}:
                out.append(Extra(what=w, values=want))
    return out
