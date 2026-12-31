"""VLAN'lar ve Portlar sekmelerinden yapılan yönetim işlemleri: formu niyetlere çevirir."""
from __future__ import annotations

from typing import Mapping, Optional, Sequence

from ..core.errors import Unsupported
from ..core.intents import (CreateVlan, DeleteUser, DeleteVlan, Intent, LagCreate, LagDelete, PortAccess, PortAdmin, PortDescription, PortPoe, PortSecurity, PortSpeed, PortTrunk)
from ..core.models import Device, DeviceState, Port
from ..drivers.profile import Profile


def role(p: Port, vlan: int) -> str:
    """Portun VLAN'daki üyeliği: 'u' etiketsiz, 't' etiketli, '' üye değil."""
    return "t" if vlan in p.tagged else "u" if p.pvid == vlan else ""


def can_rename(brand: Profile) -> bool:
    return brand.driver != "dlink"


def next_vlan(st: DeviceState) -> int:
    top = max((v for v in st.vlans if v < 1000), default=1)
    return next(v for v in [*range((top // 10 + 1) * 10, 4095, 10), *range(2, 4095)] if v not in st.vlans)


def move(p: Port, vlan: int, want: str) -> Optional[Intent]:
    """Portun tek VLAN'daki üyeliğini değiştirir, diğer VLAN'larını korur."""
    now, rest = role(p, vlan), [v for v in p.tagged if v != vlan]
    if now == want:
        return None
    if want == "t":
        native = p.pvid or 1
        if native == vlan:
            native = 1
        if native == vlan or native in rest:
            raise Unsupported(f"{p.name}: VLAN {vlan} etiketli yapılırsa portun etiketsiz VLAN'ı kalmıyor.", hint="Portu Portlar sekmesinden trunk olarak ayarlayın.")
        return PortTrunk(port=p.name, native=native, tagged=[*rest, vlan])
    if want == "u":
        native = vlan
    elif now == "t":
        native = p.pvid or 1
    else:
        native = 1
        if vlan == 1:
            raise Unsupported(f"{p.name} VLAN 1'den çıkarılamaz, port VLAN'sız kalır.", hint="Portu almak istediğiniz VLAN'ı düzenleyip oraya ekleyin.")
    rest = [v for v in rest if v != native]
    return PortTrunk(port=p.name, native=native, tagged=rest) if rest else PortAccess(port=p.name, vlan=native)


def vlan_save(st: DeviceState, brand: Profile, vlan: int, name: str, members: Mapping[str, str]) -> list[Intent]:
    """VLAN'ı ekler veya düzenler. Listede olmayan portlara dokunulmaz."""
    old, out = st.vlans.get(vlan), []
    if old is None:
        out.append(CreateVlan(vlan=vlan, name=name or f"VLAN{vlan}"))
    elif name and name != old.name:
        if vlan == 1:
            raise Unsupported("VLAN 1'in adı değiştirilemez.")
        if not can_rename(brand):
            raise Unsupported(f"{brand.label} VLAN adını değiştirmeyi desteklemiyor.", hint="VLAN'ı silip yeni adla ekleyebilirsiniz.")
        out.append(CreateVlan(vlan=vlan, name=name))
    for port, want in members.items():
        p = st.find(port)
        if p is None:
            raise Unsupported(f"Cihazda '{port}' portu yok.")
        if want not in ("", "u", "t"):
            raise Unsupported("Port üyeliği anlaşılamadı.", hint="Sayfayı yenileyip tekrar deneyin.")
        if i := move(p, vlan, want):
            out.append(i)
    if not out:
        raise Unsupported("Değişen bir şey yok.")
    return out


def vlan_remove(st: DeviceState, vlan: int) -> list[Intent]:
    """Üye portlar önce VLAN'dan çıkarılır; etiketsiz olanlar VLAN 1'e geçer."""
    if vlan == 1:
        raise Unsupported("VLAN 1 silinemez.")
    if vlan not in st.vlans:
        raise Unsupported(f"Cihazda VLAN {vlan} yok.")
    return [*(i for p in st.links() if (i := move(p, vlan, ""))), DeleteVlan(vlan=vlan)]


def port_save(st: DeviceState, ports: Sequence[str], f: Mapping[str, str], tagged: Sequence[int], text: Optional[str]) -> list[Intent]:
    """Boş bırakılan alan değişmez. text None ise açıklamaya dokunulmaz."""
    if not ports:
        raise Unsupported("Önce en az bir port seçin.")
    out: list[Intent] = []
    for name in ports:
        p = st.find(name)
        if p is None:
            raise Unsupported(f"Cihazda '{name}' portu yok.")
        if f.get("mode") == "access":
            if (p.pvid, p.tagged) != (int(f.get("vlan") or 0), []) or p.mode.value != "access":
                out.append(PortAccess(port=name, vlan=int(f.get("vlan") or 0)))
        elif f.get("mode") == "trunk":
            i = PortTrunk(port=name, native=int(f.get("native") or 1), tagged=list(tagged))
            if (p.mode.value, p.pvid, sorted(p.tagged)) != ("trunk", i.native, i.tagged):
                out.append(i)
        if text is not None and text.strip() != p.description:
            out.append(PortDescription(port=name, text=text))
        if f.get("enabled") and (f["enabled"] == "true") != p.enabled:
            out.append(PortAdmin(port=name, enabled=f["enabled"] == "true"))
        if f.get("poe"):
            out.append(PortPoe(port=name, enabled=f["poe"] == "true"))
        if f.get("speed"):
            out.append(PortSpeed(port=name, speed=f["speed"]))  # type: ignore[arg-type]
        if want := f.get("secure"):
            limit = int(want) if want.isdigit() else 0
            shape = next((i for i in reversed(out) if i.kind in ("port_access", "port_trunk") and i.port == name), None)
            trunk = shape.kind == "port_trunk" if shape else p.mode.value == "trunk" or bool(p.tagged)
            if limit and (p.special or trunk):
                raise Unsupported(f"{name}: port güvenliği trunk veya gruptaki portta açılmaz.", hint="Trunk portun arkasında çok cihaz vardır, hepsi engellenir.")
            if (limit or None) != p.secure:
                out.append(PortSecurity(port=name, enabled=bool(limit), max=limit or 1))
    if not out:
        raise Unsupported("Değişen bir şey yok.")
    return out


# --- port grubu, kullanıcı, SNMP ------------------------------------------------------
def lag_save(st: DeviceState, brand: Profile, ports: Sequence[str], mode: str, vlan: int, tagged: Sequence[int]) -> list[Intent]:
    """LACP grubu kurar ve VLAN ayarını gruba verir."""
    spec = brand.lag
    if spec is None or "lag_create" not in brand.commands:
        raise Unsupported(f"{brand.label} için port grubu komutu tanımlı değil.")
    ports = list(dict.fromkeys(ports))
    if not 2 <= len(ports) <= 8:
        raise Unsupported("Grup için 2-8 port seçin.")
    num = next((n for n in range(1, 9) if n not in {g.num for g in st.groups.values()}), 0)
    if not num:
        raise Unsupported("En çok 8 port grubu kurulabilir.")
    for n in ports:
        if n not in st.ports:
            raise Unsupported(f"Cihazda '{n}' portu yok.")
        if st.ports[n].special:
            raise Unsupported(f"{n} zaten bir grupta veya özel ayarlı ({st.ports[n].special}).")

    def shape(name: str) -> Intent:
        return PortTrunk(port=name, native=vlan, tagged=list(tagged)) if mode == "trunk" else PortAccess(port=name, vlan=vlan)

    out: list[Intent] = []
    name = spec.name.format(num)
    if spec.vlan_on == "members":
        want = (vlan, sorted(set(tagged)) if mode == "trunk" else [])
        out += [shape(n) for n in ports if (st.ports[n].pvid, st.ports[n].tagged) != want]
    elif spec.reset:
        out += [PortAccess(port=n, vlan=1) for n in ports if st.ports[n].pvid != 1 or st.ports[n].tagged or st.ports[n].mode.value == "trunk"]
    out.append(LagCreate(group=num, ports=ports, name=name, mode=brand.parse.default_mode if brand.parse else "access"))
    if spec.vlan_on == "group" and (mode == "trunk" or vlan != 1):
        out.append(shape(name))
    return out


def lag_remove(st: DeviceState, name: str, close: bool) -> list[Intent]:
    """Grup dağılınca kablolar loop oluşturur; close ise ilk port dışındakiler önce kapatılır."""
    g = st.groups.get(name)
    if g is None:
        raise Unsupported(f"Cihazda {name} grubu yok.")
    shut = [PortAdmin(port=n, enabled=False) for n in g.members[1:] if n in st.ports and st.ports[n].enabled] if close else []
    return [*shut, LagDelete(name=name)]


def user_remove(st: DeviceState, device: Device, brand: Profile, name: str) -> list[Intent]:
    if "user_delete" not in brand.commands:
        raise Unsupported(f"{brand.label} tek yönetici hesabı kullanır, hesap silinemez.")
    if name == device.username:
        raise Unsupported(f"Program switch'e '{name}' hesabıyla bağlanıyor.", hint="Silmek için önce Düzenle sayfasından başka bir hesaba geçin.")
    if name not in st.users:
        raise Unsupported(f"Cihazda '{name}' kullanıcısı yok.")
    if len(st.users) < 2:
        raise Unsupported("Son kullanıcı silinemez, switch'e bir daha girilemez.")
    return [DeleteUser(username=name)]
