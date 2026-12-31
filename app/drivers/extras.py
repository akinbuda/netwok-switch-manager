"""Ek özelliklerin (core/extras.py) komutunu üretir ve cihazdaki durumunu okur."""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Any, Iterator, Optional

from ..core.errors import Unsupported
from ..core.extras import EXTRAS
from ..core.models import DeviceState, PortMode
from ..core.names import PortNames
from .profile import ExtraSpec, Profile

Item = dict[str, str]


def flat_lines(text: str) -> list[str]:
    """'interface X' altındaki 'shutdown' -> 'interface X > shutdown'."""
    from .block import split_blocks

    return [x for head, body in split_blocks(text) for x in (head, *(f"{head} > {ln}" for ln in body))]


def same(what: str, a: Item, b: Item) -> bool:
    """Aynı kaydı mı anlatıyorlar (değerleri farklı olabilir)?"""
    return all(a.get(k) == b.get(k) for k in EXTRAS[what].key)


# --- okuma ------------------------------------------------------------------------
def read_extras(profile: Profile, st: DeviceState) -> dict[str, list[Item]]:
    out: dict[str, list[Item]] = {}
    lines = flat_lines(st.config)
    for what, spec in profile.extras.items():
        if spec is None:
            continue  # üst profilde var, bu modelde yok
        if what == "svi":
            found = [{"vlan": str(v), "address": ips[0]} for v, ips in sorted(st.svis.items()) if ips]
        else:
            found = []
            for x in _find(spec, lines):
                for item in _tidy(profile, st, x):
                    if not any(same(what, item, y) for y in found):
                        found.append(item)
        if found:
            out[what] = found
    return out


def _find(spec: ExtraSpec, lines: list[str]) -> Iterator[Item]:
    def values(m: "re.Match[str]") -> Item:
        return {k: x.strip('"') for k, x in m.groupdict().items() if x}

    def first(pattern: str, v: Item) -> Optional[Item]:
        rx = re.compile(re.sub(r"<<(\w+)>>", lambda m: re.escape(v.get(m[1], "")), pattern), re.I)
        return next((values(m) for ln in lines if (m := rx.search(ln))), None)

    for pattern in spec.each:
        for m in filter(None, (re.search(pattern, ln, re.I) for ln in lines)):
            v = values(m)
            needed = [first(p, v) for p in spec.also]
            if None in needed:
                continue
            for extra in (*needed, *(first(p, v) for p in spec.may)):
                v |= extra or {}
            yield v


def _mask(ip: str, mask: str, wild: bool = False) -> str:
    if wild:
        mask = str(IPv4Address(int(IPv4Address(mask)) ^ 0xFFFFFFFF))
    return str(IPv4Network(f"{ip}/{mask}", strict=False))


def _tidy(profile: Profile, st: DeviceState, v: Item) -> list[Item]:
    """Markanın yazımını form alanlarının biçimine çevirir."""
    from .vlan_centric import expand_ports

    names = PortNames(st.ports, profile.parse.port_alias if profile.parse else None)
    lag = {re.sub(r"\s", "", n).lower(): n for n in st.groups}
    form = profile.parse.port_format if profile.parse else "{}"

    def port(t: str) -> str:
        return names.find(t) or names.find(form.format(t)) or lag.get(re.sub(r"\s", "", t).lower(), "")

    v = dict(v)
    try:
        if "net_ip" in v:
            wild = "net_wild" in v
            v["net"] = _mask(v.pop("net_ip"), v.pop("net_wild" if wild else "net_mask"), wild)
        elif "net_host" in v:
            v["net"] = v.pop("net_host") + "/32"
        if "net" in v:
            v["net"] = str(IPv4Network(v["net"], strict=False))
    except ValueError:
        return []
    if "step" in v:
        v["priority"] = str(int(v.pop("step")) * 4096)
    if "kilo" in v:
        v["priority"] = str(int(v.pop("kilo")) * 1024)
    if "kbps" in v:
        v["mbps"] = str(round(int(v.pop("kbps")) / 1024))
    for k in ("source", "dest", "uplink", "port"):
        if k in v:
            v[k] = port(v[k])
            if not v[k]:
                return []
    if "ports" in v:
        return [v | {"port": n} for n in expand_ports(v.pop("ports"), [*st.ports, *st.groups])]
    return [v]


# --- komut ---------------------------------------------------------------------------
def svi_of(st: DeviceState, vlan: str) -> IPv4Interface:
    ips = st.svis.get(int(vlan), [])
    if not ips:
        raise Unsupported(f"VLAN {vlan} üzerinde switch'in IP adresi yok.", hint="Önce \"VLAN'a IP adresi ver\" ile adres ekleyin.")
    return IPv4Interface(ips[0])


def verify(profile: Profile, st: DeviceState, what: str, v: Item, remove: bool) -> None:
    """Cihaza gitmeden anlaşılabilecek hatalar."""
    for k in ("port", "source", "dest", "uplink"):
        if k in v and st.find(v[k]) is None:
            raise Unsupported(f"Cihazda '{v[k]}' portu yok.")
    if remove:
        if what == "svi" and len([1 for ips in st.svis.values() if ips]) < 2:
            raise Unsupported("Bu, switch'in tek IP adresi. Kaldırılırsa switch'e ağdan ulaşılamaz.")
        if what == "svi":
            for w in ("dhcp", "relay", "block"):
                if any(x["vlan"] == v["vlan"] for x in st.extras.get(w, [])):
                    raise Unsupported(f"VLAN {v['vlan']} için \"{EXTRAS[w].title}\" kaydı var, bu adres olmadan çalışmaz.", hint="Önce onu kaldırın.")
        if what == "radius" and st.extras.get("dot1x") and len(st.extras.get("radius", [])) < 2:
            raise Unsupported("802.1X açık portlar var. Sunucu kaldırılırsa o portlardaki kimse ağa giremez.", hint="Önce portlardaki doğrulamayı kaldırın.")
        return
    spec = profile.extras.get(what)
    for f in EXTRAS[what].fields:
        if f.optional and f.key not in v and spec and f.key not in spec.hide:
            raise Unsupported(f"{f.label}: boş bırakılamaz.")
    if "vlan" in v and int(v["vlan"]) not in st.vlans:
        raise Unsupported(f"Cihazda VLAN {v['vlan']} yok.", hint="Önce VLAN'ı ekleyin.")
    port = st.find(v.get("port", ""))
    if what in ("edge", "dot1x") and port and port.mode is PortMode.TRUNK:
        raise Unsupported(f"{port.name} trunk port. Bu ayar yalnızca bilgisayar, kamera gibi uç cihazların portuna uygulanır.")
    if what in ("isolate", "edge", "dot1x") and port and port.special:
        raise Unsupported(f"{port.name} özel ayarlı ({port.special}), bu özellik uygulanamaz.")
    if what == "svi":
        new, vlan = IPv4Interface(v["address"]), int(v["vlan"])
        if st.svis.get(vlan) and v["address"] not in st.svis[vlan]:
            raise Unsupported(f"VLAN {vlan} üzerinde zaten {st.svis[vlan][0]} adresi var.", hint="Yönetim adresiyse Temel ayarlar'dan değiştirin, değilse önce kaldırın.")
        for other, ips in st.svis.items():
            if other != vlan and any(new.network.overlaps(IPv4Interface(i).network) for i in ips):
                raise Unsupported(f"Bu ağ VLAN {other} ile çakışıyor ({', '.join(ips)}).")
    if what in ("dhcp", "block") or what == "relay" and "svi" in profile.extras:
        me = svi_of(st, v["vlan"])
        if what == "block" and me.network.overlaps(IPv4Network(v["net"])):
            raise Unsupported("Engellenecek ağ, VLAN'ın kendi ağı olamaz.", hint="Aynı ağdaki cihazların arasını kesmek için port yalıtımını kullanın.")
    if what in ("dhcp", "relay") and any(x["vlan"] == v["vlan"] for x in st.extras.get("relay" if what == "dhcp" else "dhcp", [])):
        raise Unsupported(f"VLAN {v['vlan']} için hem DHCP sunucusu hem yönlendirme olamaz.", hint="Önce diğerini kaldırın.")
    if what == "dot1x" and not st.extras.get("radius"):
        raise Unsupported("Önce RADIUS sunucusunu ekleyin.", hint="Sunucu olmadan 802.1X açılırsa porttaki hiç kimse ağa giremez.")


def _spans(me: IPv4Interface, keep: int) -> list[tuple[str, str]]:
    """Dağıtılmayacak adres aralıkları; ağ geçidinin kendisi hariç (bazı markalar onu kabul etmez)."""
    net = me.network
    first, last = int(net.network_address) + 1, min(int(net.network_address) + keep, int(net.broadcast_address) - 1)
    gw = int(me.ip)
    parts = [(first, min(last, gw - 1)), (max(first, gw + 1), last)] if first <= gw <= last else [(first, last)]
    return [(str(IPv4Address(a)), str(IPv4Address(b))) for a, b in parts if a <= b]


def context(st: DeviceState, what: str, v: Item, remove: bool) -> dict[str, Any]:
    about, now = EXTRAS[what], st.extras.get(what, [])
    old = next((x for x in now if same(what, x, v)), None)
    ctx: dict[str, Any] = {f.key: "" for f in about.fields} | (old or {} if remove else {}) | v | {"old": old, "others": [x for x in now if x is not old]}
    for f in about.fields:
        if f.type in ("net", "iface") and ctx.get(f.key):
            i = IPv4Interface(ctx[f.key])
            ctx |= {f"{f.key}_ip": str(i.ip), f"{f.key}_mask": str(i.netmask), f"{f.key}_wild": str(i.hostmask), f"{f.key}_len": i.network.prefixlen}
    if what == "root":
        ctx["step"] = int(ctx["priority"] or 32768) // 4096
    if what == "rate" and ctx["mbps"]:
        ctx["kbps"] = int(ctx["mbps"]) * 1024
    used = {int(x["slot"]) for x in now if x.get("slot", "").isdigit()}
    ctx["slot"] = int(old["slot"]) if old and old.get("slot") else next(n for n in range(1, 99) if n not in used)
    if what == "dhcp":
        # Genel ayardaki ayrılmış aralıklar havuzla birlikte silinmez; bu ağa ait olanlar yenilenir.
        near = IPv4Interface(st.svis[int(v["vlan"])][0]).network if st.svis.get(int(v["vlan"])) else None
        found = re.findall(r"^\s*(?:ip dhcp excluded-address|create dhcp excluded_address begin_address) (\d[\d.]+) (?:end_address )?(\d[\d.]+)", st.config, re.M)
        ctx["skips"] = [(a, b) for a, b in found if near and IPv4Address(a) in near]
    if what in ("dhcp", "block") and not remove or what == "block":
        me = svi_of(st, v["vlan"])
        ctx |= {"gw": str(me.ip), "src_ip": str(me.network.network_address), "src_mask": str(me.netmask), "src_wild": str(me.hostmask), "src_len": me.network.prefixlen}
        if what == "dhcp":
            keep = int(v.get("keep") or 0)
            if keep >= me.network.num_addresses - 3:
                raise Unsupported("Ayrılacak adres sayısı bu ağ için çok büyük, dağıtılacak adres kalmıyor.")
            ctx["spans"] = _spans(me, keep)
            ctx["from"], ctx["until"] = str(me.network.network_address + max(keep, 1) + (me.ip == me.network.network_address + max(keep, 1))), str(me.network.broadcast_address - 1)
    if what == "block":
        mine = [x["net"] for x in now if x["vlan"] == v["vlan"]]
        nets = [n for n in mine if n != v["net"]] + ([] if remove else [v["net"]])
        ctx |= {"had": bool(mine), "rules": [{"no": i * 10, "ip": str(n.network_address), "mask": str(n.netmask), "wild": str(n.hostmask), "len": n.prefixlen} for i, n in enumerate(map(IPv4Network, nets), 1)]}
    if what == "radius":
        ctx["first"] = not [x for x in now if x is not old]
    ctx["last"] = remove and not ctx["others"]
    return ctx


def project(st: DeviceState, what: str, v: Item, remove: bool) -> None:
    now = [x for x in st.extras.get(what, []) if not same(what, x, v)]
    st.extras[what] = now if remove else [*now, dict(v)]
    if not st.extras[what]:
        del st.extras[what]
    if what == "svi":
        if remove:
            st.svis.pop(int(v["vlan"]), None)
        else:
            st.svis[int(v["vlan"])] = [v["address"]]


def check(expected: DeviceState, actual: DeviceState, what: str, v: Item, remove: bool) -> str:
    if not actual.config.strip():
        return "sent"
    now = next((x for x in actual.extras.get(what, []) if same(what, x, v)), None)
    if remove:
        return "bad" if now else "ok"
    if now is None:
        return "bad"
    return "ok" if all(now[k] == x for k, x in v.items() if k in now) else "bad"
