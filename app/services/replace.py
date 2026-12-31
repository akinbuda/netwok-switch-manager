"""Switch değiştirme: eski switch'in yedeğindeki ayarları yeni switch'e (başka marka da olabilir) taşır.

Yalnızca işlem listesi hazırlar. Önizleme, yedek, uygulama, yeniden bağlanıp doğrulama ve ayrı
kaydetme cihaz sayfasındaki normal yoldan yapılır.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from itertools import zip_longest
from typing import Any, Collection, Mapping

from pydantic import ValidationError

from ..core.errors import AppError, Unsupported
from ..core.extras import EXTRAS, text as extra_text
from ..core.intents import CreateVlan, DnsServer, Extra, Feature, Intent, NtpServer, PortAccess, PortAdmin, PortDescription, PortSecurity, PortTrunk, SetHostname, SnmpAdd
from ..core.models import Device, DeviceState, Port, PortMode, Vlan
from ..drivers.features import ABOUT
from . import advanced, manage
from .changes import ChangeService
from .flatten import RESERVED

_VIRTUAL = re.compile(r"^(?:vlan|loopback|null|irb|meth|mgmt|management|eth-?trunk|port-?channel|bridge-aggregation|lag|trk|tunnel|stack|oobm|me0|lo\d|ae\d|vme)", re.I)
_IP = r"(\d{1,3}(?:\.\d{1,3}){3})"


@dataclass
class Move:
    old: str
    text: str
    """Taşınacak ayarın kısa anlatımı."""
    new: str = ""
    used: bool = False


@dataclass
class Swap:
    moves: list[Move]
    intents: list[Intent] = field(default_factory=list)
    manual: list[str] = field(default_factory=list)


def _span(text: str) -> list[str]:
    """'1-3,1:5-1:6' -> tek tek; aralık değilse olduğu gibi."""
    out: list[str] = []
    for part in text.split(","):
        m = re.fullmatch(r"(.*?)(\d+)-(?:(.*?)(\d+))", part)
        if m and m[3] in ("", m[1]) and 0 <= int(m[4]) - int(m[2]) < 200:
            out += [f"{m[1]}{n}" for n in range(int(m[2]), int(m[4]) + 1)]
        elif part:
            out.append(part)
    return out


def ports_in(text: str) -> list[str]:
    """Switch'e bağlanılamıyorsa port adları yedeğin içinden çıkarılır."""
    found: dict[str, None] = {}
    for ln in text.splitlines():
        if m := re.match(r'^interface\s+"?([A-Za-z][A-Za-z\-]*\s?\d[\d/:.]*|\d[\d/:]*)"?\s*$', ln, re.I):
            names = [re.sub(r"\s", "", m[1])]
        elif m := re.match(r"^set interfaces ([a-z]+-\d+/\d+/\d+)\b", ln):
            names = [m[1]]
        elif m := re.match(r"^\s+(?:no )?(?:un)?tagged (\d[\d,\-/:]*)\s*$", ln) or re.match(r"^config (?:ports|vlan \S+(?: \d+)? add (?:un)?tagged) (\d[\d,\-:]*)", ln, re.I):
            names = _span(m[1])
        else:
            continue
        found |= {n: None for n in names if not _VIRTUAL.match(n)}

    def order(n: str) -> tuple[str, list[int]]:
        return re.match(r"[A-Za-z\-]*", n)[0], [int(x) for x in re.findall(r"\d+", n)]  # type: ignore[index]

    kinds = list(dict.fromkeys(order(n)[0] for n in found))
    out = sorted(found, key=lambda n: (kinds.index(order(n)[0]), order(n)[1]))
    full: list[str] = []
    for n in out:  # yalnızca ayarlı portları yazan markalarda aradaki portlar da vardır
        head, last = re.match(r"(.*?)(\d+)$", n).groups()  # type: ignore[union-attr]
        first = next((int(x[len(head):]) + 1 for x in reversed(full) if x.startswith(head) and x[len(head):].isdigit()), 1)
        full += [f"{head}{k}" for k in range(min(first, int(last)), int(last) + 1)] if int(last) - first < 60 else [n]
    return full


def _split(names: list[str]) -> tuple[list[str], list[str]]:
    """(bakır portlar, uplink/SFP portları): adı farklı başlayanlar uplink sayılır."""
    pre = lambda n: re.match(r"[A-Za-z\-]*(?:\d+/\d+(?=/))?", n)[0]  # type: ignore[index]  # noqa: E731
    count: dict[str, int] = {}
    for n in names:
        count[pre(n)] = count.get(pre(n), 0) + 1
    top = max(count, key=lambda k: count[k], default="")
    return [n for n in names if pre(n) == top], [n for n in names if pre(n) != top]


def pair(old: list[str], new: list[str], used: Collection[str] = ()) -> dict[str, str]:
    """Sıradan eşleme: bakır bakıra, uplink uplink'e; artanlar boş kalan portlara. Yeni switch'in
    portu azsa ayarlı portlar (used), ayarsız olanların yerine sondan başlayarak yerleşir."""
    (a, b), (c, d) = _split(old), _split(new)
    out = {x: y for x, y in [*zip_longest(a, c), *zip_longest(b, d)] if x and y}
    free = [n for n in new if n not in out.values()]
    for n in old:
        if n not in out and free:
            out[n] = free.pop(0)
    spare = [n for n in old if n in out and n not in used]
    for n in reversed(old):
        if n in used and n not in out and spare:
            out[n] = out.pop(spare.pop())
    return out


def describe(p: Port) -> str:
    if p.special:
        return f"Özel ayarlı: {p.special}"
    shape = f"Trunk, etiketsiz {p.pvid or 1}, etiketli {', '.join(map(str, p.tagged))}" if p.tagged else "Trunk" if p.mode is PortMode.TRUNK else f"VLAN {p.pvid or 1}"
    return ", ".join(x for x in (shape, p.description, "" if p.enabled else "kapalı", f"güvenlik {p.secure}" if p.secure else "") if x)


class ReplaceService:
    def __init__(self, changes: ChangeService) -> None:
        self.changes, self.devices = changes, changes.devices

    def old_state(self, device: Device, backup: str) -> DeviceState:
        text = self.changes.backups.read(device.id, backup)
        driver = self.devices.registry.driver(device.profile_id, device.options)
        now = self.devices.live(device.id).state
        if now is None:
            now = DeviceState(ports={n: Port(name=n) for n in device.port_names}, vlans={1: Vlan(id=1)} | {k: Vlan(id=k, name=n) for k, n in device.vlan_names.items()})
        if not now.ports:  # bu bilgi eski sürümlerde saklanmıyordu: bazı markalar bütün portları yazar
            now.ports = driver.parse_backup(text, now).ports or {n: Port(name=n) for n in ports_in(text)}
        if not now.ports:
            raise Unsupported("Bu yedekten port adları anlaşılamadı.", hint="Eski switch hâlâ çalışıyorsa önce ona bağlanın, sonra tekrar deneyin.")
        return driver.parse_backup(text, now)

    def plan(self, old_device: Device, backup: str, device: Device, mapping: Mapping[str, str] | None = None) -> Swap:
        """mapping: eski port -> yeni port ('' taşınmaz). Verilmezse sıradan eşlenir."""
        if old_device.id == device.id:
            raise Unsupported("Eski ve yeni switch aynı olamaz.", hint="Aynı switch'e yedeği geri yüklemek için Yedekler sekmesini kullanın.")
        new, brand = self.devices.live(device.id).state, self.devices.registry.get(device.profile_id)
        if new is None:
            raise Unsupported("Yeni switch henüz okunmadı.", hint="Önce ona bağlanın.")
        if brand.read_only:
            raise Unsupported(f"{brand.label} salt okunur desteklenir, ayar yazılamaz.")
        if device.pending or device.unsaved or self.changes.draft(device.id):
            raise Unsupported("Yeni switch'te bekleyen veya kaydedilmemiş değişiklik var.", hint="Önce onu sonuçlandırın.")
        old = self.old_state(old_device, backup)
        fields = {"name", "link", "speed", "media", "combo", "mode"}
        plain = Port(name="").model_dump(exclude=fields)
        used = {o for o, p in old.ports.items() if p.model_dump(exclude=fields) != plain or p.mode is PortMode.TRUNK}
        auto = pair(list(old.ports), [n for n, p in new.ports.items() if not p.special], used)
        where = {o: (mapping.get(o, "") if mapping is not None else auto.get(o, "")) for o in old.ports}
        taken: dict[str, str] = {}
        for o, n in where.items():
            if n and new.find(n) is None:
                raise Unsupported(f"Yeni switch'te '{n}' portu yok.")
            if n and n in taken:
                raise Unsupported(f"{taken[n]} ve {o} aynı yeni porta ({n}) taşınamaz.")
            if n:
                taken[n] = o
        swap = Swap([Move(o, describe(p), where[o], o in used) for o, p in old.ports.items()])
        self._basics(swap, old, new, brand)
        self._ports(swap, old, brand, where)
        swap.intents = self.changes.needed(device, swap.intents, new)
        main = next((v for v, ips in old.svis.items() if any(i.split("/")[0] == old_device.host for i in ips)), min(old.svis, default=0))
        self._more(swap, old, new, device, brand, where, main)
        self._by_hand(swap, old, old_device, main)
        return swap

    @staticmethod
    def _try(swap: Swap, cls: Any, what: str, **kw: Any) -> None:
        try:
            swap.intents.append(cls(**kw))
        except ValidationError:
            swap.manual.append(what)

    def _basics(self, swap: Swap, old: DeviceState, new: DeviceState, brand: Any) -> None:
        if old.facts.hostname:
            self._try(swap, SetHostname, f"Cihaz adı: {old.facts.hostname}", name=old.facts.hostname)
        names = {v.name.lower() for v in new.vlans.values()}
        for v in sorted(old.vlans.values(), key=lambda v: v.id):
            if v.id == 1 or v.id in RESERVED or v.id in new.vlans and (not v.name or new.vlans[v.id].name == v.name or not manage.can_rename(brand)):
                continue
            name = v.name if v.name and v.name.lower() not in names else f"VLAN{v.id}"
            try:
                swap.intents.append(CreateVlan(vlan=v.id, name=name))
            except ValidationError:
                swap.intents.append(CreateVlan(vlan=v.id, name=f"VLAN{v.id}"))

    def _ports(self, swap: Swap, old: DeviceState, brand: Any, where: Mapping[str, str]) -> None:
        have = set(old.vlans) | {i.vlan for i in swap.intents if i.kind == "vlan_create"}
        for v in sorted({v for p in old.ports.values() if not p.special for v in (p.pvid or 1, *p.tagged)} - have):
            swap.intents.append(CreateVlan(vlan=v, name=f"VLAN{v}"))
        # Trunk portlar en sona: yeni switch'e ağdan bağlıysak kopma riski ondadır.
        for m in sorted(swap.moves, key=lambda m: bool(old.ports[m.old].tagged)):
            p, n = old.ports[m.old], where[m.old]
            if not m.used:
                continue
            if not n:
                swap.manual.append(f"{m.old} taşınmadı ({m.text})")
                continue
            if p.special:
                swap.manual.append(f"{m.old} → {n}: {p.special}. Port grubunu yeni switch'te Port grubu sekmesinden kurun")
                continue
            if shape := advanced.shape(p, n):
                assert isinstance(shape, (PortAccess, PortTrunk))
                swap.intents.append(shape)
            else:
                swap.manual.append(f"{m.old} → {n}: trunk portun VLAN listesi yedekte yazmıyor")
            if p.description and "port_description" in brand.commands:
                self._try(swap, PortDescription, f"{n} açıklaması: {p.description}", port=n, text=p.description)
            if p.secure:
                if "port_security" in brand.commands:
                    self._try(swap, PortSecurity, f"{n}: port güvenliği {p.secure}", port=n, enabled=True, max=p.secure)
                else:
                    swap.manual.append(f"{n}: port güvenliği (en çok {p.secure} cihaz) bu modelde yok")
            if not p.enabled and "port_admin" in brand.commands:
                swap.intents.append(PortAdmin(port=n, enabled=False))

    def _more(self, swap: Swap, old: DeviceState, new: DeviceState, device: Device, brand: Any, where: Mapping[str, str], main: int) -> None:
        """Markaya göre reddedilebilecek ayarlar; olmayan listeye yazılır, diğerlerini engellemez."""
        wanted: list[tuple[str, Any]] = []
        for f, state in old.features.items():
            if state == "on" and new.features.get(f) != "on":
                title = ABOUT[f].title
                wanted.append((title, (lambda f=f: Feature(feature=f, enabled=True)) if any(x.id == f for x in brand.features) else None))
        for server, cls, title in ((r"^\s*(?:set system )?(?:s?ntp|ntp-service|clock ntp)\b.*?\b" + _IP, NtpServer, "Saat sunucusu"), (r"^\s*(?:ip (?:name-server|domain)|dns server|set system name-server|config dnsr primary nameserver)\b.*?\b" + _IP, DnsServer, "DNS sunucusu")):
            if m := re.search(server, old.config, re.M | re.I):
                wanted.append((f"{title}: {m[1]}", (lambda cls=cls, ip=m[1]: cls(server=ip)) if ("ntp" if cls is NtpServer else "dns") in brand.commands else None))
        for c in old.snmp:
            if c.name and not c.write and c.name.lower() != "public":
                wanted.append((f"SNMP topluluğu ({c.name[:2]}…)", (lambda n=c.name: SnmpAdd(community=n)) if "snmp_add" in brand.commands else None))
        for w, about in EXTRAS.items():
            for x in old.extras.get(w, []):
                if w in ("radius", "dot1x") or w == "svi" and x["vlan"] == str(main):
                    if w != "svi":
                        swap.manual.append(f"{about.title}: {extra_text(w, x)}")
                    continue
                v = {f.key: x.get(f.key) or f.default for f in about.fields}
                moved = {f.key: where.get(v[f.key], "") for f in about.fields if f.type == "port" and v[f.key]}
                line = f"{about.title}: {extra_text(w, x)}"
                if "" in moved.values() or not brand.extras.get(w) and not (w == "voice" and advanced.plain_voice(brand)):
                    swap.manual.append(line)
                    continue
                wanted.append((line, lambda w=w, v={**v, **moved}: self._extra(swap, new, brand, w, v)))
        for title, make in wanted:
            try:
                if make is None:
                    raise Unsupported("")
                trial = self.changes.needed(device, [*swap.intents, make()], new)
                self.changes.plan(device, trial, new)
                swap.intents = trial
            except (AppError, ValidationError):
                swap.manual.append(title)

    def _extra(self, swap: Swap, new: DeviceState, brand: Any, what: str, v: dict[str, str]) -> Intent:
        if brand.extras.get(what):
            return Extra(what=what, values=v)
        from ..drivers.base import SwitchDriver

        st = new
        for i in swap.intents:
            st = SwitchDriver.project(i, st)
        return advanced.extra_save(st, brand, what, v, [v["port"]])[0]

    @staticmethod
    def _by_hand(swap: Swap, old: DeviceState, device: Device, main: int) -> None:
        ip = next(iter(old.svis.get(main, [])), device.host)
        swap.manual.append(f"Yönetim IP adresi: {ip}" + (f", ağ geçidi {old.gateway}" if old.gateway else "") + ". Eski switch'i söktükten sonra Temel ayarlar sekmesinden verin")
        swap.manual.append("Kullanıcı adları ve şifreler. Yedekte şifreli durdukları için taşınamaz")
        if [c for c in old.snmp if not c.name or c.write or c.name.lower() == "public"]:
            swap.manual.append("SNMP: gizli gösterilen, yazma yetkili veya \"public\" adlı topluluk")
