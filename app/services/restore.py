"""Yedekten geri yükleme.

Dosya cihaza olduğu gibi basılmaz: yedek ile şu anki ayar karşılaştırılır, yalnızca farkın
komutları üretilir. Böylece yeniden başlatma gerekmez ve her değişiklikteki yedek, önizleme,
yeniden bağlanıp doğrulama ve ayrı kaydetme kuralları burada da geçerli olur.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface
from typing import Any, Optional

from pydantic import ValidationError

from ..core.errors import Refused, Unsupported
from ..core.intents import FORBIDDEN, CreateVlan, DeleteVlan, Feature, Intent, ManagementIp, PortAccess, PortAdmin, PortDescription, PortTrunk, RestoreLines, SetHostname
from ..core.models import Device, DeviceState, Port, PortMode
from ..drivers.base import SwitchDriver
from ..drivers.profile import resolve_options
from .changes import ChangeService, Outcome, Plan
from .flatten import RESERVED

_NOISE = re.compile(r"^(?:building|current conf|running conf|configuration|command:|;|#|!|version\b|exit$|quit$|end$|return$|password manager$|no untagged\b|no ip address$|ntp clock-period|last conf|time:"
                    r"|(?:hostname|sysname|config snmp system_name|set system host-name)\b)", re.I)
_PORT_VLAN = re.compile(r"^(?:undo |no )?(?:port (?:link-type|access|trunk|hybrid|default)|switchport (?:mode|access|trunk|pvid|hybrid)|vlan (?:access|trunk)|(?:un)?tagged)\b", re.I)
"""Ham gönderilmez: portun VLAN listesini sıfırlayabilir. Bunları doğrulanan port işlemleri kurar."""
_SECRET = re.compile(r"passw|secret|cipher|irreversible|local-user|username|\bkey\b|certif|\bpki\b|\baaa\b|radius|tacacs|hwtacacs|community|create account|ssh user|encrypted|system login|\bcrypto\b", re.I)
_MGMT = re.compile(r"^interface\s+(?:vlan|vlanif|vlan-interface|irb|loopback|meth|mgmt|null)|default-gateway|ip route\S* 0\.0\.0\.0|iproute default|^config ipif|^set (?:interfaces (?:irb|vlan|me0)|routing-options static route 0\.0\.0\.0)|l3-interface", re.I)


@dataclass
class RestorePlan:
    intents: list[Intent] = field(default_factory=list)
    manual: list[str] = field(default_factory=list)
    """Yedekte olup geri yüklenmeyecekler."""
    extra: list[str] = field(default_factory=list)
    """Cihazda olup yedekte olmayan, silinmeyecek satırlar."""
    notes: list[str] = field(default_factory=list)
    plan: Optional[Plan] = None


def _plain(p: Port) -> tuple[object, ...]:
    """Etiketsiz tek VLAN'lı access ve hybrid port aynı işi yapar."""
    return ("trunk", p.pvid, tuple(p.tagged)) if p.mode is PortMode.TRUNK or p.tagged else ("access", p.pvid or 1)


def _lines(text: str) -> list[tuple[int, str, str]]:
    """[(satır no, başlık, satır)]; başlık satırının kendisi için satır ''."""
    out, header = [], ""
    for n, raw in enumerate(text.splitlines()):
        if not raw.strip() or raw.strip() in ("#", "!"):
            continue
        if raw[0].isspace() and header:
            out.append((n, header, raw.strip()))
        else:
            header = raw.strip()
            out.append((n, header, ""))
    return out


class RestoreService:
    def __init__(self, changes: ChangeService) -> None:
        self.changes = changes

    def plan(self, device: Device, name: str, *, others: bool = True) -> RestorePlan:
        now = self.changes.devices.live(device.id).state
        if now is None:
            raise Unsupported("Cihazın güncel durumu gerekli.", hint="Önce cihaz sayfasında Bağlan düğmesine basın.")
        driver = self.changes.devices.registry.driver(device.profile_id, device.options)
        if driver.profile.read_only:
            raise Unsupported(f"{driver.profile.label} salt okunur desteklenir.")
        if device.pending or device.unsaved or self.changes.draft(device.id):
            raise Refused("Bu cihazda bekleyen veya kaydedilmemiş değişiklik var. Önce kaydedin ya da listeyi temizleyin.")
        if not now.config.strip():
            raise Refused("Şu anki yapılandırma okunamadı, bu yüzden karşılaştırma yapılamaz.")
        text = self.changes.backups.read(device.id, name)
        old = driver.parse_backup(text, now)
        device = self._dialect(device, driver, old, now)
        driver = self.changes.devices.registry.driver(device.profile_id, device.options)
        self._sane(text, old, now)
        rp = RestorePlan()
        if driver.profile.parse and driver.profile.parse.vlan_table:
            rp.notes.append("Bu marka VLAN listesini yapılandırma metnine yazmaz. VLAN adları ve sonradan eklenmiş VLAN'lar yedekten anlaşılamaz, onlara dokunulmaz.")
        self._basics(rp, driver, old, now)
        self._ports(rp, old, now)
        self._vlans_gone(rp, old, now)
        self._features(rp, driver, old, now)
        self._mgmt(rp, device, old, now)
        self._rest(rp, driver, old, now, others)
        if rp.intents:
            rp.plan = self.changes.plan(device, rp.intents, now)
        return rp

    @staticmethod
    def _sane(text: str, old: DeviceState, now: DeviceState) -> None:
        """Başka markanın dosyası veya yarım dosya bütün ayarı 'sildirmesin'."""
        a, b = {(h, x) for _, h, x in _lines(text)}, {(h, x) for _, h, x in _lines(now.config)}
        if len(a) < 5 or len(a & b) < min(len(a), len(b)) * 0.15:
            raise Refused("Bu yedek bu switch'in ayarına benzemiyor. Başka bir marka veya modelin dosyası ya da eksik bir dosya olabilir.")
        if set(old.ports) - set(now.ports):
            gone = ", ".join(sorted(set(old.ports) - set(now.ports))[:6])
            raise Refused(f"Yedekte bu switch'te olmayan portlar var ({gone}). Yedek başka bir modelden alınmış.")

    @staticmethod
    def _make(rp: RestorePlan, cls: Any, what: str, **kw: Any) -> bool:
        try:
            rp.intents.append(cls(**kw))
            return True
        except ValidationError:
            rp.manual.append(what)
            return False

    @staticmethod
    def _dialect(device: Device, driver: SwitchDriver, old: DeviceState, now: DeviceState) -> Device:
        """Boşalmış cihazda komut yazımı anlaşılamayabilir; yedekteki yazım esas alınır."""
        both = resolve_options(driver.profile, now.facts, f"{old.config}\n{now.config}", device.options)
        alone = resolve_options(driver.profile, now.facts, now.config, device.options)
        learned = {k: r.value for k, r in both.items() if r.value != alone[k].value}
        return device.model_copy(update={"options": {**device.options, **learned}}) if learned else device

    def _basics(self, rp: RestorePlan, driver: SwitchDriver, old: DeviceState, now: DeviceState) -> None:
        if old.facts.hostname and old.facts.hostname != now.facts.hostname:
            self._make(rp, SetHostname, f"Cihaz adı: {old.facts.hostname}", name=old.facts.hostname)
        for v in sorted(old.vlans.values(), key=lambda v: v.id):
            cur = now.vlans.get(v.id)
            if v.id == 1 or v.id in RESERVED or cur and (cur.name == v.name or not v.name):
                continue
            if cur and driver.profile.driver == "dlink":
                rp.manual.append(f"VLAN {v.id} adı: {v.name}. Klasik D-Link'te VLAN adı değiştirilemez")
                continue
            if not self._make(rp, CreateVlan, f"VLAN {v.id} adı ({v.name}) komutla yazılamıyor", vlan=v.id, name=v.name or f"VLAN{v.id}") and cur is None:
                rp.intents.append(CreateVlan(vlan=v.id, name=f"VLAN{v.id}"))

    def _ports(self, rp: RestorePlan, old: DeviceState, now: DeviceState) -> None:
        used = {v for n, o in old.ports.items() if _plain(o) != _plain(now.ports[n]) for v in [o.pvid, *o.tagged] if v}
        for v in sorted(used - set(old.vlans) - set(now.vlans)):  # adı yedekte yazmayan VLAN
            rp.intents.append(CreateVlan(vlan=v, name=f"VLAN{v}"))
        for name in sorted({*old.groups, *now.groups}):
            g, h = old.groups.get(name), now.groups.get(name)
            if g and (h is None or sorted(g.members) != sorted(h.members) or _plain(g) != _plain(h)):
                rp.manual.append(f"Port grubu {name}: {', '.join(g.members)}, etiketsiz VLAN {g.pvid or 'yok'}, etiketli {', '.join(map(str, g.tagged)) or 'yok'}. Port grubu sekmesinden kurun")
            elif h and g is None:
                rp.extra.append(f"Port grubu {name}: {', '.join(h.members)}")
        # Uplink en sona: ağdan bağlıysak kopma riski ondadır.
        for n in sorted(old.ports, key=lambda n: now.ports[n].mode is PortMode.TRUNK or old.ports[n].mode is PortMode.TRUNK):
            o, c = old.ports[n], now.ports[n]
            if _plain(o) != _plain(c):
                if o.special or c.special:
                    rp.manual.append(f"{n}: port grubu veya özel ayarlı port ({o.special or c.special}), VLAN ayarına dokunulmaz")
                elif o.tagged and o.pvid and (o.mode is PortMode.TRUNK):
                    self._make(rp, PortTrunk, f"{n}: trunk ayarı", port=n, native=o.pvid, tagged=o.tagged)
                elif not o.tagged and o.pvid:
                    self._make(rp, PortAccess, f"{n}: VLAN {o.pvid}", port=n, vlan=o.pvid)
                else:
                    rp.manual.append(f"{n}: etiketsiz {o.pvid or 'yok'}, etiketli {', '.join(map(str, o.tagged)) or 'yok'}. Bu birleşim otomatik kurulmaz")
            if o.description != c.description:
                self._make(rp, PortDescription, f"{n} açıklaması: {o.description}", port=n, text=o.description)
            if o.enabled != c.enabled and (o.enabled or not o.special):
                rp.intents.append(PortAdmin(port=n, enabled=o.enabled))

    @staticmethod
    def _vlans_gone(rp: RestorePlan, old: DeviceState, now: DeviceState) -> None:
        stuck = {v for x in rp.manual if (m := re.match(r"(\S+): ", x)) and (p := now.ports.get(m[1])) for v in [p.pvid, *p.tagged]}
        for v in sorted(set(now.vlans) - set(old.vlans) - set(RESERVED) - {1}):
            if now.svis.get(v) or v in stuck:
                rp.extra.append(f"VLAN {v}: üzerinde yönetim IP'si veya dokunulmayan port var")
            else:
                rp.intents.append(DeleteVlan(vlan=v))

    @staticmethod
    def _features(rp: RestorePlan, driver: SwitchDriver, old: DeviceState, now: DeviceState) -> None:
        for f in driver.profile.features:
            a, b = old.features.get(f.id), now.features.get(f.id)
            if a in ("on", "off") and b in ("on", "off", "part") and a != b:
                rp.intents.append(Feature(feature=f.id, enabled=a == "on"))  # type: ignore[arg-type]

    @staticmethod
    def _mgmt(rp: RestorePlan, device: Device, old: DeviceState, now: DeviceState) -> None:
        a, b = {v: i for v, i in old.svis.items() if i}, {v: i for v, i in now.svis.items() if i}
        if not a or a == b and (not old.gateway or old.gateway == now.gateway):
            return
        vlan, ips = next(iter(a.items()))
        text = f"{', '.join(ips)} (VLAN {vlan})" + (f", ağ geçidi {old.gateway}" if old.gateway else "")
        if not device.serial:
            rp.manual.append(f"Yönetim IP'si: yedekte {text}. Bağlantınız kopmasın diye değiştirilmez. Gerekirse sonra Temel ayarlar'dan değiştirin")
        elif len(a) == 1 and len(ips) == 1 and "/" in ips[0]:
            addr = IPv4Interface(ips[0])
            gw = IPv4Address(old.gateway) if old.gateway and IPv4Address(old.gateway) in addr.network else None
            rp.intents.append(ManagementIp(vlan=vlan, address=addr, gateway=gw))
        else:
            rp.manual.append(f"Yönetim IP'leri: {text}")

    def _rest(self, rp: RestorePlan, driver: SwitchDriver, old: DeviceState, now: DeviceState, others: bool) -> None:
        """Ayrı bir işlemle karşılanmayan satırlar."""
        a, b = _lines(old.config), _lines(now.config)
        have, had = {(h, x) for _, h, x in b}, {(h, x) for _, h, x in a}
        per_port = [f for f in driver.profile.features if f.per != "device" and f.on_line]
        groups: dict[str, list[str]] = {}
        want: list[tuple[str, str]] = []
        gone: list[tuple[str, str]] = []

        def skip(n: int, h: str, x: str, st: DeviceState) -> bool:
            line = x or h
            if not x and re.match(r"^vlan (?:batch )?[\d ,\-to]+$", h, re.I):
                return True  # VLAN'ları ayrı işlemler ekler
            if _PORT_VLAN.search(line) and not re.search(r"\bhybrid\b", line):
                return True
            if _NOISE.search(line) or _MGMT.search(h) or any(re.search(f.on_line, x and f" {x}" or h, re.I) for f in per_port):
                return True
            return self._covered(driver, st, n, now)

        for n, h, x in a:
            if (h, x) in have or skip(n, h, x, old):
                continue
            line = x or h
            show = f"{h}: {x}" if x else h
            if _SECRET.search(show):
                rp.manual.append(show)
            elif _PORT_VLAN.search(line) or re.match(FORBIDDEN, line, re.I) or not line.isascii() or "?" in line:
                rp.manual.append(show)
            elif not others:
                rp.manual.append(show)
            else:
                groups.setdefault(h, []).extend([x] if x else [])
                want.append((h, x))
        for n, h, x in b:
            if (h, x) in had or skip(n, h, x, now):
                continue
            line = x or h
            back = re.sub(r"^(?:no|undo) ", "", line)
            if others and x and back != line and not _PORT_VLAN.search(line) and (h, "") in had and not _SECRET.search(line) and not re.match(FORBIDDEN, back, re.I):
                if back not in groups.get(h, []):
                    groups.setdefault(h, []).append(back)
                gone.append((h, x))
            else:
                rp.extra.append(f"{h}: {x}" if x else h)
        lines: list[str] = []
        leave = "quit" if any("system-view" in c for c in driver.profile.session.config_enter) else "exit"
        for h, body in groups.items():
            lines += [h, *body, leave] if body else [h]
        if lines:
            rp.intents.append(RestoreLines(title=f"{len(want) + len(gone)} ek ayar satırı", lines=lines, want=want, gone=gone))

    @staticmethod
    def _covered(driver: SwitchDriver, st: DeviceState, n: int, now: DeviceState) -> bool:
        """Satır silinince okunan port/VLAN durumu değişiyorsa, o satırı zaten bir işlem karşılıyordur."""
        text, skip = st.config.splitlines(), {"config", "read_at", "users", "snmp", "extras"}  # kullanıcı ve SNMP elle bakılacaklara yazılır
        a = driver.parse_backup(st.config, now)
        b = driver.parse_backup("\n".join([*text[:n], *text[n + 1:]]), now)
        return a.model_dump(exclude=skip) != b.model_dump(exclude=skip)

    def apply(self, device: Device, name: str, digest: str, *, others: bool) -> Outcome:
        live = self.changes.devices.refresh(device)
        if live.error:
            raise live.error
        if live.state:
            driver = self.changes.devices.registry.driver(device.profile_id, device.options)
            learned = self._dialect(device, driver, driver.parse_backup(self.changes.backups.read(device.id, name), live.state), live.state)
            device = self.changes._update(device, options=learned.options)
        rp = self.plan(device, name, others=others)
        if rp.plan is None or rp.plan.digest != digest:
            raise Refused("Cihaz önizlemeden bu yana değişmiş, hiçbir şey gönderilmedi. Yeniden önizleyip onaylayın.")
        self.changes.add(device, rp.intents)
        out = self.changes.apply(device, digest)
        if out.kind == "ok":
            out.title = "Yedek geri yüklendi, yeniden bağlanılarak doğrulandı"
            out.text = "Ağın çalıştığını kontrol edin, sonra kalıcı kaydedin."
        else:
            self.changes.discard(device.id)
        return out
