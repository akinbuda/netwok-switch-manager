"""Aptal mod: yönetilen switch'i düz (yönetilmeyen gibi çalışan) switch'e çevirme planı.

Yazma işi ChangeService'tedir; yedek, yeniden bağlanıp doğrulama ve "doğrulanmadan
kaydetme yok" kuralları burada da geçerlidir. STP ve loop koruması bilerek açık bırakılır.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface
from typing import Optional

from ..core.errors import Refused, Unsupported
from ..core.intents import DhcpGuard, DeleteVlan, Intent, ManagementDhcp, ManagementIp, PortAccess, PortAdmin, RemoveManagementIp, Unrestrict
from ..core.models import Device, DeviceState, PortMode
from ..drivers.base import SwitchDriver, ranges, render_lines
from ..drivers.block import split_blocks
from .changes import ChangeService, Outcome, Plan

RESERVED = range(1002, 1006)
"""Cisco'nun silinemeyen eski VLAN'ları."""
_PORT_LIMIT = re.compile(r"access-(?:group|list)|port-security|port-access|traffic-(?:filter|policy)|packet-filter|service-policy|dot1x|mac-authen"
                         r"|\bauthentication\b|isolate|protected|private-vlan|arp inspection|\bip (?:source|verify)|\bfilter\b", re.I)
_GLOBAL_LIMIT = re.compile(r"^(?:aaa port-access|dot1x|ip dhcp snooping|dhcp[ -]snooping|ip arp inspection|mac-authentication|filter\s|port-security|management-vlan|primary-vlan"
                           r"|create access_profile|config traffic_segmentation (\S+) forward_list (?!\1\b|all\b)|enable 802\.1x|set firewall|set ethernet-switching-options secure)", re.I)


@dataclass
class FlatPlan:
    keep_ip: bool
    open_ports: bool
    dhcp: bool = False
    """Sabit IP kalkar, adres DHCP'den alınır; ağdan bağlıyken de yapılabilir."""
    blockers: list[str] = field(default_factory=list)
    """Doluysa işlem yapılamaz."""
    intents: list[Intent] = field(default_factory=list)
    summary: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    manual: list[str] = field(default_factory=list)
    """Programın tanımadığı, silinmeyen kısıt satırları."""
    plan: Optional[Plan] = None

    @property
    def commands(self) -> list[str]:
        return [*self.plan.commands, *self.plan.finish] if self.plan else []


def _names(state: DeviceState, ports: list[str]) -> str:
    """Ardışık portları kısaltır: 1-4, 7"""
    order = {n: i for i, n in enumerate(state.ports)}
    if all(p.isdigit() for p in ports):
        return ranges(sorted(map(int, ports)), ", ", "-")
    return ", ".join(sorted(ports, key=order.__getitem__))


def limits(driver: SwitchDriver, state: DeviceState) -> tuple[list[Unrestrict], list[str]]:
    """(kaldırılabilecek kısıtlar, elle bakılacak satırlar)"""
    sp, rules = driver.profile.session, driver.profile.strip
    parse = driver.profile.parse
    out: list[Unrestrict] = []
    manual: list[str] = []
    for header, body in split_blocks(state.config):
        is_port = bool(re.match(r"interface\s", header)) and not re.match(r"interface\s+(?:vlan|loopback|null|meth|mgmt|lag|port-channel|eth-trunk|bridge)", header, re.I)
        if is_port and parse and parse.interface_header and not re.search(parse.interface_header, header):
            is_port = False
        lines, gone, titles, covered = [], [], [], []
        for ln in body if is_port else []:
            for r in rules:
                if r.scope == "port" and (m := re.search(r.match, ln, re.I)):
                    lines += render_lines(r.undo, {**m.groupdict(), "line": ln})
                    gone.append((header, ln))
                    titles.append(r.title)
                    covered.append(r.covers)
                    break
        for ln in body if is_port else []:
            if _PORT_LIMIT.search(ln) and (header, ln) not in gone and not any(c and re.search(c, ln, re.I) for c in covered):
                manual.append(f"{header}: {ln}")
        if re.match(r"(?:interface\s+)?vlan[-\w]*\s*1$", header, re.I):  # VLAN 1 kalır, üzerindeki filtre de kalır
            manual += [f"{header}: {ln}" for ln in body if _PORT_LIMIT.search(ln)]
        if lines:
            leave = "quit" if any("system-view" in c for c in sp.config_enter) else "exit"
            out.append(Unrestrict(title=f"{header.split(None, 1)[1]}: {', '.join(dict.fromkeys(titles))}", lines=[header, *lines, leave], gone=gone))
        if not header.startswith("interface"):
            hit = next(((r, m) for r in rules if r.scope == "global" and (m := re.search(r.match, header, re.I))), None)
            if hit:
                out.append(Unrestrict(title=hit[0].title, lines=render_lines(hit[0].undo, {**hit[1].groupdict(), "line": header}), gone=[(header, "")]))
            elif _GLOBAL_LIMIT.search(header):
                manual.append(header)
    return out, manual


class FlattenService:
    def __init__(self, changes: ChangeService) -> None:
        self.changes = changes

    def plan(self, device: Device, *, keep_ip: bool = True, open_ports: bool = True, dhcp: bool = False) -> FlatPlan:
        state = self.changes.devices.live(device.id).state
        if state is None:
            raise Unsupported("Cihazın güncel durumu gerekli.", hint="Önce Bağlan düğmesine basın.")
        driver = self.changes.devices.registry.driver(device.profile_id, device.options)
        fp = FlatPlan(keep_ip and not dhcp, open_ports, dhcp)
        self._blockers(fp, device, driver, state)
        if fp.blockers:
            return fp
        self._intents(fp, device, driver, state)
        if fp.intents:
            fp.plan = self.changes.plan(device, fp.intents, state)
            fp.warnings += [w for w in fp.plan.warnings if w in driver.profile.warnings.values()]
            if driver.profile.rollback_minutes:
                fp.warnings.append(f"Cihaz, {driver.profile.rollback_minutes} dakika içinde kalıcı kaydetmezseniz değişikliği kendisi geri alır.")
        return fp

    def _blockers(self, fp: FlatPlan, device: Device, driver: SwitchDriver, state: DeviceState) -> None:
        p, add = driver.profile, fp.blockers.append
        if p.read_only:
            add(f"{p.label} salt okunur desteklenir, ayar değiştirilemez.")
            return
        if device.pending or self.changes.draft(device.id):
            add("Bu cihazda bekleyen değişiklikler var. Önce onları uygulayın veya listeyi temizleyin.")
        if not state.config.strip():
            add("Cihazın yapılandırması okunamadı, bu yüzden yedek alınamaz.")
        if special := [x for x in state.ports.values() if x.special]:
            what = "; ".join(f"{x.name} ({x.special})" for x in special[:6])
            add(f"Port grubu (LACP / Eth-Trunk) veya özel ayarlı portlar var: {what}{' ve diğerleri' if len(special) > 6 else ''}. "
                "Grubu bozmak iki switch arasında loop oluşturabilir. Önce bu portların kablolarını ve ayarını elle düzenleyin.")
        homes = [v for v, ips in state.svis.items() if ips]
        if len(homes) > 1:
            add(f"Bu switch birden çok VLAN'da IP taşıyor ({', '.join(map(str, homes))}), yani ağlar arasında yönlendirme yapıyor olabilir. "
                "Düz switch yapılırsa bu ağların bağlantısı kesilir. Yönlendirmeyi başka bir cihaza taşımadan devam edilmez.")
            return
        away = [v for v in homes if v != 1]
        if away and not device.serial:
            add(f"Yönetim IP'si VLAN {away[0]} üzerinde. Ağdan bağlıyken VLAN 1'e taşınırsa bağlantı işlemin ortasında kopar. Konsol kablosuyla bağlanıp tekrar deneyin.")
        elif (away or not fp.keep_ip and not fp.dhcp and homes) and "mgmt_remove" not in p.commands:
            add(f"{p.label} için yönetim IP'sini kaldıran komut tanımlı değil."
                + (" Önce Temel ayarlar'dan IP'yi VLAN 1'e taşıyın." if away else " \"Yönetim IP'si kalsın\" seçeneğini kullanın."))
        if fp.dhcp and homes and "mgmt_dhcp" not in p.commands:
            add(f"{p.label} için adresi DHCP'den aldıran komut tanımlı değil.")
        if not fp.keep_ip and not fp.dhcp and not device.serial:
            add("Ağdan bağlıyken IP tamamen silinirse switch'e bir daha ulaşılamaz ve ayar kaydedilemez. Konsol kablosu yoksa \"Sabit IP'yi kaldır, DHCP'den alsın\" seçeneğini kullanın.")

    def _intents(self, fp: FlatPlan, device: Device, driver: SwitchDriver, state: DeviceState) -> None:
        out, say = fp.intents, fp.summary.append
        strip, fp.manual = limits(driver, state)
        out += strip
        for u in strip:
            say(f"{u.title} kaldırılır")
        todo = [p for p in state.ports.values() if p.mode is PortMode.TRUNK or p.tagged or p.pvid != 1]
        if state.dhcp_guard == "on" and "dhcp_guard" in driver.profile.commands:
            out.append(DhcpGuard(enabled=False))
            say("Sahte DHCP koruması kapatılır")
        # Uplink (trunk) en sona: ağdan bağlıysak kopma riski ondadır.
        todo.sort(key=lambda p: p.mode is PortMode.TRUNK)
        out += [PortAccess(port=p.name, vlan=1) for p in todo]
        if todo:
            say(f"{len(todo)} port VLAN 1'e alınır (access, etiketsiz): {_names(state, [p.name for p in todo])}")
        home = next((v for v, ips in state.svis.items() if ips), None)
        move: Optional[ManagementIp] = None
        if home is not None and fp.dhcp:
            if home != 1:
                out.append(RemoveManagementIp(vlan=home))
            say(f"Sabit yönetim IP'si ({', '.join(state.svis[home])}) kaldırılır, switch adresini DHCP'den alır")
        elif home is not None and not fp.keep_ip:
            out.append(RemoveManagementIp(vlan=home))
            say(f"Yönetim IP adresi ({', '.join(state.svis[home])}) kaldırılır")
        elif home not in (None, 1):
            addr = IPv4Interface(state.svis[home][0])  # type: ignore[index]
            gw = IPv4Address(state.gateway) if state.gateway and IPv4Address(state.gateway) in addr.network else None
            out.append(RemoveManagementIp(vlan=home))
            move = ManagementIp(vlan=1, address=addr, gateway=gw)  # type: ignore[arg-type]
            say(f"Yönetim IP adresi ({addr}) VLAN {home}'den VLAN 1'e taşınır")
        gone = [v for v in sorted(state.vlans) if v != 1 and v not in RESERVED]
        out += [DeleteVlan(vlan=v) for v in gone]
        if gone:
            say("Silinen VLAN'lar: " + ", ".join(f"{v} ({state.vlans[v].name})" if state.vlans[v].name else str(v) for v in gone))
        closed = [p.name for p in state.ports.values() if not p.enabled]
        if closed and fp.open_ports:
            out += [PortAdmin(port=n, enabled=True) for n in closed]
            say(f"Kapalı portlar açılır: {_names(state, closed)}")
        if home is not None and fp.dhcp:
            out.append(ManagementDhcp(vlan=1))
        if move:
            out.append(move)  # VLAN silme komutları arayüz kipinde geçersiz, o yüzden en sonda
        self._warn(fp, device, state, todo, gone, closed, home)

    @staticmethod
    def _warn(fp: FlatPlan, device: Device, state: DeviceState, todo: list, gone: list[int], closed: list[str], home: Optional[int]) -> None:  # type: ignore[type-arg]
        w = fp.warnings.append
        if gone or todo:
            w("Ayrı tutulan ağlar birleşir: kamera, misafir ve ofis cihazları birbirini görür. Her ağın kendi DHCP sunucusu varsa cihazlar yanlış ağdan adres alabilir.")
        if any(p.mode is PortMode.TRUNK and p.link for p in todo):
            up = _names(state, [p.name for p in todo if p.mode is PortMode.TRUNK and p.link])
            w(f"Kullanımdaki trunk port var ({up}). Karşı uçtaki switch hâlâ etiketli VLAN gönderiyorsa o VLAN'ların trafiği kesilir.")
        if closed and fp.open_ports:
            w("Kapalı portlar bilerek, örneğin bir loop yüzünden kapatılmış olabilir. İşlemden sonra Loop kontrolü yapın.")
        if fp.dhcp and home is not None:
            if not device.serial:
                w("Komut gidince bağlantı kopar. Program switch'i yeni adresinde arar, bulup doğruladıktan sonra kalıcı kaydetmeyi sorar. Kaydetmeden switch'i kapatıp açarsanız eski IP'sine döner.")
            w("Ağda DHCP sunucusu (modem, router) olmalı. Yoksa İlk kurulum sayfasındaki \"DHCP ile IP ver\" kullanılır. Switch'in adresi ileride değişebilir.")
        elif not fp.keep_ip and home is not None:
            w("Yönetim IP'si kalkınca SSH, Telnet ve web erişimi tamamen kesilir. Geri dönmek için konsol kablosu ya da fabrika ayarına sıfırlama gerekir.")
        elif not fp.keep_ip or fp.dhcp:
            w("Cihazda sabit yönetim IP'si görünmüyor. DHCP'den adres alıyorsa bu ayara dokunulmaz.")
        if state.features.get("stp") == "off":
            w("Bu switch'te STP kapalı. Düz switch'te tek bir yanlış kablo bütün ağı durdurur. İşlemden sonra Koruma sekmesinden açın.")
        if not device.serial:
            w("Bağlandığınız port etkilenirse erişiminiz kesilebilir. Yeniden bağlanılamazsa hiçbir şey kalıcı kaydedilmez; switch'i kapatıp açınca eski haline döner.")

    def apply(self, device: Device, digest: str, *, keep_ip: bool, open_ports: bool, dhcp: bool = False) -> Outcome:
        live = self.changes.devices.refresh(device)  # önizlemeden sonra VLAN veya port grubu eklenmiş olabilir
        if live.error:
            raise live.error
        fp = self.plan(device, keep_ip=keep_ip, open_ports=open_ports, dhcp=dhcp)
        if fp.blockers or fp.plan is None or fp.plan.digest != digest:
            raise Refused("Cihaz önizlemeden bu yana değişmiş, hiçbir şey gönderilmedi. Yeniden önizleyip onaylayın.")
        self.changes.add(device, fp.intents)
        out = self.changes.apply(device, digest)
        if out.kind == "ok":
            out.title = "Düz switch hazır, yeniden bağlanılarak doğrulandı"
            out.text = "Loop kontrolü yapın. Sorun yoksa kalıcı kaydedin."
        else:
            self.changes.discard(device.id)
        return out
