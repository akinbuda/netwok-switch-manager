"""Değişiklik akışı: taslak -> önizleme -> yedek -> uygula -> yeniden bağlan -> doğrula -> kaydet.

Değişmez kural: cihaza her yazmadan sonra SIFIRDAN yeni bir oturum açılır.
Açılamıyorsa kalıcı kayıt yapılmaz; cihaz yeniden başlatılınca eski ayarına döner.
"""
from __future__ import annotations

import hashlib
import re
import socket
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface
from typing import Callable, Iterator, Optional, Sequence

import psutil
from netmiko.exceptions import ReadException

from ..core.errors import AppError, AuthError, CommandRejected, ConnectTimeout, ReadTimeoutError, SaveError, SshNegotiationError, Unsupported
from ..core.intents import Intent
from ..core.logging_setup import log
from ..core.redact import redact
from ..core.models import Device, DeviceState, PendingIp, Port, PortMode, Status
from ..discovery.netscan import find_by_mac
from ..drivers.base import SwitchDriver
from ..drivers.dlink_smart import WAITING, ranges
from ..drivers.block import split_blocks
from ..core.extras import EXTRAS, text as extra_text
from ..drivers.extras import check as check_extra, same as same_extra
from ..drivers.features import ABOUT
from ..transport.connect import copy_host_key, open_session, reachable
from ..transport.session import CliSession
from .backups import BackupStore, diff_lines
from .devices import DeviceService, Live


@dataclass
class Plan:
    commands: list[str]
    finish: list[str]
    save: str
    summary: list[str]
    warnings: list[str]
    digest: str


@dataclass
class Outcome:
    """Son uygulamanın sonucu; cihaz sayfasında gösterilir."""

    kind: str  # ok | partial | failed | unreachable | saved
    title: str
    text: str = ""
    checks: list[tuple[str, str]] = field(default_factory=list)  # (özet, ok|sent|bad)
    diff: list[tuple[str, str]] = field(default_factory=list)
    backup: str = ""
    error: Optional[AppError] = None


@dataclass
class _Expected:
    """Yeniden bağlanınca neyin doğrulanacağı (yalnızca bellekte)."""

    intents: list[Intent]
    before: DeviceState
    after: DeviceState
    summary: list[str]
    backup: str
    was_unsaved: bool = False


class ChangeService:
    reconnect_seconds: float = 50
    """STP, port değişince bağlantıyı 30 sn'ye kadar kesebilir; ondan uzun olmalı."""
    reconnect_seconds_ip: float = 25
    """IP değişikliğinde STP beklenmez, daha kısa sürede sonuç verilir."""

    def __init__(self, devices: DeviceService, backups: BackupStore, *, simulation: bool = False) -> None:
        self.devices, self.backups, self.simulation = devices, backups, simulation
        devices.loopback_only = simulation
        self._drafts: dict[str, list[Intent]] = {}
        self._outcomes: dict[str, Outcome] = {}
        self._expected: dict[str, _Expected] = {}
        self._fallback: dict[str, tuple[str, str]] = {}
        self._guard = threading.Lock()
        self.finder: Callable[[str, str], list[str]] = find_by_mac
        self.spot: Callable[[Device], str] = lambda d: ""
        """Ulaşılamayan switch'i kabloda arar; bulduğu adres ya da boş."""
        """(MAC, eski adres) -> switch'in bulunabileceği adresler."""

    # --- taslak -----------------------------------------------------------
    def draft(self, device_id: str) -> list[Intent]:
        with self._guard:
            return list(self._drafts.get(device_id, ()))

    def outcome(self, device_id: str) -> Optional[Outcome]:
        return self._outcomes.get(device_id)

    def add(self, device: Device, intents: Sequence[Intent]) -> Plan:
        """Taslağa ekler. Listenin tamamı üretilebiliyorsa kabul edilir."""
        if not intents:
            raise Unsupported("Eklenecek bir değer girmediniz.")
        items = self.draft(device.id)
        for i in intents:
            if i.kind == "feature":
                items = [x for x in items if x.kind != "feature" or x.feature != i.feature]
            if i.kind == "extra":  # aynı kaydın sonraki hali öncekinin yerine geçer
                items = [x for x in items if x.kind != "extra" or x.what != i.what or not same_extra(i.what, x.values, i.values)]
            if i.kind in ("user", "ssh", "hostname", "mgmt_ip", "mgmt_dhcp", "dhcp_guard"):  # bunlardan tek tane anlamlı
                items = [x for x in items if x.kind != i.kind and {x.kind, i.kind} != {"mgmt_ip", "mgmt_dhcp"}]
            items.append(i)
        if not device.serial and len(items) > 1 and any(i.kind == "mgmt_ip" or i.kind == "mgmt_dhcp" and len(intents) == 1 for i in items):
            raise Unsupported("Yönetim IP değişikliği tek başına uygulanır.", hint="Önce diğer değişiklikleri uygulayıp kaydedin veya listeyi temizleyin.")
        plan = self.plan(device, items)
        with self._guard:
            self._drafts[device.id] = items
        self._outcomes.pop(device.id, None)
        return plan

    def needed(self, device: Device, intents: Sequence[Intent], state: DeviceState) -> list[Intent]:
        """Cihazda zaten geçerli olanları eler (okunabilen ayarlar için)."""
        out: list[Intent] = []
        for i in intents:
            after = SwitchDriver.project(i, state)
            readable = i.kind in ("hostname", "vlan_create", "vlan_delete", "port_access", "port_trunk", "port_description", "port_admin", "mgmt_ip", "feature", "port_security", "dhcp_guard") or i.kind == "extra" and i.what not in ("radius", "dhcp")
            if i.kind == "mgmt_dhcp" and check(i, state, state) == "ok" or readable and after == state or i.kind in ("dns", "ntp") and re.search(rf"(?<![\d.]){re.escape(str(i.server))}(?![\d.])", state.config):
                continue
            out.append(i)
            state = after
        return out

    def remove(self, device: Device, index: Optional[int] = None) -> None:
        """index None ise listeyi boşaltır. Kalan sıra artık geçersizse hata verir ve dokunmaz."""
        items = self.draft(device.id)
        items = [] if index is None else [x for n, x in enumerate(items) if n != index]
        if items:
            self.plan(device, items)
        with self._guard:
            self._drafts[device.id] = items

    def projected(self, device: Device) -> DeviceState:
        """Cihazın durumu + bekleyen liste."""
        st = self.devices.live(device.id).state
        if st is None:
            raise Unsupported("Cihazın güncel durumu gerekli.", hint="Önce Bağlan düğmesine basın.")
        for i in self.draft(device.id):
            st = SwitchDriver.project(i, st)
        return st

    def discard(self, device_id: str) -> None:
        with self._guard:
            self._drafts.pop(device_id, None)

    def plan(self, device: Device, intents: Sequence[Intent] | None = None, state: DeviceState | None = None) -> Plan:
        intents = self.draft(device.id) if intents is None else list(intents)
        state = state or self.devices.live(device.id).state
        if state is None:
            raise Unsupported("Cihazın güncel durumu gerekli.", hint="Önce Bağlan düğmesine basın.")
        if not device.serial and any(i.kind == "mgmt_remove" for i in intents):
            raise Unsupported("Yönetim IP adresi ağ bağlantısı üzerinden kaldırılamaz.", hint="Konsol kablosuyla bağlanıp tekrar deneyin.")
        driver = self._driver(device)
        commands = driver.plan(intents, state)
        finish: list[str] = []
        summary: list[str] = []
        warnings: list[str] = []
        st = state
        for i in intents:
            finish += driver.finish_plan(i, st)
            summary.append(describe(i, st))
            for w in self._warnings(device, driver, i, st):
                if w not in warnings:
                    warnings.append(w)
            st = driver.project(i, st)
        mgmt = next((i for i in intents if i.kind == "mgmt_ip"), None)
        if mgmt and device.serial or mgmt and str(mgmt.address) in state.svis.get(mgmt.vlan, []):
            commands, finish = [*commands, *finish], []  # oturum kopmayacak: "sonrası" diye bir aşama yok
        digest = hashlib.sha256("\n".join([*commands, "--", *finish]).encode()).hexdigest()
        return Plan(commands, finish, driver.save_command(state), summary, warnings, digest)

    def _driver(self, d: Device) -> SwitchDriver:
        return self.devices.registry.driver(d.profile_id, d.options)

    def _warnings(self, device: Device, driver: SwitchDriver, i: Intent, st: DeviceState) -> list[str]:
        out = [driver.profile.warnings[i.kind]] if i.kind in driver.profile.warnings else []
        if driver.profile.rollback_minutes:
            out.append(f"Cihaz, {driver.profile.rollback_minutes} dakika içinde kalıcı kaydetmezseniz değişikliği kendisi geri alır.")
        if i.kind == "raw":
            out.append("Şablon komutlarının sonucu otomatik doğrulanamaz. Uygulandıktan sonra yapılandırma farkını kontrol edin.")
        if i.kind == "feature":
            about = ABOUT[i.feature]
            out += [x for x in (about.on_note if i.enabled else about.off_note, next((f.note for f in driver.profile.features if f.id == i.feature), "")) if x]
        if i.kind == "extra":
            about, spec = EXTRAS[i.what], driver.profile.extras.get(i.what)
            out += [x for x in (about.off_warn if i.remove else about.warn, spec.note if spec and not i.remove else "") if x]
            if about.cuts and not i.remove:
                out.append("Switch'e bağlı olduğunuz port veya VLAN etkilenirse erişiminiz kesilir. Bu durumda değişiklik kalıcı kaydedilmez, switch'i kapatıp açınca eski haline döner.")
            if i.what == "svi" and i.remove and IPv4Interface(st.svis[int(i.values["vlan"])][0]).ip == _ip(device.host):
                raise Unsupported("Switch'e şu an bu adresten bağlısınız, kaldırılamaz.")
        port = st.find(getattr(i, "port", ""))
        risky = i.kind in ("port_access", "port_trunk", "port_speed") or (i.kind == "port_admin" and not i.enabled)
        if port and risky and (port.mode is PortMode.TRUNK or port.link):
            what = "trunk" if port.mode is PortMode.TRUNK else "kullanımda"
            out.append(f"{port.name} şu an {what}. Cihaza bu port üzerinden bağlıysanız erişiminiz kesilir; bu durumda değişiklik kalıcı kaydedilmez.")
        if i.kind == "user" and i.username == device.username and not driver.profile.user_replaces_login:
            out.append(f"Bu, uygulamanın da kullandığı '{i.username}' hesabı. Şifresi değişirse kayıtlı şifre de güncellenir.")
        if i.kind in ("lag_create", "lag_delete"):
            out.append("Gruptaki portların bağlantısı kısa süre kesilir. Switch'e bu portlardan bağlıysanız erişiminiz kopar ve değişiklik kaydedilmez; başka bir porttan bağlanın.")
        if i.kind == "lag_create":
            out.append("Karşı cihazda da aynı portlar için LACP grubu kurulmalı. İki taraf da hazır olana kadar tek kablo takılı kalsın, yoksa loop oluşabilir.")
        if i.kind == "port_security" and i.enabled:
            out.append(f"Portta ilk görülen {i.max} cihaz öğrenilir, başka cihaz takılırsa engellenir. Cihazı değiştireceğiniz zaman güvenliği kapatıp yeniden açın.")
        if i.kind == "dhcp_guard" and i.enabled:
            out.append(f"Yalnızca şu portlardan IP dağıtılabilir: {', '.join(i.trusted)}. Modem, router veya DHCP sunucusu başka bir porttaysa o ağdaki hiç kimse IP alamaz.")
            if any(p.link and p.mode is PortMode.TRUNK and p.name not in i.trusted for p in st.links()):
                out.append("Seçmediğiniz bir trunk port kullanımda. Sunucu o yöndeyse cihazlar IP alamaz.")
        if i.kind == "snmp_delete":
            out.append("Bu topluluk adını kullanan izleme programları switch'i göremez.")
        if i.kind == "ssh" and device.protocol.value == "telnet":
            out.append("SSH açıldıktan sonra cihazı düzenleyip bağlantı türünü SSH yapabilirsiniz.")
        if i.kind == "mgmt_dhcp" and not device.serial:
            out.append("Switch adresini modemden ya da ağdaki DHCP sunucusundan alır. Bağlantı kısa süre kopar, program switch'i yeni adresinde kendisi arar.")
            out.append("Ağda DHCP sunucusu yoksa switch'e ulaşılamaz. Değişiklik o durumda kaydedilmez, switch'i kapatıp açınca eski adresi geri gelir.")
        if i.kind == "mgmt_ip":
            if i.address.ip.is_loopback and not self.simulation:
                raise Unsupported("127.x.x.x adresi bir cihaza verilemez.")
            if not any(i.vlan == v for v in st.svis) and st.svis:
                out.append(f"Eski yönetim arayüzü (VLAN {', '.join(map(str, st.svis))}) silinmez, yanına yenisi eklenir.")
            if not device.serial and str(i.address) not in st.svis.get(i.vlan, []) and not self._local_network_has(i.address.ip):
                out.append(f"Bilgisayarınızın hiçbir ağ kartı {i.address.network} ağında değil. Araya giren bir yönlendirici yoksa yeni adrese "
                           "ulaşılamaz ve değişiklik kaydedilmez. Önce ağ kartınıza bu ağdan bir adres verin.")
            if i.gateway is None and st.gateway and IPv4Address(st.gateway) not in i.address.network:
                out.append(f"Mevcut ağ geçidi {st.gateway} yeni ağın dışında kalıyor. Cihaza başka ağlardan erişilecekse yeni geçidi de girin.")
        return out

    def _local_network_has(self, ip: IPv4Address) -> bool:
        if self.simulation:
            return ip.is_loopback
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == socket.AF_INET and a.netmask and ip in IPv4Interface(f"{a.address}/{a.netmask}").network:
                    return True
        return False

    # --- uygulama -----------------------------------------------------------
    def apply(self, device: Device, digest: str, adopt_user: bool = False) -> Outcome:
        """adopt_user: oluşturulan kullanıcı, uygulamanın bu cihazdaki yeni girişi olur."""
        with self._busy(device):
            out = self._apply(self._fresh(device), digest, adopt_user)
            self._outcomes[device.id] = out
            return out

    def _apply(self, device: Device, digest: str, adopt_user: bool) -> Outcome:
        intents = self.draft(device.id)
        if not intents:
            return Outcome("failed", "Uygulanacak değişiklik yok")
        if device.pending:
            return Outcome("failed", "Önce bekleyen IP değişikliğini sonuçlandırın")
        driver = self._driver(device)
        mgmt = next((i for i in intents if i.kind == "mgmt_ip"), None)
        rejected: Optional[AppError] = None
        backup = ""
        try:
            with self._open(device, driver) as s:
                before = driver.read_state(s)
                self._store_live(device, before, s)
                plan = self.plan(device, intents, before)
                if plan.digest != digest:
                    return Outcome("failed", "Hiçbir şey gönderilmedi: cihaz önizlemeden bu yana değişmiş",
                                   "Aşağıdaki komutlar cihazın güncel durumuna göre yenilendi. Kontrol edip tekrar onaylayın.")
                if not plan.commands:
                    self.remove(device)
                    return Outcome("ok", "Cihaz zaten istenen durumda", "Hiçbir komut gönderilmedi.")
                if not before.config.strip():
                    return Outcome("failed", "Hiçbir şey gönderilmedi: yedek alınamadı",
                                   "Cihazın yapılandırması okunamadığı için değişiklik yapılmadı. Komut Lehçesi ayarını kontrol edin.")
                moving = mgmt is not None and not device.serial and str(mgmt.address) not in before.svis.get(mgmt.vlan, []) and device.host != str(mgmt.address.ip)
                if moving and self._reachable(str(mgmt.address.ip)) and address_in_use(str(mgmt.address.ip)):
                    return Outcome("failed", f"Hiçbir şey gönderilmedi: {mgmt.address.ip} adresi kullanımda",
                                   "Bu adreste başka bir cihaz yanıt veriyor. Boş bir adres seçin.")
                backup = self.backups.write(device.id, before.facts.hostname, before.config, "degisiklik-oncesi")
                expected = before
                for i in intents:
                    expected = driver.project(i, expected)
                exp = _Expected(intents, before, expected, plan.summary, backup, device.unsaved)
                self._expected[device.id] = exp
                # Göndermeden ÖNCE diske yaz: uygulama ortada kapanırsa iz kalsın.
                leaves = not device.serial and any(i.kind == "mgmt_dhcp" for i in intents)
                pending = PendingIp(host=str(mgmt.address.ip), finish=plan.finish) if moving and mgmt else PendingIp(host="") if leaves else None
                device = self._update(device, unsaved=True, pending=pending)
                log.info("Değişiklik uygulanıyor: %s | %s", device.name, "; ".join(plan.summary))
                try:
                    driver.apply(s, intents, before, plan.commands, moving or leaves)
                except CommandRejected as e:
                    log.warning("%s: %s", device.name, e.detail)
                    rejected = e
                    if pending:
                        device = self._update(device, pending=None)
        except (ReadTimeoutError, ConnectTimeout) as e:
            if not backup:  # henüz hiçbir şey gönderilmedi
                return Outcome("failed", "Hiçbir şey gönderilmedi: " + e.title, e.detail or e.hint, error=e)
            rejected = e
        except AppError as e:
            return Outcome("failed", "Hiçbir şey gönderilmedi: " + e.title, e.detail or e.hint, error=e)
        with self._guard:
            self._drafts.pop(device.id, None)
        user = next((i for i in intents if i.kind == "user"), None)
        if user and rejected is None:
            device = self._switch_login(device, driver, user.username, user.password.get_secret_value(), adopt_user)
        return self._conclude(device, driver, rejected, min(self.reconnect_seconds, self.reconnect_seconds_ip) if device.pending and device.pending.host else self.reconnect_seconds)

    def _switch_login(self, device: Device, driver: SwitchDriver, username: str, password: str, adopt: bool) -> Device:
        """Kendi hesabımız değiştiyse yeniden bağlanma yeni bilgilerle yapılmalı."""
        new = (username, password)
        old = (device.username, self.devices.secrets(device)[0])
        if not (adopt or username == device.username or driver.profile.user_replaces_login):
            return device
        # Konsolun kendi şifresi olabilir (Huawei): önce eskisi, olmazsa yenisi denenir.
        first, second = (old, new) if device.serial and adopt else (new, old)
        self._fallback[device.id] = second
        return self._set_login(device, *first)

    def _set_login(self, device: Device, username: str, password: str) -> Device:
        self.devices.set_password(device.id, password)
        return self._update(device, username=username)

    def _conclude(self, device: Device, driver: SwitchDriver, rejected: Optional[AppError], seconds: float) -> Outcome:
        """Sıfırdan bağlanır, tamamlayıcı komutları çalıştırır, sonucu doğrular."""
        exp = self._expected.get(device.id)
        deadline = time.monotonic() + seconds
        last: AppError
        while True:
            try:
                return self._verify(device, driver, exp, rejected)
            except (ConnectTimeout, SshNegotiationError, ReadTimeoutError) as e:
                last = e
            except AuthError as e:
                last = e
                other = self._fallback.pop(device.id, None)
                if other is None:
                    break
                device = self._set_login(device, *other)
                continue
            except AppError as e:
                last = e
                break  # yanlış şifre, değişen SSH kimliği: beklemek düzeltmez
            if time.monotonic() > deadline:
                break
            time.sleep(1)
        log.warning("%s: değişiklik sonrası yeniden bağlanılamadı (%s)", device.name, last.title)
        if device.pending and not device.pending.host:
            self._mark(device, last)
            return Outcome("unreachable", "Switch'in DHCP'den aldığı adres bulunamadı", "Ağda DHCP sunucusu yoksa switch adres alamaz. Aşağıdaki seçeneklerden birini kullanın.",
                           backup=exp.backup if exp else "", error=last)
        if device.pending and isinstance(last, (ConnectTimeout, SshNegotiationError, ReadTimeoutError)):
            old = self._try_old_address(device, driver, exp)
            if old:
                return old
        self._fallback.pop(device.id, None)
        where = device.pending.host if device.pending else device.host
        self._mark(device, last)
        if device.pending and not device.serial and (now := self.spot(device)):
            return Outcome("unreachable", f"Switch şu an {now} adresinde duruyor, değişiklik kaydedilmedi",
                           "Kayıp switch'i bul sayfasını açıp Bu adrese bağlan düğmesine basın.", backup=exp.backup if exp else "", error=last)
        return Outcome(
            "unreachable", f"{where} adresine bağlanılamadı, değişiklik kaydedilmedi",
            "Yeni ayar cihazda çalışıyor olabilir ama kalıcı değil. Cihazı kapatıp açarsanız eski ayarlarına döner."
            + (" Bilgisayarınızın yeni ağa erişebildiğinden emin olup tekrar deneyin." if device.pending else ""),
            backup=exp.backup if exp else "", error=last)

    def _verify(self, device: Device, driver: SwitchDriver, exp: Optional[_Expected], rejected: Optional[AppError]) -> Outcome:
        target = (device.pending.host or self._locate(device, driver, exp)) if device.pending else device.host
        note = ""
        if device.pending:
            # Yeni adresteki cihaz AYNI SSH kimliğini taşımalı; değilse şifre gönderilmez.
            copy_host_key(self.devices.paths.known_hosts, device.host, target, device.port)
        with self._open(device.model_copy(update={"host": target}), driver) as s:
            after = driver.read_state(s)
            if exp and not _same_device(exp.before, after):
                raise AppError("Bu adreste farklı bir cihaz yanıt verdi.", hint="Adres çakışması olabilir. Değişiklik kaydedilmedi.")
            if device.pending:
                finish = device.pending.finish
                device = self._update(device, host=target, pending=None)
                if finish:
                    try:
                        driver.send(s, finish)
                    except CommandRejected as e:
                        note = f"Yeni adres çalışıyor, ancak tamamlayıcı komut reddedildi: {e.detail}"
                    after = driver.read_state(s)
            self._store_live(device, after, s)
        if exp is None:
            return Outcome("ok", "Yeni adresten bağlanıldı", note or "Ayarları kontrol edip kalıcı kaydedin.")
        checks = [(text, check(i, exp.after, after)) for i, text in zip(exp.intents, exp.summary)]
        diff = diff_lines(self._safe(exp.before.config), self._safe(after.config))
        if rejected and after.config == exp.before.config:
            self._update(device, unsaved=exp.was_unsaved)
            self._expected.pop(device.id, None)
            return Outcome("failed", "Cihaz komutu reddetti, ayarlar değişmedi", rejected.detail, backup=exp.backup, error=rejected)
        if rejected:
            return Outcome("partial", "Değişikliklerin bir kısmı uygulandı", rejected.detail, checks, diff, exp.backup, rejected)
        bad = any(r == "bad" for _, r in checks)
        return Outcome("partial" if bad or note else "ok",
                       "Bazı ayarlar beklendiği gibi görünmüyor" if bad else "Uygulandı, yeniden bağlanılarak doğrulandı",
                       note, checks, diff, exp.backup)

    def _locate(self, device: Device, driver: SwitchDriver, exp: Optional[_Expected]) -> str:
        """DHCP'ye geçen switch'i bulur. Aynı adresi geri almış olabilir, önce ona bakılır."""
        mac = exp.before.facts.mac if exp else device.mac
        if reachable(device, self.devices.secrets(device)[0], 2):
            return device.host
        others = {d.host for d in self.devices.store.list() if d.id != device.id}  # aynı seriden iki switch'in MAC'i yakın olabilir
        for ip in self.finder(mac, device.host) if mac else []:
            if ip != device.host and ip not in others:
                log.info("%s yeni adreste bulundu: %s", device.name, ip)
                return ip
        raise ConnectTimeout("Switch ağda bulunamadı.")

    def _try_old_address(self, device: Device, driver: SwitchDriver, exp: Optional[_Expected]) -> Optional[Outcome]:
        old = device.model_copy(update={"pending": None})
        try:
            with self._open(old, driver) as s:
                after = driver.read_state(s)
                self._store_live(device, after, s)
        except AppError:
            return None
        same = exp is not None and after.config == exp.before.config
        self._update(device, pending=None, unsaved=exp.was_unsaved if exp and same else True)
        if m := re.search(rf"^# {WAITING} (\S+)", after.config, re.M):
            return Outcome("partial", "Switch yeni adresi aldı ama yeniden başlayınca kullanacak",
                           f"Cihaz sayfasında önce Kalıcı kaydet, sonra Switch'i yeniden başlat düğmesine basın. Açılınca cihazı düzenleyip IP adresini {m[1]} yapın.", backup=exp.backup if exp else "")
        return Outcome("failed" if same else "partial", "Cihaz hâlâ eski adresinde yanıt veriyor", "IP değişikliği etkin olmamış görünüyor.",
                       diff=diff_lines(self._safe(exp.before.config), self._safe(after.config)) if exp else [], backup=exp.backup if exp else "")

    # --- yeniden deneme, kaydetme, elle yedek -----------------------------------
    def retry(self, device: Device, host: str = "") -> Outcome:
        """host: DHCP'den alınan adresi kullanıcı yazdıysa. Kimlik denetimi yine yapılır."""
        with self._busy(device):
            device = self._fresh(device)
            if host and device.pending and not device.pending.host:
                try:
                    ip = str(IPv4Address(host))
                except ValueError as e:
                    raise AppError("IP adresi geçersiz.") from e
                self.devices.ensure_allowed(device.model_copy(update={"host": ip}))
                device = device.model_copy(update={"pending": PendingIp(host=ip)})
            out = self._conclude(device, self._driver(device), None, 0)
            self._outcomes[device.id] = out
            return out

    def found_at(self, device: Device, host: str) -> Outcome:
        """Switch kabloda MAC'inden tanındı; bulunduğu adresten bağlanılır. Hiçbir komut gönderilmez."""
        with self._busy(device):
            device = self._fresh(device)
            self.devices.ensure_allowed(device.model_copy(update={"host": host}))
            self._expected.pop(device.id, None)
            moved = device.model_copy(update={"pending": PendingIp(host=host)})
            last: Optional[AppError] = None
            for wait in (0, 1, 2):
                time.sleep(wait)
                try:
                    out = self._verify(moved, self._driver(device), None, None)
                    break
                except AppError as e:
                    last = e
            else:
                return Outcome("unreachable", f"{host} adresinden yanıt alınamadı", "Switch orada görünüyor ama oturum açılamadı.", error=last)
            out.title, out.text = f"Switch bulundu, {host} adresinden bağlanıldı", "Başka bir IP istiyorsanız Genel sekmesinden ya da Modem ve IP düzeni sayfasından yeniden verin."
            self._outcomes[device.id] = out
            return out

    def forget_pending(self, device: Device) -> None:
        """Kullanıcı cihazı yeniden başlattı: eski adres geçerli, kaydedilmemiş iş yok."""
        with self._busy(device):
            self._update(self._fresh(device), pending=None, unsaved=False)
            self._expected.pop(device.id, None)
            self._outcomes.pop(device.id, None)
        log.info("Bekleyen değişiklik bırakıldı: %s", device.name)

    def save(self, device: Device) -> Outcome:
        """Kalıcı kaydeder. Yeni oturum açmak zorunda olduğu için, yeniden
        bağlanılamayan bir cihazda kaydetmek yapısal olarak mümkün değildir."""
        with self._busy(device):
            device = self._fresh(device)
            if device.pending:
                out = Outcome("failed", "Kaydedilmedi: yeni adresten henüz bağlanılamadı", "Önce yeni adresten bağlantıyı doğrulayın.")
            else:
                driver = self._driver(device)
                try:
                    if driver.profile.read_only:
                        raise Unsupported(f"{driver.profile.label} salt okunur desteklenir.")
                    with self._open(device, driver) as s:
                        state = driver.read_state(s)
                        exp = self._expected.get(device.id)
                        if driver.profile.rollback_minutes and exp and state.config == exp.before.config:
                            self._expected.pop(device.id)
                            self._update(device, unsaved=False)
                            raise SaveError("Onay süresi doldu, cihaz değişikliği kendisi geri aldı.", hint="Değişikliği yeniden uygulayıp süresi içinde kaydedin.")
                        driver.save(s, state)
                    self._store_live(device, state, s)
                    device = self._update(device, unsaved=False)
                    self._expected.pop(device.id, None)
                    out = Outcome("saved", "Kalıcı kaydedildi", "Cihaz yeniden başlasa da ayarlar korunur.")
                    if state.config.strip():
                        out.backup = self.backups.write(device.id, state.facts.hostname, state.config, "kayit-sonrasi")
                except AppError as e:
                    out = Outcome("failed", e.title, e.detail or e.hint, error=e)
            self._outcomes[device.id] = out
            return out

    def factory_reset(self, device: Device) -> Outcome:
        """Yedek alınamadıysa hiçbir şey gönderilmez. Sonuç cihazdan doğrulanamaz: IP adresi de silinir."""
        with self._busy(device):
            device = self._fresh(device)
            driver = self._driver(device)
            spec = driver.profile.factory
            if spec is None:
                raise Unsupported(f"{driver.profile.label} için sıfırlama komutu tanımlı değil.", hint="Cihazın kılavuzundaki düğme yöntemini kullanın.")
            backup, erased = "", False
            try:
                with self._open(device, driver) as s:
                    before = driver.read_state(s)
                    if not before.config.strip():
                        return self._keep(device, Outcome("failed", "Sıfırlanmadı: yedek alınamadı", "Cihazın yapılandırması okunamadığı için hiçbir şey gönderilmedi."))
                    backup = self.backups.write(device.id, before.facts.hostname, before.config, "sifirlama-oncesi")
                    log.warning("Fabrika ayarına sıfırlama: %s", device.name)
                    for n, raw in enumerate(spec.commands):
                        last, cmd = n == len(spec.commands) - 1, raw.lstrip("-")
                        erased = True  # yanıt yarıda kesilirse silinmiş olabilir
                        try:
                            text = s.run(cmd, spec.answers, timeout=40, reboots=last)
                        except (ReadTimeoutError, OSError, EOFError, ReadException) as e:
                            if not last or "tanınmayan" in (getattr(e, "detail", "") or str(e)):
                                raise
                            text = ""  # bağlantı koptu: cihaz yeniden başlıyor
                        if (err := driver.find_error(text)) and not raw.startswith("-"):
                            erased = n > 0
                            raise CommandRejected(f"'{cmd}' -> {err}")
                    s.abandon()
            except (AppError, OSError, EOFError, ReadException) as e:
                err2 = e if isinstance(e, AppError) else ConnectTimeout(str(e))
                title = "Sıfırlama yarıda kaldı" if erased else "Sıfırlanmadı"
                text = (err2.detail or err2.hint) + (" Kayıtlı ayar silinmiş olabilir. Cihazın elektriğini kesip takın." if erased else "")
                return self._keep(device, Outcome("failed", title, text, backup=backup, error=err2))
            with self._guard:
                self._drafts.pop(device.id, None)
            self._expected.pop(device.id, None)
            self._update(device, unsaved=False, pending=None, status=Status.UNKNOWN, status_detail="")
            self.devices.set_live(device.id, Live())
            return self._keep(device, Outcome("ok", "Sıfırlama komutu gönderildi, cihaz yeniden başlıyor",
                                              "3-5 dakika bekleyin. Cihazın IP adresi büyük olasılıkla değişti, bu yüzden sonuç buradan doğrulanamaz. "
                                              f"Yeniden bulmak için İlk kurulum sayfasını kullanın. {spec.note}".strip(), backup=backup))

    def _keep(self, device: Device, out: Outcome) -> Outcome:
        self._outcomes[device.id] = out
        return out

    def backup_now(self, device: Device) -> str:
        live = self.devices.refresh(device)
        if live.error:
            raise live.error
        assert live.state
        if not live.state.config.strip():
            raise Unsupported("Bu cihazdan yapılandırma okunamadı.", hint="Komut Lehçesi ayarını kontrol edin.")
        return self.backups.write(device.id, live.state.facts.hostname, live.state.config, "elle")

    # --- yardımcılar ---------------------------------------------------------
    @contextmanager
    def _busy(self, device: Device) -> Iterator[None]:
        lock = self.devices.lock(device.id)
        if not lock.acquire(timeout=5):
            raise AppError("Bu cihazda başka bir işlem sürüyor.", hint="Bitmesini bekleyip tekrar deneyin.")
        try:
            yield
        finally:
            lock.release()

    @contextmanager
    def _open(self, device: Device, driver: SwitchDriver) -> Iterator[CliSession]:
        password, enable = self.devices.secrets(device)
        self.devices.ensure_allowed(device)
        with open_session(device, driver.profile, password, enable, self.devices.paths.known_hosts, timeout=5) as s:
            yield s

    def _reachable(self, host: str) -> bool:
        return not self.simulation or host.startswith("127.")

    def _fresh(self, device: Device) -> Device:
        d = self.devices.store.get(device.id)
        if d is None:
            raise AppError("Cihaz listeden silinmiş.")
        return d

    def _update(self, device: Device, **values: object) -> Device:
        d = self._fresh(device).model_copy(update=values)
        self.devices.store.save(d)
        return d

    def _store_live(self, device: Device, state: DeviceState, s: CliSession) -> None:
        self.devices.set_live(device.id, Live(state=state, weak_ssh=s.weak_ssh))
        self.devices.mark(device.id, None, state)

    def _mark(self, device: Device, e: AppError) -> None:
        self.devices.mark(device.id, e, None)

    @staticmethod
    def _safe(config: str) -> str:
        return redact(config)


def _same_device(a: DeviceState, b: DeviceState) -> bool:
    if a.facts.serial and b.facts.serial:
        return a.facts.serial == b.facts.serial
    return a.facts.model == b.facts.model


def address_in_use(ip: str) -> bool:
    """Adreste yanıt veren biri var mı? Reddedilen bağlantı da 'biri var' demektir."""
    hit = threading.Event()

    def probe(port: int) -> None:
        try:
            socket.create_connection((ip, port), timeout=1).close()
            hit.set()
        except ConnectionRefusedError:
            if not ip.startswith("127."):  # loopback'te boş adres de reddeder
                hit.set()
        except OSError:
            pass

    threads = [threading.Thread(target=probe, args=(p,), daemon=True) for p in (22, 23, 80, 443)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(1.5)
    return hit.is_set()


# --- insan okur özet ve doğrulama ---------------------------------------------
def _port_text(p: Port) -> str:
    if p.mode is PortMode.TRUNK:
        return f"trunk (etiketsiz {p.pvid or 'yok'}, etiketli {ranges(p.tagged, ', ', '-') or 'yok'})"
    return f"access VLAN {p.pvid or 'yok'}" if p.mode is PortMode.ACCESS else f"varsayılan (VLAN {p.pvid})"


def _ip(host: str) -> Optional[IPv4Address]:
    try:
        return IPv4Address(host)
    except ValueError:
        return None


def describe(i: Intent, st: DeviceState) -> str:
    """'GE0/0/1: access VLAN 10 → access VLAN 20' biçiminde önce/sonra özeti."""
    after = SwitchDriver.project(i, st)
    p, q = st.find(getattr(i, "port", "")), after.find(getattr(i, "port", ""))
    onoff = {True: "açık", False: "kapalı"}
    if i.kind in ("port_access", "port_trunk") and p and q:
        return f"{i.port}: {_port_text(p)} → {_port_text(q)}"
    if i.kind == "port_description" and p:
        return f"{i.port} açıklaması: {p.description or 'boş'} → {i.text or 'boş'}"
    if i.kind == "port_admin" and p:
        return f"{i.port}: {onoff[p.enabled]} → {onoff[i.enabled]}"
    if i.kind == "port_poe":
        return f"{i.port} PoE: {onoff[i.enabled]}"
    if i.kind == "port_speed":
        return f"{i.port} hızı: {'otomatik' if i.speed == 'auto' else i.speed.replace('-', ' Mbit/s ')}"
    if i.kind == "feature":
        was = {"on": "açık", "off": "kapalı", "part": "bazı portlarda açık"}.get(st.features.get(i.feature, ""), "bilinmiyor")
        return f"{ABOUT[i.feature].title}: {was} → {onoff[i.enabled]}"
    if i.kind == "extra":
        return f"{EXTRAS[i.what].title}: {extra_text(i.what, i.values)}" + (" (kaldırılır)" if i.remove else "")
    if i.kind == "port_security":
        def word(n: Optional[int]) -> str:
            return f"en çok {n} cihaz" if n else "kapalı"
        return f"{i.port} port güvenliği: {word(p.secure if p else None)} → {word(i.max if i.enabled else None)}"
    if i.kind == "dhcp_guard":
        return f"Sahte DHCP koruması açılır, güvenilen portlar: {', '.join(i.trusted)}" if i.enabled else "Sahte DHCP koruması kapatılır"
    if i.kind == "hostname":
        return f"Cihaz adı: {st.facts.hostname} → {i.name}"
    if i.kind == "vlan_create":
        old = st.vlans.get(i.vlan)
        return f"VLAN {i.vlan} adı: {old.name or 'boş'} → {i.name}" if old else f"VLAN {i.vlan} ({i.name}) eklenir"
    if i.kind == "vlan_delete":
        return f"VLAN {i.vlan} ({st.vlans[i.vlan].name if i.vlan in st.vlans else ''}) silinir"
    if i.kind == "mgmt_ip":
        gw = f", ağ geçidi {i.gateway}" if i.gateway else ""
        return f"Yönetim IP (VLAN {i.vlan}): {', '.join(st.svis.get(i.vlan, [])) or 'yok'} → {i.address}{gw}"
    if i.kind == "user_delete":
        return f"Kullanıcı {i.username} silinir"
    if i.kind in ("snmp_add", "snmp_delete"):
        return f"SNMP topluluğu {i.community} " + ("eklenir (yalnızca okuma)" if i.kind == "snmp_add" else "silinir")
    if i.kind == "lag_create":
        return f"Port grubu {i.name} kurulur (LACP): {', '.join(i.ports)}"
    if i.kind == "lag_delete":
        return f"Port grubu {i.name} silinir: {', '.join(st.groups[i.name].members) if i.name in st.groups else ''}"
    return {"dns": lambda: f"DNS sunucusu: {i.server}", "ntp": lambda: f"NTP sunucusu: {i.server}",
            "user": lambda: f"Yönetici kullanıcı: {i.username}", "ssh": lambda: f"SSH açılır ({i.username})", "raw": lambda: f"Şablon: {i.title} ({len(i.lines)} komut)",
            "unrestrict": lambda: f"{i.title} kaldırılır", "restore": lambda: f"{i.title} geri yüklenir", "mgmt_dhcp": lambda: f"Yönetim IP (VLAN {i.vlan}): {', '.join(st.svis.get(i.vlan, [])) or 'yok'} → DHCP'den alınır", "mgmt_remove": lambda: f"Yönetim IP (VLAN {i.vlan}): {', '.join(st.svis.get(i.vlan, []))} → yok"}[i.kind]()


def check(i: Intent, expected: DeviceState, actual: DeviceState) -> str:
    """ok: cihazdan okunup doğrulandı, sent: kabul edildi ama okunamıyor, bad: uyuşmuyor."""
    def same(a: object, b: object) -> str:
        return "ok" if a == b else "bad"

    port = getattr(i, "port", None)
    if i.kind in ("port_access", "port_trunk", "port_description", "port_admin"):
        home = next((g for g in expected.groups.values() if port in g.members), None)
        if home and i.kind in ("port_access", "port_trunk") and home.name in actual.groups:
            return same(port in home.members, port in actual.groups[home.name].members)  # portun VLAN'ı artık grubunki
        e, a = expected.find(port), actual.find(port)
        if e is None or a is None:
            return "bad"
        attrs = {"port_description": ["description"], "port_admin": ["enabled"]}.get(i.kind, ["mode", "pvid", "tagged"])
        return same([getattr(e, x) for x in attrs], [getattr(a, x) for x in attrs])
    if i.kind in ("vlan_create", "vlan_delete"):
        return same(expected.vlans.get(i.vlan), actual.vlans.get(i.vlan))
    if i.kind == "hostname":
        return same(expected.facts.hostname, actual.facts.hostname)
    if i.kind == "mgmt_ip":
        return "ok" if str(i.address) in actual.svis.get(i.vlan, []) and expected.gateway == actual.gateway else "bad"
    if i.kind == "feature":
        now = actual.features.get(i.feature, "unknown")
        return "sent" if now == "unknown" else same(now, "on" if i.enabled else "off")
    if i.kind == "extra":
        return check_extra(expected, actual, i.what, i.values, i.remove)
    if i.kind == "port_security":
        e, a = expected.find(i.port), actual.find(i.port)
        return "sent" if not actual.config.strip() else same(e and e.secure, a and a.secure)
    if i.kind == "dhcp_guard":
        return "sent" if not actual.dhcp_guard else same((expected.dhcp_guard, sorted(expected.dhcp_trusted)), (actual.dhcp_guard, sorted(actual.dhcp_trusted)))
    if i.kind in ("user_delete", "snmp_add", "snmp_delete", "lag_create", "lag_delete") and not actual.config.strip():
        return "sent"
    if i.kind == "user_delete":
        return "bad" if i.username in actual.users else "ok"
    if i.kind in ("snmp_add", "snmp_delete"):
        there = any(c.name == i.community for c in actual.snmp)
        if any(not c.name for c in actual.snmp):  # şifreli gösterim: yalnızca sayıdan anlaşılır
            return "ok" if len(actual.snmp) == len(expected.snmp) else "sent"
        return "ok" if there == (i.kind == "snmp_add") else "bad"
    if i.kind == "lag_create":
        g = actual.groups.get(i.name)
        return "ok" if g and sorted(g.members) == sorted(i.ports) else "bad"
    if i.kind == "lag_delete":
        return "bad" if i.name in actual.groups else "ok"
    if i.kind == "mgmt_remove":
        return "bad" if actual.svis.get(i.vlan) else "ok"
    if i.kind == "mgmt_dhcp":
        return "ok" if re.search(r"^\s*(?:vlan \d+ )?(?:ip address dhcp|ip dhcp$|config ipif \S+ dhcp)", actual.config, re.M | re.I) else "bad"
    if i.kind == "restore":
        have = {(h, ln) for h, body in split_blocks(actual.config) for ln in ("", *body)}
        return "ok" if set(i.want) <= have and not have & set(i.gone) else "bad"
    if i.kind == "unrestrict":
        left = {(h, ln) for h, body in split_blocks(actual.config) for ln in ("", *body)}
        return "bad" if left & set(i.gone) else "ok"
    if i.kind in ("dns", "ntp"):
        return "ok" if str(i.server) in actual.config else "sent"
    return "sent"
