"""Sahte switch'lerin durum modeli ve CLI kabuğunun ortak kısmı."""
from __future__ import annotations

import copy
import re
import threading
from dataclasses import dataclass, field
from ipaddress import IPv4Interface
from typing import Callable, ClassVar, Optional

from . import extrasim, fieldsim, fwsim, mgmtsim, netview
from ..drivers.base import parse_vlan_ids, prefix_len, ranges

Handler = Callable[["re.Match[str]"], str]


@dataclass
class SimPort:
    name: str
    link: bool = False
    enabled: bool = True
    description: str = ""
    # Port merkezli markalar
    mode: str = ""
    access: int = 1
    native: int = 1
    allowed: Optional[set[int]] = None
    """None = komut hiç girilmemiş (marka varsayılanı geçerli)."""
    # VLAN merkezli markalar
    untagged: Optional[int] = 1
    tagged: set[int] = field(default_factory=set)
    poe: bool = True
    limits: list[str] = field(default_factory=list)
    """Porttaki ACL, port güvenliği gibi kısıt satırları (yazıldığı gibi)."""
    sfp: str = ""
    """Combo portun SFP yuvasındaki modülün türü (1000SX gibi)."""
    speed: str = "auto"
    duplex: str = "auto"


@dataclass
class SimConfig:
    hostname: str
    vlans: dict[int, str]
    ports: dict[str, SimPort]
    svis: dict[int, list[str]] = field(default_factory=lambda: {1: ["127.0.0.1/24"]})
    gateway: str = ""
    dns: list[str] = field(default_factory=list)
    ntp: list[str] = field(default_factory=list)
    users: dict[str, str] = field(default_factory=lambda: {"admin": "Sim12345"})
    ssh_lines: list[str] = field(default_factory=list)
    """SSH açma komutlarının running-config'e yansıyan satırları."""
    limits: list[str] = field(default_factory=list)
    """Cihaz genelindeki kısıt ve koruma satırları."""
    igmp: set[int] = field(default_factory=set)
    groups: dict[str, SimPort] = field(default_factory=dict)
    """Port grubu arayüzleri; üyelik portun kendi satırında ya da trunks içindedir."""
    trunks: dict[int, list[str]] = field(default_factory=dict)
    blocks: dict[str, list[str]] = field(default_factory=dict)
    """Ek özelliklerin blokları: başlık -> satırlar; "svi:20" ve "vlan:20" var olan bloklara eklenir."""
    snmp: dict[str, str] = field(default_factory=dict)
    lease: str = ""
    """DHCP'den alınan yönetim adresi; yapılandırmada adres yerine "dhcp" yazar."""

    def link(self, name: str) -> Optional[SimPort]:
        """Port veya port grubu."""
        return self.ports.get(name) or self.groups.get(name)

    @property
    def addresses(self) -> set[str]:
        return {a.split("/")[0] for ips in self.svis.values() for a in ips}


class Shell:
    """Tek bir kullanıcının oturumu. Alt sınıflar markanın komut dilini tanımlar."""

    more: ClassVar[str] = "---- More ----"
    more_ansi: ClassVar[bool] = False
    cursor_codes: ClassVar[bool] = False
    """Satır başı yerine imleç kodu gönderir (gerçek ProCurve davranışı)."""
    unknown: ClassVar[str] = "% Unknown command."
    overlap: ClassVar[str] = "Error: Invalid address."
    press_any_key: ClassVar[bool] = False

    def __init__(self, dev: "SimDevice") -> None:
        self.dev = dev
        self.mode = "exec"
        self.port: Optional[SimPort] = None
        self.vlan = 0
        self.block = ""
        self.paging = True
        self.closed = False
        self._pending: Optional[Callable[[str], str]] = None
        self._table: dict[str, list[tuple[re.Pattern[str], Handler]]] = {}
        mgmtsim.install(self)
        fieldsim.install(self)
        self.setup()
        self.reset_cmds()
        netview.protect(self)
        fwsim.install(self)
        netview.extras(self)
        netview.install(self)

    # --- kısıtlar: running-config'e eklenir, "no/undo ..." ile kalkar
    def with_limits(self, text: str) -> str:
        c = self.cfg
        if c.lease and c.lease in c.addresses:
            text = netview.hide_lease(text, self.dev.kind, c.lease)
        out = text.split("\n")
        for p in [*c.ports.values(), *c.groups.values()]:
            if not p.limits:
                continue
            at = next((i for i, ln in enumerate(out) if re.fullmatch(rf"interface (?:ethernet )?(?:eth)?{re.escape(p.name.removeprefix('eth'))}", ln)), None)
            if at is None:
                at = next(i for i, ln in enumerate(out) if ln.startswith("vlan "))
                out[at:at] = [f"interface {p.name}", "   exit"]
            out[at + 1:at + 1] = [f" {x}" for x in p.limits]
        if own := [*mgmtsim.config_lines(c, self.dev.kind), *c.limits]:
            end = max(i for i, ln in enumerate(out) if ln.strip() and ln not in ("end", "return", "#"))
            out[end:end] = own
        out = extrasim.show(self, "\n".join(out)).split("\n")
        return re.sub(r"^interface ethernet #", "interface port-channel ", "\n".join(out), flags=re.M)

    def _unlimit(self, line: str) -> bool:
        if m := re.fullmatch(r"config port_security ports (\S+) admin_state disable", line):
            own, start = self.cfg.limits, f"config port_security ports {m[1]} "
        elif line == "primary-vlan 1":
            own, start = self.cfg.limits, "primary-vlan "
        elif m := re.fullmatch(r"(?:no|undo) (.+)", line):
            own, start = self.port.limits if self.mode == "if" and self.port else self.cfg.limits, m[1]
        else:
            return False
        left = [x for x in own if not x.startswith(start)]
        changed = len(left) < len(own)
        own[:] = left
        return changed

    # --- fabrika ayarına sıfırlama
    def reset_cmds(self) -> None:
        d, k = self.dev, self.dev.kind

        def yes(question: str, then: Callable[[], object], word: str = "y") -> Callable[["re.Match[str]"], str]:
            return lambda m: self.ask(question, lambda a: (then() and "" or "") if a.lower() == word else "")

        def boot() -> None:
            d.wipe()
            d.reboot()

        if k.startswith("huawei"):
            self.on("exec", "reset saved-configuration", yes("Warning: The action will delete the saved configuration in the device.\nThe configuration will be erased to reconfigure. Continue? [Y/N]:", d.wipe))
            self.on("exec", "reboot fast", yes("Info: The system is now comparing the configuration, please wait.\nSystem will reboot! Continue?[Y/N]:", d.reboot))
        elif k == "hp_comware":
            self.on("exec", "reset saved-configuration main", yes("The saved configuration file will be erased. Are you sure? [Y/N]:", d.wipe))
            self.on("exec", "reboot", lambda m: self.ask("Start to check configuration with next startup configuration file, please wait.........DONE!\nCurrent configuration may be lost after the reboot, save current configuration? [Y/N]:",
                    lambda a: d.commit_startup() or "" if a.lower() == "y" else yes("This command will reboot the device. Continue? [Y/N]:", d.reboot)(m)))
        elif k == "hp_procurve":
            self.on("exec", "erase startup-config", yes("Configuration will be deleted and device rebooted, continue [y/n]?", boot))
        elif k == "dlink":
            self.on("exec", "reset system", yes("Command: reset system\n\nAre you sure you want to proceed with system reset?(y/n)", boot))
        elif k == "dlink_ios":
            self.on("exec", "reset system", yes("This command will clear the system's configuration to the factory default\nsettings, including the IP address and stacking settings.\n"
                                                "Clear system configuration, save, reboot? (y/n) [n] ", boot))
        elif k == "cisco_ios":
            self.on("exec", "write erase", yes("Erasing the nvram filesystem will remove all configuration files! Continue? [confirm]", d.wipe, ""))
            self.on("exec", "delete /force flash:vlan.dat", lambda m: "%Error deleting flash:vlan.dat (No such file or directory)")
            self.on("exec", "reload", lambda m: self.ask("System configuration has been modified. Save? [yes/no]: ",
                    lambda a: d.commit_startup() or "" if a.lower() == "yes" else yes("Proceed with reload? [confirm]", d.reboot, "")(m)))

    # alt sınıflar doldurur
    def setup(self) -> None: ...
    def prompt(self) -> str: raise NotImplementedError
    def banner(self) -> str: return "\n"

    @property
    def cfg(self) -> SimConfig:
        return self.dev.running

    @property
    def waiting(self) -> bool:
        return self._pending is not None

    # Tüm markalarda ortak ayar işlemleri
    def add(self, attr: str, value: str) -> str:
        items: list[str] = getattr(self.cfg, attr)
        if value not in items:
            items.append(value)
        return ""

    def set_ip(self, vlan: int, ip: str, mask: str, *, extra: bool = False) -> str:
        new = f"{ip}/{prefix_len(mask)}"
        if vlan not in self.cfg.vlans:
            return self.overlap
        for v, ips in self.cfg.svis.items():
            if v != vlan and any(IPv4Interface(new).network.overlaps(IPv4Interface(i).network) for i in ips):
                return self.overlap
        old = self.cfg.svis.get(vlan, [])
        self.cfg.svis[vlan] = [*(o for o in old if o != new), new] if extra else [new]
        return ""

    def set_gw(self, gw: str, no: bool = False) -> str:
        if no and gw != self.cfg.gateway:
            return self.overlap
        self.cfg.gateway = "" if no else gw
        return ""

    def on(self, modes: str, pattern: str, fn: Handler) -> None:
        rx = re.compile(pattern + r"$", re.I)
        for m in modes.split():
            self._table.setdefault(m, []).append((rx, fn))

    def ask(self, question: str, then: Callable[[str], str]) -> str:
        """Soruyu yazar ve sonraki satırı `then`e verir; istem basılmaz."""
        self._pending = then
        return question

    def feed(self, line: str) -> str:
        if self._pending:
            fn, self._pending = self._pending, None
            return fn(line)
        if not line:
            return ""
        self.dev.history.append(line)
        for rx, fn in self._table.get(self.mode, []):
            if m := rx.match(line):
                if not re.match(r"(?:show running|display current|show config)", line):
                    return fn(m) or ""
                c, real = self.cfg, self.cfg.ports
                c.ports = real | c.groups  # gruplar da port gibi yazılır
                try:
                    out = fn(m) or ""
                finally:
                    c.ports = real
                return self.with_limits(out)
        extra = extrasim.feed(self, line)
        if extra is not None:
            return extra
        return "" if self._unlimit(line) else self.unknown

    def set(self, **kw: object) -> str:
        for k, v in kw.items():
            setattr(self, k, v)
        return ""

    def bye(self) -> str:
        self.closed = True
        return ""


class SimDevice:
    shell: ClassVar[type[Shell]] = Shell
    login_prompts: ClassVar[tuple[str, str]] = ("Username:", "Password:")
    login_failed: ClassVar[str] = "\nAuthentication failed.\n"
    telnet_banner: ClassVar[str] = "\n"

    def __init__(self, kind: str, title: str, config: SimConfig, *, model: str, version: str,
                 legacy_ssh: bool = False, traits: tuple[str, ...] = ()) -> None:
        self.kind, self.title = kind, title
        self.profile = kind
        """Kayıt için marka profili. Aynı komut dilini kullanan D-Link ailelerinde kind'dan farklıdır."""
        self.model, self.version = model, version
        self.serial = "SIM" + format(abs(hash_text(title)) % 10**8, "08d")
        self.username, self.password, self.enable_password = "admin", "Sim12345", ""
        self.running = config
        self.startup = copy.deepcopy(config)
        self.factory = copy.deepcopy(config)
        self.factory.vlans = {1: config.vlans[1]}
        self.factory.svis = {1: ["10.90.90.90/8"] if kind == "dlink" else []}
        self.factory.users = {"": ""} if kind == "dlink" else {"admin": "admin"}
        self.save_count = 0
        self.legacy_ssh = legacy_ssh
        self.traits = traits
        """Sürüm farklarını taklit eden bayraklar (ör. 'first_save', 'cisco_vlan')."""
        self.history: list[str] = []
        self.lock = threading.RLock()
        self.boots = 0
        self.log_cleared = False
        names = ("1", "2") if kind == "dlink" else ("primary", "secondary")
        self.boot = self.next_boot = names[0]
        self.next_version = ""
        self.slots = {n: version for n in names}
        self.files: dict[str, tuple[str, bytes]] = {}
        self.wires: list[netview.Wire] = []
        self.loop: Optional[netview.Loop] = None
        self.console_password = ""
        """Yalnızca konsolda sorulan şifre (Huawei). İlk girişte belirlenir."""

    def new_shell(self) -> Shell:
        return self.shell(self)

    def login_ok(self, user: str, password: str) -> bool:
        return user in self.running.users and self.running.users[user] == password

    def listens(self, protocol: str) -> bool:
        """Fabrika ayarındaki cihazda SSH, kurulumla açılana kadar kapalıdır."""
        return protocol != "ssh" or "ssh_off" not in self.traits or bool(self.running.ssh_lines)

    def reboot(self) -> None:
        """Kaydedilmemiş her şey kaybolur, açık oturumlar düşer."""
        with self.lock:
            self.running = copy.deepcopy(self.startup)
            fwsim.booted(self)
            self.boots += 1

    def wipe(self) -> None:
        """Kayıtlı ayarı fabrika ayarına çevirir; yeniden başlatınca geçerli olur. Kablolar yerinde kalır."""
        self.startup = copy.deepcopy(self.factory)
        for p in self.startup.ports.values():
            p.link, p.sfp = self.running.ports[p.name].link, self.running.ports[p.name].sfp

    def plug_loop(self, guarded: bool) -> None:
        """İki boş portu birbirine bağlar. guarded: STP ve loop koruması açık, ağ çökmez."""
        self.unplug_loop()
        free = [p.name for p in self.running.ports.values() if not p.link and p.enabled][:2]
        self.loop = netview.Loop(free[0], free[1])
        self.log_cleared = False
        netview.set_guard(self, guarded)
        self._link(True)

    def unplug_loop(self) -> None:
        if self.loop:
            self._link(False)
            self.loop = None

    def _link(self, up: bool) -> None:
        assert self.loop
        for cfg in (self.running, self.startup):  # kablo ayar değildir, "kaydedilmemiş" sayılmasın
            for n in (self.loop.a, self.loop.b):
                cfg.ports[n].link = up

    def commit_startup(self) -> None:
        self.startup = copy.deepcopy(self.running)
        self.save_count += 1

    @property
    def unsaved(self) -> bool:
        return self.running != self.startup


def hash_text(s: str) -> int:
    n = 7
    for c in s:
        n = n * 31 + ord(c)
    return n


def make_config(hostname: str, names: list[str], vlans: dict[int, str], *, up: int = 9, mode: str = "") -> SimConfig:
    ports = {n: SimPort(n, link=i < up or i == len(names) - 1, mode=mode) for i, n in enumerate(names)}
    return SimConfig(hostname, dict(vlans), ports)


def compact(ids: set[int], sep: str = ",", to: str = "-") -> str:
    return ranges(ids, sep, to)


def vids(text: str) -> set[int]:
    return parse_vlan_ids(text)
