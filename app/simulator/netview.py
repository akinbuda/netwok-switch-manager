"""Sahte ağın kabloları: MAC tablosu, LLDP/CDP komşuları ve hata sayaçları.

Çıktı biçimleri gerçek cihaz örneklerine göre yazılmıştır.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Callable, Optional

from .fieldsim import octets

if TYPE_CHECKING:
    from .devices import Shell, SimDevice

OUI = {20: "44:19:b6", 10: "f8:b1:56", 30: "78:8a:20"}  # kamera, bilgisayar, access point


@dataclass
class Wire:
    a: "SimDevice"
    a_port: str
    b: "SimDevice"
    b_port: str


@dataclass
class Loop:
    """Switch'in iki portunu birbirine bağlayan yanlış kablo."""

    a: str
    b: str
    guarded: bool = False
    """STP ya da loop koruması açık; her okumada ayardan hesaplanır."""
    bare: bool = False
    at: float = field(default_factory=time.monotonic)
    reads: int = 0


@dataclass
class Peer:
    port: str
    dev: "SimDevice"
    remote_port: str

    @property
    def ip(self) -> str:
        return min(self.dev.running.addresses, default="")


def base_mac(dev: "SimDevice") -> str:
    n = int(dev.serial[3:]) & 0xFFFF
    return f"00:e0:fc:{n >> 8:02x}:{n & 255:02x}:00"


def looping(dev: "SimDevice") -> Optional[Loop]:
    """Portlardan biri kapatılınca döngü de biter."""
    lp = dev.loop
    if lp:
        lp.guarded = stp_on(dev) or guard_on(dev)
    return lp if lp and all(dev.running.ports[p].enabled for p in (lp.a, lp.b)) else None


PROTECT: dict[str, list[tuple[str, str, str, str]]] = {
    # kind -> (açma komutu, yazılan satır, kapatma komutu, yazılan satır); ilk satır STP, ikincisi loop koruması
    "hp_procurve": [("spanning-tree", "spanning-tree", "no spanning-tree", ""), (r"loop-protect [\d,\-]+", "{0}", r"no loop-protect [\d,\-]+", ""),
                    (r"loop-protect disable-timer \d+", "{0}", "-", ""), ("lldp run", "", "no lldp run", "no lldp run")],
    "huawei": [("stp enable", "", "undo stp enable", "undo stp enable"), ("loopback-detect enable", "loopback-detect enable", "undo loopback-detect enable", ""), ("lldp enable", "lldp enable", "undo lldp enable", "")],
    "huawei_ce": [("stp enable", "", "stp disable", "stp disable"), ("-", "-", "-", ""), ("lldp enable", "lldp enable", "undo lldp enable", "")],
    "hp_comware": [("stp global enable", " stp global enable", "undo stp global enable", ""),
                   ("loopback-detection global enable vlan all", " loopback-detection global enable vlan all", "undo loopback-detection global enable vlan all", ""),
                   ("loopback-detection global action shutdown", " loopback-detection global action shutdown", "-", ""), ("lldp global enable", " lldp global enable", "undo lldp global enable", "")],
    "cisco_ios": [(r"spanning-tree vlan [\d,]+", "", r"no spanning-tree vlan [\d,]+", "{0}"), ("-", "-", "-", ""), ("lldp run", "lldp run", "no lldp run", ""),
                  ("ip igmp snooping", "", "no ip igmp snooping", "no ip igmp snooping")],
    "dlink": [("enable stp", "enable stp", "disable stp", ""), ("enable loopdetect", "enable loopdetect", "disable loopdetect", ""),
              ("config loopdetect ports all state enable", "{0}", "-", ""), ("enable lldp", "enable lldp", "disable lldp", "")],
    "dlink_ios": [("spanning-tree global state enable", "spanning-tree global state enable", "spanning-tree global state disable", ""),
                  ("loopback-detection", "loopback-detection", "no loopback-detection", ""), ("lldp run", "lldp run", "no lldp run", "")],
    "bdcom": [("spanning-tree mode rstp", "spanning-tree mode rstp", "no spanning-tree", "no spanning-tree"), ("-", "-", "-", ""), ("lldp run", "lldp run", "no lldp run", "")],
    **{k: [("stp enable", "stp enable", "stp disable", ""), ("loopdetect enable", "loopdetect enable", "loopdetect disable", "")] for k in ("dlink_smart", "dlink_smart_dgs1100")},
    "juniper": [("set protocols rstp interface all", "set protocols rstp interface all", "delete protocols rstp", ""), ("-", "-", "-", ""),
                ("set protocols lldp interface all", "set protocols lldp interface all", "delete protocols lldp", ""),
                ("set protocols igmp-snooping vlan all", "set protocols igmp-snooping vlan all", "delete protocols igmp-snooping", "")],
    "aruba_aoscx": [("spanning-tree", "spanning-tree", "no spanning-tree", ""), ("-", "-", "-", ""), ("lldp", "", "no lldp", "no lldp")],
}
_PORT_LINES = {"huawei": "broadcast-suppression 10", "hp_comware": "broadcast-suppression 10", "cisco_ios": "storm-control broadcast level 10",
               "aruba_aoscx": "loop-protect", "dlink_ios": "loopback-detection"}


def _is_on(dev: "SimDevice", n: int) -> bool:
    if dev.kind not in PROTECT:
        return n == 0 and not (dev.loop and dev.loop.bare)
    on, line, off, off_line = PROTECT[dev.kind][n]
    have = dev.running.limits
    if off_line:
        return not any(re.fullmatch(off, x) for x in have)
    return any(re.fullmatch(on, x.strip()) for x in have)


def stp_on(dev: "SimDevice") -> bool:
    return _is_on(dev, 0)


def guard_on(dev: "SimDevice") -> bool:
    return dev.kind in PROTECT and _is_on(dev, 1)


def _switch(own: list[str], row: tuple[str, str, str, str], on: bool, text: str) -> None:
    """Zıt satırı siler, yenisini yazar."""
    own[:] = [x for x in own if not any(p != "-" and re.fullmatch(p, x.strip()) for p in (row[0], row[2]))]
    if line := row[1 if on else 3].format(text):
        own.append(line)


def set_guard(dev: "SimDevice", on: bool) -> None:
    """Simülasyon düğmesi: korumayı kablo gibi, "kaydedilmemiş değişiklik" saymadan açar/kapatır."""
    assert dev.loop
    dev.loop.bare = not on
    sample = {"hp_procurve": f"loop-protect 1-{len(dev.running.ports)}", "cisco_ios": f"no spanning-tree vlan {','.join(map(str, sorted(dev.running.vlans)))}"}
    for cfg in (dev.running, dev.startup):
        for row in PROTECT.get(dev.kind, [])[:2]:
            if row[0] != "-":
                _switch(cfg.limits, row, on, sample.get(dev.kind, ""))


def protect(sh: "Shell") -> None:
    """Koruma komutlarını kabuğa ekler."""
    d = sh.dev
    mode = "exec" if d.kind == "dlink" else "config"
    say = (lambda: sh.echo(sh.ok)) if d.kind == "dlink" else (lambda: "")  # type: ignore[attr-defined]

    def add(row: tuple[str, str, str, str], pattern: str, on: bool) -> None:
        def go(m: "re.Match[str]") -> str:
            _switch(sh.cfg.limits, row, on, m[0])
            return say()
        sh.on(mode, pattern, go)

    for row in PROTECT.get(d.kind, []):
        for pattern, on in ((row[0], True), (row[2], False)):
            if pattern != "-":
                add(row, pattern, on)
    if line := _PORT_LINES.get(d.kind):
        key = re.sub(r" \d+$", "", line)

        def port(m: "re.Match[str]") -> str:
            assert sh.port
            sh.port.limits[:] = [x for x in sh.port.limits if x != line] + ([] if m[1] else [line])
            return ""
        sh.on("if", rf"(no |undo )?{key}(?: \d+)?", port)
    if d.kind == "hp_procurve":
        def igmp(m: "re.Match[str]") -> str:
            if int(m[2]) not in sh.cfg.vlans:
                return "VLAN not found."
            (sh.cfg.igmp.discard if m[1] else sh.cfg.igmp.add)(int(m[2]))
            return ""
        sh.on("config", r"(no )?vlan (\d+) ip igmp", igmp)


def rx(dev: "SimDevice") -> dict[str, tuple[int, int]]:
    """port -> gelen (broadcast, multicast)"""
    lp, out = looping(dev), {}
    for i, p in enumerate(dev.running.ports.values()):
        on = p.link and p.enabled
        n = (3235 + i + int(time.monotonic() * 4)) if on else 0
        if lp and not lp.guarded and p.name in (lp.a, lp.b):
            n += int((time.monotonic() - lp.at) * 90_000)
        out[p.name] = (n, 57 if on else 0)
    return out


def stp(dev: "SimDevice") -> list[tuple[str, str, bool]]:
    """(port, rol, engelli). STP kapalıysa boştur."""
    return rows(dev) if stp_on(dev) else []


def rows(dev: "SimDevice") -> list[tuple[str, str, bool]]:
    lp = looping(dev)
    return [(p.name, "backup" if lp and p.name == lp.b else "designated", bool(lp and p.name == lp.b)) for p in dev.running.ports.values() if p.link and p.enabled]


def peers(dev: "SimDevice") -> list[Peer]:
    out = []
    if lp := looping(dev):
        out += [Peer(lp.a, dev, lp.b), Peer(lp.b, dev, lp.a)]
    for w in dev.wires:
        port, other, rport = (w.a_port, w.b, w.b_port) if w.a is dev else (w.b_port, w.a, w.a_port)
        if dev.running.ports[port].enabled:
            out.append(Peer(port, other, rport))
    return out


def hosts(dev: "SimDevice") -> list[tuple[int, str, str]]:
    """Doğrudan takılı uç cihazlar."""
    wired = {p.port for p in peers(dev)}
    out = []
    for n, p in enumerate(dev.running.ports.values()):
        if p.link and p.enabled and not (dev.loop and p.name in (dev.loop.a, dev.loop.b)) and p.mode != "trunk" and not p.tagged and p.name not in wired:
            vlan = p.untagged if dev.kind.startswith("dlink") and dev.kind != "dlink_ios" or dev.kind == "hp_procurve" else p.access
            seed = base_mac(dev).split(":")
            out.append((vlan or 1, f"{OUI.get(vlan or 1, '00:1b:21')}:{seed[3]}:{seed[4]}:{n + 1:02x}", p.name))
    return out


def host_ip(vlan: int, mac: str) -> str:
    b = [int(x, 16) for x in mac.split(":")]
    return f"192.168.{vlan % 250}.{(b[3] * 31 + b[4] * 7 + b[5]) % 250 + 2}"


def fdb(dev: "SimDevice", seen: tuple["SimDevice", ...] = ()) -> list[tuple[int, str, str]]:
    out = hosts(dev)
    lp = looping(dev)
    if lp and not lp.guarded and not seen:  # öğrenilen adresler iki loop portu arasında gidip gelir
        lp.reads += 1
        out = [(v, m, (lp.a, lp.b)[(lp.reads >> i) % 2]) if i < 3 else (v, m, p) for i, (v, m, p) in enumerate(out)]
    for p in peers(dev):
        if p.dev is not dev and p.dev not in seen:
            out += [(v, m, p.port) for v, m, _ in fdb(p.dev, (*seen, dev))]
    return out


def errors(dev: "SimDevice") -> dict[str, tuple[int, int, int, int]]:
    """port -> (rx, crc, tx, drops); dördüncü portta bozuk kablo taklidi."""
    names = list(dev.running.ports)
    return {n: (1532, 1498, 0, 12) if i == 3 else (0, 0, 0, 0) for i, n in enumerate(names)}


def hide_lease(text: str, kind: str, ip: str) -> str:
    """DHCP'den alınan adres yapılandırmada görünmez."""
    word = {"hp_procurve": "ip address dhcp-bootp", "aruba_aoscx": "ip dhcp", "cisco_ios": "ip address dhcp", "dlink_ios": "ip address dhcp", "bdcom": "ip address dhcp"}.get(kind, "ip address dhcp-alloc")
    text = re.sub(rf"config ipif System ipaddress {re.escape(ip)}\S*(?: vlan \S+)?", "config ipif System dhcp", text)
    return re.sub(rf"ip address {re.escape(ip)}(?:/\d+| \d+\.\S+)?", word, text)


def extras(sh: "Shell") -> None:
    """DHCP istemcisi ve kayıt silme."""
    d = sh.dev

    def lease(vlan: int) -> str:
        c = sh.cfg
        c.lease = "" if "no_dhcp" in d.traits else f"127.0.210.{sum(map(ord, d.title)) % 200 + 10}"
        c.svis[vlan] = [f"{c.lease}/24"] if c.lease else []
        return sh.ok if d.kind == "dlink" else ""  # type: ignore[attr-defined]

    def wipe(m: "re.Match[str]") -> str:
        d.log_cleared = True
        return sh.echo(sh.ok) if d.kind == "dlink" else ""  # type: ignore[attr-defined]

    if d.kind == "hp_procurve":
        sh.on("config", r"vlan (\d+) ip address dhcp-bootp", lambda m: lease(int(m[1])))
    elif d.kind == "dlink":
        sh.on("exec", "config ipif System dhcp", lambda m: lease(next(iter(sh.cfg.svis))))
    elif d.kind.startswith("huawei"):
        sh.on("config", "dhcp enable", lambda m: "")
    sh.on("svi", {"aruba_aoscx": "ip dhcp", "hp_comware": "ip address dhcp-alloc"}.get(d.kind, "ip address dhcp-alloc" if d.kind.startswith("huawei") else "ip address dhcp"), lambda m: lease(sh.vlan))
    def arp(m: "re.Match[str]") -> str:
        form = {"hp_procurve": lambda x: x.replace(":", "")[:6] + "-" + x.replace(":", "")[6:], "cisco_ios": _dot4, "bdcom": lambda x: x, "aruba_aoscx": lambda x: x, "juniper": lambda x: x}.get(
            d.kind, _hyphen4 if d.kind.startswith("huawei") or d.kind == "hp_comware" else lambda x: x.upper().replace(":", "-"))
        head = f"{'IP Address':<18}{'MAC Address':<20}Interface"
        return "\n".join([head, *(f"{host_ip(v, x):<18}{form(x):<20}Vlan{v}" for v, x, _ in fdb(d)), "192.168.250.9     Incomplete          Vlan1"])

    sh.on("exec", {"cisco_ios": "show ip arp", "dlink": "show arpentry", "juniper": r"show arp no-resolve \| no-more"}.get(d.kind, "display arp" if d.kind.startswith("huawei") or d.kind == "hp_comware" else "show arp"), arp)
    if "no_clear" not in d.traits:
        if d.kind == "cisco_ios":
            sh.on("exec", "clear logging", lambda m: sh.ask("Clear logging buffer [confirm]", lambda a: wipe(m)))
        else:
            sh.on("exec", {"dlink": "clear log", "aruba_aoscx": "clear events", "juniper": "clear log messages"}.get(d.kind, "reset logbuffer" if d.kind.startswith("huawei") or d.kind == "hp_comware" else "clear logging"), wipe)


def _loop_log(dev: "SimDevice", *lines: str) -> list[str]:
    lp = None if dev.log_cleared else looping(dev)
    return [ln.format(a=lp.a, b=lp.b) for ln in lines] if lp and not lp.guarded else []


def _ios_stp(rows: list[tuple[str, bool]]) -> str:
    if not rows:
        return "No spanning tree instance exists."
    return "\n".join(["VLAN0001", "  Spanning tree enabled protocol rstp", "", "Interface           Role Sts Cost      Prio.Nbr Type", "------------------- ---- --- --------- -------- --------------------------------",
                      *(f"{n:<20}{'Back BLK' if b else 'Desg FWD'} 4         128.1    P2p" for n, b in rows)])


def _hyphen4(m: str) -> str:
    h = m.replace(":", "")
    return "-".join(h[i : i + 4] for i in (0, 4, 8))


def _dot4(m: str) -> str:
    return _hyphen4(m).replace("-", ".")


def install(sh: "Shell") -> None:
    """Markaya göre teşhis komutlarını kabuğa ekler."""
    _poe(sh, sh.dev)
    fn = _VIEWS.get(sh.dev.kind)
    if fn:
        fn(sh, sh.dev)


def power(dev: "SimDevice") -> list[tuple[str, bool, str, float]]:
    """(port, izinli, durum, watt): kamera ve telefon takılı portlar güç çeker, 7. portta arıza vardır."""
    uplink = {p.port for p in peers(dev)}
    out = []
    for i, p in enumerate(dev.running.ports.values()):
        vlan = p.untagged if dev.kind.startswith("dlink") and dev.kind != "dlink_ios" or dev.kind == "hp_procurve" else p.access
        on = p.poe and p.link and p.enabled and p.name not in uplink and p.mode != "trunk" and not p.tagged
        status = "off" if not p.poe else "fault" if i == 6 else "on" if on and vlan == 20 else "search"
        out.append((p.name, p.poe, status, 4.1 if status == "on" else 0.0))
    return out


def _poe(sh: "Shell", d: "SimDevice") -> None:
    def table(pattern: str, head: Callable[[], str], row: Callable[[str, bool, str, float], str]) -> None:
        sh.on("exec", pattern, lambda m: "\n".join([head(), *(row(*x) for x in power(d) if "TGiga" not in x[0])]))

    word = lambda **k: lambda s: k[s]  # noqa: E731
    k, used = d.kind, lambda: sum(x[3] for x in power(d))
    if k == "hp_procurve":
        w = word(on="Delivering", off="Disabled", search="Searching", fault="Fault")
        table("show power-over-ethernet brief", lambda: (
            "\n Status and Counters - Port Power Status\n\n  System Power Status    : No redundancy\n  PoE Power Status       : No redundancy\n\n"
            f" Available: 382 W  Used: {used():.0f} W  Remaining: {382 - used():.0f} W\n\n  PoE    | Power  Power    Alloc Alloc Actual Configured  Detection   Power\n"
            "  Port   | Enable Priority By    Power Power  Type        Status      Class\n  ------ + ------ -------- ----- ----- ------ ----------- ----------- -----"),
            lambda n, a, s, x: f"  {n:<7}| {'Yes' if a else 'No':<7}{'low':<9}usage {'17 W':<6}{x:.1f} W{'':<14}{w(s):<12}{2 if s == 'on' else 0}")
    elif k == "huawei":
        w = word(on="Powered", off="Power-off", search="Detecting", fault="Overload")
        table("display poe power-state", lambda: "PORTNAME                 POWERON/OFF ENABLED  FAST-POWER-UP PD-PRIORITY STATUS\n" + "-" * 80,
              lambda n, a, s, x: f"{n:<25}{'on' if s == 'on' else 'off':<12}{'enable' if a else 'disable':<9}{'disable':<14}{'Low':<12}{w(s)}")
        table("display poe power", lambda: "PORTNAME                 CLASS REFPW(mW) USMPW(mW) CURPW(mW) PKPW(mW) AVGPW(mW)\n" + "-" * 80,
              lambda n, a, s, x: f"{n:<25}{2 if s == 'on' else '-':<6}{7000 if s == 'on' else 0:<10}{30000:<10}{x * 1000:<10.0f}{x * 1000:<9.0f}{x * 1000:.0f}")
    elif k == "hp_comware":
        w = word(on="Delivering power", off="Disabled", search="Searching", fault="Fault")
        table("display poe interface", lambda: " Interface   Status   Priority CurPower Operating IEEE  Detection\n                               (W)      status    class status",
              lambda n, a, s, x: f" {n.replace('Ten-GigabitEthernet', 'XGE').replace('GigabitEthernet', 'GE'):<12}{'Enabled' if a else 'Disabled':<9}{'Low':<9}{x:<9.1f}{'On' if s == 'on' else 'Off':<10}{2 if s == 'on' else '-':<6}{w(s)}")
    elif k == "cisco_ios":
        w = word(on="on", off="off", search="off", fault="faulty")
        table("show power inline", lambda: f"\nModule   Available     Used     Remaining\n          (Watts)     (Watts)    (Watts)\n------   ---------   --------   ---------\n1           370.0       {used():.1f}       {370 - used():.1f}\n"
              "Interface Admin  Oper       Power   Device              Class Max\n                            (Watts)\n--------- ------ ---------- ------- ------------------- ----- ----",
              lambda n, a, s, x: f"{n.replace('GigabitEthernet', 'Gi'):<10}{'auto' if a else 'never':<7}{w(s):<11}{x:<8.1f}{'Ieee PD' if s == 'on' else 'n/a':<20}{'2' if s == 'on' else 'n/a':<6}30.0")
    elif k == "dlink":
        w = word(on="ON  : 802.3af-compliant PD was detected", off="OFF : Port is turned off by user", search="OFF : Interim state during line detection", fault="OFF : Overload state")
        table(r"show poe ports (\S+)", lambda: f"Command: {d.history[-1]}\n\nPort  State     Priority  Power Limit(mW)  Time Range\n      Class     Power(mW)  Voltage(decivolt)  Current(mA)\n      Status\n" + "=" * 60,
              lambda n, a, s, x: f"{n:<6}{'Enabled' if a else 'Disabled':<10}Low       15400(Class 0)\n      {2 if s == 'on' else 0}         {x * 1000:<11.0f}{534 if s == 'on' else 0:<19}{77 if s == 'on' else 0}\n      {w(s)}")
    elif k == "dlink_ios":
        w = word(on="delivering", off="disabled", search="searching", fault="faulty[1]")
        table("show poe power-inline", lambda: " Interface    State        Class    Max(W)  Used(W)  Description\n ------------ ------------ -------- ------- -------- -----------",
              lambda n, a, s, x: f" {n:<13}{w(s):<13}{'class-2' if s == 'on' else 'n/a':<9}{30.0:<8}{x:.1f}")
    elif k == "aruba_aoscx":
        w = word(on="delivering", off="disabled", search="searching", fault="fault")
        table("show power-over-ethernet brief", lambda: "PoE       Pre-std Alloc    PSE Pwr  PD Pwr   PoE Port     PD     Cls\nPort      Detect  Act/Cfg  Rsrvd    Draw     Status       Sign\n" + "-" * 75,
              lambda n, a, s, x: f"{n:<10}off     {'usage/usage':<13}{5.0 if s == 'on' else 0.0} W    {x:.1f} W    {w(s):<13}{'single' if s == 'on' else 'N/A':<7}{2 if s == 'on' else 'N/A'}")
    elif k == "juniper":
        w = word(on="ON", off="Disabled", search="OFF", fault="Fault")
        table(r"show poe interface \| no-more", lambda: "Interface    Admin       Oper    Max        Priority       Power          Class\n             status      status  power                     consumption",
              lambda n, a, s, x: f" {n:<12}{'Enabled' if a else 'Disabled':<12}{w(s):<9}15.4W     Low            {x:.1f}W           {2 if s == 'on' else 'not-applicable'}")


def _huawei(sh: "Shell", d: "SimDevice") -> None:
    short = lambda n: n.replace("XGigabitEthernet", "XGE").replace("GigabitEthernet", "GE")  # noqa: E731
    bar = "-" * 79
    sh.on("exec", "display mac-address", lambda m: "\n".join([bar, "MAC Address    VLAN/VSI                          Learned-From        Type", bar,
          *(f"{_hyphen4(x)} {str(v) + '/-':<33}{short(p):<20}dynamic" for v, x, p in fdb(d)), bar, f"Total items displayed = {len(fdb(d))}"]))
    sh.on("exec", "display lldp neighbor", lambda m: "\n".join(ln for n in d.running.ports for ln in _hw_lldp(n, [p for p in peers(d) if p.port == n])))
    sh.on("exec", "display stp brief", lambda m: "\n".join([" MSTID  Port                        Role  STP State     Protection",
          *(f"   0    {n:<28}{'BACK' if b else 'DESI'}  {'DISCARDING' if b else 'FORWARDING':<14}NONE" for n, _, b in stp(d))]))
    sh.on("exec", "display loopback-detect", lambda m: "\n".join(["Loopback-detect sending-packet interval:  5", "-" * 82, "Interface                     RecoverTime  Action     Status", "-" * 82,
          *(f"{n:<30}{'30':<13}{'block':<11}{'BLOCK(Loopback detected)' if b else 'NORMAL'}" for n, _, b in rows(d))]))
    sh.on("exec", "display error-down recovery", lambda m: "")
    sh.on("exec", "display interface", lambda m: "\n".join(ln for n, (b, mc) in rx(d).items() for ln in (
        f"{n} current state : UP", f"Input:  152 packets, {octets(d)[n][0]} bytes", f"  Unicast:                 152,  Multicast:                  {mc}", f"  Broadcast:                 {b},  Jumbo:                        0",
        f"Output:  0 packets, {octets(d)[n][1]} bytes", "  Broadcast:                   0,  Jumbo:                        0", "")))
    sh.on("exec", "display logbuffer", lambda m: "\n".join(["Logging buffer configuration and contents: enabled", *_loop_log(d,
        "Dec 30 2026 10:21:07+03:00 SW %%01L2IFPPI/4/MFLPVLANALARM(l)[3]:MAC move detected, VlanId = 1, MacAddress = 44d1-fa11-0007, Original-Port = {a}, Flapping port = {b}.")]))
    sh.on("exec", "display esn", lambda m: f"ESN of slot 0: {d.serial}")
    sh.on("exec", "display bridge mac-address", lambda m: f"System bridge MAC address: {_hyphen4(base_mac(d))}")


def _hw_lldp(name: str, ps: list[Peer]) -> list[str]:
    out = [f"{name} has {len(ps)} neighbor{'s' if len(ps) != 1 else ''}{':' if ps else ''}", ""]
    for i, p in enumerate(ps):
        out += [f"Neighbor index : {i + 1}", "Chassis type   :macAddress", f"Chassis ID     :{_hyphen4(base_mac(p.dev))}", "Port ID type   :interfaceName", f"Port ID        :{p.remote_port}",
                f"System name         :{p.dev.running.hostname}", f"System description  :{p.dev.title} {p.dev.model}", "Management address type  :ipV4", f"Management address       : {p.ip}", ""]
    return out


def _comware(sh: "Shell", d: "SimDevice") -> None:
    sh.on("exec", "display mac-address", lambda m: "\n".join(["MAC ADDR       VLAN ID  STATE          PORT INDEX               AGING TIME(s)",
          *(f"{_hyphen4(x)} {v:<9}Learned        {p:<27}AGING" for v, x, p in fdb(d))]))
    sh.on("exec", "display lldp neighbor-information verbose", lambda m: "\n".join(ln for i, p in enumerate(peers(d)) for ln in (
        f"LLDP neighbor-information of port {i + 1}[{p.port}]:", "LLDP agent nearest-bridge:", " LLDP neighbor index : 1", f" Chassis ID          : {_hyphen4(base_mac(p.dev))}",
        f" Port ID             : {p.remote_port}", f" System name         : {p.dev.running.hostname}", f" System description  : {p.dev.title} {p.dev.model}",
        f" Management address                : {p.ip}", "")))
    sh.on("exec", "display interface", lambda m: "\n".join(ln for n, e in errors(d).items() for ln in (
        n, "Current state: UP", f"Input (total):  869 packets, {octets(d)[n][0]} bytes", f"Output (total):  869 packets, {octets(d)[n][1]} bytes", f"        812 unicasts, {rx(d)[n][0]} broadcasts, {rx(d)[n][1]} multicasts, 0 pauses", f"Input:  {e[0]} input errors, 0 runts, 0 giants, 0 throttles", f"        {e[1]} CRC, 0 frame, - overruns, 0 aborts", f"Output: {e[2]} output errors, - underruns, - buffer failures", "")))
    sh.on("exec", "display stp brief", lambda m: "\n".join([" MST ID   Port                                Role  STP State   Protection",
          *(f" 0        {n:<36}{'BACK' if b else 'DESI'}  {'DISCARDING' if b else 'FORWARDING':<12}NONE" for n, _, b in stp(d))]))
    sh.on("exec", "display loopback-detection", lambda m: "\n".join(["Loop detection is enabled.", "Loop detection interval is 30 second(s).",
          *([f"Loop is detected on following interfaces:", "  Interface                       Action mode   VLANs", f"  {looping(d).b:<32}Block         1"] if looping(d) and looping(d).guarded else ["Loopback is not detected."])]))  # type: ignore[union-attr]
    sh.on("exec", "display logbuffer reverse", lambda m: "\n".join(_loop_log(d, "%Dec 30 10:21:07:118 2026 SW MAC/4/MAC_FLAPPING: MAC address 44d1-fa11-0007 in VLAN 1 has moved from port {a} to port {b} for 40 times.")))
    sh.on("exec", "display device manuinfo", lambda m: f" Slot 1 CPU 0:\n DEVICE_NAME          : {d.model}\n DEVICE_SERIAL_NUMBER : {d.serial}\n MAC_ADDRESS          : {_hyphen4(base_mac(d)).upper()}")


def _procurve(sh: "Shell", d: "SimDevice") -> None:
    six = lambda x: x.replace(":", "")[:6] + "-" + x.replace(":", "")[6:]  # noqa: E731
    sh.on("exec", "show mac-address", lambda m: "\n".join(["", " Status and Counters - Port Address Table", "", "  MAC Address       Port                            VLAN",
          "  ----------------- ------------------------------- ----", *(f"  {six(x):<18}{p:<32}{v}" for v, x, p in fdb(d))]))
    sh.on("exec", "show lldp info remote-device", lambda m: "\n".join([" LLDP Remote Devices Information", "", "  LocalPort | ChassisId                 PortId             PortDescr SysName",
          "  --------- + ------------------------- ------------------ --------- ----------------------",
          *(f"  {p.port:<10}| {base_mac(p.dev).replace(':', ' '):<26}{p.remote_port:<19}{p.remote_port[:9]:<10}{p.dev.running.hostname}" for p in peers(d))]))
    sh.on("exec", "show cdp neighbors detail", lambda m: " CDP neighbors information\n")
    sh.on("exec", "show loop-protect", lambda m: "\n".join(["", " Status and Counters - Loop Protection Information", "", "  Transmit Interval (sec)     : 5", "  Port Disable Timer (sec)    : Disabled", "  Loop Detected Trap          : Disabled", "",
          "       Loop       Loop      Loop   Time Since  Rx           Port", "  Port Protection Detected  Count  Last Loop   Action       Status", "  ---- ---------- --------- ------ ----------- ------------ --------",
          *([f"  {n:<5}{'Yes':<11}{'Yes' if b else 'No':<10}{int(b):<7}{'5s' if b else '':<12}{'send-disable':<13}{'Down' if b else 'Up'}" for n, _, b in rows(d)] if looping(d) and looping(d).guarded else [])]))  # type: ignore[union-attr]
    sh.on("exec", "show spanning-tree", lambda m: "\n".join(["", " Multiple Spanning Tree (MST) Information", "", f"  STP Enabled   : {'Yes' if stp(d) else 'No'}", *([
          "  Force Version : MSTP-operation", "", "                  |           Prio            | Designated    Hello", "  Port  Type      | Cost      rity State      | Bridge        Time PtP Edge",
          "  ----- --------- + --------- ---- ---------- + ------------- ---- --- ----",
          *(f"  {n:<6}{'100/1000T':<10}| {'20000':<10}{'128':<5}{'Blocking' if b else 'Forwarding':<11}| {six(base_mac(d)):<14}2    Yes No" for n, _, b in stp(d))] if stp(d) else [])]))
    sh.on("exec", r"show interfaces ([\d,\-]+)", lambda m: "\n".join(ln for n in m[1].split(",") if n in rx(d) for ln in (
        f"  Status and Counters - Port Counters for port {n}", "", "  Name  :", f"  MAC Address      : {six(base_mac(d))}", "  Link Status      : Up", "  Totals (Since boot or last clear) :",
        f"   Bytes Rx        : {octets(d)[n][0]:<19,}Bytes Tx        : {octets(d)[n][1]:,}", "   Unicast Rx      : 8,812              Unicast Tx      : 5,813",
        f"   Bcast/Mcast Rx  : {sum(rx(d)[n]):<19,}Bcast/Mcast Tx  : 1,020", "")))
    sh.on("exec", "show logging -r", lambda m: "\n".join([" Keys:   W=Warning   I=Information", "         M=Major     D=Debug E=Error", "----  Reverse event Log listing: Events Since Boot  ----",
          *_loop_log(d, "W 12/30/26 10:21:07 00331 FFI: port {a}-Excessive Broadcasts. See help.", "W 12/30/26 10:21:07 00331 FFI: port {b}-Excessive Broadcasts. See help."),
          "I 12/30/26 08:02:11 00076 ports: port 2 is now on-line", "I 12/30/26 08:02:10 00435 ports: port 2 is Blocked by STP"]))
    sh.on("exec", "show interfaces", lambda m: "\n".join([" Status and Counters - Port Counters", "", "  Port         Total Bytes    Total Frames   Errors Rx Drops Tx  Ctrl Limit",
          *(f"  {n:<13}{'98,581':<15}{'869':<15}{e[0]:<10,}{e[3]:<10}off  0" for n, e in errors(d).items())]))


def _aoscx(sh: "Shell", d: "SimDevice") -> None:
    sh.on("exec", "show mac-address-table", lambda m: "\n".join(["MAC age-time            : 300 seconds", f"Number of MAC addresses : {len(fdb(d))}", "",
          "MAC Address          VLAN     Type                      Port", "-" * 62, *(f"{x:<21}{v:<9}{'dynamic':<26}{p}" for v, x, p in fdb(d))]))
    sh.on("exec", "show lldp neighbor-info detail", lambda m: "\n".join(["LLDP Neighbor Information", "=" * 25, *(ln for p in peers(d) for ln in (
        "-" * 80, f"Port                           : {p.port}", "Neighbor Entries               : 1", f"Neighbor Chassis-Name          : {p.dev.running.hostname}",
        f"Neighbor Chassis-Description   : {p.dev.title}", f"Neighbor Chassis-ID            : {base_mac(p.dev)}", f"Neighbor Management-Address    : {p.ip}",
        f"Neighbor Port-ID               : {p.remote_port}", "Neighbor Port-Desc             : "))]))
    sh.on("exec", "show interface", lambda m: "\n".join(ln for n, e in errors(d).items() for ln in (
        f"Interface {n} is up", " Admin state is up", " Rx", "      2417650 total packets            " + f"{octets(d)[n][0]} total bytes", f"            {e[0]} errors                           0 dropped", f"            {e[1]} CRC/FCS",
        " Tx", "    116722501 total packets           " + f"{octets(d)[n][1]} total bytes", f"            {e[2]} errors                          {e[3]} dropped", "            0 collision", "")))


def _dlink(sh: "Shell", d: "SimDevice") -> None:
    hy = lambda x: x.replace(":", "-").upper()  # noqa: E731
    echo: Callable[[str], str] = sh.echo  # type: ignore[attr-defined]
    sh.on("exec", "show fdb", lambda m: echo("\n".join(["VID  VLAN Name                        MAC Address       Port  Type", "---- -------------------------------- ----------------- ----- ---------------",
          f"1    default                          {hy(base_mac(d))} CPU   Self", *(f"{v:<5}{d.running.vlans.get(v, ''):<33}{hy(x)} {p:<6}Dynamic" for v, x, p in fdb(d)), "", f"Total Entries: {len(fdb(d)) + 1}"])))
    sh.on("exec", r"show lldp remote_ports (\S+) mode detailed", lambda m: echo("\n".join(ln for p in peers(d) for ln in (
        f"Port ID : {p.port}", "-" * 79, "Remote Entities Count : 1", "Entity 1", "     Chassis ID Subtype                         : MAC Address", f"     Chassis ID                                 : {hy(base_mac(p.dev))}",
        "     Port ID Subtype                            : Interface Name", f"     Port ID                                    : {p.remote_port}", "     Port Description                           :",
        f"     System Name                                : {p.dev.running.hostname}", f"     System Description                         : {p.dev.title}", ""))))
    sh.on("exec", r"show loopdetect ports (\S+)", lambda m: echo("\n".join([" Port   Loopdetect State   Loop Status", " ------ ------------------ ----------",
          *(f" {n:<7}{'Enabled':<19}{'Loop' if b else 'Normal'}" for n, _, b in rows(d))])))
    sh.on("exec", r"show stp ports (\S+)", lambda m: echo("\n".join(ln for n, _, b in stp(d) for ln in (
        " MSTP Port Information", " ----------------------", f" Port Index    : {n}    ,  Hello Time: 2 /2 ,  Port STP : Enabled", " MSTI   Designated Bridge   Internal PathCost  Prio  Status      Role", " -----  ------------------  -----------------  ----  ----------  ----------",
        f" 0      8000/00e0fc010203   200000             128   {'Discarding' if b else 'Forwarding'}  {'Backup' if b else 'Designated'}", ""))))
    sh.on("exec", r"show packet ports (\S+)", lambda m: echo("\n".join(ln for n, (b, mc) in rx(d).items() for ln in (
        f" Port Number : {n}", " Frame Size/Type       Frame Counts                  Frames/sec", " ---------------       ----------------------        -----------", " Unicast RX            152                           1", f" RX Bytes              {octets(d)[n][0]:<30}2", f" TX Bytes              {octets(d)[n][1]:<30}2",
        f" Multicast RX          {mc:<30}2", f" Broadcast RX          {b:<30}16", ""))))
    sh.on("exec", "show log", lambda m: echo("\n".join(["Index Date       Time     Level   Log Text", "----- ---------- -------- ------- ----------------------------------",
          *_loop_log(d, "7     2026-12-30 10:21:07 CRIT(2) Port {a} LBD loop occurred. Port blocked.")])))
    sh.on("exec", r"show error ports (\S+)", lambda m: echo("\n".join(ln for n, e in errors(d).items() for ln in (
        f" Port Number : {n}", "                 RX Frames                                  TX Frames", f" CRC Error         {e[1]:<24}Excessive Deferral   0", " Undersize         0                       CRC Error            0", f" Drop Pkts         {e[3]}", ""))))


def _cisco(sh: "Shell", d: "SimDevice") -> None:
    short = lambda n: n.replace("TenGigabitEthernet", "Te").replace("GigabitEthernet", "Gi")  # noqa: E731
    sh.on("exec", "show mac address-table", lambda m: "\n".join(["          Mac Address Table", "-" * 43, "", "Vlan    Mac Address       Type        Ports", "----    -----------       --------    -----",
          " All    0100.0ccc.cccc    STATIC      CPU", *(f"{v:>4}    {_dot4(x)}    DYNAMIC     {short(p)}" for v, x, p in fdb(d)), f"Total Mac Addresses for this criterion: {len(fdb(d)) + 1}"]))
    sh.on("exec", "show lldp neighbors detail", lambda m: "% LLDP is not enabled")
    sh.on("exec", "show cdp neighbors detail", lambda m: "\n".join(ln for p in peers(d) for ln in (
        "-------------------------", f"Device ID: {p.dev.running.hostname}", "Entry address(es): ", f"  IP address: {p.ip}", f"Platform: {p.dev.model},  Capabilities: Switch IGMP",
        f"Interface: {p.port},  Port ID (outgoing port): {p.remote_port}", "Holdtime : 164 sec", "")))
    sh.on("exec", "show spanning-tree", lambda m: _ios_stp([(short(n), b) for n, _, b in stp(d)]))
    sh.on("exec", "show interfaces status err-disabled", lambda m: "\n".join(["", "Port      Name               Status       Reason               Err-disabled Vlans",
          *([f"{short(looping(d).b):<10}{'':<19}err-disabled loopback"] if looping(d) and looping(d).guarded else [])]))  # type: ignore[union-attr]
    sh.on("exec", "show interfaces counters", lambda m: "\n".join(["", "Port            InOctets    InUcastPkts    InMcastPkts    InBcastPkts", *(f"{short(n):<12}{98581:>12}{152:>15}{mc:>15}{b:>15}" for n, (b, mc) in rx(d).items()),
          "", "Port           OutOctets   OutUcastPkts   OutMcastPkts   OutBcastPkts"]))
    sh.on("exec", "show logging", lambda m: "\n".join(["Syslog logging: enabled", *_loop_log(d, "Dec 30 10:21:07: %SW_MATM-4-MACFLAP_NOTIF: Host 44d1.fa11.0007 in vlan 1 is flapping between port {a} and port {b}")]))
    sh.on("exec", "show interfaces", lambda m: "\n".join(ln for n, e in errors(d).items() for ln in (
        f"{n} is up, line protocol is up (connected)", f"  Input queue: 0/75/0/0 (size/max/drops/flushes); Total output drops: {e[3]}", f"     869 packets input, {octets(d)[n][0]} bytes, 0 no buffer", f"     869 packets output, {octets(d)[n][1]} bytes, 0 underruns", f"     {e[0]} input errors, {e[1]} CRC, 0 frame, 0 overrun, 0 ignored",
        f"     {e[2]} output errors, 0 collisions, 1 interface resets")))


def _dlink_ios(sh: "Shell", d: "SimDevice") -> None:
    hy = lambda x: x.replace(":", "-").upper()  # noqa: E731
    sh.on("exec", "show mac-address-table", lambda m: "\n".join([" VLAN  MAC Address        Type      Ports", " ----  -----------------  --------  -----------------------------",
          *(f" {v:<6}{hy(x)}  {'Dynamic':<10}{p}" for v, x, p in fdb(d))]))
    sh.on("exec", "show loopback-detection", lambda m: "\n".join([" Loop Detection : Enabled", " Interface      Result", " ------------   --------------", *(f" {n:<15}{'Loop' if b else 'Normal'}" for n, _, b in rows(d))]))
    sh.on("exec", "show spanning-tree", lambda m: "\n".join([" Spanning Tree: Enabled", " Interface      Role        State       Cost     Priority  Type  Edge", " ---------      ----        -----       ----     --------  ----  ----",
          *(f" {n:<15}{'backup' if b else 'designated':<12}{'blocking' if b else 'forwarding':<12}20000    128.1" for n, _, b in stp(d))]))
    sh.on("exec", "show interfaces", lambda m: "\n".join(ln for n, (a, b) in octets(d).items() for ln in (f"{n} is enabled, link status is connected", "  Interface type: 1000BASE-T", f"  RX bytes: {a}, TX bytes: {b}", "  RX rate: 0 bits/sec, TX rate: 0 bits/sec")))
    sh.on("exec", "show interfaces counters", lambda m: "\n".join(ln for n, (b, mc) in rx(d).items() for ln in (f"{n} counters", " rxHCTotalPkts        : 869", f" rxHCMulticastPkts    : {mc}", f" rxHCBroadcastPkts    : {b}", "")))
    sh.on("exec", "show logging", lambda m: "\n".join(_loop_log(d, "#7 2026-12-30 10:21:07 CRIT(2) {a} LBD loop occurred")))
    sh.on("exec", r"show lldp neighbors interface \S+", lambda m: "\n".join(ln for p in peers(d) for ln in (
        f"Port ID: {p.port}", "-" * 60, "Remote Entities Count: 1", "Entity 1", f"  Chassis ID                : {hy(base_mac(p.dev))}", f"  Port Description          : {p.remote_port}",
        f"  System Name               : {p.dev.running.hostname}", f"  System Description        : {p.dev.title}")))


def _bdcom(sh: "Shell", d: "SimDevice") -> None:
    short = lambda n: n.replace("TGigaEthernet", "tg").replace("GigaEthernet", "g")  # noqa: E731
    sh.on("exec", "show mac address-table", lambda m: "\n".join(["        Mac Address Table (Total " + str(len(fdb(d))) + ")", "------------------------------------------", "Vlan    Mac Address       Type       Ports",
          "----    -----------       ----       -----", *(f"{v:<8}{_dot4(x)}    DYNAMIC    {short(p)}" for v, x, p in fdb(d))]))
    sh.on("exec", "show lldp neighbors detail", lambda m: "\n".join(ln for p in peers(d) for ln in (
        "", f"chassis id: {base_mac(p.dev)}", f"port id: {p.remote_port}", "port description: ", f"system name: {p.dev.running.hostname}", f"system description: {p.dev.title}", f"local port id: {short(p.port)}")))
    sh.on("exec", "show loopback-detection", lambda m: "\n".join(["Interface        Status", *(f"{short(n):<17}{'loop detected' if b else 'normal'}" for n, _, b in rows(d))]))
    sh.on("exec", "show spanning-tree", lambda m: _ios_stp([(short(n), b) for n, _, b in stp(d)]))
    sh.on("exec", "show logging", lambda m: "\n".join(_loop_log(d, "Dec 30 10:21:07 SW MAC flapping: 44d1.fa11.0007 vlan 1 between port {a} and port {b}")))
    sh.on("exec", "show interface", lambda m: "\n".join(ln for n, e in errors(d).items() for ln in (
        f"{n} is up, line protocol is up", f"  Received 1200 packets, {octets(d)[n][0]} bytes", f"  Transmitted 900 packets, {octets(d)[n][1]} bytes", f"  {rx(d)[n][0]} broadcasts, {rx(d)[n][1]} multicasts", f"  {e[0]} input errors, {e[1]} CRC, 0 framing", f"  {e[2]} output errors, 0 collisions")))


def _junos(sh: "Shell", d: "SimDevice") -> None:
    c = d.running
    sh.on("exec", r"show ethernet-switching table \| no-more", lambda m: "\n".join(["", "Ethernet switching table : entries learned", "Routing instance : default-switch",
          "    Vlan                MAC                 MAC         Age    Logical", "    name                address             flags              interface",
          *(f"    {d.running.vlans.get(v, 'default'):<20}{x:<20}{'D':<12}{'-':>5}   {p}.0" for v, x, p in fdb(d))]))
    sh.on("exec", r"show lldp neighbors \| no-more", lambda m: "\n".join(["Local Interface    Parent Interface    Chassis Id          Port info          System Name",
          *(f"{p.port:<19}{'-':<20}{base_mac(p.dev):<20}{p.remote_port:<19}{p.dev.running.hostname}" for p in peers(d))]))
    sh.on("exec", r"show interfaces extensive \| no-more", lambda m: "\n".join(ln for n, e in errors(d).items() for ln in (
        f"Physical interface: {n}, Enabled, Physical link is Up", "  Traffic statistics:", f"   Input  bytes  :  {octets(d)[n][0]:>20}  0 bps", f"   Output bytes  :  {octets(d)[n][1]:>20}  0 bps", "  Input errors:", f"    Errors: {e[0]}, Drops: 0, Framing errors: 0, Runts: 0", "  Output errors:",
        f"    Carrier transitions: 1, Errors: {e[2]}, Drops: {e[3]}, Collisions: 0", f"    CRC/Align errors                     {e[1]}                0", "")))
    del c


_VIEWS: dict[str, Optional[Callable[["Shell", "SimDevice"], None]]] = {
    "huawei": _huawei, "huawei_ce": _huawei, "hp_comware": _comware, "hp_procurve": _procurve, "aruba_aoscx": _aoscx, "dlink": _dlink, "dlink_ios": _dlink_ios,
    "bdcom": _bdcom, "cisco_ios": _cisco, "juniper": _junos}
