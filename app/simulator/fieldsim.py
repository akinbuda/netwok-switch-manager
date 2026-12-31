"""Sahte switch'lerde port güvenliği, DHCP koruması, kablo testi ve bayt sayaçları."""
from __future__ import annotations

import math
import re
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .devices import Shell, SimDevice

_START = time.monotonic() - 3600
BROKEN = 6
"""Bu sıradaki portun kablosunda 12. metrede kopukluk vardır."""


def octets(dev: "SimDevice") -> dict[str, tuple[int, int]]:
    """Port -> (gelen, giden) toplam bayt. Hız zamanla dalgalanır, sayaç hiç geri gitmez."""
    t, out = time.monotonic() - _START, {}
    for i, p in enumerate(dev.running.ports.values()):
        rate = (7_500_000 if p.mode == "trunk" or p.tagged else 60_000 * (1 + i * 7 % 11)) if p.link and p.enabled else 0
        out[p.name] = (int(rate * (t + 6 * math.sin(t / 9 + i))), int(rate * 0.35 * (t + 6 * math.sin(t / 7 + i))))
    return out


SEC = {
    "cisco_ios": (r"switchport port-security(?: maximum \d+| violation restrict| mac-address sticky)?", r"no switchport port-security( maximum| violation| mac-address sticky)?"),
    "dlink_ios": (r"switchport port-security(?: maximum \d+| violation restrict| mode permanent)?", r"no switchport port-security( maximum| violation| mode)?"),
    "huawei": (r"port-security (?:enable|max-mac-num \d+|protect-action restrict|mac-address sticky)", r"undo port-security( enable| max-mac-num| mac-address sticky)"),
    "hp_comware": (r"port-security (?:max-mac-count \d+|port-mode autolearn)", r"undo port-security( port-mode| max-mac-count)"),
}
SNOOP = {  # genel açma, güvenilen port
    "cisco_ios": (r"ip dhcp snooping(?: vlan [\d,\-]+| information option)?", "ip dhcp snooping trust"),
    "dlink_ios": (r"ip dhcp snooping(?: vlan [\d,\-]+)?", "ip dhcp snooping trust"),
    "bdcom": (r"ip dhcp-relay snooping(?: vlan \d+)?", "dhcp snooping trust"),
    "huawei": (r"dhcp (?:snooping )?enable", "dhcp snooping trusted"),
    "hp_comware": (r"dhcp snooping enable", "dhcp snooping trust"),
    "aruba_aoscx": (r"dhcpv4-snooping", "dhcpv4-snooping trust"),
    "hp_procurve": (r"dhcp-snooping(?: vlan [\d \-]+| trust \S+| option 82)?", ""),
}


def _key(line: str) -> str:
    """Değeri değişince eski satırın yerine geçen kısım."""
    return re.sub(r"(maximum|max-mac-num|max-mac-count|snooping vlan) .*", r"\1", line)


def _put(own: list[str], line: str, pad: str = "") -> str:
    own[:] = [x for x in own if _key(x.strip()) != _key(line) or "dhcp-relay" in line and x.strip() != line]
    own.append(pad + line)
    return ""


def _drop(own: list[str], start: str, exact: bool = False) -> str:
    own[:] = [x for x in own if not (x.strip() == start if exact else x.strip().startswith(start))]
    return ""


def install(sh: "Shell") -> None:
    d, k = sh.dev, sh.dev.kind
    pad = " " if k == "hp_comware" else ""
    if k in SEC:
        on, off = SEC[k]

        def secure(m: "re.Match[str]") -> str:
            assert sh.port
            if sh.port.mode == "trunk":
                return "Error: trunk port"
            if k == "hp_comware" and "port-mode" in m[0] and not any("max-mac-count" in x for x in sh.port.limits):
                return "Error: Please set the max MAC count first."
            if k == "hp_comware" and "max-mac" in m[0] and any("port-mode" in x for x in sh.port.limits):
                return "Error: Port mode is already set."
            if k == "huawei" and m[0] != "port-security enable" and "port-security enable" not in sh.port.limits:
                return "Error: Port security is not enabled."
            return _put(sh.port.limits, m[0])
        sh.on("if", on, secure)
        sh.on("if", off, lambda m: _drop(sh.port.limits, re.sub(r"^(?:no|undo) ", "", m[0]), exact=not m[1] or m[1] == " enable") if sh.port else "")
        if k == "hp_comware":
            sh.on("config", "port-security enable", lambda m: _put(sh.cfg.limits, m[0], pad))
    if k in SNOOP:
        on, trust = SNOOP[k]
        sh.on("config", on, lambda m: _put(sh.cfg.limits, m[0], pad))
        sh.on("config", rf"(?:no|undo) ({on})", lambda m: "" if "option" in m[1] else _drop(sh.cfg.limits, m[1], exact=k != "huawei"))
        sh.on("vlan", rf"(?:no |undo )?(?:{on})", lambda m: "")
        if trust:
            sh.on("if", trust, lambda m: _put(sh.port.limits, m[0]) if sh.port else "")
            sh.on("if", rf"(?:no|undo) {trust}", lambda m: _drop(sh.port.limits, trust) if sh.port else "")
    if k == "hp_procurve":
        sh.on("config", r"port-security (\S+) learn-mode static address-limit \d+ action send-alarm", lambda m: _drop(sh.cfg.limits, f"port-security {m[1]} ") or _put(sh.cfg.limits, m[0]))
        sh.on("config", r"no port-security (\S+)", lambda m: _drop(sh.cfg.limits, f"port-security {m[1]} "))
    if k == "dlink":
        def say(_: object) -> str:
            return sh.echo(sh.ok)  # type: ignore[attr-defined,no-any-return]
        sh.on("exec", r"config port_security ports (\S+) admin_state (enable .+|disable)", lambda m: say(_drop(sh.cfg.limits, f"config port_security ports {m[1]} ") or m[2] != "disable" and _put(sh.cfg.limits, m[0])))
        sh.on("exec", r"config filter dhcp_server ports (\S+) state (enable|disable)", lambda m: say(
            _drop(sh.cfg.limits, "config filter dhcp_server ports " + ("" if m[1] == "all" else m[1] + " ")) or m[2] == "enable" and _put(sh.cfg.limits, m[0])))
    if k == "juniper":
        sh.on("config", r"set switch-options interface (\S+)\.0 (interface-mac-limit \d+|interface-mac-limit packet-action drop|persistent-learning)", lambda m: _put(sh.cfg.limits, m[0]))
        sh.on("config", r"delete switch-options interface (\S+)", lambda m: _drop(sh.cfg.limits, f"set switch-options interface {m[1]} "))
    _cable(sh, d, k)


def _cable(sh: "Shell", d: "SimDevice", k: str) -> None:
    names = list(d.running.ports)

    def pairs(port: str) -> list[tuple[int, bool, int]]:
        bad = port in names and names.index(port) == BROKEN
        return [(n, n < 2 or not bad, 12 if bad and n >= 2 else 23) for n in range(4)]

    pins = ("1-2", "3-6", "4-5", "7-8")
    if k == "cisco_ios":
        sh.on("exec", r"test cable-diagnostics tdr interface (\S+)", lambda m: "TDR test started on interface " + m[1] + "\nA TDR test can take a few seconds to run on an interface\nUse 'show cable-diagnostics tdr' to read the TDR results.")
        sh.on("exec", r"show cable-diagnostics tdr interface (\S+)", lambda m: "\n".join(["TDR test last run on: December 30 10:21:07", "", "Interface Speed Local pair Pair length        Remote pair Pair status",
              "--------- ----- ---------- ------------------ ----------- --------------------", *(f"{'Gi1/0/1   1000M' if n == 0 else '':<16}Pair {'ABCD'[n]}     {x:<4} +/- 10 meters {'Pair ' + 'ABCD'[n] if ok else 'N/A':<12}{'Normal' if ok else 'Open'}" for n, ok, x in pairs(m[1]))]))
    elif k == "dlink_ios":
        sh.on("exec", r"test cable-diagnostics interface \S+", lambda m: "")
        sh.on("exec", r"show cable-diagnostics interface (\S+)", lambda m: "\n".join(["Port       Type        Link Status    Test Result         Cable Length (M)", "-" * 72,
              *([f"{m[1]:<11}1000BASE-T  Link Up        OK                  23"] if all(ok for _, ok, _ in pairs(m[1])) else
                [f"{m[1] + '   1000BASE-T  Link Down      ' if n == 0 else ' ' * 38}Pair {n + 1} {'OK' if ok else 'Open':<8}at {x}M" for n, ok, x in pairs(m[1])])]))
    elif k in ("huawei", "hp_comware"):
        def vct(m: "re.Match[str]") -> str:
            assert sh.port
            ps = pairs(sh.port.name)
            if k == "huawei":
                return sh.ask("Warning: The command will stop service for a while. Continue? [Y/N]:", lambda a: "\n".join(
                    ln for n, ok, x in ps for ln in (f"Pair {'ABCD'[n]} length: {x}meter(s)", f"Pair {'ABCD'[n]} state: {'Ok' if ok else 'Open'}")) if a.lower() == "y" else "")
            good = all(ok for _, ok, _ in ps)
            return f"Cable status: {'normal' if good else 'abnormal(open)'}, {23 if good else 12} metres\nPair Impedance mismatch: -\nPair skew: - ns\nPair swap: -\nPair polarity: -\nInsertion loss: - db"
        sh.on("if", "virtual-cable-test", vct)
    elif k == "hp_procurve":
        sh.on("exec", r"test cable-diagnostics \S+", lambda m: sh.ask("This command will cause a loss of link on all tested ports and will take several seconds per port to complete. Continue (y/n)? ", lambda a: ""))
        sh.on("exec", r"show cable-diagnostics (\S+)", lambda m: "\n".join([" Cable Diagnostic Status", "", "  Port   MDI    Cable      Distance", "         Pair   Status     to Fault", "  ------ ------ ---------- --------",
              *(f"  {m[1] if n == 0 else '':<7}{pins[n]:<7}{'OK' if ok else 'Open':<11}{0 if ok else x}m" for n, ok, x in pairs(m[1]))]))
    elif k == "aruba_aoscx":
        sh.on("exec", "diagnostics", lambda m: "")
        sh.on("exec", r"diag cable-diagnostic (\S+)", lambda m: sh.ask("This command will cause a loss of link on the port under test and will take several seconds to complete.\nContinue (y/n)? ", lambda a: "\n".join(
              ["                    Cable     Impedance  Distance*   MDI", "Interface  Pinout  Status    (Ohms)     (Meters)    Mode", "-" * 60,
               *(f"{m[1] if n == 0 else '':<11}{pins[n]:<8}{'good' if ok else 'open':<10}{'85-115':<11}{x:<12}mdix" for n, ok, x in pairs(m[1]))])))
    elif k == "dlink":
        sh.on("exec", r"cable_diag ports (\S+)", lambda m: "\n".join(["", " Perform Cable Diagnostics ...", "", " Port   Type      Link Status    Test Result                 Cable Length (M)", " ----  -------  --------------  -------------------------  -----------------",
              *([f"  {m[1]:<5}1000BASE-T  Link Up         OK                         23"] if all(ok for _, ok, _ in pairs(m[1])) else
                [f"{'  ' + m[1] + '     1000BASE-T  Link Down       ' if n == 0 else ' ' * 38}Pair{n + 1} {'OK' if ok else 'Open':<8}at {x}M" for n, ok, x in pairs(m[1])])]))
    elif k == "juniper":
        sh.on("exec", r"request diagnostics tdr start interface (\S+)", lambda m: f"Interface TDR detail:\nTest status                     : Test successfully executed  {m[1]}")
        sh.on("exec", r"show diagnostics tdr interface (\S+) \| no-more", lambda m: "\n".join([f"Interface TDR detail:", f"Interface name                  : {m[1]}", "Test status                     : Passed",
              *(ln for n, ok, x in pairs(m[1]) for ln in ("Link status                     : Down", f"MDI pair                        : {pins[n]}", f"  Cable status                  : {'Normal' if ok else 'Open'}", f"  Distance fault                : {0 if ok else x} Meters"))]))
