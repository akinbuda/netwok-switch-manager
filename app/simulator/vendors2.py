"""Cisco IOS ve Juniper Junos simülatörleri."""
from __future__ import annotations

import copy
from typing import Optional

from .devices import Shell, SimConfig, SimDevice, compact, vids
from .netview import base_mac
from .vendors import IP, DlinkIosShell, dotted


class CiscoShell(DlinkIosShell):
    """Catalyst. VTP sunucusu gibi davranır: VLAN'lar running-config'te görünmez."""

    gw_cmd = "ip default-gateway"
    user_cmd = r"username (\S+) privilege 15 secret (\S+)"
    more = " --More-- "

    def __init__(self, dev: SimDevice) -> None:
        super().__init__(dev)
        self.mode = "user" if dev.enable_password else "exec"

    def find(self, name: str):  # type: ignore[no-untyped-def]
        return self.cfg.ports.get(name)

    def suffix(self) -> str:
        return {"user": ">", "vlan": "(config-vlan)#", "line": "(config-line)#"}.get(self.mode) or super().suffix()

    def setup(self) -> None:
        d = self.dev
        self.on("user", "enable", lambda m: self.ask("Password: ", lambda a: self.set(mode="exec") if a == d.enable_password else "% Access denied"))
        self.on("user", "exit", lambda m: self.bye())
        self.on("exec", "show version", lambda m: (
            f"Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version {d.version}, RELEASE SOFTWARE (fc2)\n"
            f"{self.cfg.hostname} uptime is 12 weeks, 1 day\ncisco {d.model} (APM86XXX) processor (revision A0) with 524288K bytes of memory.\nProcessor board ID {d.serial}\n"
            f"Base ethernet MAC Address       : {base_mac(d).upper()}\nSystem serial number            : {d.serial}\nConfiguration register is 0xF"))
        self.on("exec", "show vlan brief", lambda m: "\n".join(["", "VLAN Name                             Status    Ports", "---- -------------------------------- --------- -----",
                *(f"{v:<5}{n:<33}active" for v, n in sorted(self.cfg.vlans.items())), "1002 fddi-default                     act/unsup"]))
        self.on("exec", "show interfaces status", lambda m: "\n".join(["", "Port      Name               Status       Vlan       Duplex  Speed Type", *(
            f"{p.name.replace('GigabitEthernet', 'Gi'):<10}{p.description[:18]:<19}{'disabled' if not p.enabled else 'connected' if p.link else 'notconnect':<13}"
            f"{'trunk' if p.mode == 'trunk' else p.access:<11}a-full a-1000 10/100/1000BaseTX" for p in self.cfg.ports.values())]))
        self.on("exec", "write memory", lambda m: self.done())
        self.on("config", "ip domain-name yerel.lan|ip ssh version 2", lambda m: self.add("ssh_lines", m[0]))
        self.on("config", "crypto key generate rsa modulus 2048", lambda m: "The name for the keys will be: SW.yerel.lan\n% Generating 2048 bit RSA keys, keys will be non-exportable...\n[OK] (elapsed time was 2 seconds)")
        self.on("config", "line vty 0 4", lambda m: self.set(mode="line"))
        self.on("line", "login local", lambda m: "")
        self.on("line", "exit", lambda m: self.set(mode="config"))
        self.on("config", r"snmp-server location \S+", lambda m: self.add("ssh_lines", m[0]))
        self.on("if", "power inline (auto|never)", lambda m: self.p(poe=m[1] == "auto"))
        self.on("if", "switchport mode trunk", lambda m: self.p(mode="trunk"))
        self.on("svi", "no shutdown", lambda m: "")
        super().setup()

    def done(self) -> str:
        self.dev.commit_startup()
        return "Building configuration...\n[OK]"

    def show(self) -> str:
        c = self.cfg
        out = ["Building configuration...", "", "Current configuration : 4210 bytes", "!", "version 15.2", f"hostname {c.hostname}", "!", *(f"username {u} privilege 15 secret 5 $1$SIM$ORNEK" for u in c.users), "!"]
        for p in c.ports.values():
            out.append(f"interface {p.name}")
            if p.description:
                out.append(f" description {p.description}")
            if p.access != 1:
                out.append(f" switchport access vlan {p.access}")
            if p.native != 1:
                out.append(f" switchport trunk native vlan {p.native}")
            if p.allowed is not None:
                out.append(f" switchport trunk allowed vlan {compact(p.allowed)}")
            if p.mode:
                out.append(f" switchport mode {p.mode}")
            out += [f" {x}" for x in self.extras(p)] + [" power inline never"] * (not p.poe) + [" shutdown"] * (not p.enabled) + ["!"]
        for v, ips in sorted(c.svis.items()):
            out += [f"interface Vlan{v}", *(f" ip address {i.split('/')[0]} {dotted(i.split('/')[1])}" for i in ips), "!"]
        return "\n".join([*out, *self.common(), "end"])


class JunosShell(Shell):
    more = "---(more)---"
    unknown = "              ^\nunknown command."

    def __init__(self, dev: SimDevice) -> None:
        self.candidate: Optional[SimConfig] = None
        super().__init__(dev)

    @property
    def cfg(self) -> SimConfig:
        return self.candidate if self.candidate is not None else self.dev.running

    def banner(self) -> str:
        return f"\n--- JUNOS {self.dev.version} Kernel 64-bit  JNPR-11.0\n"

    def prompt(self) -> str:
        who = f"admin@{self.dev.running.hostname}"
        return f"\n{who}> " if self.mode == "exec" else f"\n[edit]\n{who}# "

    def setup(self) -> None:
        d, P = self.dev, r"((?:ge|xe)-\d+/\d+/\d+|ae\d)"
        ES = rf"interfaces {P} unit 0 family ethernet-switching"
        self.on("exec", r"set cli screen-length 0", lambda m: self.set(paging=False) or "Screen length set to 0")
        self.on("exec", r"set cli screen-width (\d+)", lambda m: f"Screen width set to {m[1]}")
        self.on("exec", "set cli complete-on-space off", lambda m: "Disabling complete-on-space")
        self.on("exec", "exit|quit", lambda m: self.bye())
        self.on("exec", "configure(?: exclusive)?", lambda m: self.set(mode="config", candidate=copy.deepcopy(d.running)) or "Entering configuration mode")
        self.on("exec", "show version", lambda m: f"Hostname: {self.cfg.hostname}\nModel: {d.model}\nJunos: {d.version}\nJUNOS OS Kernel 64-bit  [20210618]")
        self.on("exec", "show chassis hardware", lambda m: f"Hardware inventory:\nItem             Version  Part number  Serial number     Description\nChassis                                {d.serial:<18}{d.model.upper()}")
        self.on("exec", "show chassis mac-addresses", lambda m: f"    FPC 0   MAC address information:\n      Public base address     {base_mac(d)}\n      Public count            64")
        self.on("exec", r"show configuration \| display set \| no-more", lambda m: self.show())
        self.on("exec", r"show interfaces terse \| no-more", lambda m: "\n".join(["Interface               Admin Link Proto    Local                 Remote", *(
            f"{p.name:<24}{'up' if p.enabled else 'down':<6}{'up' if p.link and p.enabled else 'down'}\n{p.name + '.0':<24}up    up   eth-switch" for p in self.cfg.ports.values()), "irb                     up    up"]))
        c = lambda pat, fn: self.on("config", pat, fn)  # noqa: E731
        c("exit", lambda m: self.leave())
        c("rollback 0", lambda m: self.set(candidate=copy.deepcopy(d.running)) or "load complete")
        c(r"commit confirmed (\d+)", lambda m: self.commit(int(m[1])))
        c("commit", lambda m: self.commit(0))
        c(r"set system host-name (\S+)", lambda m: self.put(self.cfg, hostname=m[1]))
        c(r"set vlans (\S+) vlan-id (\d+)", lambda m: self.cfg.vlans.__setitem__(int(m[2]), m[1]) or "")
        c(r"rename vlans (\S+) to (\S+)", lambda m: self.ren(m[1], m[2]))
        c(r"delete vlans (\S+)", lambda m: self.drop(m[1]))
        c(rf"set {ES} interface-mode (access|trunk)", lambda m: self.p(m[1], mode=m[2]))
        c(rf"set {ES} vlan members (\S+)", lambda m: self.member(m[1], m[2]))
        c(rf"delete {ES} vlan", lambda m: self.p(m[1], allowed=set(), access=1))
        c(rf"set interfaces {P} native-vlan-id (\d+)", lambda m: self.p(m[1], native=int(m[2])))
        c(rf"delete interfaces {P} native-vlan-id", lambda m: self.p(m[1], native=0))
        c(rf'set interfaces {P} description "([^"]*)"', lambda m: self.p(m[1], description=m[2]))
        c(rf"delete interfaces {P} description", lambda m: self.p(m[1], description=""))
        c(rf"(set|delete) interfaces {P} disable", lambda m: self.p(m[2], enabled=m[1] == "delete"))
        c(rf"(set|delete) poe interface {P} disable", lambda m: self.p(m[2], poe=m[1] == "delete"))
        c(rf"set poe interface {P}", lambda m: self.p(m[1], poe=True))
        c(rf"set system name-server {IP}", lambda m: self.add("dns", m[1]))
        c(rf"set system ntp server {IP}", lambda m: self.add("ntp", m[1]))
        c("set system services ssh", lambda m: self.add("ssh_lines", m[0]))
        c(r"set system login user (\S+) class super-user", lambda m: self.cfg.users.setdefault(m[1], "") and "")
        c(r"set system login user (\S+) authentication plain-text-password", lambda m: self.ask("New password:", lambda a: self.ask(
            "Retype new password:", lambda b: self.cfg.users.__setitem__(m[1], a) or "" if a == b else "error: passwords are not equal")))

    @staticmethod
    def put(o: object, **kw: object) -> str:
        for k, v in kw.items():
            setattr(o, k, v)
        return ""

    def p(self, port: str, **kw: object) -> str:
        p = self.cfg.link(port)
        return self.put(p, **kw) if p else "error: invalid interface"

    def member(self, port: str, ref: str) -> str:
        p = self.cfg.link(port)
        assert p
        ids = {v for v, n in self.cfg.vlans.items() if n == ref} or vids(ref)
        if not ids:
            return f"error: unknown vlan {ref}"
        if p.mode == "trunk":
            p.allowed = (p.allowed or set()) | ids
        else:
            p.access = min(ids)
        return ""

    def ren(self, old: str, new: str) -> str:
        for v, n in self.cfg.vlans.items():
            if n == old:
                self.cfg.vlans[v] = new
                return ""
        return "error: source element not found"

    def drop(self, name: str) -> str:
        v = next((v for v, n in self.cfg.vlans.items() if n == name), None)
        if v is None:
            return "warning: statement not found"
        del self.cfg.vlans[v]
        return ""

    def commit(self, confirmed: int) -> str:
        self.dev.running = copy.deepcopy(self.cfg)
        if confirmed:
            return f"commit confirmed will be automatically rolled back in {confirmed} minutes unless confirmed\ncommit complete\n\n# commit confirmed will be rolled back in {confirmed} minutes"
        self.dev.commit_startup()
        return "commit complete"

    def leave(self) -> str:
        self.candidate, self.mode = None, "exec"
        return "Exiting configuration mode"

    def show(self) -> str:
        c = self.cfg
        out = [f"set version {self.dev.version}", f"set system host-name {c.hostname}", *(f'set system login user {u} authentication encrypted-password "$6$SIM"' for u in c.users),
               *c.ssh_lines, *(f"set system name-server {x}" for x in c.dns), *(f"set system ntp server {x}" for x in c.ntp)]
        for p in c.ports.values():
            es = f"set interfaces {p.name} unit 0 family ethernet-switching"
            if p.description:
                out.append(f'set interfaces {p.name} description "{p.description}"')
            if not p.enabled:
                out.append(f"set interfaces {p.name} disable")
            if not p.poe:
                out.append(f"set poe interface {p.name} disable")
            if p.mode == "trunk":
                if p.native > 1:
                    out.append(f"set interfaces {p.name} native-vlan-id {p.native}")
                elif p.native == 1:
                    out.append(f"set interfaces {p.name} native-vlan-id 1")
                out += [f"{es} interface-mode trunk", *(f"{es} vlan members {c.vlans.get(v, v)}" for v in sorted(p.allowed or ()))]
            else:
                out += [f"{es} interface-mode access"] * bool(p.mode) + [f"{es} vlan members {c.vlans[p.access]}"] * (p.access != 1)
        for v, ips in c.svis.items():
            out += [f"set interfaces irb unit {v} family inet address {i}" for i in ips]
        out += [f"set routing-options static route 0.0.0.0/0 next-hop {c.gateway}"] * bool(c.gateway)
        out += [ln for v, n in sorted(c.vlans.items()) for ln in (f"set vlans {n} vlan-id {v}", *([f"set vlans {n} l3-interface irb.{v}"] if v in c.svis else []))]
        return "\n".join(out)


class CiscoSim(SimDevice):
    shell = CiscoShell


class JunosSim(SimDevice):
    shell = JunosShell
