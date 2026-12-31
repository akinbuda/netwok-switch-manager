"""Marka markaya komut dilleri.

Kasıtlı olarak katıdır: gerçek cihazın reddedeceği sıralamayı (ör. Huawei'de
VLAN ayarı dururken link-type değiştirmek, D-Link'te portu iki VLAN'da
etiketsiz yapmak) simülatör de reddeder.
"""
from __future__ import annotations

import copy
import re
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Optional

from .netview import base_mac, errors
from .devices import Shell, SimConfig, SimDevice, SimPort, compact, vids

IP = r"(\d+\.\d+\.\d+\.\d+)"


def dotted(prefix: str) -> str:
    return str(IPv4Network(f"0.0.0.0/{prefix}").netmask)


# ---------------------------------------------------------------- Huawei / Comware
class _VrpLike(Shell):
    """< > ve [ ] istemli ortak yapı."""

    def prompt(self) -> str:
        h = self.cfg.hostname
        inner = {"exec": h, "config": h, "vlan": f"{h}-vlan{self.vlan}",
                 "if": f"{h}-{self.port.name if self.port else ''}", "svi": f"{h}-{self.svi_name}{self.vlan}", "sub": f"{h}-aaa", "blk": f"{h}-blok"}[self.mode]
        return f"<{inner}>" if self.mode == "exec" else f"[{inner}]"

    def setup(self) -> None:
        self.on("exec", "system-view", lambda m: self.set(mode="config"))
        self.on("config vlan if", "return", lambda m: self.leave())
        self.on("vlan if", "quit", lambda m: self.set(mode="config"))
        self.on("config", "quit", lambda m: self.leave())
        self.on("exec", "quit", lambda m: self.bye())
        self.on("config", r"sysname (\S+)", lambda m: self.host(m[1]))
        self.on("config vlan if", r"vlan (\d+)", lambda m: self.enter_vlan(int(m[1])))
        self.on("config", r"undo vlan (\d+)", lambda m: self.del_vlan(int(m[1])))
        self.on("config vlan if svi", r"interface ((?!Vlan)\S+)", lambda m: self.enter_if(m[1]))
        self.on("if", r"description (.+)", lambda m: self.p(description=m[1]))
        self.on("if", "undo description", lambda m: self.p(description=""))
        self.on("if", "shutdown", lambda m: self.p(enabled=False))
        self.on("if", "undo shutdown", lambda m: self.p(enabled=True))
        self.on("if", "(undo )?poe enable", lambda m: self.p(poe=not m[1]))
        self.on("if", r"speed (10|100|1000)", lambda m: self.speed(m[1]))
        self.on("if", r"duplex (full|half)", lambda m: self.p(duplex=m[1]))
        self.on("config vlan if svi", rf"interface {self.svi_name}(\d+)", lambda m: self.set(mode="svi", vlan=int(m[1])))
        self.on("svi", rf"ip address {IP} (\S+)", lambda m: self.set_ip(self.vlan, m[1], m[2]))
        self.on("svi sub", "quit", lambda m: self.set(mode="config"))
        self.on("config", rf"undo interface {self.svi_name}(\d+)", lambda m: "" if self.cfg.svis.pop(int(m[1]), None) is not None else self.err_param)
        self.on("svi sub", "return", lambda m: self.leave())
        self.on("config", rf"(undo )?ip route-static 0\.0\.0\.0 (?:0\.0\.0\.0|0) {IP}", lambda m: self.set_gw(m[2], bool(m[1])))
        self.on("config", rf"dns server {IP}", lambda m: self.add("dns", m[1]))
        self.on("config", rf"ntp-service unicast-server {IP}", lambda m: self.add("ntp", m[1]))

    svi_name = "Vlanif"

    def speed(self, v: str) -> str:
        return self.p(speed=v)

    def extras(self, p: SimPort) -> list[str]:
        out = [] if p.poe else [" undo poe enable"]
        if p.speed != "auto":
            out.append(f" speed {p.speed}")
        if p.duplex != "auto":
            out.append(f" duplex {p.duplex}")
        return out

    def svi_lines(self) -> list[str]:
        return [ln for v, ips in sorted(self.cfg.svis.items()) for ln in
                (f"interface {self.svi_name}{v}", *(f" ip address {i.split('/')[0]} {dotted(i.split('/')[1])}" for i in ips), "#")]

    def leave(self) -> str:
        return self.set(mode="exec")

    def host(self, name: str) -> str:
        self.cfg.hostname = name
        return ""

    def p(self, **kw: object) -> str:
        assert self.port
        for k, v in kw.items():
            setattr(self.port, k, v)
        return ""

    def enter_vlan(self, vid: int) -> str:
        if not 1 <= vid <= 4094:
            return self.err_param
        self.cfg.vlans.setdefault(vid, "")
        return self.set(mode="vlan", vlan=vid)

    def del_vlan(self, vid: int) -> str:
        if vid == 1 or vid not in self.cfg.vlans:
            return self.err_novlan
        if vid in self.cfg.svis:
            return "Error: The VLAN has a L3 interface. Please delete it first."
        del self.cfg.vlans[vid]
        return ""

    def enter_if(self, name: str) -> str:
        port = next((p for p in self.cfg.ports.values() if p.name.lower() == name.lower()), None)
        return self.set(mode="if", port=port) if port else self.err_param

    err_param = "Error: Wrong parameter found at '^' position."
    err_novlan = "Error: The VLAN does not exist."


class HuaweiShell(_VrpLike):
    more = "  ---- More ----"
    more_ansi = True
    unknown = "               ^\nError: Unrecognized command found at '^' position."

    def banner(self) -> str:
        return ("\nInfo: The max number of VTY users is 5, and the number\n"
                "      of current VTY users on line is 1.\n")

    def setup(self) -> None:
        super().setup()
        d = self.dev
        self.on("exec", r"screen-length 0 temporary", lambda m: self.set(paging=False))
        self.on("exec", "display version", lambda m: (
            "Huawei Versatile Routing Platform Software\n"
            f"VRP (R) software, Version 5.170 ({d.model.split('-')[0]} {d.version})\n"
            "Copyright (C) 2000-2020 HUAWEI TECH Co., Ltd.\n"
            f"HUAWEI {d.model} Routing Switch uptime is 2 weeks, 3 days, 4 hours, 12 minutes"))
        self.on("exec", "display current-configuration", lambda m: self.show())
        self.on("exec", "display interface brief", lambda m: self.brief())
        self.on("exec", "save(?: all)?", lambda m: self.do_save())
        self.on("config", "dns resolve", lambda m: "")
        self.on("config vlan if", "aaa", lambda m: self.set(mode="sub"))
        self.on("sub", r"local-user (\S+) password (?:irreversible-cipher|cipher) (\S+)", lambda m: self.user(m[1], m[2]))
        self.on("sub", r"local-user (\S+) (?:privilege level 15|service-type telnet ssh terminal)", lambda m: "" if m[1] in self.cfg.users else "Error: The user does not exist.")
        self.on("config", "user-interface vty 0 4", lambda m: self.set(mode="sub"))
        self.on("sub", "authentication-mode aaa|protocol inbound all", lambda m: "")
        self.on("config", "stelnet server enable|ssh server-source all-interface|ssh user \\S+ (?:authentication-type password|service-type stelnet)", lambda m: self.add("ssh_lines", m[0]))
        self.on("config", "rsa local-key-pair create", lambda m: self.ask(
            "The key name will be: Host\nThe range of public key size is (2048 ~ 2048).\n% RSA keys defined for Host already exist.\nConfirm to replace them? [y/n]:",
            lambda a: self.ask("Input the bits in the modulus[default = 2048]:", lambda b: "Generating keys...\n......+++\n..+++") if a.lower() == "y" else ""))
        self.on("if", "(undo )?negotiation auto", lambda m: self.nego(bool(m[1])))
        if "vlan_name" in d.traits:
            self.on("vlan", r"name (\S+)", lambda m: self.vname(m[1]))
        self.on("vlan", r"description (.+)", lambda m: self.vname(m[1]))
        self.on("if", r"port link-type (access|trunk|hybrid)", lambda m: self.link_type(m[1].lower()))
        self.on("if", r"port default vlan (\d+)", lambda m: self.access(int(m[1])))
        self.on("if", "undo port default vlan", lambda m: self.p(access=1))
        self.on("if", r"port trunk pvid vlan (\d+)", lambda m: self.trunk(lambda p: setattr(p, "native", int(m[1]))))
        self.on("if", "undo port trunk pvid vlan", lambda m: self.trunk(lambda p: setattr(p, "native", 1)))
        self.on("if", r"port trunk allow-pass vlan ([\d to]+)", lambda m: self.trunk(lambda p: self.allow(p, vids(m[1]), True)))
        self.on("if", r"undo port trunk allow-pass vlan ([\d to]+)", lambda m: self.trunk(lambda p: self.allow(p, vids(m[1]), False)))

    def user(self, name: str, pw: str) -> str:
        self.cfg.users[name] = pw
        return ""

    def nego(self, off: bool) -> str:
        return self.p(speed="100", duplex="full") if off else self.p(speed="auto", duplex="auto")

    def speed(self, v: str) -> str:
        assert self.port
        if self.port.speed == "auto":
            return "Error: Please undo negotiation auto first."
        return self.p(speed=v)

    def vname(self, n: str) -> str:
        self.cfg.vlans[self.vlan] = n
        return ""

    @staticmethod
    def allow(p: SimPort, ids: set[int], add: bool) -> None:
        cur = {1} if p.allowed is None else p.allowed
        p.allowed = cur | ids if add else cur - ids

    def link_type(self, t: str) -> str:
        p = self.port
        assert p
        if p.mode == t:
            return ""
        dirty = (p.mode == "access" and p.access != 1) or (
            p.mode == "trunk" and (p.native != 1 or p.allowed not in (None, {1})))
        if dirty:
            return "Error: Please renew the default configurations."
        p.mode, p.allowed, p.native, p.access = t, None, 1, 1
        return ""

    def access(self, vid: int) -> str:
        assert self.port
        if self.port.mode != "access":
            return "Error: The port link type is not access."
        if vid not in self.cfg.vlans:
            return self.err_novlan
        return self.p(access=vid)

    def trunk(self, fn) -> str:  # type: ignore[no-untyped-def]
        assert self.port
        if self.port.mode != "trunk":
            return "Error: The port link type is not trunk."
        fn(self.port)
        return ""

    def show(self) -> str:
        c = self.cfg
        out = [f"!Software Version {self.dev.version}", "#", f"sysname {c.hostname}", "#"]
        extra = set(c.vlans) - {1}
        if extra:
            out += [f"vlan batch {compact(extra, ' ', ' to ')}", "#"]
        out += ["aaa", " authentication-scheme default",
                *(ln for u in c.users for ln in (f" local-user {u} password irreversible-cipher $1a$SIMULASYON$ornekozet",
                                                 f" local-user {u} privilege level 15", f" local-user {u} service-type telnet ssh http")), "#",
                *(f"dns server {x}" for x in c.dns), *(f"ntp-service unicast-server {x}" for x in c.ntp), *c.ssh_lines]
        if c.gateway:
            out.append(f"ip route-static 0.0.0.0 0.0.0.0 {c.gateway}")
        key = "name" if "vlan_name" in self.dev.traits else "description"
        for v, n in sorted(c.vlans.items()):
            if n and v != 1:
                out += [f"vlan {v}", f" {key} {n}", "#"]
        out += self.svi_lines()
        for p in c.ports.values():
            out.append(f"interface {p.name}")
            if p.description:
                out.append(f" description {p.description}")
            if not p.enabled:
                out.append(" shutdown")
            if p.mode:
                out.append(f" port link-type {p.mode}")
            if p.mode == "access" and p.access != 1:
                out.append(f" port default vlan {p.access}")
            if p.mode == "trunk":
                if p.native != 1:
                    out.append(f" port trunk pvid vlan {p.native}")
                a = {1} if p.allowed is None else p.allowed
                if 1 not in a:
                    out.append(" undo port trunk allow-pass vlan 1")
                if a - {1}:
                    out.append(f" port trunk allow-pass vlan {compact(a - {1}, ' ', ' to ')}")
            out += [" undo negotiation auto"] * (p.speed != "auto") + self.extras(p)
            out.append("#")
        return "\n".join([*out, "user-interface vty 0 4", " authentication-mode aaa", " protocol inbound all", "#", "return"])

    def brief(self) -> str:
        out = ["PHY: Physical", "*down: administratively down", "(l): loopback",
               "InUti/OutUti: input utility/output utility",
               "Interface                   PHY   Protocol InUti OutUti   inErrors  outErrors"]
        for p in self.cfg.ports.values():
            s = "*down" if not p.enabled else "up" if p.link else "down"
            out.append(f"{p.name:<28}{s:<6}{'up' if s == 'up' else 'down':<9}{'0.01%':>5}{'0.01%':>7}{errors(self.dev)[p.name][0]:>11}{errors(self.dev)[p.name][2]:>11}")
        out.append(f"{'Vlanif1':<28}{'up':<6}{'up':<9}{'--':>5}{'--':>7}{0:>11}{0:>11}")
        return "\n".join(out)

    # save -> [Y/N] -> (ilk kayıtta dosya adı) -> sonuç
    def do_save(self) -> str:
        q = {
            "terse": "Warning: The current configuration will be written to the device. Continue? [Y/N]:",
            "odd": "The current configuration will be written to flash:/vrpcfg.zip.\nAre you sure? [Y/N]",
        }
        text = next((v for k, v in q.items() if k in self.dev.traits),
                    "The current configuration will be written to the device.\nAre you sure to continue?[Y/N]")
        return self.ask(text, self._save_answer)

    def _save_answer(self, a: str) -> str:
        if a.lower() in ("n", "no"):
            return ""
        if a.lower() not in ("y", "yes"):
            return self.ask("Error: Please choose 'YES' or 'NO' first before pressing 'Enter'. [Y/N]:", self._save_answer)
        if "first_save" in self.dev.traits and self.dev.save_count == 0:
            return self.ask("Info: Please input the file name ( *.cfg, *.zip ) [vrpcfg.zip]:", self._save_file)
        return self._save_done()

    def _save_file(self, a: str) -> str:
        if a and not re.fullmatch(r"[\w\-]+\.(cfg|zip)", a):
            return "Error: Invalid file name."
        return self._save_done()

    def _save_done(self) -> str:
        if "flash_full" in self.dev.traits:
            return "Now saving the current configuration to the slot 0..\nError: Failed to save the configuration, the device storage is full."
        self.dev.commit_startup()
        return "Now saving the current configuration to the slot 0..\nSave the configuration successfully."


class HuaweiCeShell(HuaweiShell):
    """VRP8: değişiklikler aday yapılandırmada birikir, `commit` ile çalışır."""

    def __init__(self, dev: SimDevice) -> None:
        self.candidate: Optional[SimConfig] = None
        super().__init__(dev)

    @property
    def cfg(self) -> SimConfig:
        return self.candidate if self.candidate is not None else self.dev.running

    @property
    def dirty(self) -> bool:
        return self.candidate is not None and self.candidate != self.dev.running

    def prompt(self) -> str:
        shown, cand = "", self.candidate
        self.candidate = None
        try:
            shown = super().prompt()  # istemde yürürlükteki ad görünür
        finally:
            self.candidate = cand
        return shown if self.mode == "exec" else f"[{'*' if self.dirty else '~'}{shown[1:]}"

    def setup(self) -> None:
        self.on("exec", "system-view", lambda m: self.set(mode="config", candidate=copy.deepcopy(self.dev.running)))
        self.on("config vlan if svi sub", "commit", lambda m: self.do_commit())
        self.on("config vlan if svi sub", "clear configuration candidate", lambda m: self.reset())
        self.on("exec", "display version", lambda m: (
            "Huawei Versatile Routing Platform Software\n"
            f"VRP (R) software, Version 8.180 ({self.dev.model.split('-')[0]} {self.dev.version})\n"
            "Copyright (C) 2012-2020 Huawei Technologies Co., Ltd.\n"
            f"HUAWEI {self.dev.model} uptime is 41 days, 2 hours, 7 minutes"))
        super().setup()

    def reset(self) -> str:
        self.candidate = copy.deepcopy(self.dev.running)
        return self.set(mode="config", port=None)

    def do_commit(self) -> str:
        assert self.candidate is not None
        self.dev.running = copy.deepcopy(self.candidate)
        return ""

    def leave(self) -> str:
        if self.dirty:
            return self.ask("Warning: Uncommitted configurations found. Are you sure to commit them before exiting? [Y(yes)/N(no)/C(cancel)]:", self._leave)
        return self.set(mode="exec", candidate=None)

    def _leave(self, a: str) -> str:
        if a.lower().startswith("c"):
            return ""
        if a.lower().startswith("y"):
            self.do_commit()
        return self.set(mode="exec", candidate=None)


class ComwareShell(_VrpLike):
    svi_name = "Vlan-interface"
    more = "---- More ----"
    unknown = "               ^\n % Unrecognized command found at '^' position."
    err_param = " % Wrong parameter found at '^' position."
    err_novlan = "Error: The VLAN does not exist."

    def banner(self) -> str:
        return ("\n" + "*" * 78 + "\n* Copyright (c) 2010-2017 Hewlett Packard Enterprise Development LP          *\n" + "*" * 78 + "\n\n")

    def setup(self) -> None:
        super().setup()
        d = self.dev
        self.on("exec", "screen-length disable", lambda m: self.set(paging=False))
        self.on("exec", "display version", lambda m: (
            f"HPE Comware Software, Version {d.version}\n"
            "Copyright (c) 2010-2017 Hewlett Packard Enterprise Development LP\n"
            f"HPE {d.model} uptime is 5 weeks, 1 day, 3 hours, 9 minutes"))
        self.on("exec", "display current-configuration", lambda m: self.show())
        self.on("exec", "display interface brief", lambda m: self.brief())
        self.on("exec", "save force", lambda m: self.done())
        self.on("exec", "save", lambda m: self.ask(
            "The current configuration will be written to the device. Are you sure? [Y/N]:",
            lambda a: self.ask("Please input the file name(*.cfg)[flash:/startup.cfg]\n(To leave the existing filename unchanged, press the enter key):",
                               lambda f: self.ask("flash:/startup.cfg exists, overwrite? [Y/N]:",
                                                  lambda b: self.done() if b.lower() == "y" else ""))
            if a.lower() == "y" else ""))
        self.on("if", "undo (speed|duplex)", lambda m: self.p(**{m[1]: "auto"}))
        self.on("config", "ntp-service enable|clock protocol ntp", lambda m: "")
        self.on("config", "ssh server enable", lambda m: self.add("ssh_lines", m[0]))
        self.on("config", "public-key local create rsa", lambda m: self.ask(
            "The range of public key modulus is (512 ~ 4096).\nIf the key modulus is greater than 512, it will take a few minutes.\nPress CTRL+C to abort.\nInput the modulus length [default = 1024]:",
            lambda a: "Generating Keys...\n.\nCreate the key pair successfully."))
        self.on("config", "line vty 0 63", lambda m: self.set(mode="sub"))
        self.on("sub", "authentication-mode scheme|service-type ssh telnet terminal|authorization-attribute user-role network-admin", lambda m: "")
        self.on("config", r"local-user (\S+) class manage", lambda m: self.set(mode="sub", who=m[1]))
        self.on("sub", r"password simple (\S+)", lambda m: self.cfg.users.__setitem__(self.who, m[1]) or "")
        self.on("vlan", r"name (\S+)", lambda m: self.vname(m[1]))
        self.on("if", r"port link-type (access|trunk)", lambda m: self.p(mode=m[1].lower(), access=1, native=1, allowed=None))
        self.on("if", r"port access vlan (\d+)", lambda m: self.need("access") or (
            self.p(access=int(m[1])) if int(m[1]) in self.cfg.vlans else self.err_novlan))
        self.on("if", r"port trunk pvid vlan (\d+)", lambda m: self.need("trunk") or self.p(native=int(m[1])))
        self.on("if", r"port trunk permit vlan ([\d to]+)", lambda m: self.need("trunk") or self.p(allowed=self.cur() | vids(m[1])))
        self.on("if", r"undo port trunk permit vlan ([\d to]+)", lambda m: self.need("trunk") or self.p(allowed=self.cur() - vids(m[1])))

    who = ""

    def cur(self) -> set[int]:
        assert self.port
        return {1} if self.port.allowed is None else self.port.allowed

    def need(self, mode: str) -> str:
        assert self.port
        return "" if self.port.mode == mode else f"Error: The port link type is not {mode}."

    def vname(self, n: str) -> str:
        self.cfg.vlans[self.vlan] = n
        return ""

    def done(self) -> str:
        self.dev.commit_startup()
        return "Validating file. Please wait...\nSaved the current configuration to mainboard device successfully."

    def show(self) -> str:
        c = self.cfg
        out = ["#", f" version {self.dev.version}", "#", f" sysname {c.hostname}", "#"]
        for v, n in sorted(c.vlans.items()):
            out += [f"vlan {v}", *([f" name {n}"] if n and v != 1 else []), "#"]
        out += self.svi_lines()
        for p in c.ports.values():
            out += [f"interface {p.name}", " port link-mode bridge"]
            if p.description:
                out.append(f" description {p.description}")
            if p.mode == "trunk":
                a = self_allowed = {1} if p.allowed is None else p.allowed
                out.append(" port link-type trunk")
                if 1 not in a:
                    out.append(" undo port trunk permit vlan 1")
                if self_allowed:
                    out.append(f" port trunk permit vlan {compact(a, ' ', ' to ')}")
                if p.native != 1:
                    out.append(f" port trunk pvid vlan {p.native}")
            elif p.access != 1:
                out.append(f" port access vlan {p.access}")
            out += self.extras(p)
            if not p.enabled:
                out.append(" shutdown")
            out.append("#")
        out += [*(f" dns server {x}" for x in c.dns), *(f" ntp-service unicast-server {x}" for x in c.ntp), *(f" {x}" for x in c.ssh_lines), "#"]
        if c.gateway:
            out += [f" ip route-static 0.0.0.0 0 {c.gateway}", "#"]
        for u in c.users:
            out += [f"local-user {u} class manage", " password hash $h$6$SIMULASYON", " service-type ssh telnet", "#"]
        return "\n".join([*out, "return"])

    def brief(self) -> str:
        out = ["Brief information on interfaces in route mode:", "Interface            Link Protocol Primary IP      Description",
               f"Vlan1                UP   UP       {min(self.cfg.addresses, default="--")}", "",
               "Brief information on interfaces in bridge mode:", "Link: ADM - administratively down; Stby - standby",
               "Interface            Link Speed   Duplex Type PVID Description"]
        for p in self.cfg.ports.values():
            n = p.name.replace("Ten-GigabitEthernet", "XGE").replace("GigabitEthernet", "GE")
            s = "ADM" if not p.enabled else "UP" if p.link else "DOWN"
            t = p.mode == "trunk"
            out.append(f"{n:<21}{s:<5}{'1G(a)' if s == 'UP' else 'auto':<8}{'F(a)' if s == 'UP' else 'A':<7}{'T' if t else 'A':<5}{p.native if t else p.access:<5}{p.description[:20]}")
        return "\n".join(out)


# ---------------------------------------------------------------- Cisco benzeri kabuklar
class _IosLike(Shell):
    """(config)# / _config# istemli ortak yapı."""

    exit_cmds = "exit|end"

    def suffix(self) -> str:
        return {"exec": "#", "config": "(config)#", "vlan": f"(config-vlan-{self.vlan})#", "if": "(config-if)#", "svi": "(config-if)#", "blk": "(config-blok)#"}[self.mode]

    def prompt(self) -> str:
        return self.cfg.hostname + self.suffix()

    def setup(self) -> None:
        self.on("vlan if svi", "exit", lambda m: self.set(mode="config"))
        self.on("svi", "end", lambda m: self.set(mode="exec"))
        self.on("svi", r"no ip address(?: \S+)?", lambda m: self.cfg.svis.__setitem__(self.vlan, []) or "")
        self.on("config vlan if svi", r"interface vlan ?(\d+)", lambda m: self.set(mode="svi", vlan=int(m[1])))
        self.on("svi", rf"ip address {IP}[ /](\S+)", lambda m: self.set_ip(self.vlan, m[1], m[2]))
        self.on("config", rf"(no )?(?:{self.gw_cmd}) {IP}", lambda m: self.set_gw(m[2], bool(m[1])))
        self.on("config", rf"(?:ip name-server|ip dns server-address(?: priority 1)?) {IP}", lambda m: self.add("dns", m[1]))
        self.on("config", rf"(?:ntp server|sntp server(?: priority 1)?) {IP}", lambda m: self.add("ntp", m[1]))
        self.on("config", "ntp enable|sntp enable|sntp unicast|timesync sntp", lambda m: "")
        self.on("config", "ip sshd enable|ssh server vrf default|ip ssh", lambda m: self.add("ssh_lines", m[0]))
        self.on("config", self.user_cmd, lambda m: self.user(m[1], m[2]))
        self.on("if", "speed (auto|10|100)", lambda m: self.p(speed=m[1]))
        self.on("if", "duplex (auto|full|half)", lambda m: self.p(duplex=m[1]))
        self.on("config", "exit", lambda m: self.set(mode="exec"))
        self.on("exec", "exit|logout", lambda m: self.bye())
        self.on("config vlan if", r"vlan (\d+)", lambda m: self.enter_vlan(int(m[1])))
        self.on("config vlan if", r"no vlan (\d+)", lambda m: self.del_vlan(int(m[1])))
        self.on("config vlan if", r'hostname "?([\w\-]+)"?', lambda m: self.host(m[1]))
        self.on("config vlan if", r"interface (.+)", lambda m: self.enter_if(m[1]))
        self.on("vlan", r'name "?([^"]+)"?', lambda m: self.vname(m[1]))
        self.on("if", r"description (.+)", lambda m: self.p(description=m[1]))
        self.on("if", "no description", lambda m: self.p(description=""))
        self.on("if", "shutdown", lambda m: self.p(enabled=False))
        self.on("if", "no shutdown", lambda m: self.p(enabled=True))

    bad = "% Invalid parameter"
    overlap = "% Invalid parameter"
    gw_cmd = "ip route default"
    user_cmd = r"username (\S+) password 0 (\S+)"

    def user(self, name: str, pw: str) -> str:
        self.cfg.users[name] = pw
        return ""

    def common(self) -> list[str]:
        """DNS, NTP, SSH ve ağ geçidi satırları."""
        c = self.cfg
        gw = self.gw_cmd.split("|")[0].replace("\\", "")
        return [*(f"ip name-server {x}" for x in c.dns), *(f"ntp server {x}" for x in c.ntp), *c.ssh_lines,
                *([f"{gw} {c.gateway}"] if c.gateway else [])]

    @staticmethod
    def extras(p: SimPort) -> list[str]:
        return [*([f"speed {p.speed}"] if p.speed != "auto" else []), *([f"duplex {p.duplex}"] if p.duplex != "auto" else [])]

    def p(self, **kw: object) -> str:
        assert self.port
        for k, v in kw.items():
            setattr(self.port, k, v)
        return ""

    def host(self, n: str) -> str:
        self.cfg.hostname = n
        return ""

    def vname(self, n: str) -> str:
        self.cfg.vlans[self.vlan] = n
        return ""

    def enter_vlan(self, v: int) -> str:
        if not 1 <= v <= 4094:
            return self.bad
        self.cfg.vlans.setdefault(v, f"VLAN{v}")
        return self.set(mode="vlan", vlan=v)

    def del_vlan(self, v: int) -> str:
        if v == 1 or v not in self.cfg.vlans:
            return self.bad
        del self.cfg.vlans[v]
        return ""

    def find(self, name: str) -> Optional[SimPort]:
        return self.cfg.ports.get(name)

    def enter_if(self, name: str) -> str:
        port = self.find(name)
        return self.set(mode="if", port=port) if port else self.bad


class BdcomShell(_IosLike):
    more = " --More-- "
    unknown = "% Unknown command"

    def __init__(self, dev: SimDevice) -> None:
        self.cisco = "cisco_vlan" in dev.traits
        super().__init__(dev)
        self.mode = "user"

    def banner(self) -> str:
        return "\n          Welcome to BDCOM Switch\n\n"

    def suffix(self) -> str:
        short = ""
        if self.port:
            short = self.port.name.replace("TGigaEthernet", "tg").replace("GigaEthernet", "g")
        return {"user": ">", "exec": "#", "config": "_config#", "vlan": f"_config_vlan{self.vlan}#", "if": f"_config_{short}#", "svi": f"_config_v{self.vlan}#", "blk": "_config_blok#"}[self.mode]

    def setup(self) -> None:
        super().setup()
        d = self.dev
        self.on("user", "enable", lambda m: self.enable())
        self.on("user", "exit|quit", lambda m: self.bye())
        self.on("user exec", "show version", lambda m: (
            f"BDCOM(tm) {d.model} Software, Version {d.version} Build 42666\n"
            "Copyright by Shanghai Baud Data Communication CO. LTD.\nCompiled: 2018-1-9 12:36:53 by SYS\n"
            f"ROM: System Bootstrap, Version 0.4.5,hardware version:A, Serial num:{d.serial}\nBase ethernet MAC Address: {base_mac(d)}\n"
            'System image file is "Switch.bin"\nSwitch uptime is 12:04:11:32'))
        self.on("exec", "terminal length 0", lambda m: self.set(paging=False))
        self.on("exec", "config", lambda m: self.set(mode="config"))
        self.on("exec", "show running-config", lambda m: self.show())
        self.on("exec", "show interface brief", lambda m: self.brief())
        self.on("exec", "write all" if "write_all" in d.traits else "write(?: all| memory)?", lambda m: self.save())
        self.on("if", "(no )?poe disable", lambda m: self.p(poe=bool(m[1])))
        self.on("if", "switchport mode (access|trunk)", lambda m: self.p(mode=m[1].lower()))
        if self.cisco:
            self.on("if", r"switchport access vlan (\d+)", lambda m: self.chk(int(m[1])) or self.p(access=int(m[1])))
            self.on("if", r"switchport trunk native vlan (\d+)", lambda m: self.chk(int(m[1])) or self.p(native=int(m[1])))
            self.on("if", r"no switchport trunk native vlan", lambda m: self.p(native=1))
            self.on("if", r"switchport trunk allowed vlan ([\d,\-]+)", lambda m: self.p(allowed=vids(m[1])))
            self.on("if", r"no switchport trunk allowed vlan", lambda m: self.p(allowed=None))
        else:
            self.on("if", r"switchport pvid (\d+)", lambda m: self.chk(int(m[1])) or self.p(access=int(m[1]), native=int(m[1])))
            self.on("if", r"switchport trunk vlan-allowed ([\d,\-]+)", lambda m: self.p(allowed=vids(m[1])))
            self.on("if", r"no switchport trunk vlan-allowed", lambda m: self.p(allowed=None))
            self.on("if", r"switchport trunk vlan-untagged (\d+)", lambda m: "")
            self.on("if", r"no switchport trunk vlan-untagged", lambda m: "")

    def enable(self) -> str:
        if self.dev.enable_password:
            return self.ask("password:", lambda a: self.set(mode="exec") if a == self.dev.enable_password else "Access denied!")
        return self.set(mode="exec")

    def chk(self, v: int) -> str:
        return "" if v in self.cfg.vlans else self.bad

    def save(self) -> str:
        self.dev.commit_startup()
        return "Saving current configuration...\nOK!"

    def show(self) -> str:
        c = self.cfg
        out = ["Building configuration...", "", "Current configuration:", "!", f"!version {self.dev.version} build 42666",
               "service timestamps log date", "service password-encryption", "!", f"hostname {c.hostname}", "!",
               *(f"username {u} password 7 0A1B2C3D4E5F" for u in c.users), "!"]
        for p in c.ports.values():
            out.append(f"interface {p.name}")
            if p.description:
                out.append(f" description {p.description}")
            if not p.enabled:
                out.append(" shutdown")
            if p.mode == "trunk":
                out.append(" switchport mode trunk")
                if self.cisco:
                    if p.native != 1:
                        out.append(f" switchport trunk native vlan {p.native}")
                    if p.allowed is not None:
                        out.append(f" switchport trunk allowed vlan {compact(p.allowed)}")
                else:
                    if p.native != 1:
                        out.append(f" switchport pvid {p.native}")
                    if p.allowed is not None:
                        out.append(f" switchport trunk vlan-allowed {compact(p.allowed)}")
            elif p.access != 1:
                out.append(f" switchport {'access vlan' if self.cisco else 'pvid'} {p.access}")
            out += [f" {x}" for x in self.extras(p)] + [" poe disable"] * (not p.poe)
            out.append("!")
        for v, ips in sorted(c.svis.items()):
            out += [f"interface VLAN{v}", *(f" ip address {i.split('/')[0]} {dotted(i.split('/')[1])}" for i in ips), "!"]
        out += self.common()
        for v, n in sorted(c.vlans.items()):
            if v != 1:
                out += [f"vlan {v}", f" name {n}", "!"]
        return "\n".join([*out, f"vlan {compact(set(c.vlans))}", "!"])

    def brief(self) -> str:
        out = ["Port     Description                 Status          Vlan       Duplex  Speed    Type"]
        for p in self.cfg.ports.values():
            n = p.name.replace("TGigaEthernet", "tg").replace("GigaEthernet", "g")
            s = "shutdown" if not p.enabled else "up" if p.link else "down"
            v = f"Trunk({p.native})" if p.mode == "trunk" else str(p.access)
            out.append(f"{n:<9}{p.description[:27]:<28}{s:<16}{v:<11}{'full' if s == 'up' else 'auto':<8}{'1000Mb/s' if s == 'up' else 'auto':<9}Giga-TX")
        return "\n".join(out)


class DlinkIosShell(_IosLike):
    """DGS-1510 ailesi (Cisco benzeri)."""

    gw_cmd = r"ip route 0\.0\.0\.0 0\.0\.0\.0"
    user_cmd = r"username (\S+) privilege 15 password 0 (\S+)"

    more = "CTRL+C ESC q Quit SPACE n Next Page ENTER Next Entry a All "
    unknown = "         ^\n% Invalid input detected at '^' marker."

    def find(self, name: str) -> Optional[SimPort]:
        return self.cfg.ports.get(re.sub(r"^ethernet\s+", "eth", name))

    def setup(self) -> None:
        super().setup()
        d = self.dev
        self.on("exec", "terminal length 0", lambda m: self.set(paging=False))
        self.on("exec", r"terminal width \d+", lambda m: "")
        self.on("exec", "configure terminal", lambda m: self.set(mode="config"))
        self.on("config vlan if", "end", lambda m: self.set(mode="exec"))
        self.on("exec", "show version", lambda m: (
            f" System MAC Address: {base_mac(d).replace(':', '-').upper()}\n\n Unit ID   Module Name                       Versions\n"
            " -------  --------------------------------  ---------------------\n"
            f"    1     {d.model:<34}H/W:A1\n{'':44}Bootloader:1.00.016\n{'':44}Runtime:V{d.version}"))
        self.on("exec", "show running-config", lambda m: self.show())
        self.on("exec", "show interfaces status", lambda m: "\n".join(
            [" Port         Status         VLAN      Duplex   Speed     Type", " " + "-" * 64]
            + [f" {p.name:<13}{'disabled' if not p.enabled else 'connected' if p.link else 'not-connected':<15}{p.access:<10}auto     auto      1000BASE-T" for p in self.cfg.ports.values()]))
        self.on("exec", "copy running-config startup-config", lambda m: self.ask(
            "\nDestination filename startup-config? [y/n]: ", lambda a: self.done() if a.lower() == "y" else ""))
        self.on("if", "poe power-inline (auto|never)", lambda m: self.p(poe=m[1] == "auto"))
        self.on("if", "switchport mode (access|trunk|hybrid)", lambda m: self.p(mode=m[1].lower()))
        self.on("if", r"switchport access vlan (\d+)", lambda m: self.p(access=int(m[1])))
        self.on("if", r"switchport trunk native vlan (\d+)", lambda m: self.p(native=int(m[1])))
        self.on("if", r"switchport trunk allowed vlan ([\d,\-]+)", lambda m: self.p(allowed=vids(m[1])))

    def done(self) -> str:
        self.dev.commit_startup()
        return "\nSaving all configurations to NV-RAM..........Done."

    def show(self) -> str:
        c = self.cfg
        out = ["Building configuration...", "", f"Current configuration : 2410 bytes", "", f"hostname {c.hostname}", "!"]
        for v, n in sorted(c.vlans.items()):
            if v != 1:
                out += [f"vlan {v}", f" name {n}", "!"]
        for p in c.ports.values():
            out.append(f"interface ethernet {p.name[3:]}")
            if p.mode:
                out.append(f" switchport mode {p.mode}")
            if p.mode == "access" and p.access != 1:
                out.append(f" switchport access vlan {p.access}")
            if p.mode == "trunk":
                if p.native != 1:
                    out.append(f" switchport trunk native vlan {p.native}")
                if p.allowed is not None:
                    out.append(f" switchport trunk allowed vlan {compact(p.allowed)}")
            if p.description:
                out.append(f" description {p.description}")
            if not p.enabled:
                out.append(" shutdown")
            out += [f" {x}" for x in self.extras(p)] + [" poe power-inline never"] * (not p.poe)
            out.append("!")
        for v, ips in sorted(c.svis.items()):
            out += [f"interface vlan {v}", *(f" ip address {i.split('/')[0]} {dotted(i.split('/')[1])}" for i in ips), "!"]
        out += [f"username {u} privilege 15 password 7 SIMOZET" for u in c.users]
        return "\n".join([*out, *self.common(), "end"])


class AosCxShell(_IosLike):
    gw_cmd = r"ip route 0\.0\.0\.0/0"
    user_cmd = r"user (\S+) group administrators password plaintext (\S+)"
    overlap = "Error: Invalid IP address"
    more = "-- MORE --, next page: Space, next line: Enter, quit: q"
    unknown = "Invalid input: "
    bad = "Invalid input: value"

    def feed(self, line: str) -> str:
        out = super().feed(line)
        return out + line if out == self.unknown else out

    def setup(self) -> None:
        super().setup()
        d = self.dev
        self.on("exec", "no page", lambda m: self.set(paging=False))
        self.on("exec", "configure term(?:inal)?", lambda m: self.set(mode="config"))
        self.on("config vlan if", "end", lambda m: self.set(mode="exec"))
        self.on("exec", "show version", lambda m: (
            "-" * 77 + "\nArubaOS-CX\n(c) Copyright 2017-2023 Hewlett Packard Enterprise Development LP\n" + "-" * 77
            + f"\nVersion      : {d.version}\nBuild Date   : 2023-04-18 11:42:10 UTC\nActive Image : {d.boot}\n"))
        self.on("exec", "show system", lambda m: (
            f"Hostname               : {self.cfg.hostname}\nSystem Description     : {d.version}\nVendor                 : Aruba\n"
            f"Product Name           : {d.model}\nChassis Serial Nbr     : {d.serial}\nBase MAC Address       : {base_mac(d)}\nUp Time                : 6 weeks"))
        self.on("exec", "show running-config", lambda m: self.show())
        self.on("exec", "show interface brief", lambda m: self.brief())
        self.on("exec", "write memory", lambda m: self.done())
        self.on("if", "(no )?power-over-ethernet", lambda m: self.p(poe=not m[1]))
        self.on("if", "speed (10|100)-(full|half)", lambda m: self.p(speed=m[1], duplex=m[2]))
        self.on("if", "no speed", lambda m: self.p(speed="auto", duplex="auto"))
        self.on("if", r"vlan access (\d+)", lambda m: self.access(int(m[1])))
        self.on("if", r"vlan trunk native (\d+)", lambda m: self.p(mode="trunk", native=int(m[1])))
        self.on("if", r"vlan trunk allowed ([\d,\-]+)", lambda m: self.p(mode="trunk", allowed=(self.cur() | vids(m[1]))))
        self.on("if", r"no vlan trunk allowed ([\d,\-]+)", lambda m: self.p(allowed=self.cur() - vids(m[1])))
        self.on("if", r"no vlan trunk allowed", lambda m: self.p(allowed=None))
        self.on("if", r"no vlan trunk native", lambda m: self.p(mode="", native=1))

    def cur(self) -> set[int]:
        assert self.port
        return self.port.allowed or set()

    def access(self, v: int) -> str:
        assert self.port
        if v not in self.cfg.vlans:
            return f"VLAN {v} does not exist"
        if self.port.mode == "trunk":
            return "Error: port is in trunk mode"
        return self.p(access=v)

    def done(self) -> str:
        self.dev.commit_startup()
        return "Copying configuration: [Success]"

    def show(self) -> str:
        c = self.cfg
        out = ["Current configuration:", "!", f"!Version ArubaOS-CX {self.dev.version}", f"hostname {c.hostname}",
               *(f"user {u} group administrators password ciphertext AQBapSIMULASYON" for u in c.users), "ntp enable", "!", "vlan 1"]
        for v, n in sorted(c.vlans.items()):
            if v != 1:
                out += [f"vlan {v}", f"    name {n}"]
        for p in c.ports.values():
            out += [f"interface {p.name}", "    no shutdown" if p.enabled else "    shutdown"]
            if p.description:
                out.append(f"    description {p.description}")
            if p.mode == "trunk":
                out.append(f"    vlan trunk native {p.native}")
                if p.allowed:
                    out.append(f"    vlan trunk allowed {compact(p.allowed)}")
            else:
                out.append(f"    vlan access {p.access}")
            if p.speed != "auto":
                out.append(f"    speed {p.speed}-{p.duplex}")
            out += ["    no power-over-ethernet"] * (not p.poe)
        for v, ips in sorted(c.svis.items()):
            out += [f"interface vlan {v}", *(f"    ip address {i}" for i in ips)]
        return "\n".join([*out, *self.common(), "!", "https-server vrf default"])

    def brief(self) -> str:
        bar = "-" * 100
        out = [bar, "Port     Native  Mode   Type           Enabled Status  Reason                  Speed   Description", "         VLAN                                                                   (Mb/s)", bar]
        for p in self.cfg.ports.values():
            t = p.mode == "trunk"
            s = "up" if p.enabled and p.link else "down"
            why = "" if s == "up" else "Administratively down" if not p.enabled else "Waiting for link"
            out.append(f"{p.name:<9}{p.native if t else p.access:<8}{'trunk' if t else 'access':<7}{'1GbT':<15}{'yes' if p.enabled else 'no':<8}{s:<8}{why:<24}{'1000' if s == 'up' else '--':<8}{p.description or '--'}")
        return "\n".join(out)


class ProcurveShell(_IosLike):
    gw_cmd = "ip default-gateway"
    user_cmd = r"password manager user-name (\S+) plaintext (\S+)"
    overlap = "Error setting IP address."
    more = "-- MORE --, next page: Space, next line: Enter, quit: Control-C"
    more_ansi = True
    cursor_codes = True
    press_any_key = True
    unknown = "Invalid input: "
    bad = "Invalid input: value"

    def feed(self, line: str) -> str:
        out = super().feed(line)
        return out + line if out == self.unknown else out

    def banner(self) -> str:
        return (f"\x1b[1;13r\x1b[1;1H\nHP {self.dev.model}\nSoftware revision {self.dev.version}\n\n"
                "Copyright (C) 1991-2018 Hewlett-Packard Development Company, L.P.\n\n")

    def suffix(self) -> str:
        return {"exec": "#", "config": "(config)#", "vlan": f"(vlan-{self.vlan})#",
                "if": f"(eth-{self.port.name if self.port else ''})#", "svi": "", "blk": "(blok)#"}[self.mode]

    def user(self, name: str, pw: str) -> str:
        self.cfg.users = {name: pw}  # tek yönetici hesabı
        return ""

    def drop_ip(self, v: int, ip: str) -> str:
        if ip not in self.cfg.svis.get(v, []):
            return "Error: IP address not found."
        self.cfg.svis[v].remove(ip)
        return ""

    def setup(self) -> None:
        d = self.dev
        self.on("exec", "no page", lambda m: self.set(paging=False))
        self.on("exec", r"terminal width \d+", lambda m: "")
        self.on("exec", "configure terminal", lambda m: self.set(mode="config"))
        self.on("config vlan if", "end", lambda m: self.set(mode="exec"))
        self.on("exec", "logout", lambda m: self.ask("Do you want to log out [y/n]? ", self._logout))
        self.on("exec", "show version", lambda m: f"Image stamp:    /ws/swbuildm/rel/code/build\n                {d.version}\nBoot Image:     {d.boot.title()}")
        self.on("exec", "show system", lambda m: (
            " Status and Counters - General System Information\n\n"
            f"  System Name        : {self.cfg.hostname}\n  System Contact     :\n  System Location    :\n\n"
            f"  Software revision  : {d.version}       Base MAC Addr      : 000102-030400\n  ROM Version        : YA.15.20           Serial Number      : {d.serial}".replace('000102-030400', base_mac(d).replace(':', '')[:6] + '-' + base_mac(d).replace(':', '')[6:])))
        self.on("exec", "show running-config", lambda m: self.show())
        self.on("exec", "show interfaces brief", lambda m: self.brief())
        self.on("exec", "write memory", lambda m: self.save())
        self.on("config", r"(no )?vlan (\d+) (tagged|untagged) (\S+)", lambda m: self.member(bool(m[1]), int(m[2]), m[3].lower(), m[4]))
        self.on("config", rf"vlan (\d+) ip address {IP}/(\d+)", lambda m: self.set_ip(int(m[1]), m[2], m[3], extra=True))
        self.on("config", r"no vlan (\d+) ip address (\S+)", lambda m: self.drop_ip(int(m[1]), m[2]))
        self.on("config", "crypto key generate ssh rsa bits 2048", lambda m: "Installing new key pair.  If the key/entropy cache is\ndepleted, this could take up to a minute.")
        self.on("if", "(no )?power-over-ethernet", lambda m: self.p(poe=not m[1]))
        self.on("if", "speed-duplex (?:(auto)|(10|100)-(full|half))", lambda m: self.p(speed=m[2] or "auto", duplex=m[3] or "auto"))
        self.on("if", r'name "?([^"]+)"?', lambda m: self.p(description=m[1]))
        self.on("if", "no name", lambda m: self.p(description=""))
        self.on("if", "enable", lambda m: self.p(enabled=True))
        self.on("if", "disable", lambda m: self.p(enabled=False))
        self.on("config", r"no vlan (\d+)", lambda m: self.ask_del(int(m[1])))
        super().setup()

    def _logout(self, a: str) -> str:
        if a.lower() != "y":
            return ""
        if self.dev.unsaved:
            return self.ask("Do you want to save the current configuration [y/n/^C]? ",
                            lambda b: (self.save() if b.lower() == "y" else "") + self.bye())
        return self.bye()

    def save(self) -> str:
        self.dev.commit_startup()
        return ""

    def ask_del(self, v: int) -> str:
        if v == 1 or v not in self.cfg.vlans:
            return "VLAN not found."
        if any(p.untagged == v or v in p.tagged for p in self.cfg.ports.values()):
            return self.ask("The following ports will be moved to the default VLAN.\nDo you want to continue? [y/n] ",
                            lambda a: self.del_vlan(v) if a.lower() == "y" else "")
        return self.del_vlan(v)

    def member(self, no: bool, v: int, kind: str, name: str) -> str:
        p = self.cfg.link(name)
        if p is None:
            return f"Module not present for port or invalid port: {name}"
        if v not in self.cfg.vlans:
            return "VLAN not found."
        if no and kind == "untagged":
            if not p.tagged:
                return f"Error: port {name} cannot be orphaned."
            p.untagged = None
        elif no:
            p.tagged.discard(v)
        elif kind == "untagged":
            p.untagged = v
            p.tagged.discard(v)
        else:
            p.tagged.add(v)
            if p.untagged == v:
                p.untagged = None
        return ""

    def show(self) -> str:
        c = self.cfg
        out = ["", "Running configuration:", "", f"; {self.dev.model.split()[0]} Configuration Editor; Created on release #{self.dev.version}", "",
               f'hostname "{c.hostname}"']
        for p in c.ports.values():
            if p.description or not p.enabled or not p.poe or p.speed != "auto":
                out.append(f"interface {p.name}")
                if p.speed != "auto":
                    out.append(f"   speed-duplex {p.speed}-{p.duplex}")
                out += ["   no power-over-ethernet"] * (not p.poe)
                if not p.enabled:
                    out.append("   disable")
                if p.description:
                    out.append(f'   name "{p.description}"')
                out.append("   exit")
        names = list(c.ports)

        def span(sel: list[str]) -> str:
            nums = {names.index(x) + 1 for x in sel if x.isdigit()}
            return ",".join([*([compact(nums)] if nums else []), *(x for x in sel if not x.isdigit())])

        for v, n in sorted(c.vlans.items()):
            out += [f"vlan {v}", f'   name "{n}"']
            if v == 1 and (gone := [p.name for p in c.ports.values() if p.untagged != 1]):
                out.append(f"   no untagged {span(gone)}")
            if u := span([p.name for p in c.ports.values() if p.untagged == v]):
                out.append(f"   untagged {u}")
            if t := span([p.name for p in c.ports.values() if v in p.tagged]):
                out.append(f"   tagged {t}")
            ips = [f"   ip address {i.split('/')[0]} {dotted(i.split('/')[1])}" for i in c.svis.get(v, [])]
            out += [*(ips or ["   no ip address"]), *["   ip igmp"] * (v in c.igmp), "   exit"]
        return "\n".join([*out, *self.common(), "password manager"])

    def brief(self) -> str:
        out = [" Status and Counters - Port Status", "", "                          | Intrusion                           MDI  Flow Bcast",
               "  Port         Type       | Alert     Enabled Status Mode       Mode Ctrl Limit",
               "  ------------ ---------- + --------- ------- ------ ---------- ---- ---- -----"]
        for p in self.cfg.ports.values():
            up = p.enabled and p.link
            tr = next((f"-Trk{n}" for n, x in self.cfg.trunks.items() if p.name in x), "")
            out.append(f"  {p.name + tr:<13}{p.sfp or '100/1000T':<11}| {'No':<10}{'Yes' if p.enabled else 'No':<8}{'Up' if up else 'Down':<7}{'1000FDx':<11}{'MDIX' if up else 'Auto':<5}off  0")
        return "\n".join(out)


# ---------------------------------------------------------------- D-Link klasik
class DlinkShell(Shell):
    more = "CTRL+C ESC q Quit SPACE n Next Page ENTER Next Entry a All "
    unknown = "Available commands:\n..                  ?                   clear               config\ncreate              delete              disable             enable\nlogout              save                show"
    ok = "Success.\n"

    def banner(self) -> str:
        return (f"\n                    {self.dev.model} Fast Ethernet Switch\n                         Command Line Interface\n\n"
                f"                       Firmware: Build {self.dev.version}\n       Copyright(C) 2011 D-Link Corporation. All rights reserved.\n")

    def prompt(self) -> str:
        return f"{self.dev.model}:{'admin' if 'v4' in self.dev.traits else '4'}#"

    def setup(self) -> None:
        d = self.dev
        new = "v4" in d.traits
        ref = r"(vlanid \d+|(?!vlanid\b)\S+)" if new else r"((?!vlanid\b)\S+)"
        self.on("exec", "disable clipaging", lambda m: self.set(paging=False) or self.ok)
        self.on("exec", "enable clipaging", lambda m: self.set(paging=True) or self.ok)
        self.on("exec", "logout", lambda m: self.bye())
        self.on("exec", "show switch", lambda m: self.show_switch())
        self.on("exec", "show ports", lambda m: self.show_ports(False))
        self.on("exec", "show ports description", lambda m: self.show_ports(True))
        self.on("exec", "show vlan", lambda m: self.show_vlan())
        self.on("exec", "show config (?:current_config|effective)" if new else "show config current_config", lambda m: self.show_config())
        self.on("exec", "save all" if new else "save", lambda m: self.save())
        self.on("exec", r"config snmp system_name (\S+)", lambda m: self.host(m[1]))
        self.on("exec", r"create vlan (\S+) tag (\d+)", lambda m: self.create(m[1], int(m[2])))
        self.on("exec", rf"delete vlan {ref}", lambda m: self.delete(m[1]))
        self.on("exec", rf"config vlan {ref} add (tagged|untagged) (\S+)", lambda m: self.member(m[1], m[2].lower(), m[3]))
        self.on("exec", rf"config vlan {ref} delete (\S+)", lambda m: self.member(m[1], "", m[2]))
        self.on("exec", r"config (?:gvrp (\S+)|port_vlan (\S+)) pvid (\d+)", lambda m: self.ok if bool(m[2]) == new else self.unknown)
        self.on("exec", rf"config ipif System ipaddress {IP}/(\d+)(?: vlan (\S+))?", lambda m: self.ipif(m[1], m[2], m[3]))
        self.on("exec", rf"create iproute default {IP} 1", lambda m: self.route(m[1]))
        self.on("exec", "delete iproute default", lambda m: self.echo("Fail!\n") if not self.cfg.gateway else self.echo(self.set_gw("") or self.ok))
        self.on("exec", rf"config sntp primary {IP}", lambda m: self.echo(self.add("ntp", m[1]) or self.ok))
        self.on("exec", "enable sntp", lambda m: self.echo(self.ok))
        self.on("exec", r"enable ssh|config ssh user \S+ authmode password", lambda m: self.echo(self.add("ssh_lines", m[0]) or self.ok))
        self.on("exec", r"create account admin (\S+)", lambda m: self.account(m[1]))
        self.on("exec", r"config poe ports (\S+) state (enable|disable)", lambda m: self.port_set(m[1], poe=m[2] == "enable"))
        self.on("exec", r"config ports (\S+) speed (?:(auto)|(10|100)_(full|half))", lambda m: self.port_set(m[1], speed=m[3] or "auto", duplex=m[4] or "auto"))
        self.on("exec", r"config ports (\S+) state (enable|disable)", lambda m: self.port_set(m[1], enabled=m[2].lower() == "enable"))
        self.on("exec", r"config ports (\S+) description (.+)", lambda m: self.port_set(m[1], description=m[2]))
        self.on("exec", r"config ports (\S+) clear_description", lambda m: self.port_set(m[1], description=""))

    def echo(self, text: str) -> str:
        return f"Command: {self.dev.history[-1]}\n\n{text}"

    def host(self, n: str) -> str:
        self.cfg.hostname = n
        return self.echo(self.ok)

    def save(self) -> str:
        self.dev.commit_startup()
        return self.echo("Saving all configurations to NV-RAM.......... Done.\n")

    def ipif(self, ip: str, pre: str, vlan: Optional[str]) -> str:
        vid = self._vid(vlan) if vlan else next(iter(self.cfg.svis))
        if vid is None:
            return self.echo("Fail!\n")
        self.cfg.svis = {vid: [f"{ip}/{pre}"]}
        self.cfg.gateway = ""  # eski ağdaki rota geçersizleşir
        return self.echo(self.ok)

    def route(self, gw: str) -> str:
        cur = next(iter(self.cfg.svis.values()))[0]
        if self.cfg.gateway or IPv4Address(gw) not in IPv4Interface(cur).network:
            return self.echo("Fail!\n")
        self.cfg.gateway = gw
        return self.echo(self.ok)

    def account(self, name: str) -> str:
        if name in self.cfg.users:
            return self.echo("The user name already exists.\n\nFail!\n")
        return self.ask(self.echo("Enter a case-sensitive new password:"), lambda a: self.ask(
            "Enter the new password again for confirmation:", lambda b: self.new_user(name, a, b)))

    def new_user(self, name: str, a: str, b: str) -> str:
        if a != b:
            return "Password mismatch.\nFail!\n"
        self.cfg.users.pop("", None)  # fabrika ayarındaki şifresiz giriş kapanır
        self.cfg.users[name] = a
        return self.ok

    def _vid(self, ref: str) -> Optional[int]:
        if ref.lower().startswith("vlanid "):
            v = int(ref.split()[1])
            return v if v in self.cfg.vlans else None
        return next((v for v, n in self.cfg.vlans.items() if n == ref), None)

    def create(self, name: str, vid: int) -> str:
        if vid in self.cfg.vlans or name in self.cfg.vlans.values() or not 2 <= vid <= 4094:
            return self.echo("The VLAN name or ID already exists.\n\nFail!\n")
        self.cfg.vlans[vid] = name
        return self.echo(self.ok)

    def delete(self, ref: str) -> str:
        v = self._vid(ref)
        if v is None or v == 1:
            return self.echo("The VLAN does not exist.\n\nFail!\n")
        del self.cfg.vlans[v]
        for p in self.cfg.ports.values():
            p.tagged.discard(v)
            if p.untagged == v:
                p.untagged = None
        return self.echo(self.ok)

    def member(self, ref: str, kind: str, name: str) -> str:
        v, p = self._vid(ref), self.cfg.ports.get(name)
        if v is None:
            return self.echo("The VLAN does not exist.\n\nFail!\n")
        if p is None:
            return self.echo("Invalid port list.\n\nFail!\n")
        if kind == "untagged":
            if p.untagged not in (None, v):
                return self.echo("Untagged ports overlap with another VLAN.\n\nFail!\n")
            p.untagged = v
            p.tagged.discard(v)
        elif kind == "tagged":
            if p.untagged == v:
                p.untagged = None
            p.tagged.add(v)
        else:
            if p.untagged != v and v not in p.tagged:
                return self.echo("The port is not a member of this VLAN.\n\nFail!\n")
            p.tagged.discard(v)
            if p.untagged == v:
                p.untagged = None
        return self.echo(self.ok)

    def port_set(self, name: str, **kw: object) -> str:
        p = self.cfg.ports.get(name)
        if p is None:
            return self.echo("Invalid port list.\n\nFail!\n")
        for k, v in kw.items():
            setattr(p, k, v)
        return self.echo(self.ok)

    def show_switch(self) -> str:
        d = self.dev
        vid, ips = next(iter(self.cfg.svis.items()))
        ip, pre = ips[0].split("/")
        return self.echo(
            f"Device Type                : {d.model} Fast Ethernet Switch\nMAC Address                : {base_mac(d).replace(':', '-').upper()}\n"
            f"IP Address                 : {ip} (Manual)\nVLAN Name                  : {self.cfg.vlans[vid]}\nSubnet Mask                : {dotted(pre)}\n"
            f"Default Gateway            : {self.cfg.gateway or '0.0.0.0'}\nBoot PROM Version          : Build 1.01.B002\nFirmware Version           : Build {d.version}\n"
            f"Hardware Version           : A1\nSerial Number              : {d.serial}\nSystem Name                : {self.cfg.hostname}\n"
            "System Location            :\nSystem Contact             :\nSpanning Tree              : Disabled\n")

    def show_ports(self, desc: bool) -> str:
        out = [" Port   State/          Settings             Connection           Address", "        MDIX       Speed/Duplex/FlowCtrl  Speed/Duplex/FlowCtrl  Learning",
               " -----  --------  ---------------------  ---------------------  ---------"]
        for p in self.cfg.ports.values():
            up = p.enabled and p.link
            out.append(f" {p.name:<7}{'Enabled' if p.enabled else 'Disabled':<10}{'Auto/Disabled':<23}{'100M/Full/None' if up else 'LinkDown':<23}Enabled")
            out.append("        Auto")
            if desc:
                out.append(f"        Desc: {p.description}")
        return self.echo("\n".join(out) + "\n")

    def show_vlan(self) -> str:
        names = list(self.cfg.ports)

        def span(sel: list[str]) -> str:
            unit = names[0].rpartition(":")[0]
            pre = f"{unit}:" if unit else ""
            text = compact({names.index(x) + 1 for x in sel})
            return ",".join("-".join(pre + n for n in part.split("-")) for part in text.split(",") if part)

        out = ["VLAN Trunk State    : Disabled", "VLAN Trunk Member Ports : ", ""]
        for v, n in sorted(self.cfg.vlans.items()):
            t = span([p.name for p in self.cfg.ports.values() if v in p.tagged])
            u = span([p.name for p in self.cfg.ports.values() if p.untagged == v])
            out += [f"VID             : {v:<10} VLAN Name       : {n}", "VLAN Type       : Static     Advertisement   : Disabled",
                    f"Member Ports    : {u}{',' if t and u else ''}{t}", f"Static Ports    : {u}{',' if t and u else ''}{t}",
                    f"Current Tagged Ports   : {t}", f"Current Untagged Ports : {u}", f"Static Tagged Ports    : {t}", f"Static Untagged Ports  : {u}",
                    "Forbidden Ports        :", ""]
        return self.echo("\n".join(out))

    def show_config(self) -> str:
        out = ["#" + "-" * 78, f"#                       {self.dev.model} Fast Ethernet Switch", "#                                Configuration", "#",
               f"#                           Firmware: Build {self.dev.version}", "#" + "-" * 78, "", "# BASIC", "",
               f"config snmp system_name {self.cfg.hostname}", "", "# VLAN", ""]
        for v, n in sorted(self.cfg.vlans.items()):
            if v != 1:
                out.append(f"create vlan {n} tag {v}")
        for p in self.cfg.ports.values():
            if p.untagged not in (None, 1):
                out.append(f"config vlan {self.cfg.vlans[p.untagged]} add untagged {p.name}")
            for v in sorted(p.tagged):
                out.append(f"config vlan {self.cfg.vlans[v]} add tagged {p.name}")
        out += ["", "# PORT", ""]
        for p in self.cfg.ports.values():
            if p.speed != "auto":
                out.append(f"config ports {p.name} speed {p.speed}_{p.duplex}")
            if not p.enabled:
                out.append(f"config ports {p.name} state disable")
            if p.description:
                out.append(f"config ports {p.name} description {p.description}")
            if not p.poe:
                out.append(f"config poe ports {p.name} state disable")
        vid, ips = next(iter(self.cfg.svis.items()))
        out += ["", "# IP", "", f"config ipif System ipaddress {ips[0]} vlan {self.cfg.vlans[vid]}"]
        out += [f"create iproute default {self.cfg.gateway} 1"] * bool(self.cfg.gateway)
        out += [f"create account admin {u}" for u in self.cfg.users if u] + [f"config sntp primary {x}" for x in self.cfg.ntp] + self.cfg.ssh_lines
        return self.echo("\n".join([*out, "", "#-----END-----"]))


# ---------------------------------------------------------------- Cihaz sınıfları
class HuaweiSim(SimDevice):
    shell = HuaweiShell
    login_failed = "\nError: Failed to authenticate.\n"


class HuaweiCeSim(SimDevice):
    shell = HuaweiCeShell


class ComwareSim(SimDevice):
    shell = ComwareShell
    login_prompts = ("Login: ", "Password: ")


class BdcomSim(SimDevice):
    shell = BdcomShell


class DlinkSim(SimDevice):
    shell = DlinkShell
    login_prompts = ("UserName:", "PassWord:")


class DlinkMeShell(DlinkShell):
    """DGS-1210/ME ve R1/R2: klasik komutların Smart ailesindeki yazımı (kılavuz çıktılarına göre)."""

    def prompt(self) -> str:
        return f"{self.dev.model}:5#"

    def setup(self) -> None:
        r = "r" in self.dev.traits
        self.on("exec", "save config" if r else "save", lambda m: self.echo(self.dev.commit_startup() or self.ok))
        self.on("exec", r"config port_vlan (\S+) pvid (\d+)" if r else r"config gvrp (\S+) pvid (\d+)", lambda m: self.echo(self.ok))
        self.on("exec", "config gvrp .*" if r else "config port_vlan .*|save all", lambda m: self.unknown)
        self.on("exec", rf"create iproute default {IP}", lambda m: self.route(m[1]))
        self.on("exec", rf"delete iproute default {IP}", lambda m: self.echo("Fail!\n") if self.cfg.gateway != m[1] else self.echo(self.set_gw("") or self.ok))
        self.on("exec", rf"create iproute default {IP} 1|delete iproute default", lambda m: self.unknown)
        self.on("exec", "config ssh authmode password enable", lambda m: self.unknown if r else self.echo(self.add("ssh_lines", m[0]) or self.ok))
        self.on("exec", r"config port_security ([\d,\-]+) admin_state (enable|disable).*", self.secure)
        super().setup()  # ilk eşleşen kazanır, farklı olanlar yukarıda

    def secure(self, m: "re.Match[str]") -> str:
        own = self.cfg.limits
        own[:] = [x for x in own if not x.startswith(f"config port_security {m[1]} ")] + ([m[0]] if m[2] == "enable" else [])
        return self.echo(self.ok)

    def show_switch(self) -> str:
        t = super().show_switch()
        for a, b in (("System Name", "System name"), ("Firmware Version", "System firmware version"), ("Serial Number", "Serial number"), ("Hardware Version", "System hardware version")):
            t = t.replace(a, b)
        return t.replace("Build " + self.dev.version, self.dev.version)

    def show_vlan(self) -> str:
        out = []
        for v, n in sorted(self.cfg.vlans.items()):
            names = list(self.cfg.ports)
            plain = {names.index(p.name) + 1 for p in self.cfg.ports.values() if p.untagged == v}
            member = plain | {names.index(p.name) + 1 for p in self.cfg.ports.values() if v in p.tagged}
            out.append(f"VID             :{v}          VLAN NAME      : {n}\nVLAN TYPE       : static\nUser Defined Type : None\nVLAN Advertisement : Disabled\n"
                       f"Member Ports    : {compact(member)}\nUntagged Ports  : {compact(plain)}\nForbidden Ports :\n")
        return self.echo("\n".join(out) + f"\nTotal Entries : {len(out)}\n")


class DlinkMeSim(DlinkSim):
    shell = DlinkMeShell


class DlinkIosSim(SimDevice):
    shell = DlinkIosShell


class AosCxSim(SimDevice):
    shell = AosCxShell


class ProcurveSim(SimDevice):
    shell = ProcurveShell
