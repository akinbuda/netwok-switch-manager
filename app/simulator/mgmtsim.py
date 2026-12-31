"""Sahte switch'lerde port grubu, kullanıcı silme, SNMP ve yeniden başlatma komutları."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from .devices import Shell, SimConfig, SimPort

NAMES = {"cisco_ios": "Port-channel{}", "dlink_ios": "eth#{}", "bdcom": "Port-aggregator{}", "aruba_aoscx": "lag {}", "huawei": "Eth-Trunk{}", "huawei_ce": "Eth-Trunk{}",
         "hp_comware": "Bridge-Aggregation{}", "hp_procurve": "Trk{}", "juniper": "ae{}"}
JOIN = {"cisco_ios": r"channel-group (\d) mode active", "dlink_ios": r"channel-group (\d) mode active", "bdcom": r"aggregator-group (\d) mode lacp", "aruba_aoscx": r"lag (\d)",
        "huawei": r"eth-trunk (\d)", "huawei_ce": r"eth-trunk (\d)", "hp_comware": r"port link-aggregation group (\d)"}
MODE = {"aruba_aoscx": "lacp mode active", "huawei": "mode lacp", "huawei_ce": "mode lacp-static", "hp_comware": "link-aggregation mode dynamic"}


def make(c: "SimConfig", kind: str, n: int) -> "SimPort":
    from .devices import SimPort
    name = NAMES[kind].format(n)
    return c.groups.setdefault(name, SimPort(name, mode="access" if kind in ("cisco_ios", "hp_comware", "huawei_ce") else ""))


def install(sh: "Shell") -> None:
    d, k = sh.dev, sh.dev.kind
    vrp = k.startswith("huawei") or k == "hp_comware"
    ok: Callable[[], str] = lambda: sh.echo(sh.ok) if k == "dlink" else ""  # type: ignore[attr-defined]  # noqa: E731

    def yes(q: str, then: Callable[[], object], word: str = "y") -> str:
        return sh.ask(q, lambda a: (then() and "" or "") if a.lower() == word else "")

    # --- yeniden başlatma (diğer markalarda firmware ve sıfırlama komutlarıyla gelir)
    if k == "hp_procurve":
        sh.on("exec", "reload", lambda m: sh.ask("Device will be rebooted, do you want to continue [y/n]? ", lambda b: "" if b.lower() != "y" else sh.ask("Do you want to save current configuration [y/n]? ", lambda a: (d.commit_startup() if a == "y" else None, d.reboot()) and "")))
    if k == "aruba_aoscx":
        sh.on("exec", "boot system", lambda m: sh.ask("Do you want to save the current configuration (y/n)? ", lambda a: yes("This will reboot the entire switch and render it unavailable.\nContinue (y/n)? ", d.reboot)))
    if k == "bdcom":
        sh.on("exec", "reboot", lambda m: yes("Do you want to reboot the Switch(y/n)?", d.reboot))
    if k == "juniper":
        sh.on("exec", "request system reboot", lambda m: yes("Reboot the system ? [yes,no] (no) ", d.reboot, "yes"))

    # --- kullanıcı silme
    def drop_user(name: str) -> str:
        if name not in sh.cfg.users:
            return "Error: user does not exist"
        del sh.cfg.users[name]
        return ok()

    user = {"cisco_ios": ("config", r"no username (\S+)"), "dlink_ios": ("config", r"no username (\S+)"), "bdcom": ("config", r"no username (\S+)"), "aruba_aoscx": ("config", r"no user (\S+)"),
            "hp_comware": ("config", r"undo local-user (\S+) class manage"), "dlink": ("exec", r"delete account (\S+)"), "juniper": ("config", r"delete system login user (\S+)")}
    if k.startswith("huawei"):
        sh.on("sub", r"undo local-user (\S+)", lambda m: drop_user(m[1]))
    elif k == "cisco_ios":
        sh.on(*user[k], lambda m: sh.ask("This operation will remove all username related configurations with same name.Do you want to continue? [confirm]", lambda a: drop_user(m[1])))
    elif k == "aruba_aoscx":
        sh.on(*user[k], lambda m: sh.ask(f"User {m[1]}'s home directory and active sessions will be deleted.\nDo you want to continue (y/n)? ", lambda a: drop_user(m[1])))
    elif k in user:
        sh.on(*user[k], lambda m: drop_user(m[1]))

    # --- SNMP
    def snmp(pattern: str, line: str, gone: str, mode: str = "config") -> None:
        def put(m: "re.Match[str]") -> str:
            sh.cfg.snmp[m[1]] = line.format(m[1], abs(hash(m[1])) % 10**9)
            return ok()

        def drop(m: "re.Match[str]") -> str:
            return ok() if sh.cfg.snmp.pop(m[1], None) else "Error: community does not exist"
        sh.on(mode, pattern, put)
        sh.on(mode, gone, drop)

    W = r'"?([^\s"]+)"?'
    if vrp:
        sh.on("config", "snmp-agent(?: sys-info version v2c)?", lambda m: "")
        snmp(rf"snmp-agent community read {'simple' if k == 'hp_comware' else 'cipher'} {W}", "snmp-agent community read cipher %^%#{1}", rf"undo snmp-agent community {W}")
    elif k == "dlink":
        sh.on("exec", "enable snmp", lambda m: ok())
        snmp(rf"create snmp community {W} view CommunityView read_only", "create snmp community {0} view CommunityView read_only", rf"delete snmp community {W}", "exec")
    elif k == "juniper":
        snmp(rf"set snmp community {W} authorization read-only", "set snmp community {0} authorization read-only", rf"delete snmp community {W}")
    else:
        sh.on("config", "snmp-server(?: vrf default)?", lambda m: "")
        tail, own = {"hp_procurve": ("operator restricted", 'snmp-server community "{0}" operator restricted'), "aruba_aoscx": ("", "snmp-server community {0}")}.get(k, ("RO", "snmp-server community {0} RO"))
        snmp(rf"snmp-server community {W}{' ' + tail if tail else ''}", own, rf"no snmp-server community {W}")

    # --- port grupları
    def enter(n: int) -> str:
        g = make(sh.cfg, k, n)
        return sh.set(mode="if", port=g)

    def remove(name: str) -> str:
        if sh.cfg.groups.pop(name, None) is None:
            return "Error: interface does not exist"
        num = re.sub(r"\D", "", name)
        for p in sh.cfg.ports.values():
            p.limits[:] = [x for x in p.limits if not (k in JOIN and (m := re.fullmatch(JOIN[k], x)) and m[1] == num)]
        return ""

    if k in JOIN:
        def join(m: "re.Match[str]") -> str:
            p, g = sh.port, NAMES[k].format(m[1])
            assert p
            if k in ("cisco_ios", "dlink_ios"):
                make(sh.cfg, k, int(m[1]))
            if g not in sh.cfg.groups:
                return "Error: The group does not exist."
            if vrp and (p.mode == "trunk" or p.access != 1 or k == "huawei" and p.mode):
                return "Error: Please delete the configuration on the port first."
            p.limits.append(m[0])
            return ""
        head = {"dlink_ios": "port-channel ", "aruba_aoscx": "lag "}.get(k, NAMES[k].format(""))
        sh.on("config vlan if svi", rf"interface {head}(\d)", lambda m: enter(int(m[1])))
        sh.on("config", rf"(?:no|undo) interface {head}(\d)", lambda m: remove(NAMES[k].format(m[1])))
        sh.on("if", JOIN[k], join)
        if k in MODE:
            def lacp(m: "re.Match[str]") -> str:
                assert sh.port
                sh.port.limits[:] = [m[0]]
                return ""
            sh.on("if", MODE[k], lacp)
        if k == "aruba_aoscx":
            sh.on("if", "no routing", lambda m: "")
        if k.startswith("huawei"):
            sh.on("if", "undo port link-type", lambda m: "Error: Please renew the default configurations." if sh.port and (sh.port.access != 1 or sh.port.mode == "trunk") else sh.port and setattr(sh.port, "mode", "") or "")
    elif k == "hp_procurve":
        def trunk(m: "re.Match[str]") -> str:
            names = m[1].split(",")
            if any(n not in sh.cfg.ports or sh.cfg.ports[n].tagged for n in names):
                return "Invalid input: port"
            make(sh.cfg, k, int(m[2]))
            for n in names:
                sh.cfg.ports[n].untagged = None
            sh.cfg.trunks[int(m[2])] = names
            return ""

        def no_trunk(m: "re.Match[str]") -> str:
            n = next((n for n, x in sh.cfg.trunks.items() if x == m[1].split(",")), 0)
            for name in sh.cfg.trunks.pop(n, []):
                sh.cfg.ports[name].untagged = 1
            return "" if sh.cfg.groups.pop(f"Trk{n}", None) else "Invalid input: port"
        sh.on("config", r"trunk (\S+) trk(\d) lacp", trunk)
        sh.on("config", r"no trunk (\S+)", no_trunk)
    elif k == "dlink":
        def config(m: "re.Match[str]") -> str:
            if int(m[1]) not in sh.cfg.trunks:
                return sh.echo("The group does not exist.\n\nFail!\n")  # type: ignore[attr-defined]
            sh.cfg.trunks[int(m[1])] = m[2].split(",")
            return ok()
        sh.on("exec", r"create link_aggregation group_id (\d) type lacp", lambda m: sh.cfg.trunks.__setitem__(int(m[1]), []) or ok())
        sh.on("exec", r"config link_aggregation group_id (\d) master_port \S+ ports (\S+) state enable", config)
        sh.on("exec", r"config lacp_port \S+ mode active", lambda m: ok())
        sh.on("exec", r"delete link_aggregation group_id (\d)", lambda m: ok() if sh.cfg.trunks.pop(int(m[1]), None) is not None else "Fail!")
    elif k == "juniper":
        P = r"((?:ge|xe)-\d+/\d+/\d+)"

        def ae(m: "re.Match[str]") -> str:
            if sh.cfg.trunks.get(0, ["0"])[0] <= m[1]:
                return "error: device-count too small"
            make(sh.cfg, k, int(m[1]))
            return ""

        def bare(m: "re.Match[str]") -> str:
            for a, v in (("mode", ""), ("access", 1), ("native", 0), ("allowed", None)):
                setattr(sh.cfg.ports[m[1]], a, v)
            return ""
        sh.on("config", r"set chassis aggregated-devices ethernet device-count (\d+)", lambda m: sh.cfg.trunks.__setitem__(0, [m[1]]) or "")
        sh.on("config", r"set interfaces ae(\d) aggregated-ether-options lacp active", ae)
        sh.on("config", rf"delete interfaces {P} unit 0", bare)
        sh.on("config", rf"set interfaces {P} unit 0 family ethernet-switching", lambda m: "")
        sh.on("config", rf"set interfaces {P} ether-options 802\.3ad ae(\d)", lambda m: sh.cfg.trunks.setdefault(int(m[2]), []).append(m[1]) or "")
        sh.on("config", rf"delete interfaces {P} ether-options", lambda m: [x.remove(m[1]) for x in sh.cfg.trunks.values() if m[1] in x] and "")
        sh.on("config", r"delete interfaces ae(\d)", lambda m: "" if sh.cfg.trunks.pop(int(m[1]), None) is not None and sh.cfg.groups.pop(f"ae{m[1]}", None) else "error: statement not found")


def config_lines(c: "SimConfig", kind: str) -> list[str]:
    """Bir portun altında olmayan satırlar."""
    out = list(c.snmp.values())
    for n, ports in c.trunks.items():
        if kind == "hp_procurve":
            out.append(f"trunk {','.join(ports)} trk{n} lacp")
        elif kind == "dlink":
            out += [f"create link_aggregation group_id {n} type lacp"] + [f"config link_aggregation group_id {n} master_port {ports[0]} ports {','.join(ports)} state enable"] * bool(ports)
        elif n == 0:
            out.append(f"set chassis aggregated-devices ethernet device-count {ports[0]}")
        else:
            out += [f"set interfaces ae{n} aggregated-ether-options lacp active", *(f"set interfaces {p} ether-options 802.3ad ae{n}" for p in ports)]
    return out
