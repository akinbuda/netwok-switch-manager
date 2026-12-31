"""Sahte switch'lerde ek özelliklerin komutları (core/extras.py).

Komutlar profilden DEĞİL, buradaki ayrı listeden tanınır: profildeki yazım hatası burada reddedilir.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .devices import Shell

IP = r"\d+\.\d+\.\d+\.\d+"
P = {"cisco_ios": r"GigabitEthernet\d+/\d+/\d+", "huawei": r"\S+\d+/\d+/\d+", "huawei_ce": r"\S+\d+/\d+/\d+", "hp_comware": r"\S+\d+/\d+/\d+", "bdcom": r"T?GigaEthernet\d+/\d+",
     "aruba_aoscx": r"\d+/\d+/\d+", "dlink_ios": r"eth(?:ernet)? ?\d+/\d+/\d+", "hp_procurve": r"\d+", "dlink": r"[\d:]+", "juniper": r"\S+"}
Rule = tuple[str, str, str]
"""(kip, komut, aynı ayarın eski satırını silen ön ek). '>' ile başlayan üçüncü alan: blok açar."""

RULES: dict[str, list[Rule]] = {
    "cisco_ios": [
        ("if", r"switchport voice vlan \d+", "switchport voice vlan "), ("if", "switchport protected", ""), ("if", r"mls qos cos [0-7]", "mls qos cos "), ("if", "spanning-tree portfast", ""),
        ("if", "spanning-tree bpduguard enable", ""), ("if", "authentication port-control auto", ""), ("if", "dot1x pae authenticator", ""),
        ("config", "monitor session 1 source interface {p}(?= both)", "monitor session 1 source"), ("config", "monitor session 1 destination interface {p}", "monitor session 1 destination"),
        ("config", r"spanning-tree vlan 1-4094 priority \d+", "spanning-tree vlan 1-4094 priority"), ("config", "ip routing", ""), ("config", rf"ip route {IP} {IP} {IP}", ""),
        ("config", rf"ip dhcp excluded-address {IP} {IP}", ""), ("config", r"ip dhcp pool \w+", ">"), ("blk", rf"network {IP} {IP}|default-router {IP}|dns-server {IP}", ""),
        ("svi", rf"ip helper-address {IP}", ""), ("svi", r"ip access-group \w+ in", ""), ("config", r"ip access-list extended \w+", ">"), ("blk", rf"(?:deny|permit) ip (?:{IP} {IP} {IP} {IP}|any any)", ""),
        ("config", "aaa new-model|aaa authentication (?:login|dot1x) default (?:local|group radius)|aaa authorization exec default local|dot1x system-auth-control", ""),
        ("config", r"radius server \w+", ">"), ("blk", rf"address ipv4 {IP} auth-port 1812 acct-port 1813|key \S+", ""), ("config", rf"logging host {IP}", "")],
    "huawei": [
        ("if", "port-isolate enable group 1", ""), ("if", "port-mirroring to observe-port 1 both", ""), ("config", "observe-port 1 interface {p}", "observe-port 1 "),
        ("if", r"qos lr (?:inbound|outbound) cir \d+", "qos lr <3>"), ("if", "port priority [0-7]", "port priority "), ("config", r"stp priority \d+", "stp instance 0 priority "),
        ("if", "stp edged-port enable", ""), ("config", "stp bpdu-protection|dhcp enable", ""), ("config", rf"ip route-static {IP} {IP} {IP}", ""), ("config", r"ip pool \w+", ">"),
        ("blk", rf"gateway-list {IP}|network {IP} mask {IP}|excluded-ip-address {IP} {IP}|dns-list {IP}", ""), ("svi", rf"dhcp select (?:global|relay)|dhcp relay server-ip {IP}", ""),
        ("config", r"acl name \w+ advance", ">"), ("blk", rf"rule \d+ deny ip source {IP} {IP} destination {IP} {IP}", ""), ("config", r"traffic-filter vlan \d+ inbound acl name \w+", ""),
        ("config", rf"info-center loghost {IP}", "")],
    "hp_comware": [
        ("config", "port-isolate group 1|stp bpdu-protection|dhcp enable|mirroring-group 1 local|dot1x|dot1x authentication-method eap|info-center enable", ""), ("if", "port-isolate enable group 1|stp edged-port|dot1x", ""),
        ("if", "mirroring-group 1 (?:mirroring-port both|monitor-port)", ""), ("if", r"qos lr (?:inbound|outbound) cir \d+", "qos lr <3>"), ("if", "qos priority [0-7]", "qos priority "),
        ("config", r"stp priority \d+", "stp instance 0 priority "), ("config", rf"ip route-static {IP} \d+ {IP}", ""), ("config", r"dhcp server ip-pool \w+", ">"),
        ("blk", rf"gateway-list {IP}|network {IP} mask {IP}|forbidden-ip-range {IP} {IP}|dns-list {IP}", ""), ("svi", rf"dhcp select relay|dhcp relay server-address {IP}|packet-filter name \w+ inbound", ""),
        ("config", r"acl advanced name \w+", ">"), ("blk", rf"rule \d+ deny ip source {IP} {IP} destination {IP} {IP}", ""), ("config", r"radius scheme \w+|domain system", ">"),
        ("blk", rf"primary (?:authentication|accounting) {IP}|key (?:authentication|accounting) simple \S+|user-name-format without-domain|(?:authentication|authorization|accounting) lan-access radius-scheme \w+", ""),
        ("config", rf"info-center loghost {IP}", "")],
    "hp_procurve": [
        ("config", "protected-ports {p}", ""), ("config", "mirror 1 port {p}", "mirror 1 port "), ("if", "monitor all both mirror 1", ""), ("if", r"rate-limit all (?:in|out) kbps \d+", "rate-limit all <3>"), ("if", "qos priority [0-7]", "qos priority "),
        ("config", r"spanning-tree priority \d+", "spanning-tree priority "), ("config", "spanning-tree {p} (?:admin-edge-port|bpdu-protection)", ""), ("config", "ip routing", ""), ("config", rf"ip route {IP} {IP} {IP}", ""),
        ("config", r'dhcp-server pool "?\w+"?', ">"), ("blk", rf"authoritative|network {IP} {IP}|default-router {IP}|dns-server {IP}|range {IP} {IP}", ""), ("vlan", "dhcp-server", ""), ("config", "dhcp-server enable", ""),
        ("vlan", rf"ip helper-address {IP}", ""), ("vlan", r'ip access-group "?\w+"? in', ""), ("config", r'ip access-list extended "?\w+"?', ">"), ("blk", rf"\d+ (?:deny|permit) ip (?:{IP} {IP} {IP} {IP}|any any)", ""),
        ("config", rf"radius-server host {IP} key \S+", ""), ("config", "aaa authentication port-access eap-radius|aaa port-access authenticator (?:{p}|active)", ""), ("config", rf"logging {IP}", "")],
    "aruba_aoscx": [
        ("config", "mirror session 1", ">"), ("blk", "destination interface {p}|source interface {p} both|enable", ""), ("config", r"spanning-tree priority \d+", "spanning-tree priority "),
        ("if", "spanning-tree port-type admin-edge|spanning-tree bpdu-guard", ""), ("config", rf"ip route {IP}/\d+ {IP}", ""), ("svi", rf"ip helper-address {IP}", ""), ("config", r"access-list ip \w+", ">"),
        ("blk", rf"\d+ (?:deny any {IP}/{IP} {IP}/{IP}|permit any any any)", ""), ("vlan", r"apply access-list ip \w+ in", ""), ("config", rf"logging {IP}", "")],
    "bdcom": [
        ("if", "switchport protected|spanning-tree portfast|spanning-tree bpduguard enable", ""), ("config", "mirror session 1 (?:destination interface {p}|source interface {p} both)", ""),
        ("config", r"spanning-tree rstp priority \d+", "spanning-tree rstp priority "), ("config", rf"ip route {IP} {IP} {IP}", ""), ("config", r"ip dhcpd pool \w+", ">"),
        ("blk", rf"network {IP} {IP}|range {IP} {IP}|default-router {IP}|dns-server {IP}", ""), ("config", "ip dhcpd enable|logging on", ""), ("svi", rf"ip helper-address {IP}", ""), ("config", rf"logging {IP}", "")],
    "dlink_ios": [
        ("if", "traffic-segmentation forward interface {p}", ""), ("config", "monitor session 1 (?:destination interface {p}|source interface {p} both)", ""), ("if", r"rate-limit (?:input|output) \d+", "rate-limit <2>"),
        ("if", "mls qos cos [0-7]", "mls qos cos "), ("config", r"spanning-tree priority \d+", "spanning-tree priority "), ("if", "spanning-tree portfast edge|spanning-tree bpdu-protection shutdown", ""),
        ("config", "spanning-tree bpdu-protection|service dhcp|dot1x system-auth-control|aaa new-model|aaa authentication (?:login|dot1x) default (?:local|group radius)", ""), ("config", rf"ip route {IP} {IP} {IP}", ""),
        ("config", rf"ip dhcp excluded-address {IP} {IP}", ""), ("config", r"ip dhcp pool \w+", ">"), ("blk", rf"network {IP} {IP}|default-router {IP}|dns-server {IP}", ""),
        ("config", rf"radius-server host {IP} key 0 \S+", ""), ("if", "dot1x pae authenticator|dot1x port-control auto", ""), ("config", rf"logging server {IP}", "")],
    "dlink": [
        ("exec", r"config traffic_segmentation {p} forward_list (?:all|{p})", "config traffic_segmentation <3> "), ("exec", "config mirror port {p} add source ports {p} both", ""), ("exec", "enable mirror", ""),
        ("exec", "create mirror group_id 1|config mirror group_id 1 (?:target_port {p}|add source ports {p} both|state enable)", ""),
        ("exec", r"config bandwidth_control {p} rx_rate \d+ tx_rate \d+", "config bandwidth_control <3> "), ("exec", r"config 802\.1p default_priority {p} [1-7]", "config 802.1p default_priority <4> "),
        ("exec", r"config stp priority \d+ instance_id 0", "config stp priority "), ("exec", "config stp ports {p} edge (?:true|auto)", "config stp ports <4> edge "), ("exec", "enable (?:bpdu_protection|dhcp_server|dhcp_relay|syslog|802\\.1x)", ""),
        ("exec", "config bpdu_protection ports {p} state enable mode shutdown", ""), ("exec", rf"create ipif \w+ {IP}/\d+ \S+ state enable", ""), ("exec", rf"create iproute {IP}/\d+ {IP} 1", ""),
        ("exec", r"create dhcp pool \w{1,12}", ""), ("exec", rf"config dhcp pool (?:network_addr \w+ {IP}/\d+|(?:default_router|dns_server) \w+ {IP})", ""), ("exec", rf"create dhcp excluded_address begin_address {IP} end_address {IP}", ""),
        ("exec", rf"config dhcp_relay add vlanid \d+ {IP}", ""), ("exec", rf"config radius add [1-3] {IP} key \S+ default", ""), ("exec", r"config 802\.1x auth_protocol radius_eap", ""),
        ("exec", r"config 802\.1x capability ports {p} authenticator", ""), ("exec", rf"create syslog host [1-4] ipaddress {IP} severity informational state enable", "")],
    "juniper": [("config", r"set protocols rstp bridge-priority \d+k", "set protocols rstp bridge-priority "), ("config", rf"set routing-options static route {IP}/\d+ next-hop {IP}", ""),
                ("config", rf"set interfaces irb unit \d+ family inet address {IP}/\d+", ""), ("config", r"set vlans \S+ l3-interface irb\.\d+", ""),
                ("config", rf"set system syslog host {IP} any notice", "")],
}
RULES["huawei_ce"] = RULES["huawei"]

GONE: dict[str, list[tuple[str, str]]] = {
    # komut -> silinen satırların ön ekleri (| ile ayrılır); <n> komutun n. sözcüğü
    "dlink": [("config mirror port {p} delete source ports {p} both", "config mirror port <4> add source ports <8> "), ("disable mirror", "enable mirror"), ("delete mirror group_id 1", "create mirror group_id 1|config mirror group_id 1"),
              ("config bandwidth_control {p} rx_rate no_limit tx_rate no_limit", "config bandwidth_control <3> "), (r"config 802\.1p default_priority {p} 0", "config 802.1p default_priority <4> "),
              ("config bpdu_protection ports {p} state disable", "config bpdu_protection ports <4> "), (r"delete ipif \w+", "create ipif <3> "), (rf"delete iproute {IP}/\d+ {IP}", "create iproute <3> <4> "),
              (r"delete dhcp pool \w+", "create dhcp pool <4>|config dhcp pool network_addr <4>|config dhcp pool default_router <4>|config dhcp pool dns_server <4>"), ("disable dhcp_server", "enable dhcp_server"), (rf"delete dhcp excluded_address begin_address {IP} end_address {IP}", "create dhcp excluded_address begin_address <5> "),
              (rf"config dhcp_relay delete vlanid \d+ {IP}", "config dhcp_relay add vlanid <5> <6>"), (r"config radius delete [1-3]", "config radius add <4> "), (r"config 802\.1x capability ports {p} none", "config 802.1x capability ports <5> "),
              (r"delete syslog host [1-4]", "create syslog host <4> ")],
    "juniper": [("delete protocols rstp bridge-priority", "set protocols rstp bridge-priority"), (rf"delete routing-options static route {IP}/\d+", "set routing-options static route <5> "), (r"delete vlans \S+ l3-interface", "set vlans <3> l3-interface "), (r"delete interfaces irb unit \d+", "set interfaces irb unit <5> "),
                (rf"delete system syslog host {IP}", "set system syslog host <5> ")],
    "huawei": [("undo port-mirroring both", "port-mirroring to observe-port"), ("undo stp priority", "stp instance 0 priority"), (r"undo acl name \w+", "acl name <4> advance")],
    "hp_comware": [("undo stp priority", "stp instance 0 priority")],
}
GONE["huawei_ce"] = GONE["huawei"]


def _fill(text: str, words: list[str]) -> str:
    return re.sub(r"<(\d)>", lambda m: words[int(m[1]) - 1], text)


def store(sh: "Shell") -> list[str]:
    """Bulunulan kipin satırları."""
    if sh.mode == "if":
        assert sh.port
        return sh.port.limits
    if sh.mode in ("svi", "vlan"):
        return sh.cfg.blocks.setdefault(f"{sh.mode}:{sh.vlan}", [])
    return sh.cfg.blocks.setdefault(sh.block, []) if sh.mode == "blk" else sh.cfg.limits


def feed(sh: "Shell", line: str) -> str | None:
    """Tanınan komutun çıktısı; tanınmıyorsa None."""
    kind, words = sh.dev.kind, line.split()
    ok = sh.echo(sh.ok) if kind == "dlink" else ""  # type: ignore[attr-defined]
    port = P.get(kind, "")
    if sh.mode == "blk" and line in ("exit", "quit"):
        return sh.set(mode="config")
    if sh.mode == "blk" and line in ("end", "return"):
        return sh.leave() if hasattr(sh, "leave") else sh.set(mode="exec")  # type: ignore[no-any-return]
    if kind == "hp_comware" and line == "undo mirroring-group 1":  # grup silinince üyelikler de gider
        for p in sh.cfg.ports.values():
            p.limits[:] = [x for x in p.limits if not x.startswith("mirroring-group")]
        sh.cfg.limits[:] = [x for x in sh.cfg.limits if not x.startswith("mirroring-group")]
        return ""
    for pattern, prefix in GONE.get(kind, []):
        if re.fullmatch(pattern.replace("{p}", port), line):
            gone = [_fill(x, words) for x in prefix.split("|")]
            own = store(sh)
            before = len(own)
            own[:] = [x for x in own if not any((x + " ").startswith(g.rstrip() + " ") for g in gone)]
            for g in gone:
                sh.cfg.blocks.pop(g, None)
            return ok if len(own) < before or kind != "dlink" else "Fail!"
    for mode, pattern, key in RULES.get(kind, []):
        if mode != sh.mode or not re.match(rf"(?:{pattern.replace('{p}', port)})(?: both)?$", line):
            continue
        if key == ">":
            sh.block = line.replace('"', "") if kind == "hp_procurve" else line
            sh.cfg.blocks.setdefault(sh.block, [])
            return sh.set(mode="blk")
        own = store(sh)
        if key:
            key = _fill(key, words)
            own[:] = [x for x in own if not x.startswith(key)]
        kept = line
        if key == "stp instance 0 priority ":
            kept = key + words[-1]
        elif "source interface" in line and kind == "cisco_ios":
            kept = line.removesuffix(" both").replace("GigabitEthernet", "Gi")
        elif re.match(r"key (?!\d)", line) or " key " in line or " simple " in line:
            kept = line.replace(words[-1] if words[-1] != "default" else words[-2], "SIMOZET")
        if kept not in own:
            own.append(kept)
        return ok
    if m := re.fullmatch(r"(?:no|undo) (.+)", line):
        body = m[1]
        if x := re.fullmatch(r"interface (?:Vlan|vlan |VLAN|Vlanif|Vlan-interface)(\d+)", body):
            sh.cfg.blocks.pop(f"svi:{x[1]}", None)
            return "" if sh.cfg.svis.pop(int(x[1]), None) is not None else None
        if kind == "hp_procurve":
            body = body.replace('"', "")
        for head in [h for h in sh.cfg.blocks if sh.mode == "config" and (h == body or h.startswith(body + " "))]:
            del sh.cfg.blocks[head]
            return ""
        own = store(sh)
        left = [x for x in own if not (x.replace('"', "") + " ").startswith(body + " ")]
        if len(left) < len(own):
            own[:] = left
            return ""
        if re.match(r"(?:spanning-tree|stp|switchport|dot1x|authentication|qos|rate-limit|mls|port |ip access-group|ip dhcp|shutdown)", body):
            return ""  # gerçek cihaz da zaten kapalı ayarı kapatmayı kabul eder
    if sh.mode == "svi" and line == "no shutdown":
        return ""
    return None


def show(sh: "Shell", text: str) -> str:
    """Blokları running-config çıktısına ekler."""
    out = text.split("\n")
    for head, body in sh.cfg.blocks.items():
        kind, _, num = head.partition(":")
        lines = [f"   {x}" for x in body]
        if num and kind in ("svi", "vlan"):
            rx = rf"vlan {num}" if kind == "vlan" else rf"interface (?:Vlan|vlan |VLAN|Vlanif|Vlan-interface){num}"
            at = next((i for i, ln in enumerate(out) if re.fullmatch(rx, ln)), None)
            if at is not None:
                out[at + 1:at + 1] = lines
        else:
            end = max(i for i, ln in enumerate(out) if ln.strip() and ln not in ("end", "return", "#"))
            shown = re.sub(r"(extended|pool) (\w+)$", r'\1 "\2"', head) if sh.dev.kind == "hp_procurve" else head
            out[end:end] = [shown, *lines, *(["   exit"] if sh.dev.kind == "hp_procurve" else [])]
    return "\n".join(out)
