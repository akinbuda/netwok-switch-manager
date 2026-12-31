"""Ek yönetim özellikleri: her markada ekle, oku, değiştir, kaldır."""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.errors import Unsupported
from app.core.extras import EXTRAS
from app.core.intents import CreateVlan, Extra
from app.core.redact import redact
from app.simulator import fleet
from test_admin import free
from test_changes import ALL, REG, lab  # noqa: F401
from test_manage import go

SECRET = "Radius-Gizli-1"


def ex(what, remove=False, secret="", **values):
    return Extra(what=what, values=values, remove=remove, secret=secret)


def cases(x):
    """(özellik, ilk değer, değiştirilmiş değer)"""
    a, b = free(x, 2)
    up = list(x.st.ports)[-1]
    return [
        ("voice", dict(port=a, vlan="10"), dict(port=a, vlan="20")), ("isolate", dict(port=a, uplink=up), None), ("mirror", dict(source=a, dest=b), dict(source=b, dest=a)),
        ("rate", dict(port=a, mbps="20"), dict(port=a, mbps="50")), ("priority", dict(port=a, level="5"), dict(port=a, level="4")), ("root", dict(priority="4096"), dict(priority="8192")),
        ("edge", dict(port=a), None), ("svi", dict(vlan="40", address="192.168.40.1/24"), None), ("routing", {}, None),
        ("route", dict(net="10.20.0.0/16", via="192.168.40.9"), dict(net="10.20.0.0/16", via="192.168.40.8")),
        ("dhcp", dict(vlan="40", dns="8.8.8.8", keep="20"), dict(vlan="40", dns="1.1.1.1", keep="0")), ("relay", dict(vlan="1", server="192.168.40.7"), None),
        ("block", dict(vlan="40", net="192.168.1.0/24"), None), ("radius", dict(server="192.168.40.5"), None), ("dot1x", dict(port=a), None), ("syslog", dict(server="192.168.40.6"), None)]


CLI = [c for c in ALL if "smart" not in c.id and "dgs1" not in c.id and "des1210" not in c.id]


@pytest.mark.parametrize("make,proto", CLI)
def test_every_extra_on_every_brand(lab, make, proto):
    x = lab(make, proto)
    specs = REG.get(x.sim.profile).extras
    go(x, lambda s: [CreateVlan(vlan=40, name="ODALAR")])
    clean = x.st.config
    todo = [c for c in cases(x) if specs.get(c[0])]

    def holds(st, what, v):
        return any(all(i.get(k, w) == w for k, w in v.items()) for i in st.extras.get(what, []))

    st = go(x, lambda s: [ex(w, secret=SECRET if w == "radius" else "", **v) for w, v, _ in todo])
    assert SECRET not in st.config
    assert not [(w, st.extras.get(w)) for w, v, _ in todo if not holds(st, w, v)]
    st = go(x, lambda s: [ex(w, **v) for w, _, v in todo if v])
    assert not [(w, st.extras.get(w)) for w, _, v in todo if v and not holds(st, w, v)]
    assert not [w for w in st.extras if w != "svi" and len(st.extras[w]) > 1]  # eskisi yerinde kalmadı
    assert x.ch.save(x.dev).kind == "saved"
    st = go(x, lambda s: [ex(w, remove=True, **(b or a)) for w, a, b in reversed(todo)])
    assert set(st.extras) <= {"svi"}
    assert set(x.st.svis) == {1} and x.st.vlans.keys() >= {40}
    lost = [ln for ln in clean.splitlines() if ln.strip() and ln not in x.st.config]
    assert not lost, lost  # var olan ayara dokunulmadı


def test_brands_offer_what_they_should():
    have = {p.id: {k for k, v in p.extras.items() if v} for p in REG.profiles.values()}
    assert have["cisco_ios"] == set(EXTRAS) - {"rate"}
    for brand in ("huawei", "hp_comware", "hp_procurve", "dlink", "dlink_ios", "bdcom", "aruba_aoscx"):
        assert len(have[brand]) >= 8 and {"root", "edge", "svi", "route", "syslog", "mirror"} <= have[brand], brand
    assert not have["dlink_smart"] and "dhcp" not in have["dlink_des3200"] and "dhcp" not in have["dlink_dgs1250"] and "block" not in have["huawei_ce"]
    assert set().union(*have.values()) <= set(EXTRAS)


def test_block_rules_stay_together(lab):
    """İkinci kural eklenince 'hepsine izin ver' satırı sonda kalmalı."""
    x = lab(fleet.cisco)
    go(x, lambda s: [CreateVlan(vlan=40, name="ODALAR"), ex("svi", vlan="40", address="192.168.40.1/24")])
    go(x, lambda s: [ex("block", vlan="40", net="192.168.1.0/24")])
    st = go(x, lambda s: [ex("block", vlan="40", net="10.0.0.0/8")])
    assert [b["net"] for b in st.extras["block"]] == ["192.168.1.0/24", "10.0.0.0/8"]
    assert x.sim.running.blocks["ip access-list extended SA_VLAN40"][-1] == "permit ip any any"
    st = go(x, lambda s: [ex("block", remove=True, vlan="40", net="192.168.1.0/24")])
    assert [b["net"] for b in st.extras["block"]] == ["10.0.0.0/8"] and "svi:40" in x.sim.running.blocks


def test_dependencies_are_removed_first(lab):
    x = lab(fleet.cisco)
    a = free(x, 1)[0]
    go(x, lambda s: [CreateVlan(vlan=40, name="ODALAR"), ex("svi", vlan="40", address="192.168.40.1/24"), ex("block", vlan="40", net="192.168.1.0/24"), ex("radius", secret=SECRET, server="192.168.40.5"), ex("dot1x", port=a)])
    with pytest.raises(Unsupported, match="erişim kuralı"):
        x.ch.add(x.dev, [ex("svi", remove=True, vlan="40")])
    with pytest.raises(Unsupported, match="802.1X açık"):
        x.ch.add(x.dev, [ex("radius", remove=True, server="192.168.40.5")])
    go(x, lambda s: [ex("block", remove=True, vlan="40", net="192.168.1.0/24"), ex("svi", remove=True, vlan="40"), ex("dot1x", remove=True, port=a), ex("radius", remove=True, server="192.168.40.5")])


def test_dhcp_skips_gateway_and_reserved(lab):
    x = lab(fleet.huawei)
    go(x, lambda s: [CreateVlan(vlan=40, name="ODALAR"), ex("svi", vlan="40", address="192.168.40.5/24")])
    p = x.ch.add(x.dev, [ex("dhcp", vlan="40", dns="8.8.8.8", keep="10")])
    assert [c for c in p.commands if "excluded" in c] == ["excluded-ip-address 192.168.40.1 192.168.40.4", "excluded-ip-address 192.168.40.6 192.168.40.10"]


@pytest.mark.parametrize("what,values,msg", [
    ("svi", dict(vlan="99", address="10.1.1.1/24"), "VLAN 99 yok"), ("svi", dict(vlan="10", address="10.0.11.200/8"), None), ("dhcp", dict(vlan="10", dns="8.8.8.8", keep="5"), "IP adresi yok"),
    ("dot1x", dict(port="GigabitEthernet1/0/2"), "RADIUS"), ("voice", dict(port="GigabitEthernet9/0/2", vlan="10"), "portu yok")])
def test_refused_before_sending(lab, what, values, msg):
    x = lab(fleet.cisco)
    if msg is None:
        return
    with pytest.raises(Unsupported, match=msg):
        x.ch.add(x.dev, [ex(what, **values)])


def test_trunk_and_last_ip_are_protected(lab):
    x = lab(fleet.cisco)
    up = next(n for n, p in x.st.ports.items() if p.tagged)
    with pytest.raises(Unsupported, match="trunk"):
        x.ch.add(x.dev, [ex("edge", port=up)])
    with pytest.raises(Unsupported, match="tek IP"):
        x.ch.add(x.dev, [ex("svi", remove=True, vlan="1")])
    go(x, lambda s: [ex("svi", vlan="10", address="192.168.40.1/24")])
    with pytest.raises(Unsupported, match="bu adresten"):
        x.ch.add(x.dev, [ex("svi", remove=True, vlan="1")])
    with pytest.raises(Unsupported, match="çakışıyor"):
        x.ch.add(x.dev, [ex("svi", vlan="20", address="192.168.40.129/25")])


@pytest.mark.parametrize("what,values", [
    ("route", dict(net="0.0.0.0/0", via="1.1.1.1")), ("route", dict(net="10.1.1.5/24", via="1.1.1.1")), ("svi", dict(vlan="5", address="10.0.0.0/24")), ("svi", dict(vlan="5", address="10.0.0.1")),
    ("voice", dict(port="1\nreload", vlan="5")), ("voice", dict(port="1", vlan="4095")), ("syslog", dict(server="224.0.0.1")), ("syslog", dict(server="1.1.1.1 reload")), ("mirror", dict(source="1", dest="1")),
    ("rate", dict(port="1", mbps="0")), ("root", dict(priority="5")), ("yok", {}), ("radius", dict(server="1.1.1.1"))])
def test_bad_input(what, values):
    with pytest.raises(ValidationError):
        ex(what, **values)


def test_radius_key_is_hidden_everywhere(lab, caplog):
    for make in (fleet.cisco, fleet.procurve, fleet.dlink_new, fleet.dlink_ios, fleet.comware):
        x = lab(make)
        p = x.ch.add(x.dev, [ex("radius", server="192.168.40.5", secret=SECRET)])
        assert any(SECRET in c for c in p.commands) and SECRET not in "\n".join(map(redact, p.commands)), make
        x.ch.apply(x.dev, p.digest)
        assert SECRET not in str(x.ch.outcome(x.id)) and SECRET not in x.paths.log_file.read_text(encoding="utf-8")


def test_same_item_replaces_in_list(lab):
    x = lab(fleet.cisco)
    a = free(x, 1)[0]
    x.ch.add(x.dev, [ex("voice", port=a, vlan="10")])
    x.ch.add(x.dev, [ex("voice", port=a, vlan="20")])
    assert [i.values["vlan"] for i in x.ch.draft(x.id)] == ["20"]
