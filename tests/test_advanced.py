"""Gelişmiş ayarlar sekmesi ve port kopyalama."""
from __future__ import annotations

import pytest

from app.core.errors import Unsupported
from app.core.extras import EXTRAS
from app.core.intents import Extra, PortAccess, PortAdmin, PortDescription, PortSecurity, PortSpeed
from app.core.models import PortMode
from app.services import advanced, manage
from app.simulator import fleet
from test_admin import brand, free
from test_changes import ALL, lab  # noqa: F401
from test_manage import go
from test_web import add, login, web  # noqa: F401

EVERY = {"vlan", "enabled", "poe", "speed", "secure", "extras", "text"}


@pytest.mark.parametrize("make,proto", ALL)
def test_copy_port(lab, make, proto):
    x = lab(make, proto)
    a, b, c = free(x)
    cmds = brand(x).commands
    first = [PortAccess(port=a, vlan=20), PortAdmin(port=a, enabled=False)]
    if "port_description" in cmds:
        first.append(PortDescription(port=a, text="Kamera 1"))
    if "port_speed" in cmds:
        first.append(PortSpeed(port=a, speed="100-full"))
    if "port_security" in cmds:
        first.append(PortSecurity(port=a, enabled=True, max=2))
    if brand(x).extras.get("edge"):
        first.append(Extra(what="edge", values={"port": a}))
    go(x, lambda s: x.ch.needed(x.dev, first, s))
    st = go(x, lambda s: x.ch.needed(x.dev, advanced.port_copy(s, brand(x), a, [a, b, c], EVERY), s))
    for n in (b, c):
        p, q = st.ports[a], st.ports[n]
        assert (q.pvid, q.tagged, q.enabled, q.description, q.secure) == (p.pvid, p.tagged, p.enabled, p.description, p.secure) and q.pvid == 20
        assert not brand(x).extras.get("edge") or {"port": n} in st.extras["edge"]
    if "port_speed" in cmds and proto != "snmp" and x.sim.kind != "juniper":
        assert advanced.set_speed(st, b) == advanced.set_speed(st, a) == "100-full"
    assert not x.ch.needed(x.dev, advanced.port_copy(st, brand(x), a, [b], EVERY), st)


def test_copy_removes_what_source_lacks_and_refuses_bad(lab):
    x = lab(fleet.cisco)
    a, b, c = free(x)
    go(x, lambda s: [Extra(what="isolate", values={"port": a, "uplink": c}), Extra(what="priority", values={"port": b, "level": "5"})])
    out = advanced.port_copy(x.st, brand(x), a, [b], {"extras"})
    assert [(i.what, i.remove) for i in out] == [("isolate", False), ("priority", True)]
    if x.st.extras["isolate"][0].get("uplink"):
        with pytest.raises(Unsupported, match="uplink"):
            advanced.port_copy(x.st, brand(x), a, [c], {"extras"})
    with pytest.raises(Unsupported, match="en az bir port"):
        advanced.port_copy(x.st, brand(x), a, [a], {"vlan"})


@pytest.mark.parametrize("make,proto", [c for c in ALL if c.id in ("smart", "des1210", "huawei_ce", "dlink_smart") or "dgs1" in c.id])
def test_phone_vlan_without_voice_command(lab, make, proto):
    x = lab(make, proto)
    if not advanced.plain_voice(brand(x)):
        pytest.skip("telefon komutu var")
    a = free(x)[0]
    go(x, lambda s: [PortAccess(port=a, vlan=10)] if s.ports[a].pvid != 10 else manage.port_save(s, [a], {"mode": "access", "vlan": "20"}, [], None))
    data = x.st.ports[a].pvid
    st = go(x, lambda s: advanced.extra_save(s, brand(x), "voice", {"vlan": "30"}, [a]))
    assert (st.ports[a].pvid, st.ports[a].tagged, st.ports[a].mode) == (data, [30], PortMode.TRUNK)
    with pytest.raises(Unsupported, match="desteklemiyor"):
        advanced.extra_save(st, brand(x), "nat", {}, [a])


def test_tab_lists_forms_and_applies(web):
    login(web)
    sim = fleet.cisco()
    u = f"/cihaz/{add(web, sim)}"
    r = web.post(u + "/baglan")
    assert "Gelişmiş ayarlar" in r.text and all(EXTRAS[k].title.replace("'", "&#39;") in r.text for k in EXTRAS) and "ayarlanamayanlar: Hız sınırı." in r.text
    for k in EXTRAS:
        f = web.get(u + f"/ek?ne={k}").text
        assert ("notice bad" in f) == (k == "yok") and "Listeye ekle" in f
    st = web.svc.live(web.svc.store.list()[0].id).state
    a, b = [n for n, p in st.ports.items() if not p.special and p.mode is PortMode.ACCESS][:2]
    r = web.post(u + "/ek", data={"ne": "voice", "a_vlan": "20", "sec": [a, b]})
    assert r.text.count("switchport voice vlan 20") == 2
    r = web.post(u + "/ek", data={"ne": "svi", "a_vlan": "20", "a_address": "1.2.3"})
    web.post(u + "/ek", data={"ne": "isolate", "sec": a})
    assert "switchport protected" in web.get(u).text  # uplink bu markada sorulmaz
    assert "notice bad" in r.text and "maskeyi de yazın" in r.text
    assert "port adı geçersiz" in web.post(u + "/ek", data={"ne": "edge", "sec": "<b>"}).text and "<b>" not in web.post(u + "/ek", data={"ne": "edge", "sec": "<b>"}).text
    r = web.post(u + "/ek", data={"ne": "radius", "a_server": "192.168.1.5", "secret": "Cok-Gizli-9"})
    assert "Cok-Gizli-9" not in r.text and "192.168.1.5" in r.text
    r = web.get(u + "/kopyala?sec=" + a)
    assert "selected" in r.text and "Port güvenliği" in r.text
    r = web.post(u + "/kopyala", data={"kaynak": a, "sec": b, "ne": "vlan"})
    assert "Bekleyen değişiklikler (5)" in r.text


def test_unsupported_models_say_so(web):
    login(web)
    sim = fleet.huawei()
    u = f"/cihaz/{add(web, sim)}"
    r = web.post(u + "/baglan")
    assert "Bu modelde programdan ayarlanamayanlar" in r.text and "ayrı bir ayar değildir" in r.text and "yönlendirme ayrıca açılmaz" in web.get(u + "/ek?ne=svi").text and "RADIUS sunucusu" in r.text.split("ayarlanamayanlar")[1]
    assert "desteklemiyor" in web.post(u + "/ek", data={"ne": "radius", "a_server": "1.1.1.1", "secret": "Cok-Gizli-9"}).text
