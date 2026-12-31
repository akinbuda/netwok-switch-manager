"""VLAN'lar ve Portlar sekmesinden yönetim: ekle, düzenle, sil, toplu port ayarı."""
from __future__ import annotations

import re

import pytest

from app.core.errors import Unsupported
from app.core.models import PortMode
from app.services import manage
from app.simulator import fleet
from app.web.manage import span
from test_changes import ALL, lab  # noqa: F401
from test_web import add, login, web  # noqa: F401


def go(x, make):
    p = x.ch.add(x.dev, make(x.ch.projected(x.dev)))
    o = x.ch.apply(x.dev, p.digest)
    assert o.kind == "ok", (o, p.commands)
    return x.st


@pytest.mark.parametrize("make,proto", ALL)
def test_vlan_add_edit_delete(lab, make, proto):
    x = lab(make, proto)
    brand = x.svc.registry.get(x.sim.kind)
    names = [n for n, p in x.st.ports.items() if not p.special]
    acc = [n for n in names if x.st.ports[n].mode is not PortMode.TRUNK and not x.st.ports[n].tagged]
    up = next(n for n in names if x.st.ports[n].tagged)
    a, b, c = acc[1], acc[-1], acc[-2]
    before = x.st.ports[up]
    st = go(x, lambda s: manage.vlan_save(s, brand, 50, "YENI", {a: "u", b: "u", c: "t", up: "t"}))
    assert st.vlans[50].name == "YENI" and [manage.role(st.ports[n], 50) for n in (a, b, c, up)] == ["u", "u", "t", "t"]
    assert set(before.tagged) < set(st.ports[up].tagged) and st.ports[up].pvid == before.pvid
    name = "BASKA" if manage.can_rename(brand) else "YENI"
    st = go(x, lambda s: manage.vlan_save(s, brand, 50, name, {a: "u", b: "", c: ""}))
    assert st.vlans[50].name == name and manage.role(st.ports[a], 50) == "u" and st.ports[b].pvid == 1
    assert st.ports[c].tagged == [] and st.ports[c].pvid
    st = go(x, lambda s: manage.vlan_remove(s, 50))
    assert 50 not in st.vlans and st.ports[a].pvid == 1 and st.ports[up].tagged == before.tagged


@pytest.mark.parametrize("make,proto", ALL)
def test_many_ports_at_once(lab, make, proto):
    x = lab(make, proto)
    free = [n for n, p in x.st.ports.items() if not p.special and p.mode is not PortMode.TRUNK and not p.tagged][-3:]
    v = next(i for i in x.st.vlans if i != 1)
    st = go(x, lambda s: manage.port_save(s, free, {"mode": "access", "vlan": str(v), "enabled": "false"}, [], "Toplu"))
    assert all((st.ports[n].pvid, st.ports[n].enabled, st.ports[n].description) == (v, False, "Toplu") for n in free)
    st = go(x, lambda s: manage.port_save(s, free, {"mode": "trunk", "native": "1", "enabled": "true"}, [v], ""))
    assert all((st.ports[n].pvid, st.ports[n].tagged, st.ports[n].enabled, st.ports[n].description) == (1, [v], True, "") for n in free)


def test_refusals(lab):
    x = lab(fleet.procurve)
    brand = x.svc.registry.get(x.sim.kind)
    for f in (lambda: manage.vlan_remove(x.st, 1), lambda: manage.vlan_remove(x.st, 99), lambda: manage.vlan_save(x.st, brand, 1, "", {"1": ""}),
              lambda: manage.vlan_save(x.st, brand, 10, "OFIS", {}), lambda: manage.vlan_save(x.st, brand, 10, "", {"99": "u"}),
              lambda: manage.port_save(x.st, [], {}, [], None), lambda: manage.port_save(x.st, ["1"], {}, [], None)):
        with pytest.raises(Unsupported):
            f()
    mgmt = next(iter(x.st.svis))
    x.st.svis[10] = x.st.svis[mgmt]
    with pytest.raises(Unsupported, match="yönetim IP"):
        x.ch.add(x.dev, manage.vlan_remove(x.st, 10))


def test_span():
    assert span(["1", "2", "3", "24"]) == "1-3, 24" and span(["GE0/0/1", "GE0/0/2", "XGE0/0/1"]) == "GE0/0/1-2, XGE0/0/1" and span([]) == ""


def test_web_flow(web):  # noqa: F811
    login(web)
    sim = fleet.procurve()
    i = add(web, sim)
    page = web.post(f"/cihaz/{i}/baglan").text
    assert "VLAN ekle" in page and f'/cihaz/{i}/vlan?no=10' in page and "Seçili portları düzenle" in page and 'id="tab-edit"' not in page
    form = web.get(f"/cihaz/{i}/vlan").text
    assert 'value="40"' in form and 'value="4|"' in form
    assert 'value="2|u"' in web.get(f"/cihaz/{i}/vlan?no=10").text and "yok" in web.get(f"/cihaz/{i}/vlan?no=77").text
    r = web.post(f"/cihaz/{i}/vlan", data={"yeni": "1", "vlan": "40", "name": "YAZICI", "uye": ["9|u", "10|t", "11|"]}).text
    assert "VLAN 40 (YAZICI) eklenir" in r and 40 not in sim.running.vlans, "onaysız gönderilmemeli"
    assert "zaten var" in web.post(f"/cihaz/{i}/vlan", data={"yeni": "1", "vlan": "40"}).text
    assert "Listeye eklenmedi" in web.post(f"/cihaz/{i}/vlan", data={"yeni": "1", "vlan": "41", "name": "a\nno vlan 1"}).text
    assert "1-4094" in web.post(f"/cihaz/{i}/vlan", data={"yeni": "1", "vlan": "x"}).text
    web.post(f"/cihaz/{i}/uygula", data={"onay": re.search(r'name="onay" value="([^"]+)"', web.get(f"/cihaz/{i}").text)[1]})
    assert sim.running.vlans[40] == "YAZICI"
    f = web.get(f"/cihaz/{i}/port-ayar?sec=9&sec=10").text
    assert "2 port:" in f and "9-10" in f and 'name="tek"' not in f
    assert "işaretleyin" in web.get(f"/cihaz/{i}/port-ayar").text
    one = web.get(f"/cihaz/{i}/port-ayar?sec=4").text
    assert 'value="Kamera-Giris"' in one and 'name="tek"' in one
    r = web.post(f"/cihaz/{i}/port-ayar", data={"sec": ["9", "10"], "mode": "access", "vlan": "10", "text": "", "poe": "false"}).text
    assert "9 PoE: kapalı" in r and "access VLAN 10" in r and "açıklaması" not in r
    web.post(f"/cihaz/{i}/degisiklik/cikar", data={"sira": ""})
    r = web.post(f"/cihaz/{i}/vlan/sil", data={"vlan": "40"}).text
    assert "VLAN 40 (YAZICI) silinir" in r and "9: access VLAN 40 → access VLAN 1" in r
