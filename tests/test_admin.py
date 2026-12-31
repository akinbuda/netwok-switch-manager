"""Port grubu, kullanıcı silme, SNMP ve yeniden başlatma."""
from __future__ import annotations

import time

import pytest
from pydantic import ValidationError

from app.core.errors import Refused, Unsupported
from app.core.intents import AdminUser, PortAccess, SnmpAdd, SnmpDelete
from app.core.models import PortMode
from app.services import manage
from app.services.reboot import RebootService
from app.services.restore import RestoreService
from app.simulator import fleet
from test_changes import ALL, lab  # noqa: F401
from test_manage import go
from test_web import add, login, web  # noqa: F401


def brand(x):
    return x.svc.registry.get(x.sim.kind)


def free(x, n=3):
    return [k for k, p in x.st.ports.items() if not p.special and p.mode is not PortMode.TRUNK and not p.tagged and p.link is not True and p.enabled][:n]


@pytest.mark.parametrize("make,proto", ALL)
def test_group_create_vlan_delete(lab, make, proto):
    x = lab(make, proto)
    a, b, c = free(x)
    go(x, lambda s: [PortAccess(port=a, vlan=10)])  # üye portta eski VLAN kalmış olabilir
    st = go(x, lambda s: manage.lag_save(s, brand(x), [a, b], "trunk", 1, [10, 20]))
    g = next(iter(st.groups.values()))
    assert g.members == [a, b] and g.tagged == [10, 20] and g.pvid == 1 and st.ports[a].special and not st.ports[c].special
    assert c in {p.name for p in st.links()} and a not in {p.name for p in st.links()}
    with pytest.raises(Unsupported, match="zaten"):
        manage.lag_save(st, brand(x), [a, c], "access", 1, [])
    if brand(x).lag.vlan_on == "group":  # VLAN değişikliği gruba yapılır
        st = go(x, lambda s: manage.vlan_save(s, brand(x), 50, "YENI", {g.name: "t"}))
        assert st.groups[g.name].tagged == [10, 20, 50]
        st = go(x, lambda s: manage.vlan_remove(s, 50))
        assert 50 not in st.vlans and st.groups[g.name].tagged == [10, 20]
    assert x.ch.save(x.dev).kind == "saved"
    st = go(x, lambda s: manage.lag_remove(s, g.name, True))
    assert not st.groups and not st.ports[a].special and st.ports[a].enabled and not st.ports[b].enabled


@pytest.mark.parametrize("make,proto", ALL)
def test_users_and_snmp(lab, make, proto):
    x = lab(make, proto)
    b = brand(x)
    if "user_delete" in b.commands:
        st = go(x, lambda s: [AdminUser(username="saha", password="Deneme123")])
        assert set(st.users) >= {"admin", "saha"}
        with pytest.raises(Unsupported, match="bağlanıyor"):
            manage.user_remove(st, x.dev, b, "admin")
        st = go(x, lambda s: manage.user_remove(s, x.dev, b, "saha"))
        assert st.users == ["admin"] and set(x.sim.running.users) == {"admin"}
    else:
        with pytest.raises(Unsupported, match="tek yönetici"):
            manage.user_remove(x.st, x.dev, b, "x")
    st = go(x, lambda s: [SnmpAdd(community="izleme-2024")])
    assert len(st.snmp) == 1 and not st.snmp[0].write and st.snmp[0].name in ("izleme-2024", "")
    st = go(x, lambda s: [SnmpDelete(community="izleme-2024")])
    assert st.snmp == [] and not x.sim.running.snmp


@pytest.mark.parametrize("make,proto", ALL)
def test_reboot_loses_unsaved_and_reconnects(lab, make, proto):
    x = lab(make, proto)
    rb = RebootService(x.ch)
    rb.settle_seconds, rb.poll_seconds = 0.5, 0.2
    go(x, lambda s: manage.vlan_save(s, brand(x), 60, "GECICI", {}))
    with pytest.raises(Refused, match="Kaydedilmemiş"):
        rb.start(x.dev, lose=False)
    boots = x.sim.boots
    j = rb.start(x.dev, lose=True)
    end = time.time() + 30
    while j.stage == "running" and time.time() < end:
        time.sleep(0.05)
    assert j.stage == "done", j
    assert x.sim.boots == boots + 1 and 60 not in x.st.vlans and not x.dev.unsaved and j.backup
    assert x.sim.save_count == 0 or x.sim.kind == "juniper", "kaydetme sorusuna hayır denmeli"


def test_refused_reboot_is_not_reported_as_done(lab):
    x = lab(fleet.bdcom)
    rb = RebootService(x.ch)
    rb.settle_seconds, rb.poll_seconds = 0.5, 0.2
    x.sim.reboot = lambda: None  # soruyu kabul eder ama yeniden başlamaz
    go(x, lambda s: manage.vlan_save(s, brand(x), 60, "GECICI", {}))
    j = rb.start(x.dev, lose=True)
    end = time.time() + 40
    while j.stage == "running" and time.time() < end:
        time.sleep(0.05)
    assert j.stage == "failed" and "kapanmadı" in j.text and x.dev.unsaved


def test_bad_values():
    for bad in ("public", "kisa1", "hepsiharf", "a b c 12345", 'x"12345678', "12345678"):
        with pytest.raises(ValidationError):
            SnmpAdd(community=bad)
    assert SnmpDelete(community="public")
    with pytest.raises(ValidationError):
        SnmpDelete(community="a?b")


def test_group_is_listed_not_restored(lab):
    x = lab(fleet.cisco)
    a, b = free(x, 2)
    go(x, lambda s: manage.lag_save(s, brand(x), [a, b], "trunk", 1, [10]))
    x.ch.save(x.dev)
    name = x.ch.backup_now(x.dev)
    go(x, lambda s: manage.lag_remove(s, "Port-channel1", False))
    x.ch.save(x.dev)
    rp = RestoreService(x.ch).plan(x.dev, name)
    assert any("Port grubu Port-channel1" in m for m in rp.manual)
    assert not rp.plan or not any("channel-group" in c for c in rp.plan.commands)


def test_web_admin(web):  # noqa: F811
    login(web)
    sim = fleet.cisco()
    i = add(web, sim)
    page = web.post(f"/cihaz/{i}/baglan").text
    for t in ("Port grubu kur", "Kullanıcı ve SNMP", "Switch'i yeniden başlat", "Program bu hesabı kullanıyor"):
        assert t in page
    P = "GigabitEthernet1/0/"
    assert "2-8 port" in web.post(f"/cihaz/{i}/grup", data={"sec": [P + "11"], "mode": "access", "vlan": "1"}).text
    assert P + "11" in web.get(f"/cihaz/{i}/grup").text
    r = web.post(f"/cihaz/{i}/grup", data={"sec": [P + "11", P + "12"], "mode": "trunk", "native": "1", "tagged": ["10", "20"]}).text
    assert "Port-channel1 kurulur" in r and "channel-group 1 mode active" in r and not sim.running.groups
    web.post(f"/cihaz/{i}/uygula", data={"onay": r.split('name="onay" value="')[1].split('"')[0]})
    assert "Port-channel1" in sim.running.groups
    assert 'value="Port-channel1|t"' in web.get(f"/cihaz/{i}/vlan?no=10").text
    f = web.get(f"/cihaz/{i}/port-ayar?sec=Port-channel1").text
    assert "Port grubu" in f and 'name="text"' not in f
    r = web.post(f"/cihaz/{i}/grup/sil", data={"ad": "Port-channel1", "kapat": "1"}).text
    assert "12: açık → kapalı" in r and "no interface Port-channel1" in r
    web.post(f"/cihaz/{i}/degisiklik/cikar", data={"sira": ""})
    assert "Listeye eklenmedi" in web.post(f"/cihaz/{i}/kullanici/sil", data={"ad": "admin"}).text
    assert "Listeye eklenmedi" in web.post(f"/cihaz/{i}/snmp-ayar", data={"topluluk": "public"}).text
    assert "yalnızca okuma" in web.post(f"/cihaz/{i}/snmp-ayar", data={"topluluk": "izleme-2024"}).text
    web.post(f"/cihaz/{i}/degisiklik/cikar", data={"sira": ""})
    rb = web.app.state.reboots
    rb.settle_seconds, rb.poll_seconds = 0.5, 0.2
    assert "silineceğini anladım" in web.get(f"/cihaz/{i}/yeniden-baslat").text
    assert "Kaydedilmemiş" in web.post(f"/cihaz/{i}/yeniden-baslat").text and sim.boots == 0
    assert "hx-trigger" in web.post(f"/cihaz/{i}/yeniden-baslat", data={"sil": "1"}).text
    end = time.time() + 30
    while rb.job(i).stage == "running" and time.time() < end:
        time.sleep(0.05)
    assert "yeniden başladı" in web.get(f"/cihaz/{i}/yeniden-baslat").text and sim.boots == 1 and not sim.running.groups
    web.post(f"/cihaz/{i}/yeniden-baslat/kapat")
    assert rb.job(i) is None and web.get(f"/cihaz/{i}").status_code == 200
