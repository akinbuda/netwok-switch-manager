"""Aptal mod ve fabrika ayarı: web arayüzünden uçtan uca."""
from __future__ import annotations

import re

from app.core.models import Protocol
from app.simulator import fleet
from app.simulator.server import SimServer
from app.transport.serial_link import VIRTUAL
from test_web import add, login, web  # noqa: F401


def token(html):
    return re.search(r'name="onay" value="([^"]+)"', html)[1]


def test_flat_from_device_page(web):  # noqa: F811
    login(web)
    sim = fleet.procurve()
    i = add(web, sim)
    web.post(f"/cihaz/{i}/baglan")
    page = web.get(f"/cihaz/{i}").text
    assert "Aptal mod: düz switch yap" in page and "Fabrika ayarına sıfırla" in page and "yalnızca konsol kablosuyla" in page and 'value="dhcp"' in page
    r = web.post(f"/cihaz/{i}/aptal/onizle", data={"yonetim": "kalsin", "ac": "1"}).text
    assert "birbirini görür" in r and "no vlan 10" in r and "write memory" in r
    assert set(sim.running.vlans) == {1, 10, 20, 30}  # önizleme hiçbir şey değiştirmez
    done = web.post(f"/cihaz/{i}/aptal/uygula", data={"onay": token(r), "yonetim": "kalsin", "ac": "1"}).text
    assert "Düz switch hazır" in done and "Kalıcı kaydet" in done and set(sim.running.vlans) == {1} and sim.save_count == 0
    assert "zaten düz" in web.post(f"/cihaz/{i}/aptal/onizle", data={"yonetim": "kalsin", "ac": "1"}).text


def test_ip_removal_refused_over_network(web):  # noqa: F811
    login(web)
    sim = fleet.huawei()
    i = add(web, sim)
    web.post(f"/cihaz/{i}/baglan")
    assert "bir daha ulaşılamaz" in web.post(f"/cihaz/{i}/aptal/onizle", data={"yonetim": "kaldir"}).text
    sim.history.clear()
    web.post(f"/cihaz/{i}/aptal/uygula", data={"onay": "x", "yonetim": "kaldir", "anladim": "1"})
    assert "system-view" not in sim.history and sim.running.addresses


def test_wizard_console_full_flat(web):  # noqa: F811
    login(web)
    sim = fleet.huawei()
    i = add(web, sim)
    con = SimServer(sim, "console")
    VIRTUAL["SIM-WEB"] = f"socket://127.0.0.1:{con.port}"
    try:
        store = web.svc.store
        store.save(store.get(i).model_copy(update={"protocol": Protocol.SERIAL, "host": "SIM-WEB", "port": 1}))
        page = web.get(f"/kurulum/{i}").text
        assert "Düz switch yap (aptal mod)" in page
        form = {"mode": "flat", "yonetim": "kaldir", "ac": "1"}
        r = web.post(f"/kurulum/{i}/onizle", data=form).text
        assert "tamamen kesilir" in r and 'name="anladim"' in r and "undo interface Vlanif1" in r
        send = {"onay": token(r), "yonetim": "kaldir", "ac": "1", "sihirbaz": "1"}
        assert "onaylayan kutuyu" in web.post(f"/cihaz/{i}/aptal/uygula", data=send).text and sim.running.addresses
        ok = web.post(f"/cihaz/{i}/aptal/uygula", data=send | {"anladim": "1"})
        assert ok.status_code == 204 and ok.headers["HX-Redirect"] == f"/cihaz/{i}" and not sim.running.addresses
        assert "Düz switch hazır" in web.get(f"/cihaz/{i}").text
    finally:
        VIRTUAL.pop("SIM-WEB", None)
        con.close()


def test_factory_reset_needs_exact_name(web):  # noqa: F811
    login(web)
    sim = fleet.procurve()
    i = add(web, sim)
    web.post(f"/cihaz/{i}/baglan")
    name = web.svc.store.get(i).name
    for wrong in ("", name + "x", "evet"):
        assert "ad uyuşmuyor" in web.post(f"/cihaz/{i}/fabrika-ayari", data={"ad": wrong}).text
    assert sim.boots == 0
    out = web.post(f"/cihaz/{i}/fabrika-ayari", data={"ad": name}).text
    assert "yeniden başlıyor" in out and sim.boots == 1 and set(sim.running.vlans) == {1} and "sifirlama-oncesi" in out
