"""Porta tıklanınca açılan kart ve PoE durumu."""
from __future__ import annotations

import pytest

from app.drivers.diag import make_poe
from app.services.snmp import Snmp
from app.simulator import fleet
from test_changes import ALL, lab  # noqa: F401
from test_web import add, login, web  # noqa: F401


@pytest.mark.parametrize("make,proto", ALL)
def test_poe_is_read_on_every_brand(lab, make, proto):  # noqa: F811
    x = lab(make, proto)
    if x.sim.kind in ("bdcom", "huawei_ce"):
        assert not x.st.poe
        return
    names = list(x.st.ports)
    x.sim.running.ports[names[8]].poe = False
    x.svc.refresh(x.dev)
    p = x.st.poe
    cam = p[names[3]]
    assert (cam.status, cam.watts, cam.cls) == ("delivering", 4.1, "2"), cam
    assert p[names[8]].status == "off" and p[names[6]].status == "fault", p
    assert p[names[12]].status in ("searching", "off") and not p[names[12]].watts


def test_hp_budget_speed_and_non_poe_model(lab, monkeypatch):  # noqa: F811
    x = lab(fleet.procurve)
    assert x.st.poe_budget == (382.0, 4.0) and x.st.ports["1"].speed == "1000FDx" and x.st.ports["13"].speed == ""
    monkeypatch.setattr("app.simulator.netview._poe", lambda sh, d: None)
    assert x.svc.refresh(x.dev).error is None and x.st.poe == {}


def test_status_words():
    assert make_poe({"status": "Other Fault"}).status == "fault" and make_poe({"admin": "never", "status": "off"}).status == "off"
    assert make_poe({"admin": "auto", "status": "off"}).status == "searching" and make_poe({"mw": "15400"}).watts == 15.4


def test_snmp_poe(monkeypatch):
    from app.core.models import DeviceState, Port
    from app.services import snmp
    rows = {(3, 1, 1): 1, (6, 1, 1): 3, (10, 1, 1): 3, (3, 1, 2): 2, (6, 1, 2): 1}
    monkeypatch.setattr(Snmp, "walk", lambda self, s, c, base: iter(rows.items() if base == snmp.POE else ()))
    d = Snmp(loopback_only=True).diag("127.0.0.1", "public", DeviceState(ports={n: Port(name=n) for n in ("1", "2")}), ("poe",))
    assert (d.poe["1"].status, d.poe["1"].cls, d.poe["2"].status) == ("delivering", "2", "off")


def test_card_opens_instantly_then_fills(web):  # noqa: F811
    login(web)
    sim = fleet.procurve()
    i = add(web, sim)
    assert web.get(f"/cihaz/{i}/port?ad=4").text == ""  # henüz okunmamış cihaz
    web.post(f"/cihaz/{i}/baglan")
    page = web.get(f"/cihaz/{i}").text
    assert "Bir porta tıklayın" in page and "poe-delivering" in page and "4 / 382 W" in page
    first = web.get(f"/cihaz/{i}/port?ad=4").text
    assert "4,1 W" in first and 'hx-sync="#port-info:replace"' in first
    full = web.post(f"/cihaz/{i}/port", data={"ad": "4"}).text
    assert "44:19:b6" in full and "etiketsiz 20" in full and "hata" in full and 'hx-sync="#port-info:replace"' not in full
    sim.history.clear()
    other = web.get(f"/cihaz/{i}/port?ad=5").text  # aynı okuma diğer portlara da yeter
    assert "Kapatılmış" in other and 'hx-sync="#port-info:replace"' not in other and not sim.history
    assert "PoE&#39;yi kapatmayı hazırla" in full or "PoE'yi kapatmayı hazırla" in full
    assert web.get(f"/cihaz/{i}/port?ad=<b>").text == ""
