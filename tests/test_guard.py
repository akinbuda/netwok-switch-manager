"""Koruma özellikleri (STP vb.) ve gerçek 2910al'den gelen yanlış loop uyarısı."""
from __future__ import annotations

import re

import pytest

from app.core.intents import Feature
from app.core.models import DeviceState, Facts, LoopFinding, Port
from app.drivers.diag import DiagReader
from app.drivers.loop import LoopReader
from app.simulator import fleet
from conftest import REG
from test_changes import ALL, lab  # noqa: F401
from test_web import add, login, web  # noqa: F401

# 1, 2, 18: aynı bilgisayar (port kimliği yerine kendi MAC'i). 3 ile 15 arasında kablo var.
REMOTE = """ LLDP Remote Devices Information

  LocalPort | ChassisId                 PortId PortDescr SysName
  --------- + ------------------------- ------ --------- ----------------------
  1         | 3c 52 82 11 22 33         3c ...
  2         | 3c 52 82 11 22 33         3c ...
  3         | 00 23 47 aa bb cc         15     15        KAT3-SW1
  15        | 00 23 47 aa bb cc         3      3         KAT3-SW1
  18        | 3c 52 82 11 22 33         3c ...
"""


def reader(text=REMOTE, unlinked=()):
    st = DeviceState(facts=Facts(mac="002347-aabbcc"), ports={str(i): Port(name=str(i), link=str(i) not in unlinked) for i in range(1, 25)})
    drv = REG.driver("hp_procurve", {})
    r = LoopReader(drv, st)
    r.report.stp = False
    ns = DiagReader(drv, st).neighbors("lldp", text)
    r._neighbors(ns)
    return r, ns


def test_real_2910al_reports_only_the_looped_pair():
    r, ns = reader()
    r._add("1", "suspect", "MAC taşınması", "x")
    r._add("1", "loop", "İki işaret birlikte", "x")
    r._add("10", "log", "Cihaz kaydı", "x")
    r._parallel(ns)
    r._settle()
    rep = r.report
    assert rep.ports == {"3": "loop", "15": "loop"} and rep.pairs == [("3", "15")] and rep.verdict == "loop"
    assert {f.port for f in rep.findings if f.level == "side"} == {"1", "10"}
    pc = next(n for n in ns if n.port == "1")
    assert pc.endpoint and "..." not in pc.name and pc.remote_port == ""


def test_stale_lldp_on_unplugged_ports_is_ignored():
    r, ns = reader(unlinked=("3", "15"))
    r._parallel(ns)
    assert r.report.verdict == "clean"


def test_two_switch_cables_still_reported():
    text = REMOTE.split("  1  ")[0] + "  5         | 24 be 05 11 22 33         24     24        SW-B\n  6         | 24 be 05 11 22 33         23     23        SW-B\n"
    r, ns = reader(text)
    r._parallel(ns)
    assert set(r.report.ports) == {"5", "6"}


def test_indirect_signs_stay_when_no_proof():
    r, _ = reader("")
    r.report.findings = [LoopFinding(port="4", level="suspect", signal="MAC taşınması", text="x")]
    r._settle()
    assert r.report.verdict == "suspect"


@pytest.mark.parametrize("make,proto", ALL)
def test_every_feature_turns_on_and_off(lab, make, proto):  # noqa: F811
    x = lab(make, proto)
    feats = x.svc.registry.get(x.sim.kind).features
    assert "stp" in [f.id for f in feats]
    for on in (True, False, True):
        o = x.go(*[Feature(feature=f.id, enabled=on) for f in feats])
        assert o.kind == "ok", (o, x.st.features)
        assert set(x.st.features.values()) == {"on" if on else "off"}, x.st.features
        assert "ok" == o.checks[0][1] or "zaten" in o.title or not on
    assert x.sim.save_count == 0 and x.dev.unsaved


def test_hp_commands(lab):  # noqa: F811
    x = lab(fleet.procurve)
    assert x.st.features == {"stp": "off", "loop_guard": "off", "lldp": "on", "igmp": "off"}
    p = x.ch.add(x.dev, [Feature(feature="stp", enabled=True), Feature(feature="loop_guard", enabled=True)])
    assert p.commands == ["configure terminal", "spanning-tree", "loop-protect 1-24", "loop-protect disable-timer 300", "end"]
    assert any("30 saniye" in w for w in p.warnings) and any("5 dakika" in w for w in p.warnings)
    x.ch.add(x.dev, [Feature(feature="stp", enabled=False)])  # aynı özelliğin son isteği geçerlidir
    assert [(i.feature, i.enabled) for i in x.ch.draft(x.id)] == [("loop_guard", True), ("stp", False)]


def test_guard_page(web):  # noqa: F811
    login(web)
    sim = fleet.procurve()
    i = add(web, sim)
    web.post(f"/cihaz/{i}/baglan")
    page = web.get(f"/cihaz/{i}").text
    assert "STP (loop önleme)" in page and "Ne zaman:" in page and "Önerilen korumaları aç" in page
    r = web.post(f"/cihaz/{i}/koruma", data={"feature": "onerilen"}).text
    assert "loop-protect 1-24" in r and not sim.running.limits  # yalnızca liste
    done = web.post(f"/cihaz/{i}/uygula", data={"onay": re.search(r'name="onay" value="([^"]+)"', r)[1]}).text
    assert "spanning-tree" in sim.running.limits and "Önerilen korumaları aç" not in done and "Kalıcı kaydet" in done
    assert "Listeye eklenmedi" in web.post(f"/cihaz/{i}/koruma", data={"feature": "yok", "enabled": "true"}).text
