"""PoE kapat/aç ve kablo testi."""
from __future__ import annotations

import time

import pytest

from app.core.errors import ConnectTimeout, Refused, Unsupported
from app.services import portjobs
from app.services.portjobs import PortJobService, wire_status
from app.simulator import fleet
from test_admin import brand
from test_changes import ALL, lab  # noqa: F401


def wait(j, sec=40):
    end = time.time() + sec
    while j.stage == "running" and time.time() < end:
        time.sleep(0.05)
    return j


@pytest.fixture
def quick(monkeypatch):
    real = time.sleep
    monkeypatch.setattr(portjobs.time, "sleep", lambda s: real(min(s, 0.1)))


@pytest.mark.parametrize("make,proto", ALL)
def test_poe_cycle(lab, quick, make, proto):
    x = lab(make, proto)
    sv, port = PortJobService(x.ch), list(x.st.ports)[3]
    if "port_poe" not in brand(x).commands:
        with pytest.raises(Unsupported):
            sv.start(x.dev, "poe", port)
        return
    before, n = x.st.config, len(x.sim.history)
    assert sv.commands(x.dev, "poe", port)
    j = wait(sv.start(x.dev, "poe", port))
    assert j.stage == "done", j
    p = x.sim.running.ports[port]
    assert p.poe and x.st.config == before and not x.dev.unsaved
    sent = [c for c in x.sim.history[n:] if "poe" in c or "power" in c]
    assert len(sent) >= 2, sent


def test_poe_comes_back_after_lost_session(lab, quick):
    """Kapatma gittikten sonra oturum koparsa açma komutu yeni oturumdan gönderilir."""
    x = lab(fleet.procurve)
    sv = PortJobService(x.ch)
    drv, real, calls = x.ch._driver(x.dev), type(x.ch._driver(x.dev)).send, []

    def flaky(self, s, lines, **kw):
        calls.append(list(lines))
        if len(calls) == 2:
            raise ConnectTimeout("koptu")
        return real(self, s, lines, **kw)
    type(drv).send, old = flaky, real
    try:
        j = wait(sv.start(x.dev, "poe", "4"))
    finally:
        type(drv).send = old
    assert j.stage == "done" and len(calls) == 3 and x.sim.running.ports["4"].poe


def test_poe_danger_is_reported(lab, quick):
    x = lab(fleet.procurve)
    sv = PortJobService(x.ch)
    sv.reconnect_seconds = 0.5
    cls = type(x.ch._driver(x.dev))
    real, n = cls.send, []

    def dead(self, s, lines, **kw):
        n.append(1)
        if len(n) > 1:
            raise ConnectTimeout("koptu")
        return real(self, s, lines, **kw)
    cls.send = dead
    try:
        j = wait(sv.start(x.dev, "poe", "4"))
    finally:
        cls.send = real
    assert j.stage == "failed" and j.danger and "kapalı kalmış" in j.step


def test_junos_refuses_when_unsaved(lab):
    x = lab(fleet.juniper)
    x.ch._update(x.dev, unsaved=True)
    with pytest.raises(Refused, match="kalıcı yapar"):
        PortJobService(x.ch).start(x.dev, "poe", list(x.st.ports)[3])


@pytest.mark.parametrize("make,proto", ALL)
def test_cable(lab, make, proto):
    x = lab(make, proto)
    sv, names = PortJobService(x.ch), list(x.st.ports)
    if brand(x).cable is None:
        with pytest.raises(Unsupported):
            sv.start(x.dev, "cable", names[0])
        return
    before = x.sim.running
    good = wait(sv.start(x.dev, "cable", names[2]))
    assert good.stage == "done" and "sorun görünmüyor" in good.text, good
    bad = wait(sv.start(x.dev, "cable", names[6]))
    assert bad.stage == "done" and "12 metre" in bad.text and "kopuk" in bad.text, bad
    assert len(bad.wires) in (1, 4) and x.sim.running == before


def test_words():
    assert [wire_status(t) for t in ("OK", "Normal", "abnormal(open)", "Short", "Pair-Cross", "?")] == ["ok", "ok", "open", "short", "mix", "unknown"]
