"""Her marka: oku -> uygula -> yeniden oku -> kalıcı kaydet, gerçek SSH/Telnet üzerinden."""
from __future__ import annotations

import pytest

from app.core.intents import (
    CreateVlan, DeleteVlan, PortAccess, PortAdmin, PortDescription, PortTrunk, SetHostname,
)
from app.core.models import PortMode
from app.simulator import fleet

CASES = [pytest.param(m, p.value, id=f"{m.__name__}-{p.value}") for m, p in fleet.FLEET]
CASES += [pytest.param(m, "telnet", id=f"{m.__name__}-telnet") for m in (fleet.huawei, fleet.comware, fleet.procurve)]


@pytest.mark.parametrize("make,proto", CASES)
def test_full_cycle(connect, make, proto):
    sim = make()
    with connect(sim, proto) as (drv, s):
        st = drv.read_state(s)
        names = list(st.ports)
        assert st.warnings == []
        assert names == list(sim.running.ports)
        assert st.facts.hostname == sim.running.hostname and st.facts.model and st.facts.version == sim.version
        assert {v.id: v.name for v in st.vlans.values() if v.id != 1} == {10: "OFIS", 20: "KAMERA", 30: "MISAFIR"}
        assert [st.ports[n].pvid for n in names[:4]] == [1, 10, 10, 20]
        assert st.ports[names[3]].description == "Kamera-Giris"
        assert (st.ports[names[4]].enabled, st.ports[names[0]].link, st.ports[names[9]].link) == (False, True, False)
        up = st.ports[names[-1]]
        assert (up.mode, up.pvid, up.tagged) == (PortMode.TRUNK, 1, [10, 20, 30])

        def do(intent):
            nonlocal st
            drv.apply(s, [intent], st)
            st = drv.read_state(s)

        a, b, c = names[0], names[1], names[3]
        do(CreateVlan(vlan=40, name="YENI"))
        assert st.vlans[40].name == "YENI"
        do(PortAccess(port=a, vlan=40))
        assert (st.ports[a].mode, st.ports[a].pvid, st.ports[a].tagged) == (PortMode.ACCESS, 40, [])
        # access (varsayılan dışı VLAN) -> trunk
        do(PortTrunk(port=b, native=1, tagged=[20, 40]))
        assert (st.ports[b].mode, st.ports[b].pvid, st.ports[b].tagged) == (PortMode.TRUNK, 1, [20, 40])
        # trunk -> trunk: native değişir, liste daralır; eski etiketsiz VLAN sızmamalı
        do(PortTrunk(port=b, native=10, tagged=[30, 40]))
        assert (st.ports[b].pvid, st.ports[b].tagged) == (10, [30, 40])
        # eski native etiketli olur
        do(PortTrunk(port=b, native=40, tagged=[10]))
        assert (st.ports[b].pvid, st.ports[b].tagged) == (40, [10])
        # trunk -> access
        do(PortAccess(port=b, vlan=10))
        assert (st.ports[b].mode, st.ports[b].pvid, st.ports[b].tagged) == (PortMode.ACCESS, 10, [])
        do(PortAccess(port=a, vlan=1))
        assert st.ports[a].pvid == 1
        do(DeleteVlan(vlan=40))
        assert 40 not in st.vlans
        do(PortDescription(port=c, text="Depo kamerasi 2"))
        assert st.ports[c].description == "Depo kamerasi 2"
        do(PortDescription(port=c, text=""))
        assert st.ports[c].description == ""
        do(PortAdmin(port=names[4], enabled=True))
        do(PortAdmin(port=c, enabled=False))
        assert (st.ports[names[4]].enabled, st.ports[c].enabled) == (True, False)
        do(SetHostname(name="YENI-AD"))
        assert st.facts.hostname == "YENI-AD"
        # uplink'e hiç dokunulmamış olmalı
        assert st.ports[names[-1]] == up

        assert sim.unsaved and sim.save_count == 0  # apply asla kendiliğinden kaydetmez
        drv.save(s, st)
        assert sim.save_count == 1 and not sim.unsaved


@pytest.mark.parametrize("make,proto", CASES[:10])
def test_plan_matches_what_is_sent(connect, make, proto):
    """Önizlemede gösterilen komutlar cihaza gidenlerle aynı olmalı."""
    sim = make()
    with connect(sim, proto) as (drv, s):
        st = drv.read_state(s)
        intent = PortAccess(port=list(st.ports)[0], vlan=20)
        plan = drv.plan([intent], st)
        sim.history.clear()
        drv.apply(s, [intent], st)
        assert sim.history == plan
