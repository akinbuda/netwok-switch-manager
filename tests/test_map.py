"""Ağ haritası: listede olmayan switch'ler ve uç cihazlar."""
from __future__ import annotations

import time

import pytest

from app.core.models import Device, DeviceState, Diag, Facts, MacEntry, Neighbor, Port
from app.discovery.factory_ips import Found
from app.discovery.netscan import is_switch, surely_switch
from app.services.snmp import Snmp
from app.services.topology import Job, Survey, TopologyService, chart
from app.simulator import fleet
from app.simulator.netlab import SimLab
from app.simulator.snmp_agent import SimSnmp
from test_web import add, login, web  # noqa: F401


def sw(i, near=(), macs=(), ports=("1", "2", "3", "24")):
    d = Device(id=i, name=i, host=f"10.0.0.{ord(i[0])}", port=22, profile_id="cisco_ios")
    st = DeviceState(facts=Facts(hostname=i, mac=f"00:11:22:33:{ord(i[0]):02x}:00"), ports={p: Port(name=p) for p in ports})
    g = Diag(neighbors=list(near), macs=[MacEntry(mac=m, port=p, vlan=1) for m, p in macs])
    return d, st, g


def pc(n):
    return f"00:1b:21:00:00:{n:02x}"


def draw(own, strange=(), net=None):
    return chart([(d, st, g.neighbors, "") for d, st, g in own], own, [(*sw_, {mac}) for sw_, mac in strange], net or Survey())


def links(m):
    return {(m.node(k.a).name, m.node(k.b).name, k.text, k.guess) for k in m.cables}


def panel(m, key):
    return next(n for n in m.nodes if n.key == "d:" + key)


def test_devices_are_listed_with_port_ip_and_name():
    m = draw([sw("A", macs=[(pc(1), "2"), (pc(2), "1")])], net=Survey(arp={"10.0.0.7": pc(1)}, names={"10.0.0.7": "muhasebe"}, found=[Found("10.0.0.7", services={"Web": 80}, banner="Kasa", mac=pc(1))]))
    got = panel(m, "A").leaves
    assert [(x.port, x.ip) for x in got] == [("1", ""), ("2", "10.0.0.7")] and got[1].name == "muhasebe" and "Kasa" in got[1].hint
    assert m.leaves == 2 and m.cables == [] and not [n for n in m.bare().nodes if n.kind == "panel"]


def test_silent_switch_is_placed_by_mac_and_takes_its_devices():
    """LLDP'siz, SNMP'siz switch: adresi A'nın 3. portunda; aynı porttaki bilgisayarlar onun arkasındadır."""
    s = "fc:75:16:00:00:01"
    x = sw("X", ports=())
    m = draw([sw("A", macs=[(s, "3"), (pc(1), "3"), (pc(2), "3"), (pc(3), "1")])], [(x, s)])
    assert links(m) == {("A", "X", "3 – ?", True)}
    assert [r.name for r in m.strangers] == ["X"] and m.strangers[0].device_id == ""
    assert len(panel(m, "X").leaves) == 2 and [f.port for f in panel(m, "A").leaves] == ["1"]


def test_device_shown_at_the_nearest_switch():
    a = sw("A", [Neighbor(port="24", name="B", remote_port="24")], [(pc(1), "24"), (pc(2), "24"), (pc(3), "1")])
    b = sw("B", [Neighbor(port="24", name="A", remote_port="24")], [(pc(1), "1"), (pc(2), "2"), (pc(3), "24")])
    m = draw([a, b])
    assert links(m) == {("A", "B", "24 – 24", False)}
    assert len(panel(m, "A").leaves) == 1 and [f.port for f in panel(m, "B").leaves] == ["1", "2"]


def test_devices_behind_an_unread_neighbour_belong_to_it():
    m = draw([sw("A", [Neighbor(port="3", name="AP-1", chassis="aa:aa:aa:00:00:01")], [(pc(1), "3"), ("aa:aa:aa:00:00:01", "3")])])
    assert len(panel(m, "x:aaaaaa000001").leaves) == 1


def test_crowded_port_shows_a_hidden_switch():
    m = draw([sw("A", macs=[(pc(i), "3") for i in range(3)] + [(pc(9), "1"), (pc(8), "1")])])
    h = next(n for n in m.nodes if n.kind == "hidden")
    assert "3 cihaz" in h.sub and len(panel(m, h.key).leaves) == 3 and len(panel(m, "A").leaves) == 2


def test_without_any_switch_devices_still_appear():
    m = draw([], net=Survey(arp={"10.0.0.7": pc(1)}, found=[Found("10.1.0.9", services={"SSH": 22})]))
    assert {f.ip for f in panel(m, "").leaves} == {"10.0.0.7", "10.1.0.9"} and "Yeri bilinmeyen" in panel(m, "").name


def test_switch_itself_is_not_a_device_and_boxes_do_not_overlap():
    a = sw("A", [Neighbor(port="24", name="B", remote_port="24")], [(pc(i), str(i % 3 + 1)) for i in range(2)])
    m = draw([a, sw("B", macs=[(pc(20 + i), "2") for i in range(5)]), sw("C")], net=Survey(arp={a[0].host: "00:11:22:33:41:05", "10.0.0.200": pc(77)}))
    assert not any(f.ip == a[0].host for n in m.nodes for f in n.leaves)
    boxes = [(n.x, n.y, n.x + n.w, n.y + n.h) for n in m.nodes]
    for i, p in enumerate(boxes):
        assert p[0] >= 0 and p[1] >= 0 and p[2] <= m.width and p[3] <= m.height
        assert not any(p[0] < q[2] and q[0] < p[2] and p[1] < q[3] and q[1] < p[3] for q in boxes[i + 1:])


@pytest.mark.parametrize("found,sure", [
    (Found("1.1.1.1", vendor="Hewlett Packard", services={"Web": 80}, banner="HP LaserJet M402", profile_id="hp_procurve"), False),
    (Found("1.1.1.1", vendor="Hewlett Packard", services={"Web": 80}, profile_id="hp_procurve"), False),
    (Found("1.1.1.1", vendor="Hewlett Packard", services={"Telnet": 23}, banner="ProCurve J9146A", profile_id="hp_procurve"), True),
    (Found("1.1.1.1", vendor="D-Link", services={"Web": 80}, banner="DGS-1210-28", profile_id="dlink_smart"), True),
    (Found("1.1.1.1", services={"SSH": 22}, banner="SSH-2.0-OpenSSH Ubuntu"), False)])
def test_printers_and_computers_are_not_switches(found, sure):
    assert surely_switch(found) is sure
    if "LaserJet" in found.banner:
        assert not is_switch(found)


def test_unlisted_switch_is_read_without_password():
    """SNMP 'public' ile: bağlantısı ve arkasındaki cihazlar. Kapalıysa yine switch olarak görünür."""
    lab, core = SimLab(), fleet.cisco()
    lab.join_fleet([core])
    agent = SimSnmp([lab.loopy])
    try:
        class Diags:
            snmp = Snmp(agent.port, loopback_only=True, timeout=0.3)

            class devices:  # noqa: N801
                store = None

        t = TopologyService(Diags)
        f = Found("127.0.90.5", services={"SNMP": agent.port}, banner="DGS-1210-28", profile_id="dlink_smart")
        t.finder = lambda hosts, progress: Survey([f, Found("127.0.0.9", services={"SNMP": 1}, banner="HP LaserJet")])
        m = t.explore([], ["127.0.90.5"], Job(0))
        kat = m.strangers[0]
        assert [n.name for n in m.strangers] == ["Kat-1"] and kat.profile_id == "dlink_smart" and len(panel(m, kat.key).leaves) >= 5
        assert [k.text for k in m.cables] and m.node(m.cables[0].b).name == core.running.hostname
        f.ip = "127.0.0.8"
        assert [n.name for n in t.explore([], ["127.0.90.5"], Job(0)).strangers] == ["DGS-1210-28"]

        def boom(*a):
            raise RuntimeError

        t.finder = boom
        assert t.explore([], ["x"], Job(0)).problems
    finally:
        agent.close()
        lab.close()


def test_page(web):
    login(web)
    i = add(web, fleet.cisco(), name="Depo")
    web.post(f"/cihaz/{i}/baglan")
    assert 'name="aralik" value="127.0.0.0/24"' in web.get("/harita").text
    assert "geçersiz" in web.post("/harita", data={"aralik": "abc"}).text
    web.post("/harita", data={"aralik": "127.0.0.0/24"})
    end = time.time() + 30
    while time.time() < end and "load delay:1s" in (t := web.get("/harita/durum").text):
        time.sleep(0.1)
    assert "<svg" in t and "Yalnızca switch" in t and "node panel" in t
    assert "node panel" not in web.get("/harita/durum?cihaz=0").text

