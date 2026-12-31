"""Ağ geneli VLAN, IP ve cihaz listesi."""
from __future__ import annotations

import io
import time

import pytest
from openpyxl import load_workbook

from app.core.errors import Unsupported
from app.core.models import Diag, MacEntry, Neighbor, Port, PortMode
from app.drivers.diag import parse_arp
from app.services import netvlan
from app.services.inventory import merge
from app.services.topology import build
from app.simulator import fleet
from app.simulator.netview import Wire
from test_changes import ALL, lab  # noqa: F401
from test_tools import _sw
from test_web import add, login, web  # noqa: F401


def wait(web, url, stop, sec=40):
    end = time.time() + sec
    while time.time() < end:
        t = web.get(url).text
        if stop not in t:
            return t
        time.sleep(0.1)
    raise AssertionError(t)


def plan(items, chosen):
    known = {d.id: d for d, *_ in items}
    return netvlan.make_plan(build(items), [known[c] for c in chosen], known, {d.id: st for d, st, *_ in items})


def test_plan_goes_through_middle_switch_and_all_parallel_links():
    a = _sw("1", "10.0.0.1", [Neighbor(port="1", name="SW-2", remote_port="1"), Neighbor(port="2", name="SW-2", remote_port="2")])
    b = _sw("2", "10.0.0.2", [Neighbor(port="24", name="SW-3", remote_port="24")])
    p = plan([a, b, _sw("3", "10.0.0.3"), _sw("4", "10.0.0.4")], ["1", "3"])
    assert [(s.name, s.ports, s.added) for s in p.steps] == [("1", ["1", "2"], False), ("3", ["24"], False), ("2", ["1", "2", "24"], True)] and not p.notes


def test_plan_warns_about_strangers_and_missing_links():
    a = _sw("1", "10.0.0.1", [Neighbor(port="1", name="KATIP", chassis="aa:aa:aa:aa:aa:aa", remote_port="5")])
    b = _sw("2", "10.0.0.2", [Neighbor(port="2", name="KATIP", chassis="aa:aa:aa:aa:aa:aa", remote_port="6")])
    p = plan([a, b, _sw("3", "10.0.0.3")], ["1", "2", "3"])
    assert [s.ports for s in p.steps] == [["1"], ["2"], []]
    assert any("KATIP arada" in n for n in p.notes) and any(n.startswith("3: 1 ile") for n in p.notes)


def test_ports_text_is_checked():
    st = _sw("1", "10.0.0.1")[1]
    st.ports["1"] = Port(name="1", mode=PortMode.TRUNK, tagged=[5])
    assert [i.kind for i in netvlan.add_intents(st, 5, "X", "1")] == ["vlan_create"]
    out = netvlan.add_intents(st, 6, "", "1, 24")
    assert [(i.kind, getattr(i, "tagged", None)) for i in out] == [("vlan_create", None), ("port_trunk", [5, 6]), ("port_trunk", [6])] and out[0].name == "VLAN6"
    with pytest.raises(Unsupported, match="'99' portu yok"):
        netvlan.add_intents(st, 6, "", "99")
    st.ports["2"] = Port(name="2", pvid=6)
    with pytest.raises(Unsupported, match="etiketsiz"):
        netvlan.add_intents(st, 6, "", "2")


def wired(web):
    sims = [fleet.cisco(), fleet.huawei(), fleet.procurve()]
    ports = [list(s.running.ports) for s in sims]
    wires = [Wire(sims[0], ports[0][-1], sims[1], ports[1][-1]), Wire(sims[1], ports[1][-2], sims[2], ports[2][-1])]
    for s in sims:
        s.wires = [w for w in wires if s in (w.a, w.b)]
    ids = {}
    for s, n in zip(sims, ("Merkez", "Kat1", "Kat2")):
        add(web, s, name=n)
        ids[n] = next(d.id for d in web.svc.store.list() if d.name == n)
    return sims, ports, ids


def test_network_vlan_end_to_end(web):
    login(web)
    sims, ports, ids = wired(web)
    assert "2-4094" in web.post("/toplu/ag-vlan", data={"vlan": "1", "device": ids["Kat1"]}).text
    web.post("/toplu/ag-vlan", data={"ne": "ekle", "vlan": "77", "vlan_name": "TESIS", "device": [ids["Merkez"], ids["Kat2"]]})
    t = wait(web, "/toplu/ag-vlan", "load delay:700ms")
    assert "Seçmediniz, yol üzerinde" in t and ports[0][-1] in t and f"{ports[1][-2]}" in t
    form = {"device": list(ids.values())}
    for i in ids.values():
        form["p_" + i] = t.split(f'name="p_{i}" class="mono" value="')[1].split('"')[0]
    r = web.post("/toplu/ag-vlan/uygula", data=form)
    job = r.headers["hx-redirect"]
    wait(web, job + "/durum", "Hazırlanıyor")
    web.post(job + "/basla", data={"canary": ids["Merkez"]})
    wait(web, job + "/durum", "Uygulanıyor")
    end = time.time() + 40
    while time.time() < end and web.app.state.bulk.get(job.rsplit("/", 1)[1]).busy:
        time.sleep(0.1)
    web.post(job + "/onayla")
    while time.time() < end and web.app.state.bulk.get(job.rsplit("/", 1)[1]).busy:
        time.sleep(0.1)
    j = web.app.state.bulk.get(job.rsplit("/", 1)[1])
    assert [i.status for i in j.items] == ["saved"] * 3, [(i.status, i.note, i.outcome) for i in j.items]
    for n, want in (("Merkez", ports[0][-1:]), ("Kat1", ports[1][-2:]), ("Kat2", ports[2][-1:])):
        st = web.svc.live(ids[n]).state
        assert st.vlans[77].name == "TESIS" and [p.name for p in st.ports.values() if 77 in p.tagged] == want


# --- IP ve cihaz listesi ------------------------------------------------------------
@pytest.mark.parametrize("line,ip", [
    ("Internet  10.0.0.5   12   0011.2233.4455  ARPA   Vlan1", "10.0.0.5"), ("10.0.0.5  0011-2233-4455  20  D-0/  GE0/0/1", "10.0.0.5"), ("System  10.0.0.5  00-11-22-33-44-55  Dynamic", "10.0.0.5"),
    ("  10.0.0.5         001122-334455     dynamic 24", "10.0.0.5"), ("00:11:22:33:44:55 10.0.0.5 irb.10 none", "10.0.0.5"), ("Internet  10.0.0.5   0   Incomplete  ARPA", None), ("10.0.0.999 0011.2233.4455", None)])
def test_arp_formats(line, ip):
    assert parse_arp(line) == ({ip: "00:11:22:33:44:55"} if ip else {})


def test_merge_finds_edge_port():
    a, b = _sw("1", "10.0.0.1"), _sw("2", "10.0.0.2")
    a[1].ports["24"] = Port(name="24", tagged=[5], mode=PortMode.TRUNK)
    pc, cam = "00:1b:21:00:00:01", "44:19:b6:00:00:02"
    ga = Diag(macs=[MacEntry(mac=pc, vlan=1, port="24"), MacEntry(mac=cam, vlan=5, port="2"), MacEntry(mac="00:11:22:33:44:02", port="24")], neighbors=[], arp={"10.0.0.50": pc})
    gb = Diag(macs=[MacEntry(mac=pc, vlan=1, port="1"), MacEntry(mac=cam, vlan=5, port="24")], neighbors=[Neighbor(port="24", name="SW-1")])
    rows = merge([(a[0], a[1], ga), (b[0], b[1], gb)], {"10.0.0.77": "aa:aa:aa:aa:aa:aa"}, {"10.0.0.50": "muhasebe"})
    assert [(r.ips, r.name, r.device, r.port) for r in rows] == [(["10.0.0.50"], "muhasebe", "2", "1"), (["10.0.0.77"], "", "", ""), ([], "", "1", "2")]


@pytest.mark.parametrize("make,proto", ALL)
def test_arp_is_read_on_every_brand(lab, make, proto):
    from app.services.diagnostics import DiagService
    from app.services.snmp import Snmp
    x = lab(make, proto)
    g = DiagService(x.svc, Snmp(loopback_only=True)).read(x.dev, ("macs", "arp"))
    assert g.arp and set(g.arp.values()) <= {m.mac for m in g.macs} and "192.168.250.9" not in g.arp


def test_inventory_page(web):
    login(web)
    assert "Kayıtlı switch yok" in web.get("/cihaz-listesi").text
    sims, ports, ids = wired(web)
    web.post("/cihaz-listesi")
    t = wait(web, "/cihaz-listesi/durum", "load delay:1s")
    assert "Okunamayan" not in t and "192.168." in t and "Kat1" in t and "/cihaz/" + ids["Kat2"] in t
    wb = load_workbook(io.BytesIO(web.get("/cihaz-listesi/indir.xlsx").content))
    rows = list(wb.active.values)
    assert rows[0][0] == "IP adresi" and len(rows) == len(web.app.state.inventory.job.rows) + 1
    assert len({r[2] for r in rows}) == len(rows)
    assert web.get("/cihaz-listesi/indir.csv").content.startswith(b"\xef\xbb\xbf")
