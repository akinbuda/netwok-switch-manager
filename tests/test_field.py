"""Teşhis, SNMP, CSV/Excel ve port profilleri."""
from __future__ import annotations

import io
import time

import pytest
from openpyxl import Workbook, load_workbook

from app.core.errors import Unsupported
from app.core.models import Device, DeviceState, Port, PortMode, Protocol
from app.drivers.diag import DiagReader
from app.services import port_profiles, sheets, snmp
from app.simulator import fleet
from app.simulator.netview import base_mac
from app.simulator.snmp_agent import SimSnmp
from conftest import REG
from test_bulk import Net

FLEET = [pytest.param(n, p.value, id=m.__name__) for n, (m, p) in enumerate(fleet.FLEET)]


def network():
    devs = [m() for m, _ in fleet.FLEET]
    fleet.wire(devs)
    return devs


@pytest.mark.parametrize("n,proto", FLEET)
def test_diagnostics_on_every_brand(connect, n, proto):
    devs = network()
    sim = devs[n]
    core = next(d for d in devs if d.kind == "huawei_ce")
    with connect(sim, proto) as (drv, s):
        st = drv.read_state(s)
        assert st.facts.mac == base_mac(sim)
        d = DiagReader(drv, st).read(s)
    assert d.macs and all(m.port in st.ports for m in d.macs)
    direct = [m for m in d.macs if m.mac.startswith("44:19:b6") and m.port == list(st.ports)[3]]
    assert direct and direct[0].vlan == 20
    assert all(x.port in st.ports for x in d.neighbors)
    if sim is not core:
        assert [(x.port, x.name) for x in d.neighbors] == [(list(st.ports)[-1], "DC-SW1")]
    else:
        assert len(d.neighbors) == len(devs) - 1
    if sim.kind == "dlink_ios":
        assert d.errors is None and any("Hata say" in x for x in d.notes)
    else:
        assert [e.port for e in d.errors if e.total] == [list(st.ports)[3]]


def test_mac_search_finds_edge_port(tmp_path):
    sims = [fleet.huawei(), fleet.huawei_ce(), fleet.cisco()]
    fleet.wire(sims)
    net = Net(tmp_path, sims)
    from app.services.diagnostics import DiagService

    svc = DiagService(net.svc, snmp.Snmp(9, loopback_only=True, timeout=0.05))
    from app.simulator.netview import hosts

    mac = hosts(sims[0])[0][1]
    for bad in ("", "123", "zz:zz", "x" * 30, "1" * 13):
        with pytest.raises(Unsupported):
            svc.find_mac(bad, net.devs)
    net.sims[2].login_ok = lambda *a: False
    s = svc.find_mac(mac.replace(":", "")[-6:].upper(), net.devs)
    end = time.monotonic() + 20
    while s.running:
        assert time.monotonic() < end
        time.sleep(0.02)
    assert [(h.device, h.edge) for h in s.hits] == [("sw0", True), ("sw1", False)]
    assert s.hits[0].port == hosts(sims[0])[0][2] and [p[0] for p in s.problems] == ["sw2"]


# --- SNMP ------------------------------------------------------------------------------
@pytest.mark.parametrize("v", [0, 127, 128, 255, 256, -1, -128, -129, 2**31 - 1, 2**32 - 1])
def test_ber_integers(v):
    m = snmp.decode(snmp.encode("c", snmp.RESPONSE, 7, [((1, 3, 6, 1, 4, 1, 25506, 2**31), snmp.enc_int(v))]))
    assert m.items == [((1, 3, 6, 1, 4, 1, 25506, 2**31), v)] and (m.rid, m.community) == (7, "c")


def test_ber_long_and_broken_packets():
    p = snmp.encode("public", snmp.RESPONSE, 1, [((1, 3, 6), snmp._tlv(4, b"x" * 70000))])
    assert snmp.decode(p).items[0][1] == b"x" * 70000
    # bilinen doğru paket (snmpget -v2c -c public sysDescr.0 biçimi)
    raw = bytes.fromhex("302602010104067075626c6963a019020101020100020100300e300c06082b060102010101000500")
    assert snmp.encode("public", snmp.GET, 1, [(snmp.SYS_DESCR, snmp.NULL)]) == raw
    for n in range(len(raw) - 1):
        try:
            snmp.decode(raw[:n])
        except ValueError:
            pass


def test_ranges():
    assert snmp.parse_range("10.0.0.0/30") == ["10.0.0.1", "10.0.0.2"]
    assert snmp.parse_range("10.0.0.254 - 10.0.1.1") == ["10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"]
    assert snmp.parse_range("10.0.0.5-7")[-1] == "10.0.0.7" and len(snmp.parse_range("10.0.0.0/20")) == 4094
    for bad in ("", "10.0.0.0/8", "10.0.0.9-3", "a", "10.0.0.1-999", "10.0.0.0-10.9.0.0"):
        with pytest.raises(snmp.SnmpError):
            snmp.parse_range(bad)


def test_snmp_discovery_and_fallback():
    devs = network()
    agent = SimSnmp(devs)
    s = snmp.Snmp(agent.port, loopback_only=True, timeout=0.3)
    try:
        found = s.discover(snmp.parse_range("127.0.11.10-127.0.22.10"), "public")
        assert [f.name for f in found] == [d.running.hostname for d in devs]
        assert [f.profile_id for f in found] == ["dlink_des3200", "dlink_dgs3120", "dlink_dgs1510", *(d.kind for d in devs[3:])]
        assert s.discover(["127.0.11.10"], "yanlis") == []
        d = s.diag("127.0.13.10", "public", None, ("macs", "neighbors", "errors"))  # D-Link: CLI'da sayaç yok
        assert [e.port for e in d.errors if e.total] == ["eth1/0/4"] and d.neighbors[0].name == "DC-SW1" and len(d.macs) == 96
        with pytest.raises(snmp.SnmpError):
            s.diag("127.0.13.10", "yanlis", None, ("macs",))
        with pytest.raises(snmp.SnmpError):
            s.discover(["10.0.0.1"], "public")
    finally:
        agent.close()


# --- CSV / Excel -------------------------------------------------------------------------
DEVS = [Device(id="a", name="Depo", host="10.0.0.1", profile_id="huawei", username="admin", port=22), Device(id="b", name="Çatı", host="10.0.0.2", profile_id="huawei", username="admin", port=22)]


def state(*names):
    return DeviceState(ports={n: Port(name=n, mode=PortMode.ACCESS, pvid=1) for n in names})


def test_excel_round_trip_keeps_port_names():
    st = state("1/0/5", "1:2")
    st.ports["1/0/5"].description = "=HYPERLINK(1)"
    st.ports["1:2"].tagged, st.ports["1:2"].mode = [10, 20, 21], PortMode.TRUNK
    rows = sheets.port_rows([(DEVS[0], st)])
    x = sheets.to_xlsx("Portlar", sheets.PORTS, rows)
    ws = load_workbook(io.BytesIO(x)).active
    assert (ws["B2"].value, ws["B2"].data_type, ws["C2"].data_type, ws["E3"].value) == ("1/0/5", "s", "s", "10,20-21")
    for data in (x, sheets.to_csv(sheets.PORTS, rows)):
        sheet = sheets.parse_ports(sheets.read_table("a", data), DEVS)
        assert sheet.errors == [] and [(r.port, r.vlan, r.tagged) for r in sheet.rows["a"]] == [("1/0/5", 1, None), ("1:2", 1, [10, 20, 21])]


def test_csv_neutralises_formulas_and_opens_in_turkish_excel():
    out = sheets.to_csv(["A"], [["=1+1"], ["@x"], ["-5"], ["-cmd"], ["çatı"]])
    assert out.startswith(b"\xef\xbb\xbf") and out.decode("utf-8-sig").splitlines()[1:] == ["'=1+1", "'@x", "-5", "'-cmd", "çatı"]


def parse(text, enc="utf-8"):
    return sheets.parse_ports(sheets.read_table("a.csv", text.encode(enc)), DEVS)


def test_import_rules():
    s = parse("CİHAZ;Port;Açıklama;VLAN;Etiketli VLAN\nçatı;Gi0/0/1;Şöför odası;20;\n10.0.0.1;Gi0/0/2;-;;\nDepo;Gi0/0/3;;;10,20-22\nDepo;Gi0/0/4;;;\n", "cp1254")
    assert s.errors == [], s.errors
    assert (s.rows["b"][0].text, s.rows["b"][0].vlan) == ("Sofor odasi", 20)
    st = state(*(f"GigabitEthernet0/0/{n}" for n in range(1, 5)))
    assert [(i.kind, i.port) for i in sheets.intents_for(s.rows["a"], st)] == [("port_description", "GigabitEthernet0/0/2"), ("port_trunk", "GigabitEthernet0/0/3")]
    with pytest.raises(Unsupported, match="Satır 2"):
        sheets.intents_for(s.rows["b"], state("Eth9"))


@pytest.mark.parametrize("line,expected", [
    ("Yok;1;a;;", "kayıtlı cihaz yok"), ("Depo;01.05.2026;a;;", "tarihe"), ("Depo;1;a;5000;", "1-4094"), ("Depo;1;a;10,20;", "1-4094"),
    ("Depo;1;a;;on", "okunamadı"), ("Depo;;a;;", "boş"), ("Depo;1;a;;\nDepo;1;b;;", "satırda da var")])
def test_bad_rows_are_reported_with_line_numbers(line, expected):
    s = parse("Cihaz;Port;Açıklama;VLAN;Etiketli VLAN\n" + line)
    assert len(s.errors) == 1 and expected in s.errors[0] and s.errors[0].startswith("Satır ")


def test_broken_files():
    assert parse("").errors and parse("a;b\n1;2").errors
    for data in (b"PK\x03\x04bozuk", b"\xd0\xcf\x11\xe0eski", b"x" * (sheets.MAX_BYTES + 1)):
        with pytest.raises(Unsupported):
            sheets.read_table("a.xlsx", data)
    wb = Workbook()
    import datetime

    wb.active.append(["Cihaz", "Port", "VLAN"])
    wb.active.append(["Depo", datetime.datetime(2026, 5, 1), 10])
    b = io.BytesIO()
    wb.save(b)
    assert "tarihe" in sheets.parse_ports(sheets.read_table("a.xlsx", b.getvalue()), DEVS).errors[0]


# --- port profilleri -------------------------------------------------------------------------
def test_profiles_expand_and_ask_vlan(tmp_path):
    lib = port_profiles.store(tmp_path)
    cam = lib.get("ip-kamera")
    st, brand = state("Gi1", "Gi2"), REG.profiles["huawei"]
    with pytest.raises(Unsupported, match="VLAN"):
        port_profiles.expand(cam, ["Gi1"], None, [], st, brand)
    with pytest.raises(Unsupported, match="etiketli"):
        port_profiles.expand(lib.get("access-point"), ["Gi1"], 1, [], st, brand)
    items, notes = port_profiles.expand(cam, ["Gi1", "Gi2"], 20, [], st, brand)
    assert {i.kind for i in items} >= {"port_access", "port_description", "port_poe", "port_admin"} and len({i.port for i in items}) == 2 and notes == []
    no_poe = brand.model_copy(update={"commands": {k: v for k, v in brand.commands.items() if k != "port_poe"}})
    items, notes = port_profiles.expand(cam, ["Gi1"], 20, [], st, no_poe)
    assert "port_poe" not in {i.kind for i in items} and "PoE" in notes[0]
    lib.delete("ip-kamera")
    lib.save(port_profiles.PortProfile(id="yazici", name="Yazıcı", mode="access", vlan=5))
    again = port_profiles.store(tmp_path)
    assert again.get("yazici").vlan == 5 and again.get("ip-kamera") is None
    (tmp_path / "port-profilleri.json").write_text("{bozuk")
    assert len(again.list()) == 4  # bozuk dosyada hazır liste
    again.save(port_profiles.PortProfile(id="x", name="X", poe=True))
    assert (tmp_path / "port-profilleri.bozuk.json").read_text() == "{bozuk"


@pytest.mark.parametrize("make,proto", [pytest.param(m, p, id=m.__name__) for m, p in fleet.FLEET if p is Protocol.SSH])
def test_empty_port_profile_on_real_sessions(tmp_path, make, proto):
    net = Net(tmp_path, [make()])
    d = net.devs[0]
    st = net.svc.refresh(d).state
    a = list(st.ports)[1]
    items, _ = port_profiles.expand(port_profiles.DEFAULTS[3], [a], None, [], st, REG.profiles[d.profile_id])
    plan = net.ch.add(d, items)
    out = net.ch.apply(d, plan.digest)
    assert out.kind == "ok", (out.title, out.text)
    p = net.svc.live(d.id).state.ports[a]
    assert (p.enabled, p.description) == (False, "BOS")


def test_sim_agent_retries_when_port_is_taken(monkeypatch):
    real, calls = SimSnmp._bind, []

    def busy_once(self, devices):
        calls.append(1)
        real(self, devices)
        if len(calls) == 1:
            raise OSError(10048, "port kullanımda")

    monkeypatch.setattr(SimSnmp, "_bind", busy_once)
    agent = SimSnmp(network())
    assert len(calls) == 2 and snmp.Snmp(agent.port, loopback_only=True).discover(["127.0.22.10"], "public")
    agent.close()
