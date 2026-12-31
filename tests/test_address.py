"""Yönetim adresini değiştirme: DHCP'ye geçiş, Smart modeller, switch'leri modemin ağında sıralama."""
from __future__ import annotations

import pytest

from app.core.errors import Unsupported
from app.core.intents import ManagementDhcp, ManagementIp, SetHostname
from app.core.models import Device
from app.discovery import netscan
from app.simulator import fleet
from app.transport import snmp_link
from test_changes import ALL, lab  # noqa: F401
from test_dlink import SMART
from test_web import add, login, web  # noqa: F401

DHCP = [c for c in ALL if c.id != "juniper"]
MOVES = [c for c in SMART if "1100" not in c.id]


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(snmp_link, "ASK_SECONDS", 0.5)


def found(x):
    x.ch.finder = lambda mac, old: [x.srv.host] if mac == x.st.facts.mac and x.srv.host else []


@pytest.mark.parametrize("make,proto", [*DHCP, *MOVES])
def test_switch_moves_to_dhcp_and_is_found(lab, make, proto):  # noqa: F811
    x = lab(make, proto)
    found(x)
    old, vlan = x.dev.host, next(iter(x.st.svis))
    plan = x.ch.add(x.dev, [ManagementDhcp(vlan=vlan)])
    assert any("DHCP sunucusu yoksa" in w for w in plan.warnings)
    o = x.ch.apply(x.dev, plan.digest)
    assert o.kind == "ok" and [r for _, r in o.checks] == ["ok"], o
    assert x.dev.host == x.srv.host != old and x.dev.unsaved and not x.dev.pending and x.sim.save_count == 0
    assert x.ch.save(x.dev).kind == "saved" and x.sim.startup.lease
    assert not x.ch.needed(x.dev, [ManagementDhcp(vlan=vlan)], x.st)


@pytest.mark.parametrize("make,proto", MOVES)
def test_smart_model_gets_a_fixed_address(lab, make, proto):  # noqa: F811
    x = lab(make, proto)
    old = x.dev.host
    net = old.rsplit(".", 1)[0]
    o = x.go(ManagementIp(address=f"{net}.77/25", gateway=f"{net}.1"))
    assert o.kind == "ok" and [r for _, r in o.checks] == ["ok"], o
    assert x.dev.host == f"{net}.77" and x.sim.running.svis == {1: [f"{net}.77/25"]} and x.sim.running.gateway == f"{net}.1"
    assert x.ch.save(x.dev).kind == "saved"
    with pytest.raises(Unsupported):
        x.ch.add(x.dev, [ManagementIp(vlan=10, address=f"{net}.78/25")])


def old_b():
    """A ve B üretimi: ayar doğrudan 2.1-2.4 altında."""
    return fleet._smart("D-Link DGS-1210 F1", "127.0.43.10/24", 28, model="DGS-1210-28", version="3.10.008", root="10.76.15")


def test_every_generation_has_its_own_place(lab):  # noqa: F811
    places = {}
    for make in (old_b, fleet.dlink_smart, fleet.dlink_smart_f, fleet.dlink_dgs1500):
        x = lab(make, "snmp")
        places[x.sim.ip_tails[0]] = make
        net = x.dev.host.rsplit(".", 1)[0]
        assert x.go(ManagementIp(address=f"{net}.77/24", gateway=f"{net}.1")).kind == "ok" and x.dev.host == f"{net}.77"
        found(x)
        assert x.ch.save(x.dev).kind == "saved" and x.go(ManagementDhcp()).kind == "ok"
        assert x.ch.save(x.dev).kind == "saved"
        # DHCP'deyken ayarlı adres 10.90.90.90 görünür; sabit adrese geri dönülebilmeli
        assert x.go(ManagementIp(address="127.0.210.250/24", gateway="127.0.210.1")).kind == "ok" and x.dev.host == "127.0.210.250"
    assert set(places) == {(2, 1, 0), (2, 5, 1, 0), (2, 4, 0)}


def test_firmware_that_needs_a_restart_says_so(lab):  # noqa: F811
    x = lab(fleet.dlink_smart_f, "snmp")
    x.sim.traits = (*x.sim.traits, "slow_ip")
    old = x.dev.host
    o = x.go(ManagementIp(address=old.rsplit(".", 1)[0] + ".77/24"))
    assert o.kind == "partial" and "yeniden başla" in o.title and ".77" in o.text and x.dev.host == old and x.dev.unsaved and not x.dev.pending


def test_smart_without_dhcp_server_comes_back_after_restart(lab):  # noqa: F811
    x = lab(fleet.dlink_smart, "snmp")
    x.sim.traits = (*x.sim.traits, "no_dhcp")
    found(x)
    old = x.dev.host
    assert x.go(ManagementDhcp()).kind == "unreachable" and x.dev.pending
    assert x.ch.save(x.dev).kind == "failed"
    x.srv.reboot()
    x.srv.down_until = 0
    x.ch.forget_pending(x.dev)
    assert x.dev.host == old and x.svc.refresh(x.dev).error is None


def test_unknown_layout_is_never_written(lab):  # noqa: F811
    """Adres ayarının yeri doğrulanamıyorsa hiçbir şey yazılmaz."""
    x = lab(fleet.dlink_smart, "snmp")
    x.sim.traits = (*x.sim.traits, "no_ip_mib")
    n = len(x.sim.history)
    o = x.go(ManagementDhcp())
    assert o.kind == "failed" and "web arayüzünden" in o.text and "DGS-1210-28P" in o.text and "kök 10.76.21.1" in o.text and not [h for h in x.sim.history[n:] if h.startswith("set")]


def test_dhcp_is_applied_alone(lab):  # noqa: F811
    x = lab(fleet.procurve)
    x.ch.add(x.dev, [SetHostname(name="X")])
    with pytest.raises(Unsupported):
        x.ch.add(x.dev, [ManagementDhcp()])
    x.ch.remove(x.dev)
    x.ch.add(x.dev, [ManagementDhcp()])
    with pytest.raises(Unsupported):
        x.ch.add(x.dev, [SetHostname(name="X")])
    assert [i.kind for i in x.ch.add(x.dev, [ManagementIp(address="127.0.9.9/24")]) and x.ch.draft(x.id)] == ["mgmt_ip"]


def test_another_known_switch_is_not_mistaken_for_it(lab):  # noqa: F811
    x = lab(fleet.procurve)
    x.svc.store.save(Device(id="diger", name="Komşu", host="127.0.77.7", port=22, profile_id="hp_procurve", username="a"))
    x.ch.finder = lambda mac, old: ["127.0.77.7", x.srv.host]
    assert x.go(ManagementDhcp()).kind == "ok" and x.dev.host == x.srv.host


def test_search_by_mac_prefers_the_exact_one(monkeypatch):
    monkeypatch.setattr(netscan, "local_networks", lambda: ["10.1.0.0/24"])
    monkeypatch.setattr(netscan, "wake", lambda hosts: None)
    monkeypatch.setattr(netscan, "arp_table", lambda: {"10.1.0.5": "00:11:22:33:44:60", "10.1.0.9": "00:11:22:33:44:55", "10.1.0.7": "00:aa:22:33:44:55", "10.2.0.1": "00:11:22:33:44:55"})
    assert netscan.find_by_mac("00:11:22:33:44:55", "10.1.0.2") == ["10.1.0.9", "10.1.0.5"]


def test_page_offers_dhcp(web):  # noqa: F811
    login(web)
    i = add(web, fleet.procurve(), name="Ofis")
    web.post(f"/cihaz/{i}/baglan")
    assert 'value="dhcp"' in web.get(f"/cihaz/{i}").text
    t = web.post(f"/cihaz/{i}/yonetim-ip", data={"vlan": "1", "nasil": "dhcp"}).text
    assert "dhcp-bootp" in t and "modemden" in t
