"""Modem bulma ve switch'leri modemin ağında sıralama."""
from __future__ import annotations

import socket
import threading
import time
import uuid
from ipaddress import IPv4Interface

import pytest

from app.core.errors import AppError
from app.core.models import Device, Protocol
from app.platform_win.adapters import Adapter
from app.provisioning.dhcp import OFFER, LeasePool, Offer, ask_offers
from app.provisioning.modems import Modem, _title, first_free, lay_out, merge
from app.simulator import fleet
from app.simulator.server import SimServer
from test_web import login, office  # noqa: F401

CARD = Adapter("5", "Ethernet", mac="02:00:00:00:00:09", up=True, ips=[IPv4Interface("10.10.0.50/24")], router="10.10.0.1")


def test_all_ways_are_merged():
    got = merge([CARD], [(CARD, Offer("192.168.1.1", "192.168.1.34", "255.255.255.0", "192.168.1.1")), (CARD, Offer("10.10.0.5", "10.10.0.60", "255.255.255.0", "10.10.0.1"))],
                {"192.168.1.1": "ZTE H298"}, {"192.168.8.1": "00:1e:10:01:02:03", "10.10.0.50": "x"}, {"10.10.0.1": "50:c7:bf:11:22:33"}, lambda ip: f"web {ip}")
    by = {m.ip: m for m in got}
    assert [m.ip for m in got][0] == "10.10.0.1" and set(by) == {"10.10.0.1", "192.168.1.1", "192.168.8.1"}
    assert by["10.10.0.1"].name == "web 10.10.0.1" and by["10.10.0.1"].reachable and by["10.10.0.1"].mac and "10.10.0.5" in " ".join(by["10.10.0.1"].how)
    zte = by["192.168.1.1"]
    assert zte.name == "ZTE H298" and not zte.reachable and zte.sure and zte.offers == "192.168.1.34" and zte.network == "192.168.1.0/24" and len(zte.how) == 2
    assert not by["192.168.8.1"].sure and by["192.168.8.1"].name == ""


def test_every_dhcp_server_answers():
    """İki modem aynı hatta: ikisinin de önerisi okunur, hiçbiri kabul edilmez."""
    seen = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as a:
        a.bind(("127.0.0.1", 0))

        def serve():
            data, who = a.recvfrom(2048)
            for host in ("127.0.0.2", "127.0.0.3"):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.bind((host, 0))
                    s.sendto(LeasePool(IPv4Interface(f"{host}/24")).handle(data), who)
            seen.append(data)
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        got = ask_offers("127.0.0.1", port=0, to=a.getsockname(), wait=1)
        t.join(2)
    assert sorted(o.server for o in got) == ["127.0.0.2", "127.0.0.3"] and got[0].mask == "255.255.255.0" and got[0].address.endswith(".100")
    assert OFFER == 2 and len(seen) == 1


def test_start_address_avoids_the_dhcp_range():
    def m(net, offers=""):
        return Modem(net.split("/")[0], net, offers=offers)
    assert first_free(m("192.168.1.1/24", "192.168.1.100"), 5) == "192.168.1.10"
    assert first_free(m("192.168.1.1/24", "192.168.1.12"), 5) == "192.168.1.200"
    assert first_free(m("10.0.0.1/28"), 5) == "10.0.0.2"


def test_order_keeps_what_is_already_right():
    net = IPv4Interface("192.168.1.1/24")
    got = lay_out([("a", "10.0.0.9"), ("b", "192.168.1.11"), ("c", "10.0.0.3")], net, "192.168.1.10", {"192.168.1.11", "192.168.1.12"})
    assert got == {"a": "192.168.1.10", "b": "192.168.1.11", "c": "192.168.1.13"}
    assert "192.168.1.1" not in lay_out([(str(i), "10.0.0.1") for i in range(5)], net, "192.168.1.1", set()).values()
    for start in ("192.168.2.5", "192.168.1.254"):
        with pytest.raises(AppError):
            lay_out([("a", "1.1.1.1"), ("b", "1.1.1.2")], net, start, set())


def test_upnp_description_is_only_read_from_the_modem_itself():
    assert _title("127.0.0.1", "http://192.0.2.1/x.xml") == "" and _title("127.0.0.1", "file:///etc/passwd") == ""


@pytest.fixture
def two(office):  # noqa: F811
    web = office
    login(web)
    web.app.state.modem_search.lab.modem_wait = 0
    web.app.state.bulk.changes.reconnect_seconds = web.app.state.bulk.changes.reconnect_seconds_ip = 2
    web.sims = []
    for n, make in enumerate((fleet.procurve, fleet.dlink_old)):
        sim = make()
        srv = SimServer(sim, "telnet" if n else "ssh")
        i = uuid.uuid4().hex
        web.svc.store.save(Device(id=i, name=f"sw{n}", host=srv.host, port=srv.port, protocol=Protocol.TELNET if n else Protocol.SSH, profile_id=sim.kind, username="admin"))
        web.svc.creds.set(i, sim.password)
        web.sims.append((i, sim, srv))
    web.post("/modem/ara")
    until(lambda: not web.app.state.modem_search.running)
    return web


def until(fn, sec=40):
    end = time.time() + sec
    while time.time() < end:
        if fn():
            return
        time.sleep(0.05)
    raise AssertionError("beklenen olmadı")


def test_switches_are_lined_up_in_the_modem_network(two):
    t = two.get("/modem/durum").text
    assert "Archer C6" in t and "127.0.210.0/24" in t and "Bilgisayarınız bu IP bloğunda değil" in t
    t = two.post("/modem/sirala", data={"ip": "127.0.210.1"}).text
    assert 'value="127.0.210.10"' in t and 'value="127.0.210.11"' in t
    ids = [i for i, _, _ in two.sims]
    form = {"ip": "127.0.210.1", "nasil": "sabit", "sec": ids, f"adres_{ids[0]}": "127.0.210.10", f"adres_{ids[1]}": "127.0.210.11"}
    r = two.post("/modem/uygula", data=form)
    assert r.status_code == 204, r.text
    job = two.app.state.bulk.get(r.headers["HX-Redirect"].rsplit("/", 1)[1])
    until(lambda: not job.busy)
    assert job.stage == "ready", [(i.status, i.note) for i in job.items]
    two.post(f"/toplu/is/{job.id}/basla", data={"canary": ids[0]})
    until(lambda: not job.busy)
    assert job.stage == "review", (job.message, [(i.status, i.note) for i in job.items])
    assert two.sims[1][2].host != "127.0.210.11" and two.sims[0][1].save_count == 0  # onaysız kalanlara dokunulmaz, kaydedilmez
    two.post(f"/toplu/is/{job.id}/onayla")
    until(lambda: not job.busy)
    assert job.stage == "done", (job.message, [(i.status, i.note) for i in job.items])
    assert [two.svc.store.get(i).host for i in ids] == ["127.0.210.10", "127.0.210.11"]
    assert all(s.running.gateway == "127.0.210.1" and s.save_count == 1 for _, s, _ in two.sims)


def test_wrong_addresses_are_refused(two):
    a, b = [i for i, _, _ in two.sims]
    base = {"ip": "127.0.210.1", "nasil": "sabit"}
    same = two.post("/modem/uygula", data=base | {"sec": [a, b], f"adres_{a}": "127.0.210.10", f"adres_{b}": "127.0.210.10"}).text
    assert "birden çok switch" in same and 'value="127.0.210.10"' in same
    assert "ağında değil" in two.post("/modem/uygula", data=base | {"sec": [a], f"adres_{a}": "127.0.211.10"}).text
    assert "farklı olmalı" in two.post("/modem/uygula", data=base | {"sec": [a], f"adres_{a}": "127.0.210.1"}).text
    assert "En az bir switch" in two.post("/modem/uygula", data=base).text
    assert "listede yok" in two.post("/modem/uygula", data={"ip": "8.8.8.8"}).text
    other = two.svc.store.get(b).host
    m = next(m for m in two.app.state.modem_search.found if m.ip == "127.0.210.1")
    m.ip = base["ip"] = other.rsplit(".", 1)[0] + ".1"
    m.net = m.ip + "/24"
    assert "başka bir switch kullanıyor" in two.post("/modem/uygula", data=base | {"sec": [a, b], f"adres_{a}": other, f"adres_{b}": other.rsplit(".", 1)[0] + ".99"}).text


def test_pc_joins_only_after_approval(two):
    t = two.post("/modem/sirala", data={"ip": "192.168.1.1"}).text
    assert "geçici bir adres" in t and "Komutları hazırla" not in t and not two.app.state.modem_search.lab.leftovers()
    assert "geçici adres ekleyin" in two.post("/modem/uygula", data={"ip": "192.168.1.1", "sec": [two.sims[0][0]], "nasil": "dhcp"}).text
    assert "geçici adres eklendi" in two.post("/modem/katil", data={"ip": "192.168.1.1"}).text and two.app.state.modem_search.lab.leftovers()
    assert "geçici ağ ayarı var" in two.get("/modem").text
    assert "geçici ağ ayarı var" not in two.post("/modem/temizle").text


def test_all_from_dhcp(two):
    r = two.post("/modem/uygula", data={"ip": "127.0.210.1", "nasil": "dhcp", "sec": [i for i, _, _ in two.sims]})
    job = two.app.state.bulk.get(r.headers["HX-Redirect"].rsplit("/", 1)[1])
    until(lambda: not job.busy)
    assert job.stage == "ready" and all("dhcp" in " ".join(i.plan.commands) for i in job.items)
    two.app.state.bulk.cancel(job)
