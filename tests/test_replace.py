"""Switch değiştirme, rapor logosu ve Smart modelleri bulan tarama."""
from __future__ import annotations

import http.server
import io
import re
import threading

import pytest

from app.core.errors import Unsupported
from app.core.intents import CreateVlan, Extra, PortAccess, PortDescription, PortTrunk
from app.discovery import netscan
from app.discovery.factory_ips import Found
from app.services import advanced
from app.services.replace import ReplaceService, pair, ports_in
from app.simulator import fleet
from test_admin import free
from test_changes import ALL, REG, lab  # noqa: F401
from test_manage import go
from test_web import add, login, web  # noqa: F401


@pytest.mark.parametrize("make,proto", [c for c in ALL if "smart" not in c.id])
def test_ports_are_found_in_backup_text(lab, make, proto):
    x = lab(make, proto)
    got = ports_in(x.st.config) if x.sim.kind in ("dlink", "hp_procurve") else list(ReplaceService(x.ch).old_state(x.dev, x.ch.backup_now(x.dev)).ports)
    real = [n for n in x.st.ports]
    if x.sim.kind == "juniper":  # Junos yalnızca ayarlı portları yazar
        assert got and set(got) <= set(real)
    elif x.sim.kind == "hp_procurve":
        assert set(got) <= set(real) and len(got) > len(real) * 0.8
    else:
        assert got == real, (got, real)


def test_pairing_keeps_uplinks_together():
    old = [f"GigabitEthernet0/0/{n}" for n in range(1, 5)] + ["XGigabitEthernet0/0/1", "XGigabitEthernet0/0/2"]
    new = [f"Gi1/0/{n}" for n in range(1, 9)] + ["Te1/0/1"]
    m = pair(old, new)
    assert m["GigabitEthernet0/0/4"] == "Gi1/0/4" and m["XGigabitEthernet0/0/1"] == "Te1/0/1" and m["XGigabitEthernet0/0/2"] == "Gi1/0/5"
    assert pair(["1", "2", "3"], ["1/1/1"]) == {"1": "1/1/1"}
    assert pair(["1", "2", "3", "4"], ["a1", "a2", "a3"], {"1", "4"}) == {"1": "a1", "2": "a2", "4": "a3"}  # uplink açıkta kalmaz


def prepare(x):
    a, b, c = free(x)
    up = next(n for n, p in x.st.ports.items() if p.tagged and not p.special)
    go(x, lambda s: x.ch.needed(x.dev, [CreateVlan(vlan=61, name="KAMERA61"), CreateVlan(vlan=62, name="TELEFON62"), PortAccess(port=a, vlan=61), PortTrunk(port=b, native=61, tagged=[62])], s))
    if "port_description" in REG.get(x.sim.profile).commands:
        go(x, lambda s: [PortDescription(port=a, text="Kapi kamerasi")])
    if REG.get(x.sim.profile).extras.get("syslog"):
        go(x, lambda s: [Extra(what="syslog", values={"server": "192.168.9.9"})])
    return a, b, up


OTHER = {"cisco": fleet.huawei, "huawei": fleet.procurve, "procurve": fleet.dlink_ios, "dlink_old": fleet.cisco, "dlink_ios": fleet.bdcom, "bdcom": fleet.aoscx, "comware": fleet.dlink_new, "aoscx": fleet.comware}


@pytest.mark.parametrize("make,proto", [c for c in ALL if c.id in OTHER])
def test_moves_to_another_brand(tmp_path, make, proto, request):
    from test_changes import Lab
    old, new = Lab(tmp_path / "a", make(), proto), Lab(tmp_path / "b", OTHER[request.node.callspec.id](), "ssh")
    try:
        a, b, up = prepare(old)
        name = old.ch.backups.write(old.dev.id, "eski", old.st.config, "elle")
        new.ch.backups.write(old.dev.id, "eski", old.st.config, "elle")  # aynı programda iki cihaz
        service = ReplaceService(new.ch)
        device = old.dev
        for _ in "1":  # eski switch bozuk, bağlanılamıyor
            assert new.svc.live(device.id).state is None and len(device.port_names) == len(old.st.ports)
        file = new.ch.backups.list(device.id)[0].name
        swap = service.plan(device, file, new.dev)
        where = {m.old: m.new for m in swap.moves}
        assert name and where[a] and where[b]
        p = new.ch.add(new.dev, swap.intents)
        o = new.ch.apply(new.dev, p.digest)
        assert o.kind == "ok", (o, p.commands)
        st = new.st
        assert (st.ports[where[a]].pvid, st.ports[where[a]].tagged) == (61, []) and (st.ports[where[b]].pvid, st.ports[where[b]].tagged) == (61, [62])
        assert st.vlans[61].name == "KAMERA61" and st.facts.hostname == old.st.facts.hostname
        assert st.ports[where[a]].description in ("Kapi kamerasi", "Kapi_kamerasi")
        assert not REG.get(new.sim.profile).extras.get("syslog") or st.extras["syslog"][0]["server"] == "192.168.9.9"
        assert any("Yönetim IP adresi" in m for m in swap.manual) and any("şifreler" in m for m in swap.manual)
        assert not service.plan(device, file, new.dev, where).intents if not new.dev.unsaved else True
    finally:
        old.srv.close()
        new.srv.close()


def test_wizard_pages(web):
    login(web)
    assert "Eski switch için yedek yok" in web.get("/degistir").text
    i = add(web, fleet.cisco(), name="Eski")
    j = add(web, fleet.huawei(), name="Yeni")
    ids = {d.name: d.id for d in web.svc.store.list()}
    i, j = ids["Eski"], ids["Yeni"]
    web.post(f"/cihaz/{i}/yedek")
    t = web.get("/degistir").text
    old = re.search(rf'value="({i}/[^"]+)"', t)[1]
    assert "Eski ve yeni switch aynı" in web.post("/degistir/plan", data={"eski": old, "yeni": i}).text
    assert "seçin" in web.post("/degistir/plan", data={"eski": "", "yeni": j}).text
    t = web.post("/degistir/plan", data={"eski": old, "yeni": j}).text
    assert "Elle yapmanız gerekenler" in t and "Taşınacaklar" in t and "GigabitEthernet" in t
    data = {"eski": old, "yeni": j} | {m[1]: (re.search(r'value="([^"]*)" selected', m[2]) or ["", ""])[1] for m in re.finditer(r'<select name="(m_[^"]+)".*?>(.*?)</select>', t, re.S)}
    two = [k for k, v in data.items() if k.startswith("m_") and v][:2]
    assert "aynı yeni porta" in web.post("/degistir/plan", data=data | {two[0]: data[two[1]]}).text
    r = web.post("/degistir/ekle", data=data)
    assert r.headers.get("hx-redirect") == f"/cihaz/{j}", r.text
    assert "Bekleyen değişiklikler" in web.get(f"/cihaz/{j}").text


# --- logo ------------------------------------------------------------------------------
def png(size=(600, 200), mode="RGBA"):
    from PIL import Image
    b = io.BytesIO()
    Image.new(mode, size, (200, 30, 30, 128)[: len(mode)]).save(b, "PNG")
    return b.getvalue()


def test_logo_in_report(web):
    from test_tools import poll
    login(web)
    i = add(web, fleet.cisco())
    assert web.get("/rapor/logo.png").status_code == 404
    assert "resim olarak açılamadı" in web.post("/rapor/logo", files={"dosya": ("a.png", b"<svg onload=x>", "image/png")}).text
    assert "Bir resim" in web.post("/rapor/logo", data={}).text
    sizes = []
    for logo in (False, True):
        if logo:
            assert "/rapor/logo.png?" in web.post("/rapor/logo", files={"dosya": ("logo.png", png(), "image/png")}).text
            assert web.get("/rapor/logo.png").content.startswith(b"\x89PNG") and "Logoyu değiştir" in web.get("/rapor").text
        web.post("/rapor", data={"device": i, "baslik": "Çok uzun bir müşteri ağ raporu başlığı ile deneme", "firma": "X", "logo": "1"})
        assert "hazır" in poll(web, "/rapor/durum")
        pdf = web.get("/rapor/indir.pdf").content
        sizes.append(pdf.count(b"/Subtype /Image"))
    assert sizes[0] == 0 and sizes[1] >= 1
    assert "Logoyu kaldır" not in web.post("/rapor/logo/sil").text and web.get("/rapor/logo.png").status_code == 404


# --- Smart taraması ----------------------------------------------------------------------
def test_web_page_title_identifies_smart_switch(monkeypatch):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<html><head><title>\r\n D-Link DGS-1210-28 </title></head><script>x</script></html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    text = netscan._page("127.0.0.1", srv.server_port, 1)
    srv.shutdown()
    assert "D-Link DGS-1210-28" in text and "script" not in text
    assert netscan._page("127.0.0.1", 1, 0.3) is None
    monkeypatch.setattr(netscan, "_knock", lambda *a: None)
    monkeypatch.setattr(netscan, "_page", lambda ip, port, t: {("10.0.0.1", 80): text, ("10.0.0.2", 443): "TL-SG108E", ("10.0.0.3", 80): ""}.get((ip, port)))
    monkeypatch.setattr(netscan, "arp_table", dict)
    got = {f.ip: f for f in netscan.scan([f"10.0.0.{n}" for n in range(1, 5)], web=True)}
    assert set(got) == {"10.0.0.1", "10.0.0.2", "10.0.0.3"} and got["10.0.0.1"].profile_id == "dlink_smart"
    assert netscan.is_switch(got["10.0.0.2"]) and not netscan.is_switch(got["10.0.0.3"])
    assert netscan.scan(["10.0.0.1"]) == []


def test_smart_switch_is_added_with_community(web):
    login(web)
    scan = web.app.state.netscan
    scan.scanner = lambda hosts, progress: [Found("127.0.0.9", services={"Web": 80}, banner="DGS-1210-28", profile_id="dlink_smart"), Found("127.0.0.8", services={"Web": 80}, banner="Catalyst", profile_id="cisco_ios")]
    web.post("/ag-tara", data={"aralik": "x"})
    end = [None]
    for _ in range(100):
        t = web.get("/ag-tara").text
        if "delay:700ms" not in t:
            break
        threading.Event().wait(0.05)
    assert end and "topluluk adı" in t and "DGS-1210-28" in t
    pick = {"sec": "127.0.0.9:80", "marka_127.0.0.9:80": "dlink_smart"}
    assert "topluluk adını yazın" in web.post("/ag-tara/ekle", data=pick).text
    assert "web arayüzünden açık" in web.post("/ag-tara/ekle", data={"sec": "127.0.0.8:80", "marka_127.0.0.8:80": "cisco_ios", "password": "x"}).text
    r = web.post("/ag-tara/ekle", data=pick | {"community": "yazma-1"})
    assert r.headers.get("hx-redirect") == "/"
    d = web.svc.store.list()[0]
    assert (d.protocol.value, d.port, d.profile_id) == ("snmp", 161, "dlink_smart") and web.svc.creds.get(d.id) == "yazma-1"
    assert advanced.plain_voice(REG.get("dlink_smart"))
