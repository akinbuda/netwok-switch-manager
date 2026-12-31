"""İzleme, bildirim, otomatik yedek, trafik, harita ve rapor servisleri."""
from __future__ import annotations

import base64
import io
import re
import time
from datetime import datetime

import pytest
from openpyxl import load_workbook

from app.core.models import Device, DeviceState, Facts, Neighbor, Port, Status
from app.platform_win import toast
from app.services.alerts import Alerts
from app.services.autobackup import AutoBackup, core_lines, last_due
from app.services.diagnostics import DiagService
from app.services.live import LiveService, rates
from app.services.monitor import Monitor, watched
from app.services.portjobs import PortJobService
from app.services.settings import Settings
from app.services.snmp import Snmp
from app.services.topology import build
from app.simulator import fleet
from app.simulator.snmp_agent import SimSnmp
from test_admin import brand
from test_changes import ALL, lab  # noqa: F401


def until(ok, sec=30):
    end = time.time() + sec
    while time.time() < end:
        if ok():
            return True
        time.sleep(0.05)
    return False


@pytest.fixture
def mon(lab, tmp_path):
    def make(sim, proto="ssh"):
        x = lab(sim, proto)
        x.set = Settings(tmp_path)
        x.shown = []
        x.al = Alerts(tmp_path, x.set, lambda t, b: x.shown.append(t))
        x.diag = DiagService(x.ch.devices, Snmp(loopback_only=True))
        x.live = LiveService(x.ch.devices, x.diag)
        x.auto = AutoBackup(x.ch, x.set, x.al)
        x.mon = Monitor(x.ch, x.diag, x.live, x.set, x.al, x.auto)
        x.mon.tick, x.mon.connect_timeout = 0.05, 1
        x.titles = lambda: [a.kind for a in x.al.list()[::-1]]
        x.fresh = lambda: x.ch.devices.store.get(x.dev.id)
        return x
    return make


# --- ayarlar ---------------------------------------------------------------------------
def test_notifications_are_off_by_default(tmp_path):
    s = Settings(tmp_path)
    assert s["notify"] is False and s["backup"] == "off"
    assert not s.save(notify="evet") and not s.save(backup_time="25:00") and not s.save(every=3)
    assert s.save(notify=True, every=5) and Settings(tmp_path)["every"] == 5
    (tmp_path / "ayarlar.json").write_text('{"theme": "dark", "notify": 1, "x": 2}')
    s = Settings(tmp_path)
    assert s.theme == "dark" and s["notify"] is False


def test_monitor_does_not_touch_switches_when_off(mon):
    x = mon(fleet.cisco)
    n = len(x.sim.history)
    x.mon.start()
    time.sleep(0.6)
    x.mon.stop()
    assert len(x.sim.history) == n and x.mon.last_round is None


def test_alerts_only_pop_up_when_enabled(tmp_path):
    s, shown = Settings(tmp_path), []
    a = Alerts(tmp_path, s, lambda t, b: shown.append(t))
    a.add("down", "A", "x")
    s.save(notify=True, notify_loop=False)
    a.add("loop", "B", "x")
    a.add("down", "C", "x")
    assert until(lambda: shown == ["C"], 3)
    again = Alerts(tmp_path, s, lambda t, b: None)
    assert again.unread == 3 and [i.title for i in again.list()] == ["C", "B", "A"]


def test_toast_text_cannot_become_a_command():
    evil = "');Start-Process calc;('</text>&\n\"$(x)"
    s = toast.script(evil, evil)
    data = re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", s)[1]
    assert "calc" not in s
    from xml.etree import ElementTree
    texts = [t.text for t in ElementTree.fromstring(base64.b64decode(data)).iter("text")]
    assert "Start-Process calc" in texts[0] and len(texts) == 2
    cmd = base64.b64encode(toast.script("ş" * 500, "&" * 900).encode("utf-16-le"))
    assert len(cmd) < 8000  # Windows komut satırı sınırının çok altında


# --- izleme ------------------------------------------------------------------------------------
def test_unreachable_and_back(mon):
    x = mon(fleet.procurve)
    x.set.save(notify=True, notify_loop=False)
    d = x.dev
    good = d.port
    x.mon.check(x.fresh())
    assert x.titles() == []
    x.ch.devices.store.save(x.fresh().model_copy(update={"port": 1}))
    x.mon.check(x.fresh())
    x.mon.check(x.fresh())
    assert x.titles() == ["down"] and x.fresh().status is Status.UNREACHABLE
    x.ch.devices.store.save(x.fresh().model_copy(update={"port": good}))
    x.mon.check(x.fresh())
    assert x.titles() == ["down", "up"]


@pytest.mark.parametrize("make,proto", ALL)
def test_watched_port_goes_down(mon, make, proto):
    x = mon(make, proto)
    x.set.save(notify=True, notify_loop=False)
    up = next(p for p in x.sim.running.ports.values() if (p.mode == "trunk" or p.tagged) and p.link)
    assert up.name in watched(x.fresh(), x.st)
    x.mon.check(x.fresh())
    up.link = False
    x.mon.check(x.fresh())
    assert x.titles() == ["port"], x.al.list()
    up.link = True
    x.mon.check(x.fresh())
    assert x.titles() == ["port", "port_up"]


def test_only_chosen_ports_alert(mon):
    x = mon(fleet.cisco)
    x.set.save(notify=True, notify_loop=False)
    names = list(x.st.ports)
    x.ch.devices.store.save(x.fresh().model_copy(update={"watch": [names[2]]}))
    x.sim.running.ports[names[2]].link = x.sim.running.ports[names[3]].link = True
    x.mon.check(x.fresh())
    x.sim.running.ports[names[2]].link = x.sim.running.ports[names[3]].link = False
    x.mon.check(x.fresh())
    assert [a.title for a in x.al.list()] == [f"{x.dev.name}: port {names[2]} düştü"]


def test_loop_is_reported_once(mon):
    x = mon(fleet.procurve)
    x.set.save(notify=True, notify_port=False)
    x.mon.loop_every = 0
    x.sim.plug_loop(False)
    x.mon.check(x.fresh())
    x.mon.check(x.fresh())
    assert x.titles() == ["loop"], x.al.list()


def test_busy_device_is_not_reported_down(mon):
    x = mon(fleet.cisco)
    x.set.save(notify=True)
    x.ch.devices.store.save(x.fresh().model_copy(update={"port": 1}))
    with x.ch._busy(x.fresh()):
        x.mon.check(x.fresh())
    assert x.titles() == []


# --- otomatik yedek --------------------------------------------------------------------------------
def test_schedule(tmp_path):
    s, now = Settings(tmp_path), datetime(2026, 12, 30, 13, 0)  # çarşamba
    assert last_due(s, now) is None
    s.save(backup="daily", backup_time="12:30")
    assert last_due(s, now) == datetime(2026, 12, 30, 12, 30) and last_due(s, now.replace(hour=9)) == datetime(2026, 12, 29, 12, 30)
    s.save(backup="weekly", backup_day=2)
    assert last_due(s, now) == datetime(2026, 12, 30, 12, 30)
    s.save(backup_day=3)
    assert last_due(s, now) == datetime(2026, 12, 24, 12, 30)


def test_backup_only_when_changed(mon):
    x = mon(fleet.cisco)
    store = x.ch.backups

    def go():
        assert x.auto.start(auto=True) and until(lambda: not x.auto.run.running)
        return x.auto.run.rows[0].result
    assert go() == "first"
    n = len(store.list(x.dev.id))
    assert go() == "same" and len(store.list(x.dev.id)) == n and x.titles() == []
    list(x.sim.running.ports.values())[3].description = "yeni"
    time.sleep(1.1)
    assert go() == "changed" and x.titles() == ["config"]
    row = x.auto.run.rows[0]
    assert row.before and store.list(x.dev.id)[0].name == row.backup and store.list(x.dev.id)[0].reason == "Otomatik yedek"
    assert not x.auto.due(datetime.now())
    again = AutoBackup(x.ch, x.set, x.al)
    assert again.run.rows[0].result == "changed" and not again.run.running


def test_changing_the_schedule_does_not_run_at_once(mon):
    x = mon(fleet.cisco)
    assert x.auto.schedule("daily", "00:00", 0) and not x.auto.due(datetime.now())
    assert not x.auto.schedule("daily", "99:00", 0)


def test_noise_lines():
    a = "! Last configuration change at 10:00:00\nCurrent configuration : 4021 bytes\nhostname A\nntp clock-period 17179\n"
    assert core_lines(a) == ["hostname A"]


# --- trafik --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("make,proto", ALL)
def test_traffic(mon, make, proto):
    x = mon(make, proto)
    x.live.every = 0.4
    if brand(x).diag.traffic is None:
        pytest.skip("bu markada yalnızca SNMP")
    try:
        assert until(lambda: len(x.live.traffic(x.dev).samples) >= 3, 25), (x.live.traffic(x.dev).traffic_error, x.live.traffic(x.dev).error)
        w = x.live.traffic(x.dev)
        linked = {p.name for p in x.sim.running.ports.values() if p.link and p.enabled}
        assert linked <= set(w.samples[-1][1]) <= set(x.st.ports)
        up = next(p.name for p in x.sim.running.ports.values() if (p.mode == "trunk" or p.tagged) and p.link)
        _, rx, tx = rates(w.samples, up)[-1]
        assert 5e6 < rx < 3e8 and 0 < tx < 2e8
    finally:
        x.live.close()


def test_traffic_with_snmp(mon):
    x = mon(fleet.aoscx)
    x.ch.devices.set_community(x.dev.id, "public")
    x.diag.snmp = Snmp(SimSnmp([x.sim]).port, loopback_only=True)
    got = x.diag.snmp.traffic(x.dev.host, "public", x.st)
    assert set(got) == set(x.st.ports) and any(a > 0 for a, _ in got.values())


def test_counter_reset_is_skipped():
    s = [(0.0, {"1": (100, 100)}), (1.0, {"1": (1100, 100)}), (2.0, {"1": (5, 5)}), (3.0, {"1": (1005, 5)})]
    assert rates(s, "1") == [(1.0, 8000.0, 0.0), (3.0, 8000.0, 0.0)]


# --- harita ---------------------------------------------------------------------------------------------------
def _sw(i, host, near=(), ports=("1", "2", "24"), name=""):
    d = Device(id=i, name=name or i, host=host, port=22, profile_id="cisco_ios")
    st = DeviceState(facts=Facts(hostname=f"SW-{i}", mac=f"00:11:22:33:44:0{i}"), ports={p: Port(name=p) for p in ports})
    return d, st, list(near), ""


def test_map_merges_both_ends_and_keeps_strangers():
    a = _sw("1", "10.0.0.1", [Neighbor(port="24", name="SW-2", remote_port="1"), Neighbor(port="2", name="AP-1", ip="10.0.0.9", remote_port="eth0"),
                              Neighbor(port="1", chassis="aa:bb:cc:dd:ee:ff", endpoint=True)])
    b = _sw("2", "10.0.0.2", [Neighbor(port="1", chassis="0011.2233.4401", remote_port="")])
    m = build([a, b])
    assert len(m.nodes) == 3 and [k.text for k in m.links] == ["24 – 1", "2 – eth0"]
    ap = next(n for n in m.nodes if not n.device_id)
    assert (ap.name, ap.ip) == ("AP-1", "10.0.0.9")
    assert len({(n.x, n.y) for n in m.nodes}) == 3


def test_map_marks_ring_and_parallel_links():
    a = _sw("1", "10.0.0.1", [Neighbor(port="1", name="SW-2", remote_port="1"), Neighbor(port="2", name="SW-2", remote_port="2"), Neighbor(port="24", name="SW-3", remote_port="24")])
    b = _sw("2", "10.0.0.2", [Neighbor(port="1", name="SW-1", remote_port="1"), Neighbor(port="24", name="SW-3", remote_port="1")])
    m = build([a, b, _sw("3", "10.0.0.3")])
    assert sorted(k.text for k in m.links) == ["1 – 1, 2 – 2", "24 – 1", "24 – 24"]
    assert [k.tree for k in m.links].count(False) == 1


def test_same_hostname_is_not_guessed():
    a = _sw("1", "10.0.0.1", [Neighbor(port="1", name="Switch", remote_port="1")])
    b, c = _sw("2", "10.0.0.2"), _sw("3", "10.0.0.3")
    b[1].facts.hostname = c[1].facts.hostname = "Switch"
    m = build([a, b, c])
    assert m.node(m.links[0].b).device_id == ""


# --- web --------------------------------------------------------------------------------------------------------
from test_web import add, login, web  # noqa: E402,F401


def poll(web, url, sec=30):
    end = time.time() + sec
    while time.time() < end:
        t = web.get(url).text
        if "load delay:1s" not in t:
            return t
        time.sleep(0.1)
    raise AssertionError(t)


def test_pages_and_defaults(web):
    login(web)
    for u in ("/harita", "/uyarilar", "/oto-yedek", "/rapor", "/ayarlar"):
        assert web.get(u).status_code == 200
    assert "kapalı" in web.get("/uyarilar").text
    assert 'id="notify" value="1" >' in web.get("/ayarlar").text
    r = web.post("/ayarlar", data={"notify": "1", "notify_down": "1", "every": "5"})
    assert "Kaydedildi" in r.text and 'id="notify" value="1" checked' in r.text and '"5" selected' in r.text
    assert "yalnızca Windows" in web.post("/ayarlar/deneme").text
    assert "Saati 12:30" in web.post("/oto-yedek/ayar", data={"ne": "daily", "saat": "abc"}).text
    assert "Kaydedildi" in web.post("/oto-yedek/ayar", data={"ne": "daily", "saat": "03:15"}).text


def test_groups(web):
    login(web)
    i = add(web, fleet.cisco(), site="Otel <Şişli>")
    t = web.get("/").text
    assert 'data-site="Otel &lt;Şişli&gt;"' in t
    assert "Otel &lt;Şişli&gt;" in web.get("/rapor").text and "data-site-all" in web.get("/toplu").text
    assert 'value="Otel &lt;Şişli&gt;"' in web.get(f"/cihaz/{i}/duzenle").text


def test_port_jobs_and_watch(web, monkeypatch):
    from app.services import portjobs
    real = time.sleep
    monkeypatch.setattr(portjobs.time, "sleep", lambda s: real(min(s, 0.1)))
    login(web)
    i = add(web, fleet.procurve())
    web.post(f"/cihaz/{i}/baglan")
    card = web.get(f"/cihaz/{i}/port?ad=4").text
    assert "Kablo testi" in card and "Takılı cihazı yeniden başlat" in card and "Bu portu izle" in card
    f = web.get(f"/cihaz/{i}/port-isi", params={"tur": "poe", "ad": "4"}).text
    assert "no interface 4 power-over-ethernet" in f or "power" in f
    web.post(f"/cihaz/{i}/port-isi", data={"tur": "poe", "ad": "4", "sure": "5"})
    assert "Elektrik yeniden verildi" in poll(web, f"/cihaz/{i}/port-isi")
    assert web.post(f"/cihaz/{i}/port-isi/kapat").text == ""
    web.post(f"/cihaz/{i}/port-isi", data={"tur": "cable", "ad": "7"})
    t = poll(web, f"/cihaz/{i}/port-isi")
    assert "12 metre" in t and "Kopuk" in t
    assert "Bir işlem seçin" in web.post(f"/cihaz/{i}/port-isi", data={"tur": "x"}).text
    assert "Port bulunamadı" in web.post(f"/cihaz/{i}/port-isi", data={"tur": "poe", "ad": "yok"}).text
    assert "İzlemeyi bırak" in web.post(f"/cihaz/{i}/izle", data={"ad": "4"}).text
    assert "4" in web.svc.store.get(i).watch
    assert "Bu portu izle" in web.post(f"/cihaz/{i}/izle", data={"ad": "4"}).text


def test_dhcp_and_security_forms(web):
    login(web)
    i = add(web, fleet.cisco())
    t = web.post(f"/cihaz/{i}/baglan").text
    assert "Sahte DHCP koruması" in t
    assert "kimse IP alamaz" in web.post(f"/cihaz/{i}/dhcp-koruma", data={}).text
    up = list(web.svc.live(i).state.ports)[-1]
    r = web.post(f"/cihaz/{i}/dhcp-koruma", data={"guven": up}).text
    assert "ip dhcp snooping trust" in r
    port = list(web.svc.live(i).state.ports)[5]
    assert 'name="secure"' in web.get(f"/cihaz/{i}/port-ayar", params={"sec": port}).text
    r = web.post(f"/cihaz/{i}/port-ayar", data={"sec": port, "tek": "1", "text": "", "secure": "1", "mode": "access", "vlan": "1"}).text
    assert "switchport port-security" in r


def test_map_backup_and_report(web):
    login(web)
    i = add(web, fleet.cisco(), name="Depo")
    web.post(f"/cihaz/{i}/baglan")
    web.post("/harita")
    assert "<svg" in poll(web, "/harita/durum")
    web.post("/oto-yedek/simdi")
    assert "İlk yedek alındı" in poll(web, "/oto-yedek/durum")
    list(web.svc.live(i).state.ports)
    assert "En az bir switch" in web.post("/rapor", data={}).text
    web.post("/rapor", data={"device": i, "baslik": "Şube raporu", "firma": "ığüşöç A.Ş."})
    assert "Şube raporu hazır" in poll(web, "/rapor/durum")
    r = web.get("/rapor/indir.pdf")
    assert r.content.startswith(b"%PDF") and "sube-raporu-" in r.headers["content-disposition"]
    wb = load_workbook(io.BytesIO(web.get("/rapor/indir.xlsx").content))
    assert wb.sheetnames == ["Switch'ler", "Portlar", "VLAN'lar", "Bağlantılar"] and wb["Portlar"].max_row > 20
    assert "ığüşöç" in web.get("/rapor").text


def test_compare_backups(web):
    login(web)
    sim = fleet.cisco()
    i = add(web, sim)
    web.post(f"/cihaz/{i}/yedek")
    list(sim.running.ports.values())[2].description = "degisti"
    time.sleep(1.1)
    web.post(f"/cihaz/{i}/yedek")
    names = re.findall(rf"/cihaz/{i}/yedek/([^\"/]+)\">\d", web.get(f"/cihaz/{i}").text) or re.findall(rf"/yedek/([^\"/]+\.\w+)/indir", web.post(f"/cihaz/{i}/baglan").text)
    t = web.get(f"/cihaz/{i}/yedek/{names[0]}", params={"kiyas": names[1]}).text
    assert re.search(r'class="add">\+ +description degisti', t), t[-3000:]
    assert web.get(f"/cihaz/{i}/yedek/{names[0]}", params={"kiyas": "../../x"}).url.path == "/"


def test_traffic_json(web):
    login(web)
    i = add(web, fleet.procurve())
    assert web.get(f"/cihaz/{i}/trafik.json").json()["error"]
    web.post(f"/cihaz/{i}/baglan")
    web.app.state.live.every = 0.3
    assert until(lambda: web.get(f"/cihaz/{i}/trafik.json").json()["points"], 25)
    j = web.get(f"/cihaz/{i}/trafik.json", params={"ad": "24"}).json()
    assert j["port"] == "24" and len(j["ports"]) >= 9 and j["error"] == ""
    web.app.state.live.close()


def test_job_text_for_unsupported_brand(web):
    login(web)
    i = add(web, fleet.bdcom())
    web.post(f"/cihaz/{i}/baglan")
    assert "kablo testi komutu tanımlı değil" in web.get(f"/cihaz/{i}/port-isi", params={"tur": "cable", "ad": list(web.svc.live(i).state.ports)[0]}).text
    assert PortJobService


def test_card_buttons_do_not_cancel_the_reading(web):
    """hx-sync miras kalır: düğmeler kartın süren okumasını iptal edip "Okunuyor" yazısında bırakmasın."""
    login(web)
    i = add(web, fleet.procurve())
    web.post(f"/cihaz/{i}/baglan")
    assert '<div class="actions" hx-sync="this:queue all">' in web.get(f"/cihaz/{i}/port?ad=4").text
