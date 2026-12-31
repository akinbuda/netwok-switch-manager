"""Web katmanı: erişim koruması, form doğrulama, bağlanma ve önizleme."""
from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from app.core.credentials import MemoryCredentials
from app.core.logging_setup import setup_logging
from app.core.paths import DataPaths
from app.core.store import DeviceStore
from app.drivers.registry import Registry
from app.services.backups import BackupStore
from app.services.changes import ChangeService
from app.services.devices import DeviceService
from app.simulator import fleet
from app.simulator.server import SimServer
from app.web.server import create_app


@pytest.fixture
def office(tmp_path):
    """Sahte ağ kartı ve modemleri olan web arayüzü."""
    from app.simulator.netlab import SimLab

    lab = SimLab()
    yield make_web(tmp_path, lab=lab)
    lab.close()


@pytest.fixture
def web(tmp_path):
    return make_web(tmp_path)


def make_web(tmp_path, **kw):
    paths = DataPaths(tmp_path)
    setup_logging(paths.log_file)
    svc = DeviceService(paths, DeviceStore(paths.db), MemoryCredentials(), Registry())
    ch = ChangeService(svc, BackupStore(paths.backups), simulation=True)
    ch.reconnect_seconds = 1
    c = TestClient(create_app(svc, "anahtar-123", changes=ch, **kw), base_url="http://127.0.0.1:9")
    c.svc = svc
    return c


def login(c):
    assert c.get("/giris?anahtar=anahtar-123").status_code == 200


def add(c, sim, **kw):
    srv = SimServer(sim, kw.get("protocol", "ssh"))
    data = dict(name="Test", host=srv.host, port=srv.port, protocol="ssh", profile_id=sim.kind, username="admin", password=sim.password) | kw
    r = c.post("/cihaz/yeni", data=data)
    assert r.status_code == 200, r.text
    return c.svc.store.list()[0].id


def test_access_is_protected(web):
    assert web.get("/").status_code == 403
    assert web.get("/giris?anahtar=yanlis").status_code == 403
    login(web)
    assert web.get("/").status_code == 200
    assert web.get("/", headers={"host": "kotu.example:9"}).status_code == 400
    assert web.post("/cihaz/yeni", data={}, headers={"origin": "http://kotu.example"}).status_code == 403
    assert web.get("/cihaz/olmayan").url.path == "/"


def test_browser_forms_are_not_blocked(web):
    """no-referrer ilkesinde tarayıcı form gönderirken 'Origin: null' yazar ve koruma formu reddeder."""
    login(web)
    assert web.get("/").headers["referrer-policy"] == "same-origin"
    ok = {"origin": "http://127.0.0.1:9"}
    assert web.post("/cihaz/yeni", data={"name": ""}, headers=ok).status_code == 422
    assert web.post("/cihaz/yeni", data={"name": ""}, headers={"origin": "null"}).status_code == 403


def test_form_errors_are_turkish(web):
    login(web)
    r = web.post("/cihaz/yeni", data=dict(name="", host="a b;c", port="99999", protocol="ssh", profile_id="huawei", username="x", password="p"))
    assert r.status_code == 422
    assert "Ad: boş bırakılamaz." in r.text and "geçerli bir IP adresi" in r.text and "aralığın üstünde" in r.text
    r = web.post("/cihaz/yeni", data=dict(name="x", host="1.1.1.1", port="23", protocol="telnet", profile_id="aruba_aoscx", username="x", password="p"))
    assert r.status_code == 422 and "Telnet desteklenmiyor" in r.text
    assert web.svc.store.list() == []


def test_draft_apply_save_and_no_password_leak(web, tmp_path):
    login(web)
    sim = fleet.bdcom()
    i = add(web, sim)
    u = f"/cihaz/{i}"
    ask = dict(kind="port_access", port="GigaEthernet0/1", vlan="10")
    assert "Önce Bağlan" in web.post(u + "/degisiklik", data=ask).text
    r = web.post(u + "/baglan")
    assert "SAHA-SW1" in r.text and "GigaEthernet0/24" in r.text and "0A1B2C3D4E5F" not in r.text
    sim.history.clear()
    assert "switchport pvid 10" in web.post(u + "/degisiklik", data=ask).text
    web.post(u + "/lehce", data={"access_vlan_cmd": "access_vlan"})
    web.post(u + "/degisiklik/cikar", data={"sira": ""})
    assert "switchport access vlan 10" in web.post(u + "/degisiklik", data=ask).text
    web.post(u + "/lehce", data={})
    assert "Cihazda bu VLAN yok" in web.post(u + "/degisiklik", data=ask | {"vlan": "99"}).text
    r = web.post(u + "/temel", data=dict(hostname="kötü ad", username="yeni", password="Gizli12345", password2="baska"))
    assert "iki alan aynı değil" in r.text and "İngilizce harf" in r.text
    r = web.post(u + "/temel", data=dict(hostname="WEB-SW", username="yeni", password="Gizli12345", password2="Gizli12345", ssh="1"))
    assert "Bekleyen değişiklikler (4)" in r.text and "Gizli12345" not in r.text and "ip sshd enable" in r.text
    assert sim.history == []  # önizleme cihaza hiçbir şey göndermez
    assert web.post(u + "/uygula", data={"onay": "yanlis"}).text.count("Hiçbir şey gönderilmedi") == 1
    r = web.post(u + "/uygula", data={"onay": re.search(r'name="onay" value="(\w+)"', web.get(u).text)[1]})
    assert "yeniden bağlanılarak doğrulandı" in r.text and "Kalıcı kaydet" in r.text and sim.save_count == 0
    assert "Kalıcı kaydedilmedi" in web.get("/").text
    assert "Kalıcı kaydedildi" in web.post(u + "/kaydet").text and sim.save_count == 1
    name = re.search(r"yedek/([\w\-.]+_degisiklik-oncesi\.cfg)", web.get(u).text)[1]
    r = web.get(f"{u}/yedek/{name}")
    assert "WEB-SW" in r.text and "0A1B2C3D4E5F" not in r.text
    assert "0A1B2C3D4E5F" in web.get(f"{u}/yedek/{name}/indir").text
    assert web.get(f"{u}/yedek/..%2f..%2fcihazlar.db/indir").status_code in (200, 404)
    assert b"SQLite" not in web.get(f"{u}/yedek/..%2f..%2fcihazlar.db/indir").content
    everything = b"".join(p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())
    assert sim.password.encode() not in everything and b"Gizli12345" not in everything


def test_management_ip_form(web):
    login(web)
    sim = fleet.huawei()
    i = add(web, sim)
    u = f"/cihaz/{i}"
    web.post(u + "/baglan")
    form = dict(vlan="1", ip="127.0.14.60", prefix="24", gateway="10.0.0.1")
    assert "Ağ geçidi aynı alt ağda" in web.post(u + "/yonetim-ip", data=form).text
    assert "geçerli bir IPv4" in web.post(u + "/yonetim-ip", data=form | {"ip": "300.1.1.1"}).text
    r = web.post(u + "/yonetim-ip", data=form | {"ip": "10.9.9.9", "gateway": ""})
    assert "hiçbir ağ kartı" in r.text
    r = web.post(u + "/uygula", data={"onay": re.search(r'name="onay" value="(\w+)"', r.text)[1]})
    assert "değişiklik kaydedilmedi" in r.text and "tekrar dene" in r.text and 'kaydet"' not in r.text


def test_wrong_password_then_fix(web):
    login(web)
    sim = fleet.huawei()
    i = add(web, sim, password="yanlis")
    assert re.search(r'class="badge auth">Yetki hatası', web.post(f"/cihaz/{i}/dene").text)
    d = web.svc.store.get(i)
    form = dict(name="Yeni ad", host=d.host, port=d.port, protocol="ssh", profile_id="huawei", username="admin")
    web.post(f"/cihaz/{i}/duzenle", data=form | {"password": sim.password})
    assert "badge connected" in web.post(f"/cihaz/{i}/dene").text
    web.post(f"/cihaz/{i}/duzenle", data=form | {"password": ""})  # boş = koru
    assert "badge connected" in web.post(f"/cihaz/{i}/dene").text
    web.post(f"/cihaz/{i}/sil")
    assert web.svc.store.list() == [] and web.svc.creds.get(i) is None


@pytest.mark.parametrize("path", ["/", "/cihaz/yeni", "/markalar", "/kayitlar"])
def test_pages_render(web, path):
    login(web)
    assert web.get(path).status_code == 200


def test_close_button_only_without_window(web):
    login(web)
    assert "Uygulamayı kapat" not in web.get("/").text and web.post("/kapat").url.path == "/"
    web.app.state.can_close = True
    assert "Uygulamayı kapat" in web.get("/").text and "Uygulama kapanıyor" in web.post("/kapat").text


def test_package_self_check(tmp_path):
    """Paketleme denetimi kaynak koddan da geçmeli; eksik parça hatası bildirilmeli."""
    from app import selfcheck

    assert selfcheck.run(tmp_path / "r.txt") == 0, (tmp_path / "r.txt").read_text("utf-8-sig")
    selfcheck.CHECKS.append(("x", lambda: 1 / 0))
    try:
        assert selfcheck.run(tmp_path / "r.txt") == 1 and "1 HATA" in (tmp_path / "r.txt").read_text("utf-8-sig")
    finally:
        selfcheck.CHECKS.pop()
