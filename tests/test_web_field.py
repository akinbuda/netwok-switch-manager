"""4. aşama sayfaları: teşhis, dışa/içe aktarma, port profilleri, toplu işlem, salt okunur markalar."""
from __future__ import annotations

import io
import re
import time

from openpyxl import load_workbook

from app.core.models import Device, DeviceState, Facts, Port, PortMode, Protocol
from app.services.devices import Live
from app.simulator import fleet
from test_web import add, login, web  # noqa: F401


def poll(c, url, busy):
    end = time.monotonic() + 30
    while busy in (r := c.get(url)).text:
        assert time.monotonic() < end, r.text
        time.sleep(0.05)
    return r.text


def test_field_pages(web):  # noqa: F811
    login(web)
    i = add(web, fleet.cisco())
    assert "Bağlan" in web.get(f"/cihaz/{i}").text
    web.post(f"/cihaz/{i}/baglan")
    body = web.post(f"/cihaz/{i}/teshis").text
    assert "Port hataları" in body and "GigabitEthernet1/0/4" in body and "1498" in body
    mac = re.search(r"44:19:b6:[0-9a-f:]{8}", body)[0]
    assert "en az son 4" in web.post("/teshis/mac", data={"mac": "zz"}).text
    web.post("/teshis/mac", data={"mac": mac.replace(":", "-")})
    out = poll(web, "/teshis/mac", "Aranıyor")
    assert "Bu porta takılı" in out and f"/cihaz/{i}#port=GigabitEthernet1/0/4" in out
    assert "boş bırakılamaz" in web.post("/teshis/snmp", data={"range": "127.0.0.1", "community": ""}).text
    assert "Simülasyon" in web.post("/teshis/snmp", data={"range": "10.0.0.1", "community": "x"}).text
    assert 'value="10.1.1.1"' in web.get("/cihaz/yeni?host=10.1.1.1&name=%3Cb%3E&profile_id=bdcom").text and "<b>" not in web.get("/cihaz/yeni?name=%3Cb%3E").text


def test_exports(web):  # noqa: F811
    login(web)
    i = add(web, fleet.cisco())
    web.post(f"/cihaz/{i}/baglan")
    r = web.get("/disa-aktar/envanter.xlsx")
    ws = load_workbook(io.BytesIO(r.content)).active
    row = dict(zip([c.value for c in ws[1]], [c.value for c in ws[2]]))
    assert row["Marka"] == "Cisco" and row["Model"] == "WS-C2960X-24PS-L" and row["Seri no"].startswith("SIM") and row["MAC adresi"].startswith("00:e0:fc")
    assert "attachment" in r.headers["content-disposition"]
    assert "GigabitEthernet1/0/4;Kamera-Giris;20;" in web.get(f"/disa-aktar/portlar.csv?cihaz={i}").content.decode("utf-8-sig")
    assert web.get("/disa-aktar/envanter.exe").url.path == "/"


def test_port_profile_goes_through_preview(web):  # noqa: F811
    login(web)
    sim = fleet.huawei()
    i = add(web, sim)
    u = f"/cihaz/{i}"
    web.post(u + "/baglan")
    r = web.post(u + "/profil", data={"profile": "ip-kamera", "ports": "GE0/0/9, GigabitEthernet0/0/10", "vlan": ""})
    assert "VLAN numarası girin" in r.text
    assert "portu yok" in web.post(u + "/profil", data={"profile": "ip-kamera", "ports": "GE9/9/9", "vlan": "20"}).text
    r = web.post(u + "/profil", data={"profile": "ip-kamera", "ports": "GE0/0/9, GigabitEthernet0/0/10", "vlan": "20"})
    assert "port default vlan 20" in r.text and sim.running.ports["GigabitEthernet0/0/9"].access == 1
    digest = re.search(r'name="onay" value="(\w+)"', r.text)[1]
    assert "Kalıcı kaydet" in web.post(u + "/uygula", data={"onay": digest}).text
    assert sim.running.ports["GigabitEthernet0/0/10"].access == 20
    r = web.post("/port-profilleri", data={"name": "Yazıcı Odası", "mode": "access", "vlan": "30", "description": "Yazıcı"})
    assert r.status_code == 200 and "Yazıcı Odası" in r.text
    assert web.post("/port-profilleri", data={"name": "Boş", "mode": "keep"}).status_code == 422
    assert 'value="yazici-odasi"' in web.get(u).text
    assert "Yazıcı Odası" not in web.post("/port-profilleri/yazici-odasi/sil").text


def job_url(r):
    assert "/toplu/is/" in r.url.path, r.text
    return r.url.path


def test_bulk_from_file_to_done(web):  # noqa: F811
    login(web)
    a, b = fleet.huawei(), fleet.cisco()
    ia, ib = add(web, a, name="Bir"), None
    add(web, b, name="Iki")
    csv = "Cihaz;Port;Açıklama;VLAN\nBir;GE0/0/9;Muhasebe;20\nIki;Gi1/0/9;Muhasebe;20\n"
    bad = web.post("/toplu/dosya", files={"file": ("p.csv", (csv + "Uc;1;x;1\n").encode())})
    assert bad.status_code == 422 and "Satır 4" in bad.text
    u = job_url(web.post("/toplu/dosya", files={"file": ("p.csv", csv.encode())}))
    body = poll(web, u + "/durum", "Cihazlar okunuyor")
    assert "port default vlan 20" in body and "switchport access vlan 20" in body
    web.post(u + "/basla", data={"canary": ia})
    body = poll(web, u + "/durum", "hx-trigger")
    assert "kaydet ve kalan 1 cihaza uygula" in body
    assert b.running.ports["GigabitEthernet1/0/9"].access == 1 and a.save_count == 0
    web.post(u + "/onayla")
    assert "2 cihaz tamamlandı" in poll(web, u + "/durum", "hx-trigger")
    assert b.startup.ports["GigabitEthernet1/0/9"].description == "Muhasebe" and a.save_count == 1
    assert "sürdürülemez" in web.post(u + "/onayla").text and web.get("/toplu/is/yok").url.path == "/toplu"
    del ib


def test_bulk_forms_and_templates(web):  # noqa: F811
    login(web)
    i = add(web, fleet.cisco())
    r = web.post("/toplu/ortak", data={"ntp": "999", "username": "ali", "password": "a", "password2": "b"})
    assert r.status_code == 422 and "geçerli bir IPv4" in r.text and "aynı değil" in r.text and "En az bir cihaz" in r.text
    u = job_url(web.post("/toplu/ortak", data={"username": "yedekci", "password": "Gizli12345", "password2": "Gizli12345", "device": i}))
    assert "Gizli12345" not in poll(web, u + "/durum", "Cihazlar okunuyor")
    assert "konum" in web.get("/toplu/sablon?sablon=cisco-snmp").text and "uygun" in web.get("/toplu/sablon?sablon=huawei-snmp").text
    assert web.post("/toplu/sablon", data={"sablon": "cisco-snmp", "device": i, "d_konum": "", "d_topluluk": "x"}).status_code == 422
    u = job_url(web.post("/toplu/sablon", data={"sablon": "cisco-snmp", "device": i, "d_konum": "Depo", "d_topluluk": "okuma"}))
    assert "snmp-server location Depo" in poll(web, u + "/durum", "Cihazlar okunuyor")
    assert web.post("/sablonlar", data={"name": "x", "body": "{% for %}", "profiles": "huawei"}).status_code == 422
    assert "Deneme" in web.post("/sablonlar", data={"name": "Deneme", "body": "vlan 5", "profiles": ["huawei", "bdcom"]}).text


def test_read_only_brand_has_no_settings(web):  # noqa: F811
    login(web)
    web.svc.store.save(Device(id="a" * 32, name="Mik", host="127.0.0.1", port=22, protocol=Protocol.SSH, profile_id="mikrotik", username="a"))
    web.svc.set_live("a" * 32, Live(state=DeviceState(facts=Facts(model="CRS"), ports={"ether1": Port(name="ether1", mode=PortMode.ACCESS, pvid=1)})))
    t = web.get("/cihaz/" + "a" * 32).text
    assert "salt okunur desteklenir" in t and "VLAN ekle" not in t and "Seçili portları düzenle" not in t and "/kurulum/" not in t and "tab-diag" in t
    assert "Listeye eklenmedi" in web.post("/cihaz/" + "a" * 32 + "/degisiklik", data={"kind": "port_admin", "port": "ether1", "enabled": "false"}).text
    assert "Mik" not in web.get("/toplu").text


def test_community_is_kept_in_vault_only(web, tmp_path):  # noqa: F811
    login(web)
    i = add(web, fleet.cisco(), community="gizli-topluluk")
    assert web.svc.community(web.svc.store.get(i)) == "gizli-topluluk"
    assert "gizli-topluluk" not in web.get(f"/cihaz/{i}/duzenle").text
    assert not any(b"gizli-topluluk" in p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())
