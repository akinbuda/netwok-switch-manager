"""Porta takılı kameranın IP'sini görme ve değiştirme."""
from __future__ import annotations

import base64
import hashlib
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import pytest

from app.core.errors import AppError
from app.core.intents import ManagementIp
from app.discovery.whois import Clues, Identity
from app.services.deviceip import IpChanger
from app.services.portwho import PortWho
from app.simulator import fleet
from app.transport import camera
from app.transport.camera import Dahua, Dropped, Http, Isapi, Net, NotHere, Onvif, WrongLogin
from test_web import add, login, web  # noqa: F401

MAC, OTHER = "44:19:b6:01:02:03", "44:19:b6:01:02:99"
ISAPI = ('<?xml version="1.0" encoding="UTF-8"?><IPAddress version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema"><ipVersion>dual</ipVersion><addressingType>static</addressingType>'
         '<ipAddress>127.0.0.1</ipAddress><subnetMask>255.255.255.0</subnetMask><ipv6Address>::</ipv6Address><DefaultGateway><ipAddress>127.0.0.9</ipAddress></DefaultGateway>'
         '<PrimaryDNS><ipAddress>8.8.8.8</ipAddress></PrimaryDNS></IPAddress>')


class Cam:
    """Şifre özetini gerçekten denetleyen sahte kamera."""

    def __init__(self, kind):
        self.kind, self.tries, self.doc, self.log, self.answer = kind, 0, ISAPI, [], "1"
        self.dahua = {"DefaultInterface": "eth0", "eth0.IPAddress": "127.0.0.1", "eth0.SubnetMask": "255.255.255.0", "eth0.DefaultGateway": "127.0.0.9", "eth0.DhcpEnable": "false"}
        cam = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): ...

            def go(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                status, data = cam.onvif(body) if cam.kind == "onvif" and "/onvif/" in self.path else cam.http(self, body)
                self.send_response(status)
                if status == 401 and cam.kind != "onvif":
                    self.send_header("WWW-Authenticate", 'Digest qop="auth", realm="IP Camera(1)", nonce="abc", stale="FALSE"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data.encode())
            do_GET = do_PUT = do_POST = go
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]

    def http(self, r, body):
        auth = r.headers.get("Authorization", "")
        if not auth:
            return 401, ""
        v = {k: a or b for k, a, b in re.findall(r'(\w+)=(?:"([^"]*)"|([^\s,]+))', auth)}
        h = lambda t: hashlib.md5(t.encode()).hexdigest()  # noqa: E731
        want = h(f"{h('admin:IP Camera(1):s:ifre<1>')}:abc:{v['nc']}:{v['cnonce']}:auth:{h(r.command + ':' + r.path)}")
        if v["response"] != want or v["uri"] != r.path:
            self.tries += 1
            return 401, ""
        u = urlsplit(r.path)
        self.log.append((r.command, r.path))
        if self.kind == "hik" and u.path == Isapi.PATH:
            if r.command == "PUT":
                self.doc = body
                return 200, f"<ResponseStatus><statusCode>{self.answer}</statusCode><subStatusCode>x</subStatusCode></ResponseStatus>"
            return 200, self.doc
        if self.kind == "dahua" and u.path == "/cgi-bin/configManager.cgi":
            q = dict(parse_qsl(u.query))
            if q["action"] == "getConfig":
                return 200, "".join(f"table.Network.{k}={x}\r\n" for k, x in self.dahua.items())
            self.dahua |= {k.removeprefix("Network."): x for k, x in q.items() if k != "action"}
            return 200, "OK\r\n"
        return 404, ""

    def onvif(self, body):
        wrap = lambda t, s=200: (s, f'<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="d" xmlns:tt="s"><e:Body>{t}</e:Body></e:Envelope>')  # noqa: E731
        if "GetSystemDateAndTime" in body:  # saati iki yıl geri
            return wrap("<tds:R><tt:UTCDateTime><tt:Time><tt:Hour>1</tt:Hour><tt:Minute>2</tt:Minute><tt:Second>3</tt:Second></tt:Time><tt:Date><tt:Year>2024</tt:Year><tt:Month>5</tt:Month><tt:Day>6</tt:Day></tt:Date></tt:UTCDateTime></tds:R>")
        g = lambda k: re.search(rf"<\w+:{k}[^>]*>([^<]*)<", body)[1]  # noqa: E731
        want = base64.b64encode(hashlib.sha1(base64.b64decode(g("Nonce")) + g("Created").encode() + b"s:ifre<1>").digest()).decode()
        if g("Password") != want or not g("Created").startswith("2024-05-06T01:0"):
            self.tries += 1
            return wrap("<e:Fault><e:Code><e:Subcode><e:Value>ter:NotAuthorized</e:Value></e:Subcode></e:Code></e:Fault>", 401)
        self.log.append(body[body.index("Body>") + 5:body.index("</s:Body")])
        if "SetNetworkInterfaces" in body:
            return wrap("<tds:R><tds:RebootNeeded>true</tds:RebootNeeded></tds:R>")
        if "GetNetworkInterfaces" in body:
            return wrap('<tds:R><tds:NetworkInterfaces token="lo"><tt:IPv4><tt:Config><tt:Manual><tt:Address>10.0.0.1</tt:Address><tt:PrefixLength>8</tt:PrefixLength></tt:Manual><tt:DHCP>false</tt:DHCP></tt:Config></tt:IPv4></tds:NetworkInterfaces>'
                        '<tds:NetworkInterfaces token="eth&amp;0"><tt:IPv4><tt:Config><tt:Manual><tt:Address>127.0.0.1</tt:Address><tt:PrefixLength>24</tt:PrefixLength></tt:Manual><tt:DHCP>false</tt:DHCP></tt:Config></tt:IPv4></tds:NetworkInterfaces></tds:R>')
        return wrap("<tds:R><tds:NetworkGateway><tds:IPv4Address>127.0.0.9</tds:IPv4Address></tds:NetworkGateway></tds:R>")


@pytest.fixture
def cam(monkeypatch):
    made = []
    monkeypatch.setattr(camera, "onvif_reply", lambda ip: "")

    def make(kind):
        made.append(Cam(kind))
        return made[-1]
    yield make
    for c in made:
        c.srv.shutdown()
        c.srv.server_close()


NEW = Net("127.0.0.77", 25, "127.0.0.5")


def test_hikvision_keeps_every_other_setting(cam):
    c = cam("hik")
    way, now = camera.connect("127.0.0.1", "admin", "s:ifre<1>", "Hikvision", c.port)
    assert isinstance(way, Isapi) and now == Net("127.0.0.1", 24, "127.0.0.9")
    assert way.write(NEW, now) is False
    want = ISAPI.replace("<ipAddress>127.0.0.1<", "<ipAddress>127.0.0.77<").replace("255.255.255.0", "255.255.255.128").replace("127.0.0.9", "127.0.0.5")
    assert c.doc == want
    c.answer = "7"
    assert way.write(Net("127.0.0.1", 24, "", True), now) is True and "<addressingType>dynamic<" in c.doc and ">127.0.0.1<" in c.doc
    c.answer = "6"
    with pytest.raises(AppError, match="kabul etmedi"):
        way.write(NEW, now)


def test_dahua(cam):
    c = cam("dahua")
    way, now = camera.connect("127.0.0.1", "admin", "s:ifre<1>", "Dahua", c.port)
    assert isinstance(way, Dahua) and now == Net("127.0.0.1", 24, "127.0.0.9")
    assert way.write(NEW, now) is False
    assert (c.dahua["eth0.IPAddress"], c.dahua["eth0.SubnetMask"], c.dahua["eth0.DefaultGateway"]) == ("127.0.0.77", "255.255.255.128", "127.0.0.5")


def test_onvif_with_a_wrong_clock(cam):
    c = cam("onvif")
    way = Onvif(Http("127.0.0.1", c.port, "admin", "s:ifre<1>"))
    now = way.read()
    assert now == Net("127.0.0.1", 24, "127.0.0.9") and way.token == "eth&0"
    assert way.write(NEW, now) is True
    assert [re.match(r"<t:(\w+)", x)[1] for x in c.log[2:]] == ["SetNetworkDefaultGateway", "SetNetworkInterfaces"] and "eth&amp;0" in c.log[-1] and "<c:PrefixLength>25<" in c.log[-1]


@pytest.mark.parametrize("kind,brand", [("hik", "Hikvision"), ("dahua", "Dahua"), ("onvif", "Axis")])
def test_wrong_password_is_tried_once(cam, kind, brand):
    """Kamera birkaç yanlış denemede kilitlenir."""
    c = cam(kind)
    with pytest.raises(WrongLogin):
        camera.connect("127.0.0.1", "admin", "yanlis", brand, c.port)
    assert c.tries == 1 and not c.log


def test_device_without_any_way(cam):
    with pytest.raises(AppError, match="değiştirilemiyor"):
        camera.connect("127.0.0.1", "admin", "s:ifre<1>", "Axis", cam("none").port)
    with pytest.raises(NotHere):
        camera._xml(b'<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>')


class Fake(camera.Way):
    name = "Sahte"

    def __init__(self, world, mode=""):
        self.w, self.mode, self.wrote, self.boots = world, mode, [], 0

    def read(self):
        return self.w["now"]

    def write(self, new, now):
        self.wrote.append(new)
        if self.mode == "reboot":
            return True
        self.move(new)
        if self.mode == "drop":
            raise Dropped("koptu")
        return False

    def move(self, new):
        for ip in [i for i, m in self.w["arp"].items() if m == MAC]:
            del self.w["arp"][ip]
        if self.mode != "lost":
            self.w["arp"]["192.168.1.200" if new.dhcp else new.ip] = MAC

    def reboot(self):
        self.boots += 1
        self.move(self.wrote[-1])


@pytest.fixture
def ch():
    world = {"now": Net("192.168.1.64", 24, "192.168.1.1"), "arp": {"192.168.1.64": MAC, "192.168.1.70": OTHER}}
    who = PortWho(list, ask=lambda ip, mac: Clues(), arp=lambda: world["arp"], stir=lambda: None, nets=lambda: ["192.168.1.0/24"])
    way = Fake(world)
    c = IpChanger(who, opener=lambda ip, u, p, b: (way, world["now"]), touch=lambda ips: None, seconds=0.3)
    c.way, c.world = way, world
    c.cam = Identity(MAC, "192.168.1.64", "IP kamera", "Hikvision", settable=True)
    return c


def want(ip="192.168.1.80", gw=None):
    return ManagementIp(address=f"{ip}/24", gateway=gw)


def finish(c, job):
    end = time.time() + 5
    while job.busy and time.time() < end:
        time.sleep(0.02)
    return job


def test_nothing_is_written_before_approval_and_password_is_forgotten(ch):
    job = ch.prepare(ch.cam, "admin", "x", want())
    assert not ch.way.wrote and job.new == Net("192.168.1.80", 24, "192.168.1.1") and any("NVR" in w for w in job.warnings)
    with pytest.raises(AppError):
        ch.apply(MAC, "baska")
    finish(ch, ch.apply(MAC, job.id))
    assert job.stage == "ok" and "192.168.1.80" in job.text and ch.way.wrote == [job.new] and job.way is None
    with pytest.raises(AppError):
        ch.apply(MAC, job.id)  # aynı onay iki kez kullanılmaz


def test_taken_address_and_moved_device_are_refused(ch):
    with pytest.raises(AppError, match="başka bir cihaz"):
        ch.prepare(ch.cam, "admin", "x", want("192.168.1.70"))
    with pytest.raises(AppError, match="zaten"):
        ch.prepare(ch.cam, "admin", "x", want("192.168.1.64"))
    assert any("ağında değil" in w for w in ch.prepare(ch.cam, "admin", "x", want("10.0.0.5")).warnings)
    ch.world["arp"]["192.168.1.64"] = OTHER
    with pytest.raises(AppError, match="artık bu cihaz yok"):
        ch.prepare(ch.cam, "admin", "x", want())
    ch.world["arp"]["192.168.1.64"] = MAC
    ch.world["now"] = Net("192.168.1.65", 24)
    with pytest.raises(AppError, match="uyuşmuyor"):
        ch.prepare(ch.cam, "admin", "x", want())


def test_change_after_preview_stops_it(ch):
    job = ch.prepare(ch.cam, "admin", "x", want())
    ch.world["now"] = Net("192.168.1.64", 24, "192.168.1.2")
    assert finish(ch, ch.apply(MAC, job.id)).stage == "failed" and not ch.way.wrote


@pytest.mark.parametrize("mode,stage", [("drop", "ok"), ("lost", "unsure")])
def test_result_is_checked_by_mac(ch, mode, stage):
    ch.way.mode = mode
    job = ch.prepare(ch.cam, "admin", "x", want())
    assert finish(ch, ch.apply(MAC, job.id)).stage == stage


def test_reboot_needs_its_own_approval(ch):
    ch.way.mode = "reboot"
    job = ch.prepare(ch.cam, "admin", "x", want())
    assert finish(ch, ch.apply(MAC, job.id)).stage == "reboot" and not ch.way.boots
    assert finish(ch, ch.reboot(MAC, job.id)).stage == "ok" and ch.way.boots == 1


def test_dhcp_is_found_by_mac(ch):
    job = ch.prepare(ch.cam, "admin", "x", None)
    assert finish(ch, ch.apply(MAC, job.id)).stage == "ok" and "192.168.1.200" in job.text


def test_pages(web):  # noqa: F811
    login(web)
    i = add(web, fleet.procurve())
    web.post(f"/cihaz/{i}/baglan")
    web.post(f"/cihaz/{i}/takililar")
    end = time.time() + 10
    while "load delay" in (t := web.get(f"/cihaz/{i}/takililar").text) and time.time() < end:
        time.sleep(0.1)
    assert "Hikvision DS-2CD1043G0-I" in t and "192.168.20." in t and "MUHASEBE" in t and "sini değiştir" in t
    mac = re.search(r"44:19:b6:\S\S:\S\S:\S\S", t)[0]
    pc = re.search(r"f8:b1:56:\S\S:\S\S:\S\S", t)[0]
    assert "değiştirilemiyor" in web.get(f"/takili-ip?mac={pc}").text
    assert 'name="sifre"' in web.get(f"/takili-ip?mac={mac}").text
    form = {"mac": mac, "nasil": "sabit", "ip": "192.168.20.240", "maske": "24", "kullanici": "admin", "sifre": "yanlis-sifre"}
    bad = web.post("/takili-ip", data=form).text
    assert "kabul edilmedi" in bad and "yanlis-sifre" not in bad and "192.168.20.240" in bad
    assert "notice bad" in web.post("/takili-ip", data=form | {"ip": "abc"}).text
    t = web.post("/takili-ip", data=form | {"sifre": "admin"}).text
    assert "Onaylayın" in t and "192.168.20.240/24" in t
    job = re.search(r'"job": "(\w+)"', t)[1]
    web.post("/takili-ip/uygula", data={"mac": mac, "job": job})
    end = time.time() + 6
    while "Yazılıyor" in (t := web.get(f"/takili-ip?mac={mac}").text) and time.time() < end:
        time.sleep(0.1)
    assert "IP adresi değişti" in t and "192.168.20.240" in t, t
    log = web.svc.paths.log_file.read_text(encoding="utf-8")
    assert "Takılı cihazın IP'si değiştiriliyor" in log and "yanlis-sifre" not in log
