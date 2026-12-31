"""IP kamera ve kayıt cihazının ağ ayarı: Hikvision ISAPI, Dahua CGI ve ortak ONVIF.

Şifre yalnızca özet (digest) olarak gider. Yazmadan önce ayar okunur; okunan adres bağlanılan adres değilse yazılmaz.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import os
import re
import socket
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv4Network
from typing import Optional
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

from ..core.errors import AppError
from ..discovery.whois import onvif_reply

WAIT = 6.0


class NotHere(Exception):
    """Cihaz bu yöntemi desteklemiyor; sıradaki denenir."""


class Dropped(Exception):
    """Yazma isteğinden sonra bağlantı koptu: adres değişmiş olabilir."""


class WrongLogin(AppError):
    title = "Kullanıcı adı veya şifre kabul edilmedi"
    hint = "Kameranın kendi web arayüzüne girdiğiniz bilgileri yazın. Art arda yanlış denemede kamera sizi 30 dakika kilitleyebilir."


@dataclass(frozen=True)
class Net:
    ip: str
    prefix: int
    gateway: str = ""
    dhcp: bool = False

    @property
    def text(self) -> str:
        return ("DHCP, şu an " if self.dhcp else "") + f"{self.ip}/{self.prefix}" + (f", ağ geçidi {self.gateway}" if self.gateway else "")

    @property
    def mask(self) -> str:
        return str(IPv4Network(f"0.0.0.0/{self.prefix}").netmask)


def _prefix(mask: str) -> int:
    return IPv4Network(f"0.0.0.0/{mask}").prefixlen


def _xml(text: bytes) -> ET.Element:
    if b"<!DOCTYPE" in text[:2000] or b"<!ENTITY" in text:
        raise NotHere("beklenmeyen yanıt")
    try:
        return ET.fromstring(text)
    except ET.ParseError as e:
        raise NotHere("beklenmeyen yanıt") from e


def _find(root: ET.Element, *path: str) -> Optional[ET.Element]:
    """Ad alanına bakmadan iç içe arar."""
    cur: Optional[ET.Element] = root
    for name in path:
        cur = next((e for e in (cur.iter() if cur is not None else ()) if e is not cur and e.tag.rsplit("}", 1)[-1] == name), None)
    return cur


def _text(root: ET.Element, *path: str) -> str:
    e = _find(root, *path)
    return (e.text or "").strip() if e is not None else ""


class Http:
    def __init__(self, ip: str, port: int, user: str, password: str) -> None:
        self.ip, self.port, self.user, self.password = ip, port, user, password
        self._digest: dict[str, str] = {}
        self._count = 0

    def _header(self, method: str, path: str) -> str:
        d = self._digest
        self._count += 1
        nc, cnonce = f"{self._count:08x}", os.urandom(8).hex()
        algo = hashlib.sha256 if d.get("algorithm", "").upper().startswith("SHA-256") else hashlib.md5
        h = lambda t: algo(t.encode()).hexdigest()  # noqa: E731
        a1, a2 = h(f"{self.user}:{d.get('realm', '')}:{self.password}"), h(f"{method}:{path}")
        qop = "auth" if "auth" in re.split(r"[,\s]+", d.get("qop", "")) else ""
        r = h(f"{a1}:{d['nonce']}:{nc}:{cnonce}:auth:{a2}") if qop else h(f"{a1}:{d['nonce']}:{a2}")
        out = f'Digest username="{self.user}", realm="{d.get("realm", "")}", nonce="{d["nonce"]}", uri="{path}", response="{r}"'
        out += f", qop=auth, nc={nc}, cnonce=\"{cnonce}\"" if qop else ""
        out += f', opaque="{d["opaque"]}"' if "opaque" in d else ""
        return out + (f", algorithm={d['algorithm']}" if "algorithm" in d else "")

    def ask(self, method: str, path: str, body: bytes = b"", kind: str = "application/xml", login: bool = True) -> tuple[int, bytes]:
        for again in (False, True):
            c = http.client.HTTPConnection(self.ip, self.port, timeout=WAIT)
            sent = False
            try:
                head = {"Content-Type": kind, "Connection": "close"}
                if self._digest:
                    head["Authorization"] = self._header(method, path)
                c.request(method, path, body or None, head)
                sent = True
                r = c.getresponse()
                data = r.read(300_000)
            except (OSError, http.client.HTTPException) as e:
                if sent and (self._digest or not login):
                    raise Dropped(str(e)) from e
                raise NotHere(str(e)) from e
            finally:
                c.close()
            if r.status == 401 and login:
                ask = next((v for k, v in r.getheaders() if k.lower() == "www-authenticate" and v.lower().startswith("digest")), "")
                if again:
                    raise WrongLogin()
                if not ask:
                    if "soap" in kind:  # ONVIF: ret sebebi gövdede yazar
                        return r.status, data
                    raise NotHere("şifre yalnızca açık metin isteniyor")
                self._count = 0
                self._digest = {k.lower(): a or b for k, a, b in re.findall(r'(\w+)\s*=\s*(?:"([^"]*)"|([^\s,]+))', ask)}
                if "nonce" not in self._digest:
                    raise NotHere("beklenmeyen yanıt")
                continue
            return r.status, data
        raise WrongLogin()


class Way:
    name = ""

    def read(self) -> Net:
        raise NotImplementedError

    def write(self, new: Net, now: Net) -> bool:
        """Ayarı yazar. True: cihaz yeniden başlayınca geçerli olacak."""
        raise NotImplementedError

    def reboot(self) -> None:
        raise NotImplementedError


class Isapi(Way):
    name = "Hikvision ISAPI"
    PATH = "/ISAPI/System/Network/interfaces/1/ipAddress"

    def __init__(self, h: Http) -> None:
        self.h = h
        self._last = b""

    def read(self) -> Net:
        status, data = self.h.ask("GET", self.PATH)
        if status != 200:
            raise NotHere(f"HTTP {status}")
        x = _xml(data)
        if x.tag.rsplit("}", 1)[-1] != "IPAddress":
            raise NotHere("beklenmeyen yanıt")
        self._last = data
        direct = {e.tag.rsplit("}", 1)[-1]: (e.text or "").strip() for e in x}
        gate = _text(x, "DefaultGateway", "ipAddress")
        return Net(direct.get("ipAddress", ""), _prefix(direct.get("subnetMask", "255.255.255.0")), "" if gate in ("", "0.0.0.0") else gate, direct.get("addressingType") == "dynamic")

    def write(self, new: Net, now: Net) -> bool:
        text = self._last.decode("utf-8", "replace")  # cihazın kendi belgesi; bilinmeyen alanlar olduğu gibi kalır

        def put(tag: str, value: str, body: str) -> str:
            return re.sub(rf"(<{tag}>)[^<]*(</{tag}>)", lambda m: m[1] + value + m[2], body, count=1)
        text = put("addressingType", "dynamic" if new.dhcp else "static", text)
        if not new.dhcp:
            text = put("subnetMask", new.mask, put("ipAddress", new.ip, text))
            if new.gateway:
                if "<DefaultGateway>" in text:
                    text = re.sub(r"<DefaultGateway>.*?</DefaultGateway>", lambda m: put("ipAddress", new.gateway, m[0]), text, count=1, flags=re.S)
                else:
                    text = text.replace("</subnetMask>", f"</subnetMask><DefaultGateway><ipAddress>{new.gateway}</ipAddress></DefaultGateway>", 1)
        status, data = self.h.ask("PUT", self.PATH, text.encode())
        x = _xml(data)
        code = _text(x, "statusCode")
        if status != 200 or code not in ("1", "7"):
            raise AppError(f"Kamera ayarı kabul etmedi: {_text(x, 'subStatusCode') or _text(x, 'statusString') or f'HTTP {status}'}")
        return code == "7" or "reboot" in _text(x, "subStatusCode").lower()

    def reboot(self) -> None:
        _quiet(lambda: self.h.ask("PUT", "/ISAPI/System/reboot"))


class Dahua(Way):
    name = "Dahua CGI"

    def __init__(self, h: Http) -> None:
        self.h, self.card = h, "eth0"

    def read(self) -> Net:
        status, data = self.h.ask("GET", "/cgi-bin/configManager.cgi?action=getConfig&name=Network")
        text = data.decode("utf-8", "replace")
        if status != 200 or "table.Network." not in text:
            raise NotHere(f"HTTP {status}")
        v = dict(re.findall(r"^table\.Network\.(\S+?)=(.*?)\s*$", text, re.M))
        self.card = next((k.split(".")[0] for k, x in v.items() if k.endswith(".IPAddress") and x == self.h.ip), v.get("DefaultInterface", "eth0"))
        g = lambda k: v.get(f"{self.card}.{k}", "")  # noqa: E731
        return Net(g("IPAddress"), _prefix(g("SubnetMask") or "255.255.255.0"), "" if g("DefaultGateway") in ("", "0.0.0.0") else g("DefaultGateway"), g("DhcpEnable").lower() == "true")

    def write(self, new: Net, now: Net) -> bool:
        items = {"DhcpEnable": "true"} if new.dhcp else {"DhcpEnable": "false", "IPAddress": new.ip, "SubnetMask": new.mask} | ({"DefaultGateway": new.gateway} if new.gateway else {})
        status, data = self.h.ask("GET", "/cgi-bin/configManager.cgi?action=setConfig&" + "&".join(f"Network.{self.card}.{k}={v}" for k, v in items.items()))
        if status != 200 or not data.strip().upper().startswith(b"OK"):
            raise AppError(f"Kamera ayarı kabul etmedi: {data.decode('utf-8', 'replace').strip()[:80] or f'HTTP {status}'}")
        return False

    def reboot(self) -> None:
        _quiet(lambda: self.h.ask("GET", "/cgi-bin/magicBox.cgi?action=reboot"))


class Onvif(Way):
    name = "ONVIF"

    def __init__(self, h: Http, path: str = "/onvif/device_service") -> None:
        self.h, self.path, self.token = h, path, ""
        self._skew = timedelta()

    def _call(self, body: str, login: bool = True) -> ET.Element:
        head = ""
        if login:
            nonce, at = os.urandom(16), (datetime.now(timezone.utc) + self._skew).strftime("%Y-%m-%dT%H:%M:%SZ")
            digest = base64.b64encode(hashlib.sha1(nonce + at.encode() + self.h.password.encode()).digest()).decode()
            base = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-"
            head = (f'<s:Header><w:Security s:mustUnderstand="1" xmlns:w="{base}wssecurity-secext-1.0.xsd" xmlns:u="{base}wssecurity-utility-1.0.xsd"><w:UsernameToken><w:Username>{escape(self.h.user)}</w:Username>'
                    f'<w:Password Type="{base}username-token-profile-1.0#PasswordDigest">{digest}</w:Password><w:Nonce EncodingType="{base}soap-message-security-1.0#Base64Binary">{base64.b64encode(nonce).decode()}</w:Nonce>'
                    f"<u:Created>{at}</u:Created></w:UsernameToken></w:Security></s:Header>")
        doc = ('<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:t="http://www.onvif.org/ver10/device/wsdl" '
               f'xmlns:c="http://www.onvif.org/ver10/schema">{head}<s:Body>{body}</s:Body></s:Envelope>')
        status, data = self.h.ask("POST", self.path, doc.encode(), "application/soap+xml; charset=utf-8")
        if status in (404, 405, 501):
            raise NotHere(f"HTTP {status}")
        x = _xml(data)
        if _find(x, "Fault") is not None or status >= 400:
            if re.search(rb"NotAuthorized|not authori[sz]ed|FailedAuthentication", data, re.I):
                raise WrongLogin()
            raise AppError(f"Kamera isteği kabul etmedi: {_text(x, 'Fault', 'Text')[:120] or f'HTTP {status}'}")
        return x

    def read(self) -> Net:
        try:  # saati yanlış kamera, doğru şifreyi de reddeder
            x = self._call("<t:GetSystemDateAndTime/>", login=False)
            y, mo, d = (int(_text(x, "UTCDateTime", "Date", k)) for k in ("Year", "Month", "Day"))
            h, mi, sec = (int(_text(x, "UTCDateTime", "Time", k)) for k in ("Hour", "Minute", "Second"))
            self._skew = datetime(y, mo, d, h, mi, sec, tzinfo=timezone.utc) - datetime.now(timezone.utc)
        except WrongLogin:
            raise
        except (AppError, ValueError):
            pass
        x = self._call("<t:GetNetworkInterfaces/>")
        for n in (e for e in x.iter() if e.tag.rsplit("}", 1)[-1] == "NetworkInterfaces"):
            dhcp = _text(n, "IPv4", "DHCP").lower() in ("true", "1")
            for part in ("FromDHCP", "Manual", "LinkLocal"):
                for e in (e for e in n.iter() if e.tag.rsplit("}", 1)[-1] == part):
                    if _text(e, "Address") == self.h.ip:
                        self.token = n.get("token", "")
                        gate = _text(self._call("<t:GetNetworkDefaultGateway/>"), "IPv4Address")
                        return Net(self.h.ip, int(_text(e, "PrefixLength") or 24), "" if gate == "0.0.0.0" else gate, dhcp)
        raise AppError("Kameranın ağ ayarı okunamadı")

    def write(self, new: Net, now: Net) -> bool:
        if new.gateway and new.gateway != now.gateway and not new.dhcp and IPv4Address(new.gateway) in IPv4Network(f"{now.ip}/{now.prefix}", strict=False):
            self._gate(new.gateway)
            now = replace(now, gateway=new.gateway)
        v4 = "<c:DHCP>true</c:DHCP>" if new.dhcp else f"<c:Manual><c:Address>{new.ip}</c:Address><c:PrefixLength>{new.prefix}</c:PrefixLength></c:Manual><c:DHCP>false</c:DHCP>"
        x = self._call(f"<t:SetNetworkInterfaces><t:InterfaceToken>{escape(self.token)}</t:InterfaceToken><t:NetworkInterface><c:IPv4><c:Enabled>true</c:Enabled>{v4}</c:IPv4></t:NetworkInterface></t:SetNetworkInterfaces>")
        return _text(x, "RebootNeeded").lower() in ("true", "1")

    def _gate(self, ip: str) -> None:
        self._call(f"<t:SetNetworkDefaultGateway><t:IPv4Address>{ip}</t:IPv4Address></t:SetNetworkDefaultGateway>")

    def reboot(self) -> None:
        _quiet(lambda: self._call("<t:SystemReboot/>"))


def _quiet(fn: object) -> None:
    try:
        fn()  # type: ignore[operator]
    except (Dropped, NotHere, socket.timeout):  # yeniden başlayan cihaz yanıtı yarım bırakır
        pass


def connect(ip: str, user: str, password: str, brand: str = "", port: int = 80) -> tuple[Way, Net]:
    """Cihazın desteklediği yöntemi bulur ve ayarını okur. Yanlış şifrede hemen durur, diğer yöntemle denemez: kamera kilitlenmesin."""
    h = lambda p=port: Http(ip, p, user, password)  # noqa: E731
    ways: list[Way] = []
    if brand == "Hikvision":
        ways = [Isapi(h())]
    elif brand == "Dahua":
        ways = [Dahua(h())]
    url = next((u for u in re.findall(r"http://[^\s<]+", onvif_reply(ip)) if urlsplit(u).hostname == ip), "")
    u = urlsplit(url)
    ways.append(Onvif(h(u.port or 80), u.path or "/onvif/device_service") if url else Onvif(h()))
    if not brand or brand not in ("Hikvision", "Dahua"):
        ways += [Isapi(h()), Dahua(h())]  # başka markayla satılan kameraların çoğu bu ikisinden biridir
    for w in ways:
        try:
            return w, w.read()
        except (NotHere, Dropped):
            continue
    raise AppError("Bu cihazın IP ayarı programdan değiştirilemiyor.", hint="Cihazın web arayüzünü açıp ağ ayarından değiştirin. Hikvision'da ONVIF kapalı ve web servisi başka bir portta olabilir.")
