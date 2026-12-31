"""Porta takılı cihaz ne? Cihazın herkese açık tanıtımından marka, model ve tür çıkarır.

Şifre denenmez, ayar değişmez. Sorulanlar: ONVIF (kamera), UPnP, mDNS, NetBIOS (Windows adı), SNMP `public`
okuması, web sayfasının başlığı ve bilinen birkaç portun açık olup olmadığı.
"""
from __future__ import annotations

import re
import socket
import struct
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import unquote, urlsplit

from .identify import vendor_of
from .netscan import _page

PORTS = (22, 80, 139, 443, 445, 515, 554, 631, 3389, 5060, 5061, 8000, 8009, 8291, 9100, 37777, 62078)
WAIT = 1.5


@dataclass
class Clues:
    """Cihazın kendi söyledikleri. Boş alan: yanıt yok."""

    ports: set[int] = field(default_factory=set)
    web: str = ""
    onvif: dict[str, str] = field(default_factory=dict)
    upnp: dict[str, str] = field(default_factory=dict)
    mdns: dict[str, str] = field(default_factory=dict)
    netbios: str = ""
    workgroup: str = ""
    snmp: str = ""
    snmp_name: str = ""
    printer: str = ""
    """SNMP yazıcı bilgisindeki model."""
    lldp: str = ""
    dns: str = ""


@dataclass
class Identity:
    mac: str
    ip: str = ""
    kind: str = ""
    brand: str = ""
    model: str = ""
    name: str = ""
    vendor: str = ""
    """Ağ kartının üreticisi; cihazın markasından farklı olabilir."""
    guess: bool = True
    """Tür, cihazın kendi tanıtımından değil dolaylı belirtilerden çıkarıldı."""
    how: list[str] = field(default_factory=list)
    device_id: str = ""
    """Listede kayıtlı switch ise."""
    note: str = ""
    web: int = 0
    """Web arayüzünün portu; yoksa 0."""
    settable: bool = False
    """IP'si programdan değiştirilebilir: kamera ve kayıt cihazları."""


# (desen, görünen ad, o markanın tipik cihazı). Tür yalnızca başka ipucu yoksa ve "tahmin" olarak kullanılır.
_BRANDS: list[tuple[str, str, str]] = [(p, n, k) for p, n, k in (
    (r"hikvision|hiwatch", "Hikvision", "IP kamera"), (r"\bdahua|\bimou\b", "Dahua", "IP kamera"), (r"\baxis\b", "Axis", "IP kamera"), (r"uniview|\bUNV\b", "Uniview", "IP kamera"),
    (r"hanwha|wisenet", "Hanwha", "IP kamera"), (r"vivotek", "Vivotek", "IP kamera"), (r"reolink", "Reolink", "IP kamera"), (r"ezviz", "EZVIZ", "IP kamera"), (r"tiandy", "Tiandy", "IP kamera"),
    (r"yealink", "Yealink", "IP telefon"), (r"grandstream", "Grandstream", "IP telefon"), (r"fanvil", "Fanvil", "IP telefon"), (r"polycom|\bpoly\b", "Poly", "IP telefon"), (r"snom", "Snom", "IP telefon"),
    (r"karel elektr|\bkarel\b", "Karel", "IP telefon"), (r"\bavaya", "Avaya", "IP telefon"), (r"\bmitel", "Mitel", "IP telefon"), (r"gigaset", "Gigaset", "IP telefon"),
    (r"brother ind|\bbrother\b", "Brother", "Yazıcı"), (r"\bcanon\b", "Canon", "Yazıcı"), (r"\bepson\b", "Epson", "Yazıcı"), (r"kyocera", "Kyocera", "Yazıcı"), (r"lexmark", "Lexmark", "Yazıcı"),
    (r"\bxerox", "Xerox", "Yazıcı"), (r"\bricoh", "Ricoh", "Yazıcı"), (r"konica|minolta|bizhub", "Konica Minolta", "Yazıcı"), (r"\boki\b", "OKI", "Yazıcı"), (r"zebra tech", "Zebra", "Yazıcı"), (r"\bpantum", "Pantum", "Yazıcı"),
    (r"synology", "Synology", "Depolama (NAS)"), (r"\bqnap", "QNAP", "Depolama (NAS)"), (r"western digital", "Western Digital", "Depolama (NAS)"),
    (r"\bapc\b|american power", "APC", "Kesintisiz güç kaynağı (UPS)"), (r"zkteco|zksoftware", "ZKTeco", "Kart veya parmak izi okuyucu"), (r"ingenico", "Ingenico", "POS cihazı"), (r"verifone", "Verifone", "POS cihazı"),
    (r"ruckus", "Ruckus", "Access point"), (r"cambium", "Cambium", "Access point"), (r"engenius", "EnGenius", "Access point"), (r"ubiquiti|\bunifi\b", "Ubiquiti", "Access point"),
    (r"zyxel", "Zyxel", ""), (r"mikrotik|routerboard", "MikroTik", "Modem veya router"), (r"\bairties", "AirTies", "Modem veya router"), (r"keenetic", "Keenetic", "Modem veya router"), (r"draytek", "DrayTek", "Modem veya router"),
    (r"fortinet|fortigate", "Fortinet", "Güvenlik duvarı"), (r"sophos", "Sophos", "Güvenlik duvarı"), (r"sonicwall", "SonicWall", "Güvenlik duvarı"),
    (r"vmware", "VMware", "Sanal makine"), (r"\bproxmox", "Proxmox", "Sanal makine"), (r"\bqemu", "QEMU", "Sanal makine"), (r"\bxensource|citrix", "Xen", "Sanal makine"),
    (r"raspberry", "Raspberry Pi", "Mini bilgisayar"), (r"espressif", "Espressif", "Akıllı ev cihazı"), (r"\btuya", "Tuya", "Akıllı ev cihazı"), (r"shelly|allterco", "Shelly", "Akıllı ev cihazı"), (r"\bsonoff|itead", "Sonoff", "Akıllı ev cihazı"),
    (r"vestel", "Vestel", "TV"), (r"\bar[cç]elik", "Arçelik", "TV"), (r"\bLG electr|\bLG innotek|\blg\b", "LG", "TV"), (r"\bsony\b", "Sony", "TV"), (r"\broku\b", "Roku", "TV"), (r"\btcl\b", "TCL", "TV"), (r"philips", "Philips", ""),
    (r"\bdell\b", "Dell", "Bilgisayar"), (r"lenovo|liteon|compal|wistron|quanta comp|pegatron", "", "Bilgisayar"), (r"micro-?star|\bmsi\b", "MSI", "Bilgisayar"), (r"giga-?byte", "Gigabyte", "Bilgisayar"), (r"\basrock", "ASRock", "Bilgisayar"),
    (r"asustek|\basus\b", "ASUS", "Bilgisayar"), (r"\bacer\b", "Acer", "Bilgisayar"), (r"\bcasper\b", "Casper", "Bilgisayar"), (r"\bexper\b", "Exper", "Bilgisayar"), (r"\bintel\b", "", "Bilgisayar"), (r"realtek", "", "Bilgisayar"), (r"super ?micro", "Supermicro", "Sunucu"),
    (r"\bapple\b", "Apple", ""), (r"samsung", "Samsung", ""), (r"xiaomi", "Xiaomi", ""), (r"tp-?link", "TP-Link", ""), (r"\btenda\b", "Tenda", ""), (r"netgear", "Netgear", ""), (r"d-?link", "D-Link", ""), (r"\bbdcom|baud data", "BDCOM", "Switch"),
    (r"\bcisco|meraki", "Cisco", ""), (r"\baruba", "Aruba", ""), (r"h3c", "H3C", ""), (r"juniper", "Juniper", "Switch"), (r"ruijie", "Ruijie", ""), (r"extreme netw", "Extreme", "Switch"), (r"huawei", "Huawei", ""), (r"\bzte\b", "ZTE", "Modem veya router"),
    (r"hewlett|\bhpe?\b|procurve", "HP", ""), (r"microsoft", "Microsoft", "Bilgisayar"), (r"google", "Google", ""), (r"amazon", "Amazon", ""), (r"\bsonos", "Sonos", "Hoparlör"), (r"siemens", "Siemens", ""), (r"schneider", "Schneider", ""), (r"\bmoxa", "Moxa", ""))]

# Cihazın kendi metninden tür. Sıra önemlidir: "network video recorder" kameradan, "wireless printer" access point'ten önce.
_KINDS: list[tuple[str, str]] = [
    ("Kayıt cihazı (NVR/DVR)", r"\b[NDX]VR\b|video ?recorder|\bDS-[79]\d|DHI-(?:NVR|XVR)"),
    ("Yazıcı", r"laserjet|officejet|deskjet|designjet|pagewide|printer|\bMF[PC]\b|MFC-|DCP-|imagerunner|i-?sensys|ecosys|taskalfa|bizhub|workcentre|versalink|altalink|workforce|ecotank|jetdirect|ipps?/|\bprint server"),
    ("IP kamera", r"\bIP ?-?cam|network ?camera|webcam|\bDS-2[CD]|\bIPC-|networkvideotransmitter|\bcamera\b"),
    ("Kapı veya bina interkomu", r"\bDS-K|video ?intercom|door ?phone|\bVTO|\bVTH"),
    ("IP telefon", r"ip ?-?phone|voip|\bSIP-[TV]\d|\bT[2-5]\d[A-Z]?\b.*yealink|yealink.*\bT[2-5]\d|\bG[XR]P\d{4}|\bCP-\d{4}"),
    ("Kesintisiz güç kaynağı (UPS)", r"\bUPS\b|smart-ups|network management card"),
    ("Depolama (NAS)", r"diskstation|rackstation|synology|\bqnap\b|\bNAS\b|truenas|\bmy ?cloud"),
    ("Güvenlik duvarı", r"fortigate|firewall|sonicwall|pfsense|opnsense|sophos|\bUSG\d"),
    ("Access point", r"access ?point|\bUAP|\bU[67]-|unifi ap|\bEAP\d{3}|\bAIR-|\bAP-?\d{2,4}\b|wireless ap|\bWAP\d|\bDAP-|instant on ap|zoneflex"),
    ("Modem veya router", r"internetgatewaydevice|\brouter\b|gateway|\bmodem\b|\barcher\b|\bDSL\b|\bONT\b|\bGPON\b|routeros|wlanaccesspoint"),
    ("Switch", r"\bswitch\b|procurve|jetstream|\bD[EGX]S-\d{3,4}|\bTL-S[GFL]\d|\bS[1-7]7\d\d|catalyst|\bJ[LE]?\d{3,4}A\b|comware|arubaos-cx"),
    ("Sunucu uzaktan yönetimi", r"integrated lights|\biLO\b|idrac|\bipmi\b|\bBMC\b"),
    ("TV", r"\bTV\b|bravia|webos|tizen|chromecast|android ?tv|mediarenderer|appletv|\bshield\b|dial-multiscreen"),
    ("Hoparlör", r"homepod|sonos|google home|nest (?:mini|audio)|speaker"),
    ("Sunucu", r"windows server|ubuntu|debian|centos|red ?hat|esxi|proxmox|\bIIS\b|freebsd"),
    ("Bilgisayar", r"macbook|imac|macmini|mac(?:pro|studio)|windows|desktop-|laptop-"),
    ("Telefon veya tablet", r"iphone|ipad|galaxy|android"),
]


def brand_of(*texts: str) -> tuple[str, str]:
    """(marka, o markanın tipik cihazı); metinler güvenilirlik sırasıyla."""
    for t in texts:
        for pattern, name, kind in _BRANDS:
            if t and re.search(pattern, t, re.I):
                return name, kind
    return "", ""


def _short(vendor: str) -> str:
    return re.sub(r"[,.]?\s+(?:Co\b|Corp|Inc|Ltd|LLC|GmbH|Technolog|Electronics|Limited|International|Company|S\.?A\.?\b|A\.?S\.?\b).*$", "", vendor, flags=re.I).strip(" ,.")


def _strip_brand(model: str, brand: str) -> str:
    out = re.sub(rf"^(?:{re.escape(brand)}|hewlett[- ]packard|hikvision|dahua)\b[\s\-_:]*", "", model, flags=re.I) if brand else model
    return out.strip() or model


def conclude(mac: str, ip: str, c: Clues, poe: bool = False) -> Identity:
    """poe: port cihaza güç veriyor."""
    vendor = vendor_of(mac)
    out = Identity(mac, ip, vendor=vendor)
    hidden = vendor.startswith("Yerel")
    said = [("ONVIF", " ".join(c.onvif.values())), ("LLDP", c.lldp), ("UPnP", " ".join(c.upnp.values())), ("SNMP", " ".join((c.printer, c.snmp))), ("mDNS", " ".join(c.mdns.values())), ("web sayfası", c.web)]
    said = [(k, t.strip()) for k, t in said if t.strip()]
    out.brand, usual = brand_of(c.onvif.get("name", ""), c.upnp.get("manufacturer", ""), *(t for _, t in said))
    if not out.brand and c.upnp.get("manufacturer"):
        out.brand = _short(c.upnp["manufacturer"])
    by_card = brand_of(vendor)
    if not out.brand:
        out.brand, usual = by_card[0] or ("" if hidden or by_card[1] else _short(vendor)), usual or by_card[1]
    # model
    code = next((m[0] for t in (c.snmp, c.lldp, c.web, c.snmp_name) if (m := re.search(r"\b(?:D[EGX]S-\d{4}[\w\-/]*|DS-[\w\-/]{5,}|IPC-[\w\-]+|TL-\w+|CP-\d{4}\w*|SIP-\w+|S\d{4}[A-Z]*-[\w\-]+|CE\d{4,5}[\w\-]*|(?:WS-)?C\d{4}[\w\-]*|J[LE]?\d{3,4}A)\b", t))), "")
    mdns = c.mdns.get("ty") or c.mdns.get("md") or c.mdns.get("model") or c.mdns.get("usb_MDL", "")
    model = next((x for x in (c.onvif.get("hardware", ""), c.printer, mdns, " ".join(dict.fromkeys(x for x in (c.upnp.get("modelName", ""), c.upnp.get("modelNumber", "")) if x)), code, c.lldp if len(c.lldp) <= 40 else "") if x), "")
    out.model = _strip_brand(" ".join(model.split())[:70], out.brand)
    out.name = next((x for x in (c.netbios, c.dns, c.snmp_name, c.upnp.get("friendlyName", ""), c.mdns.get("fn", "")) if x), "")[:60]
    # tür
    if c.onvif and not re.search(_KINDS[0][1], " ".join(c.onvif.values()), re.I):
        out.kind, out.guess, out.how = "IP kamera", False, ["ONVIF"]
    elif c.printer or c.mdns.get("ty") and c.ports & {515, 631, 9100}:
        out.kind, out.guess, out.how = "Yazıcı", False, ["SNMP" if c.printer else "mDNS"]
    else:
        for source, text in said:
            if kind := next((k for k, p in _KINDS if re.search(p, text, re.I)), ""):
                out.kind, out.guess, out.how = kind, False, [source]
                break
    if not out.kind:
        p = c.ports
        rule = ("Yazıcı" if p & {9100, 515, 631} and 445 not in p else "IP kamera" if 554 in p or 37777 in p else "Modem veya router" if 8291 in p else "Telefon veya tablet" if 62078 in p
                else "TV" if 8009 in p else "Bilgisayar" if c.netbios or p & {3389, 445} else "IP telefon" if p & {5060, 5061} else "")
        if rule:
            out.kind, out.how = rule, ["Windows adı" if rule == "Bilgisayar" and c.netbios else "açık portlar"]
        elif k := usual or by_card[1]:
            out.kind, out.how = k, ["ağ kartının üreticisi"]
        elif hidden:
            out.kind, out.how, out.note = "Telefon, tablet veya bilgisayar", ["gizlenmiş MAC adresi"], "Cihaz gerçek MAC adresini gizliyor, markası bilinemez."
        elif poe:
            out.kind, out.how = "Kamera, telefon veya access point olabilir", ["PoE'den beslenmesi"]
    out.web = 80 if 80 in c.ports else 443 if 443 in c.ports else 0
    out.settable = bool(ip) and (bool(c.onvif) or out.kind in ("IP kamera", "Kayıt cihazı (NVR/DVR)", "Kapı veya bina interkomu"))
    if out.how and not out.guess and out.model:
        out.how = list(dict.fromkeys([*out.how, *(["ONVIF"] if c.onvif else []), *(["UPnP"] if c.upnp.get("modelName") else [])]))
    return out


# --- sorular -------------------------------------------------------------------------
def _udp(ip: str, port: int, data: bytes, wait: float = WAIT, many: bool = False) -> list[bytes]:
    out: list[bytes] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(data, (ip, port))
            end = time.monotonic() + wait
            while (left := end - time.monotonic()) > 0:
                s.settimeout(left)
                got, addr = s.recvfrom(9000)
                if addr[0] == ip:
                    out.append(got)
                    if not many or len(out) > 30:
                        break
    except OSError:  # zaman aşımı ya da kapalı port
        pass
    return out


def onvif_reply(ip: str) -> str:
    body = ('<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
            'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><e:Header>'
            f'<w:MessageID>uuid:{uuid.uuid4()}</w:MessageID><w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
            '<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>')
    return next((g.decode("utf-8", "replace") for g in _udp(ip, 3702, body.encode())), "")


def ask_onvif(ip: str) -> dict[str, str]:
    return parse_onvif(onvif_reply(ip))


def parse_onvif(text: str) -> dict[str, str]:
    out = {k.lower(): _plain(unquote(v)) for k, v in re.findall(r"onvif://www\.onvif\.org/(name|hardware)/([^\s<]+)", text, re.I)}
    return out or ({"type": "NetworkVideoTransmitter"} if "NetworkVideoTransmitter" in text else {})


def _plain(text: str) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:120]


def fetch(ip: str, url: str) -> str:
    """Cihazın bildirdiği tanıtım dosyası. Yalnızca yanıtı veren cihazın kendisine sorulur."""
    try:
        u = urlsplit(url)
        if u.scheme != "http" or u.hostname != ip:
            return ""
        with socket.create_connection((ip, u.port or 80), timeout=2) as s:
            s.settimeout(2)
            s.sendall(f"GET {u.path or '/'}{'?' + u.query if u.query else ''} HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode("ascii", "ignore"))
            data, end = b"", time.monotonic() + 4
            while len(data) < 40000 and time.monotonic() < end and (got := s.recv(4096)):
                data += got
    except (OSError, ValueError):
        return ""
    return data.decode("utf-8", "replace")


def parse_upnp(text: str) -> dict[str, str]:
    return {k: _plain(m[1]) for k in ("manufacturer", "friendlyName", "modelName", "modelNumber", "deviceType") if (m := re.search(rf"<{k}>([^<]{{1,120}})</{k}>", text))}


def ask_upnp(ip: str) -> dict[str, str]:
    ask = "\r\n".join(["M-SEARCH * HTTP/1.1", f"HOST: {ip}:1900", 'MAN: "ssdp:discover"', "MX: 1", "ST: ssdp:all", "", ""]).encode()
    urls = [m[1] for g in _udp(ip, 1900, ask, many=True) if (m := re.search(r"^location:\s*(\S+)", g.decode("latin-1"), re.I | re.M))]
    return next((got for u in list(dict.fromkeys(urls))[:3] if (got := parse_upnp(fetch(ip, u)))), {})


MDNS = ("_ipp._tcp", "_printer._tcp", "_googlecast._tcp", "_airplay._tcp", "_device-info._tcp", "_companion-link._tcp", "_hap._tcp")


def ask_mdns(ip: str) -> dict[str, str]:
    q = b"".join(b"".join(bytes([len(x)]) + x.encode() for x in (*n.split("."), "local")) + b"\0\0\x0c\x80\x01" for n in MDNS)
    out: dict[str, str] = {}
    for g in _udp(ip, 5353, struct.pack("!6H", 0x5357, 0, len(MDNS), 0, 0, 0) + q, many=True):
        for k, v in parse_txt(g).items():
            out.setdefault(k, v)
    return out


def parse_txt(data: bytes) -> dict[str, str]:
    """TXT kayıtlarındaki tanıtım alanları: başında uzunluğu yazan `ad=değer` parçaları."""
    out: dict[str, str] = {}
    for m in re.finditer(rb"(?:ty|md|model|fn|usb_MDL)=", data):
        size = data[m.start() - 1] if m.start() else 0
        raw = data[m.end():m.start() + size]
        if size > m.end() - m.start() and len(data) >= m.start() + size and (v := _plain(raw.decode("utf-8", "replace"))):
            out.setdefault(m[0][:-1].decode(), v)
    return out


def ask_netbios(ip: str) -> tuple[str, str]:
    ask = struct.pack("!6H", 0x5357, 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\0\0\x21\0\x01"
    return next((parse_netbios(g) for g in _udp(ip, 137, ask)), ("", ""))


def parse_netbios(data: bytes) -> tuple[str, str]:
    """(bilgisayar adı, çalışma grubu)"""
    name = group = ""
    if len(data) < 57:
        return "", ""
    for n in range(data[56]):
        row = data[57 + n * 18:75 + n * 18]
        if len(row) < 18:
            break
        text = _plain(row[:15].decode("cp1254", "replace"))
        if row[15] == 0:
            if row[16] & 0x80:
                group = group or text
            else:
                name = name or text
    return name, group


def open_ports(ip: str, timeout: float = 0.8) -> set[int]:
    def one(p: int) -> bool:
        try:
            with socket.create_connection((ip, p), timeout=timeout):
                return True
        except OSError:
            return False
    with ThreadPoolExecutor(len(PORTS)) as ex:
        return {p for p, ok in zip(PORTS, ex.map(one, PORTS)) if ok}


def _dns(ip: str) -> str:
    try:
        n = socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""
    return "" if n.replace(".", "").isdigit() else n.split(".")[0]


def ask_all(ip: str, snmp: Callable[[str], tuple[str, str, str]]) -> Clues:
    """snmp(ip) -> (tanım, ad, yazıcı modeli)"""
    ex = ThreadPoolExecutor(8)
    try:
        ports, onvif, upnp, mdns, nb, sn, dns = (ex.submit(f, ip) for f in (open_ports, ask_onvif, ask_upnp, ask_mdns, ask_netbios, snmp, _dns))
        c = Clues(ports=ports.result())
        if 80 in c.ports:
            c.web = _page(ip, 80, WAIT) or ""
        if not c.web and 443 in c.ports:
            c.web = _page(ip, 443, WAIT) or ""
        c.onvif, c.upnp, c.mdns = onvif.result(), upnp.result(), mdns.result()
        (c.netbios, c.workgroup), (c.snmp, c.snmp_name, c.printer) = nb.result(), sn.result()
        try:
            c.dns = dns.result(2)  # yanıt vermeyen DNS sunucusu kartı bekletmesin
        except TimeoutError:
            pass
        return c
    finally:
        ex.shutdown(wait=False)
