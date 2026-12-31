"""Paket denetimi: `SwitchAraci.exe --kontrol rapor.txt`

PyInstaller'ın eksik bırakabileceği her parçayı gerçekten çalıştırarak dener
(yalnızca import etmez). Gerçek ağa ve kullanıcının verisine dokunmaz.
"""
from __future__ import annotations

import io
import platform
import sys
import tempfile
import traceback
import urllib.error
import urllib.request
import uuid
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Callable

from . import __version__
from .core.paths import RESOURCE_ROOT

PROFILE_COUNT = 34
WIN = sys.platform == "win32"


class Skip(Exception):
    """Bu bilgisayarda denenemiyor; paket hatası değil."""


def _paramiko() -> str:
    import paramiko

    if paramiko.__version__ != "3.5.1":
        raise RuntimeError(f"Paramiko {paramiko.__version__} paketlenmiş, 3.5.1 olmalı")
    return "3.5.1"


def _profiles() -> str:
    from .drivers.registry import Registry

    reg = Registry()
    if reg.warnings or len(reg.profiles) < PROFILE_COUNT:
        raise RuntimeError(f"{len(reg.profiles)} profil yüklendi, en az {PROFILE_COUNT} olmalı. {reg.warnings}")
    for pid in reg.profiles:
        reg.driver(pid)
    return f"{len(reg.profiles)} marka profili"


def _sessions() -> str:
    """Eski SSH algoritmaları dahil, sahte cihazlara gerçek bağlantı."""
    from .core.models import Device, Protocol
    from .drivers.registry import Registry
    from .simulator import fleet
    from .simulator.server import SimServer
    from .simulator.smartsim import SmartServer
    from .transport.connect import open_session

    done = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for make, proto in ((fleet.huawei, "ssh"), (fleet.dlink_new, "ssh"), (fleet.dlink_old, "telnet"), (fleet.juniper, "ssh"), (fleet.dlink_smart, "snmp")):
            sim = make()
            server = SmartServer(sim) if proto == "snmp" else SimServer(sim, proto)
            try:
                dev = Device(id="x", name="kontrol", host=server.host, port=server.port, protocol=Protocol(proto), profile_id=sim.kind, username="admin")
                driver = Registry().driver(sim.kind)
                with open_session(dev, driver.profile, sim.password, "", Path(tmp) / "kh") as s:
                    if len(driver.read_state(s).ports) != len(sim.running.ports):
                        raise RuntimeError(f"{sim.title}: portlar eksik okundu")
                done.append(f"{sim.kind}/{proto}")
            finally:
                server.close()
    return ", ".join(done)


def _web() -> str:
    """Arayüzü başlatıp sayfaları HTTP üzerinden açar."""
    import socket
    import threading
    import time

    import uvicorn

    from .core.credentials import MemoryCredentials
    from .core.paths import DataPaths
    from .core.store import DeviceStore
    from .drivers.registry import Registry
    from .services.backups import BackupStore
    from .services.changes import ChangeService
    from .services.devices import DeviceService
    from .web.server import create_app

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        paths = DataPaths(Path(tmp))
        store = DeviceStore(paths.db)
        changes = ChangeService(DeviceService(paths, store, MemoryCredentials(), Registry()), BackupStore(paths.backups), simulation=True)
        sock = socket.create_server(("127.0.0.1", 0))
        base = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(create_app(changes.devices, "anahtar", changes=changes), log_level="warning", access_log=False, log_config=None))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        while not server.started:
            if not thread.is_alive():
                raise RuntimeError("Yerel sunucu başlatılamadı")
            time.sleep(0.02)
        try:
            # ProxyHandler({}): kurumsal vekil ayarı yerel adresi dışarı yollamasın
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(CookieJar()))
            pages = ["/giris?anahtar=anahtar", "/", "/cihaz/yeni", "/ilk-kurulum", "/teshis", "/loop", "/paket", "/modem", "/toplu", "/firmware", "/sablonlar", "/port-profilleri", "/markalar", "/kayitlar", "/harita", "/uyarilar", "/oto-yedek", "/rapor", "/ayarlar", "/cihaz-listesi", "/degistir", "/toplu/ag-vlan",
                     "/disa-aktar/envanter.xlsx", "/static/app.css", "/static/app.js", "/static/htmx.min.js", "/static/fonts/mona-latin.woff2"]
            for url in pages:
                with opener.open(base + url, timeout=30) as r:
                    if r.status != 200 or not r.read():
                        raise RuntimeError(f"{url}: {r.status}")
            # dosya yükleme (python-multipart) ve hata sayfası
            body = b'--s\r\nContent-Disposition: form-data; name="name"\r\n\r\n\r\n--s--\r\n'
            try:
                opener.open(urllib.request.Request(base + "/cihaz/yeni", body, {"Content-Type": "multipart/form-data; boundary=s"}), timeout=30)
            except urllib.error.HTTPError as e:
                if e.code != 422:
                    raise
        finally:
            server.should_exit = True
            thread.join(5)
            store.close() if hasattr(store, "close") else None
    return f"{len(pages)} sayfa ve dosya"


def _excel() -> str:
    from openpyxl import load_workbook

    from .services import sheets

    data = sheets.to_xlsx("Portlar", sheets.PORTS, [["Depo", "1/0/5", "Çatı", "10", "20-22"]])
    if load_workbook(io.BytesIO(data)).active["B2"].value != "1/0/5" or sheets.read_table("a.xlsx", data)[1][2] != "Çatı":
        raise RuntimeError("Yazılan dosya aynı okunmadı")
    return "yazma ve okuma"


def _pdf() -> str:
    from PIL import Image

    from .drivers.registry import Registry
    from .services.report import LOGO, Report, save_logo, to_pdf
    from .services.topology import build

    with tempfile.TemporaryDirectory() as tmp:
        for kind in ("PNG", "JPEG", "WEBP"):  # paketten bir resim eklentisi eksik kalmasın
            raw = io.BytesIO()
            Image.new("RGB", (300, 100), (200, 60, 20)).save(raw, kind)
            save_logo(Path(tmp), raw.getvalue())
        data = to_pdf(Report("Şube ağ raporu", "İğne Çözüm", [], build([]), Path(tmp) / LOGO), Registry())
    if not data.startswith(b"%PDF") or len(data) < 5000 or b"/Subtype /Image" not in data:
        raise RuntimeError("PDF üretilemedi")
    return f"{len(data) // 1024} KB örnek üretildi"


def _vault() -> str:
    import keyring

    name = type(keyring.get_keyring()).__name__
    if not WIN:
        raise Skip(f"Windows değil ({name})")
    if name != "WinVaultKeyring":
        raise RuntimeError(f"Windows kasası yerine {name} seçildi")
    key, value = "_kontrol_" + uuid.uuid4().hex, "Şifre-123"
    keyring.set_password("SwitchAraci-kontrol", key, value)
    try:
        if keyring.get_password("SwitchAraci-kontrol", key) != value:
            raise RuntimeError("Kasaya yazılan geri okunamadı")
    finally:
        keyring.delete_password("SwitchAraci-kontrol", key)
    return name


def _scapy() -> str:
    from .discovery.identify import vendor_of

    if "huawei" not in vendor_of("00:e0:fc:00:00:01").lower():
        raise RuntimeError("Üretici (OUI) listesi pakette yok")
    return "liste yüklendi"


def _npcap() -> str:
    from scapy.interfaces import get_working_ifaces
    from scapy.sendrecv import AsyncSniffer  # noqa: F401

    from .discovery.looptap import Analyzer
    from .platform_win.checks import has_npcap

    tap = Analyzer("02:00:00:00:00:01")
    for _ in range(3):
        tap.feed(tap.probe(100.0), 100.0)
    frame = tap.probe(101.0)
    for _ in range(3):
        tap.feed(frame, 101.0)
    if tap.report(101.5).verdict != "loop":
        raise RuntimeError("Şifresiz loop kontrolü çalışmıyor")
    if not has_npcap():
        return "yüklendi. Npcap kurulu değil: hat dinleme kapalı, diğer her şey çalışır"
    n = len(get_working_ifaces())
    if not n:
        raise RuntimeError("Npcap kurulu ama Scapy hiçbir kartı görmüyor")
    return f"yüklendi, Npcap ile {n} kart"


def _serial() -> str:
    import serial
    from serial.tools import list_ports

    ports = [p.device for p in list_ports.comports()]
    serial.Serial()  # platform modülü
    return "COM portları: " + (", ".join(ports) or "takılı değil")


def _adapters() -> str:
    if not WIN:
        raise Skip("Windows değil")
    from .platform_win.adapters import list_adapters

    return ", ".join(a.name for a in list_adapters()) or "kart bulunamadı"


def _window() -> str:
    import webview

    if not WIN:
        raise Skip("Windows değil")
    folder = Path(webview.__file__).parent / "lib"
    missing = [n for n in ("Microsoft.Web.WebView2.Core.dll", "Microsoft.Web.WebView2.WinForms.dll", "WebBrowserInterop.x64.dll") if not (folder / n).exists()]
    if missing or not list(folder.rglob("WebView2Loader.dll")):
        raise RuntimeError(f"WebView2 dosyaları pakette eksik: {missing or 'WebView2Loader.dll'}")
    from .platform_win.checks import has_webview2

    import clr  # noqa: F401  (pythonnet: .NET köprüsü)
    import webview.platforms.winforms  # noqa: F401

    return "WebView2 kurulu" if has_webview2() else "dosyalar tamam. Bu bilgisayarda WebView2 yok: arayüz tarayıcıda açılır"


CHECKS: list[tuple[str, Callable[[], str]]] = [
    ("Paramiko", _paramiko), ("Marka profilleri", _profiles), ("SSH ve Telnet", _sessions), ("Web arayüzü", _web), ("Excel", _excel), ("PDF", _pdf),
    ("Şifre kasası", _vault), ("Üretici listesi", _scapy), ("Scapy / Npcap", _npcap), ("Seri port", _serial), ("Ağ kartları", _adapters), ("Masaüstü penceresi", _window)]


def run(report: Path) -> int:
    lines = [f"Switch Aracı {__version__} paket denetimi", f"{platform.platform()}, Python {platform.python_version()}, "
             f"{'paket (.exe)' if getattr(sys, 'frozen', False) else 'kaynak kod'}", f"Klasör: {RESOURCE_ROOT}", ""]
    bad = 0
    report.parent.mkdir(parents=True, exist_ok=True)

    def write() -> None:
        report.write_text("\n".join(lines) + "\n", encoding="utf-8-sig")

    for name, fn in CHECKS:
        lines.append(f"[YARIDA] {name}: bu adımda program kapandı")  # sert çökmede raporda bu satır kalır
        write()
        try:
            lines[-1] = f"[TAMAM]  {name}: {fn()}"
        except Skip as e:
            lines[-1] = f"[ATLANDI] {name}: {e}"
        except Exception as e:  # her tür hata rapora girsin
            bad += 1
            lines[-1:] = [f"[HATA]   {name}: {type(e).__name__}: {e}", *("    " + x for x in traceback.format_exc().splitlines()[-8:])]
    lines += ["", f"SONUÇ: {'BAŞARILI' if not bad else f'{bad} HATA'}"]
    write()
    print("\n".join(lines))
    return 1 if bad else 0
