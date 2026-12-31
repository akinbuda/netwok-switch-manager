"""Switch Aracı giriş noktası.

  python run.py            masaüstü penceresi, gerçek cihazlar
  python run.py --sim      simülasyon (sahte cihazlar, gerçek ağa dokunmaz)
  python run.py --browser  pencere yerine varsayılan tarayıcı
  python run.py --kontrol rapor.txt   kurulumu/paketi denetler
"""
from __future__ import annotations

import argparse
import os
import secrets
import socket
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any, Callable

import uvicorn

from app.core.credentials import MemoryCredentials, open_credentials
from app.core.logging_setup import log, setup_logging
from app.core.paths import DataPaths, default_data_dir
from app.core.store import DeviceStore
from app.drivers.registry import Registry
from app.platform_win.checks import has_webview2
from app.platform_win.adapters import warm
from app.web.speed import QuickHttp
from app.services.backups import BackupStore
from app.services.changes import ChangeService
from app.services.devices import DeviceService
from app.web.server import create_app


def main() -> int:
    if sys.stdout is None or sys.stderr is None:  # penceresiz .exe'de konsol yoktur
        sys.stdout = sys.stderr = open(os.devnull, "w", encoding="utf-8")
    for stream in (sys.stdout, sys.stderr):  # Türkçe harfi olmayan konsol kod sayfası programı düşürmesin
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="Çok markalı switch yapılandırma aracı")
    ap.add_argument("--sim", action="store_true", help="simülasyon modu")
    ap.add_argument("--browser", action="store_true", help="masaüstü penceresi yerine tarayıcı kullan")
    ap.add_argument("--no-open", action="store_true", help="hiçbir şey açma, yalnızca adresi yaz")
    ap.add_argument("--port", type=int, default=0, help="yerel port (varsayılan: boş bir port)")
    ap.add_argument("--data-dir", type=Path, default=None, help="veri klasörü")
    ap.add_argument("--kontrol", type=Path, metavar="RAPOR", default=None, help="paketi denetle, raporu yaz ve çık")
    args = ap.parse_args()
    if args.kontrol:
        from app import selfcheck

        return selfcheck.run(args.kontrol)

    data = args.data_dir or default_data_dir()
    user_profiles = data / "profiles"
    user_profiles.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="switch-sim-", ignore_cleanup_errors=True) as tmp:
        paths = DataPaths(Path(tmp) if args.sim else data)
        setup_logging(paths.log_file)
        store = DeviceStore(paths.db)
        creds = MemoryCredentials() if args.sim else open_credentials()
        service = DeviceService(paths, store, creds, Registry(user_profiles), user_profiles)
        for w in service.registry.warnings:
            log.warning(w)
        changes = ChangeService(service, BackupStore(paths.backups), simulation=args.sim)
        servers = []
        snmp = None
        if args.sim:
            from app.simulator.fleet import seed

            servers = seed(store, creds)
            from app.simulator.netlab import SimLab

            lab = SimLab()
            lab.join_fleet([s.dev for s in servers])
            from app.services.snmp import Snmp
            from app.simulator.snmp_agent import SimSnmp

            try:
                snmp = Snmp(SimSnmp([*(s.dev for s in servers), lab.loopy]).port, loopback_only=True)
            except OSError as e:
                log.warning("Sahte SNMP ajanı başlatılamadı, simülasyon onsuz sürüyor: %s", e)
            servers += lab.servers
        else:
            from app.provisioning.lab import WindowsLab

            lab = WindowsLab(paths.root)
        log.info("Uygulama başladı (%s)", "simülasyon" if args.sim else "gerçek cihazlar")
        try:
            return _serve(service, changes, servers, lab, snmp, args)
        finally:
            for h in list(log.handlers):  # Windows'ta açık log dosyası klasörün silinmesini engeller
                h.close()
                log.removeHandler(h)


def _serve(service: DeviceService, changes: ChangeService, sim_servers: list, lab: Any, snmp: Any, args: argparse.Namespace) -> int:
    token = secrets.token_urlsafe(32)
    sock = socket.create_server(("127.0.0.1", args.port))
    url = f"http://127.0.0.1:{sock.getsockname()[1]}/giris?anahtar={token}"
    closing = threading.Event()
    app = create_app(service, token, changes=changes, sim_servers=sim_servers, lab=lab, snmp=snmp, shutdown=lambda: _close_soon(closing))
    # access_log kapalı: oturum anahtarı kayda düşmesin
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False, log_config=None, http=QuickHttp))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    while not server.started:
        if not thread.is_alive():
            print("Yerel sunucu başlatılamadı.", file=sys.stderr)
            return 1
        time.sleep(0.05)
    if not lab.simulated:
        warm()  # Windows'ta yavaş okunan kart ayrıntıları sayfa açılmadan hazır olsun
    app.state.monitor.start()  # ayarlardan açılmadıkça hiçbir switch'e kendiliğinden bağlanmaz
    try:
        if not (args.browser or args.no_open) and _window(url, lambda: app.state.firmware.busy):
            return 0
        app.state.can_close = True  # pencere yok: kapatma düğmesi sayfada görünür
        if not args.no_open:
            webbrowser.open(url)
        print(f"Arayüz adresi: {url}\nKapatmak için Ctrl+C", flush=True)
        while thread.is_alive() and not closing.is_set():
            thread.join(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        app.state.monitor.stop()
        app.state.live.close()  # konsolda açık oturum kalmasın
        app.state.discovery.shutdown()  # geçici IP, DHCP ve güvenlik duvarı izni geride kalmasın
        server.should_exit = True
        thread.join(5)
    return 0


def _close_soon(closing: threading.Event) -> None:
    """Yönetici olarak yeniden başlatınca bu kopyayı kapatır."""
    time.sleep(1.5)  # son sayfa ekrana gelsin
    closing.set()
    webview = sys.modules.get("webview")
    for w in list(getattr(webview, "windows", [])):
        w.destroy()


def _window(url: str, busy: Callable[[], bool]) -> bool:
    """Masaüstü penceresini açar; açılamazsa False döner ve tarayıcıya geçilir."""
    if sys.platform == "win32" and not has_webview2():
        log.warning("WebView2 bulunamadı, tarayıcı kullanılacak")
        return False
    try:
        import webview

        webview.settings["ALLOW_DOWNLOADS"] = True  # yedek ve Excel indirme
        window = webview.create_window("Switch Aracı", url, width=1280, height=840, min_size=(900, 600))

        def closing() -> bool:
            """Firmware gönderilirken pencere kapanmasın: aktarım yarıda kalır."""
            if busy():
                log.warning("Firmware işlemi sürerken pencere kapatılmadı")
                return False
            return True

        window.events.closing += closing
        webview.start()
        return True
    except Exception as e:  # GUI altyapısı eksikse uygulama yine de çalışmalı
        log.warning("Masaüstü penceresi açılamadı (%s), tarayıcı kullanılacak", type(e).__name__)
        return False


if __name__ == "__main__":
    raise SystemExit(main())
