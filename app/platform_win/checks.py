"""Windows ortam denetimleri. Hiçbiri sistemi değiştirmez."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Check:
    label: str
    state: str  # ok | warn | na
    text: str
    help: str


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    import ctypes

    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def has_npcap() -> bool:
    if sys.platform != "win32":
        return False
    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    return (root / "System32" / "Npcap" / "wpcap.dll").exists()


def has_webview2() -> bool:
    """WebView2 yoksa pywebview eski IE motoruna düşer; arayüz orada bozulur."""
    if sys.platform != "win32":
        return False
    import winreg

    guid = r"\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    places = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients" + guid),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\EdgeUpdate\Clients" + guid),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\EdgeUpdate\Clients" + guid),
    ]
    for root, key in places:
        try:
            with winreg.OpenKey(root, key) as k:
                version = winreg.QueryValueEx(k, "pv")[0]
                if version and version != "0.0.0.0":
                    return True
        except OSError:
            continue
    return False


def run_checks() -> list[Check]:
    if sys.platform != "win32":
        return [Check("Windows denetimleri", "na", "Bu bilgisayar Windows değil", "Npcap ve yönetici yetkisi yalnızca Windows'ta denetlenir.")]
    admin, npcap = is_admin(), has_npcap()
    return [
        Check("Yönetici yetkisi", "ok" if admin else "na", "Var" if admin else "Yok",
              "Yalnızca ilk kurulumdaki adres taraması ve DHCP için gerekir. SSH, Telnet, konsol ve simülasyon onsuz çalışır."),
        Check("Npcap", "ok" if npcap else "warn", "Kurulu" if npcap else "Npcap eksik",
              "İlk kurulumdaki hat dinleme ve hızlı loop kontrolü için gerekir. Diğer özellikler onsuz çalışır. İndirme: npcap.com"),
    ]


def relaunch_as_admin(extra: list[str]) -> bool:
    """UAC penceresini açar. Kullanıcı onaylarsa yeni, yetkili bir kopya başlar."""
    if sys.platform != "win32":
        return False
    import ctypes
    import subprocess

    frozen = bool(getattr(sys, "frozen", False))
    args = sys.argv[1:] if frozen else [str(Path(sys.argv[0]).resolve()), *sys.argv[1:]]
    args += extra  # UAC başka bir hesapla onaylanabilir; veri klasörü yine aynı kalsın
    code = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, subprocess.list2cmdline(args), os.getcwd(), 1)
    return int(code) > 32
