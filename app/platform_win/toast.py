"""Windows bildirimi. Ek paket gerekmez: Windows'un kendi PowerShell'i kullanılır.

Metin (cihaz adı gibi dışarıdan gelen değerler) betiğin içine yazılmaz; base64 ile
taşınır ve XML olarak kaçışlanır, bu yüzden komut olarak çalışamaz.
"""
from __future__ import annotations

import base64
import re
import sys
from xml.sax.saxutils import escape

from ..core.errors import NetworkToolError
from .shell import _run

APP_ID = "SwitchAraci.Bildirim"
_KEY = r"Software\Classes\AppUserModelId" + "\\" + APP_ID


def script(title: str, text: str) -> str:
    clean = [escape(re.sub(r"[\x00-\x1f\x7f]+", " ", t))[:n] for t, n in ((title[:100], 600), (text[:220], 1300))]
    xml = f'<toast><visual><binding template="ToastGeneric"><text>{clean[0]}</text><text>{clean[1]}</text></binding></visual></toast>'
    data = base64.b64encode(xml.encode("utf-8")).decode()
    return ("$ErrorActionPreference='Stop';"
            "[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime];"
            "[void][Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom,ContentType=WindowsRuntime];"
            "$x=New-Object Windows.Data.Xml.Dom.XmlDocument;"
            f"$x.LoadXml([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{data}')));"
            f"$n=[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{APP_ID}');"
            "$n.Show((New-Object Windows.UI.Notifications.ToastNotification $x));"
            # Windows göstermeyi arka planda yapar; betik hemen biterse bildirim kaybolabilir.
            "Start-Sleep -Milliseconds 800;"
            "if($n.Setting -ne 'Enabled'){[Console]::Error.Write('KAPALI');exit 3}")


def register() -> None:
    """Bildirimde "Switch Aracı" adı görünsün diye yalnızca bu kullanıcıya ait bir kayıt yazar."""
    if sys.platform != "win32":
        return
    import winreg

    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _KEY) as k:
            winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, "Switch Aracı")
    except OSError as e:
        raise NetworkToolError(f"Bildirim kaydı yazılamadı: {e.strerror}") from e


def unregister() -> None:
    if sys.platform != "win32":
        return
    import winreg

    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, _KEY)
    except OSError:
        pass


def show(title: str, text: str) -> None:
    if sys.platform != "win32":
        raise NetworkToolError("Windows bildirimi yalnızca Windows'ta gösterilir.")
    register()
    code = base64.b64encode(script(title, text).encode("utf-16-le")).decode()
    r = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", code], 30)
    if r.returncode == 3:
        raise NetworkToolError("Bildirimler Windows'ta kapalı. Windows Ayarlar > Sistem > Bildirimler sayfasından açın.")
    if r.returncode:
        raise NetworkToolError("Windows bildirimi gösterilemedi.")
