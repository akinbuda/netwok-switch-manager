# PyInstaller tarifi. Elle çalıştırmayın: paketle.bat ortamı kurar, derler ve denetler.
#
# Tek klasör (onedir) seçildi: hızlı açılır, her açılışta %TEMP%'e dosya çıkarmaz
# (antivirüsler bunu şüpheli bulur) ve güvenlik duvarı kuralı için yolu sabit kalır.
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules, copy_metadata

ROOT = Path(SPECPATH).parent
sys.path.insert(0, str(ROOT))
from app import __version__  # noqa: E402

datas = [
    (str(ROOT / "app" / "web" / "templates"), "app/web/templates"),
    (str(ROOT / "app" / "web" / "static"), "app/web/static"),
    (str(ROOT / "app" / "drivers" / "profiles"), "app/drivers/profiles"),
    *copy_metadata("keyring"),  # kasa seçimi paket bilgisinden okunur
]

hidden = [
    *collect_submodules("app"),
    *collect_submodules("uvicorn"),            # sunucu parçalarını adıyla yükler
    *collect_submodules("keyring.backends"),
    # Scapy kendi parçalarını çalışırken seçer. collect_submodules kullanılmaz: içe aktarma
    # hatasında yalnızca uyarı verip eksik paket üretir.
    "scapy.sendrecv", "scapy.interfaces", "scapy.layers.l2", "scapy.libs.manuf", "scapy.libs.ethertypes", "scapy.libs.structures",
    "scapy.arch", "scapy.arch.common",
]
if sys.platform == "win32":
    hidden += ["scapy.arch.windows", "scapy.arch.windows.native", "scapy.arch.windows.structures", "scapy.arch.libpcap", "scapy.libs.winpcapy",
               "win32ctypes.core", "clr", "clr_loader", "webview.platforms.winforms", "webview.platforms.edgechromium",
               "serial.serialwin32", "serial.tools.list_ports_windows"]

version = None
if sys.platform == "win32":
    from PyInstaller.utils.win32.versioninfo import FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo

    nums = (*map(int, __version__.split(".")), 0)
    version = VSVersionInfo(
        ffi=FixedFileInfo(filevers=nums, prodvers=nums),
        kids=[StringFileInfo([StringTable("041f04b0", [
            StringStruct("FileDescription", "Switch Aracı"), StringStruct("ProductName", "Switch Aracı"),
            StringStruct("FileVersion", __version__), StringStruct("ProductVersion", __version__),
            StringStruct("OriginalFilename", "SwitchAraci.exe")])]), VarFileInfo([VarStruct("Translation", [0x041F, 1200])])])

a = Analysis(
    [str(ROOT / "run.py")], pathex=[str(ROOT)], datas=datas, hiddenimports=hidden,
    excludes=["tkinter", "IPython", "matplotlib", "numpy", "pytest", "PyQt5", "PyQt6", "PySide6", "gi"],
)
exe = EXE(
    PYZ(a.pure), a.scripts, exclude_binaries=True, name="SwitchAraci",
    console=False,       # siyah pencere açılmaz
    uac_admin=False,     # yetki yalnızca gerektiğinde, uygulama içinden istenir
    upx=False,           # sıkıştırılmış exe'ler yanlış virüs alarmı verir
    icon=str(ROOT / "paketleme" / "simge.ico"), version=version,
)
COLLECT(exe, a.binaries, a.datas, name="SwitchAraci", upx=False)
