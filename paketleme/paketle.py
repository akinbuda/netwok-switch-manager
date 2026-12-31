"""Paketi derler, denetler ve ZIP'ler. paketle.bat tarafından çağrılır."""
from __future__ import annotations

import importlib.metadata as md
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app import __version__  # noqa: E402

DIST, WORK = ROOT / "dist", ROOT / "build"
OUT = DIST / "SwitchAraci"
EXE = OUT / ("SwitchAraci.exe" if sys.platform == "win32" else "SwitchAraci")


def step(text: str) -> None:
    print(f"\n=== {text}", flush=True)


def check_pins() -> None:
    """Yanlış sürümle paket üretilmesin (özellikle Paramiko)."""
    wrong = []
    for name, want in re.findall(r"^([\w\-]+)==(\S+)", "\n".join((ROOT / f).read_text(encoding="utf-8") for f in ("requirements.txt", "requirements-build.txt")), re.M):
        try:
            have = md.version(name)
        except md.PackageNotFoundError:
            have = "hiç"
        if have != want:
            wrong.append(f"{name}: {have} kurulu, {want} olmalı")
    if wrong:
        sys.exit("Sürümler tutmuyor:\n  " + "\n  ".join(wrong))


def licenses(target: Path) -> None:
    """Pakete giren kütüphanelerin lisansları."""
    out = ["Switch Aracı aşağıdaki açık kaynak bileşenleri içerir.", ""]
    for d in sorted(md.distributions(), key=lambda d: d.metadata["Name"].lower()):
        m = d.metadata
        name = m["Name"]
        if name.lower() in ("pip", "setuptools", "wheel", "altgraph", "pefile", "pytest"):
            continue
        kind = m.get("License-Expression") or next((c.split("::")[-1].strip() for c in m.get_all("Classifier") or [] if c.startswith("License ::")), "") or (m.get("License") or "").splitlines()[0:1]
        out.append(f"{name} {d.version}: {kind if isinstance(kind, str) else ''.join(kind) or 'lisans dosyasına bakın'}")
        for f in d.files or []:
            if re.search(r"(?i)(licen[sc]e|copying|notice)[^/]*$", str(f)) and (src := Path(str(d.locate_file(f)))).is_file():
                dst = target / name / src.name
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
    target.mkdir(parents=True, exist_ok=True)
    (target / "LISTE.txt").write_text("\n".join(out) + "\n", encoding="utf-8-sig")


def main() -> int:
    start = time.monotonic()
    step("Kütüphane sürümleri denetleniyor")
    check_pins()
    step("Derleniyor (birkaç dakika sürebilir)")
    try:
        if OUT.exists():
            shutil.rmtree(OUT)
    except OSError:
        sys.exit("Eski paket silinemedi. Çalışan SwitchAraci.exe varsa kapatıp tekrar deneyin.")
    if subprocess.call([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--log-level", "WARN", "--distpath", str(DIST), "--workpath", str(WORK),
                        str(ROOT / "paketleme" / "SwitchAraci.spec")]):
        sys.exit("PyInstaller hata verdi.")
    shutil.copyfile(ROOT / "README.md", OUT / "OKUBENI.md")
    shutil.copyfile(ROOT / "WINDOWS-TEST-LISTESI.md", OUT / "WINDOWS-TEST-LISTESI.md")
    (OUT / "Simulasyon.bat").write_bytes(b'@echo off\r\nstart "" "%~dp0SwitchAraci.exe" --sim\r\n')
    licenses(OUT / "LISANSLAR")

    step("Üretilen paket denetleniyor")
    report = DIST / "paket-raporu.txt"
    report.unlink(missing_ok=True)
    code = subprocess.call([str(EXE), "--kontrol", str(report)], timeout=300)
    print(report.read_text(encoding="utf-8-sig") if report.exists() else "Program açılmadı, rapor üretilmedi.")
    if code or not report.exists():
        sys.exit("PAKET HATALI. ZIP üretilmedi. Rapor: " + str(report))

    step("ZIP hazırlanıyor")
    name = shutil.make_archive(str(DIST / f"SwitchAraci-{__version__}"), "zip", DIST, "SwitchAraci")
    print(f"Hazır: {name} ({Path(name).stat().st_size / 1e6:.0f} MB, {time.monotonic() - start:.0f} sn)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
