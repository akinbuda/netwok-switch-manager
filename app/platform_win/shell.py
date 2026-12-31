"""PowerShell / netsh çağrıları. Pencere açmadan, liste argümanla, zaman sınırlı."""
from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

from ..core.errors import NetworkToolError
from ..core.logging_setup import log

_FLAGS = 0x08000000 if sys.platform == "win32" else 0  # CREATE_NO_WINDOW


def _run(args: list[str], timeout: float) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(args, capture_output=True, timeout=timeout, creationflags=_FLAGS, check=False)
    except FileNotFoundError as e:
        raise NetworkToolError(f"{args[0]} bulunamadı.") from e
    except subprocess.TimeoutExpired as e:
        raise NetworkToolError(f"{args[0]} yanıt vermedi.") from e


def powershell_json(script: str, timeout: float = 20) -> list[dict[str, Any]]:
    """Betiğin çıktısını JSON olarak döndürür. netsh çıktısı Windows diline göre
    değiştiği için bilgi okuma hep PowerShell nesneleriyle yapılır."""
    full = ("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            f"ConvertTo-Json -Compress -Depth 3 -InputObject @({script})")
    r = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", full], timeout)
    text = r.stdout.decode("utf-8", "replace").strip()
    if r.returncode or not text:
        raise NetworkToolError("Ağ kartı bilgisi okunamadı.")
    data = json.loads(text)
    return data if isinstance(data, list) else [data]


def netsh(*args: str) -> None:
    log.info("netsh %s", " ".join(args))
    r = _run(["netsh.exe", *args], 20)
    if r.returncode:
        msg = (r.stdout + r.stderr).decode("oem" if sys.platform == "win32" else "utf-8", "replace").strip()
        raise NetworkToolError(msg.splitlines()[0] if msg else "netsh hata verdi.")
