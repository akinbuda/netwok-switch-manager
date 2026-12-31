"""MAC, SSH karşılama metni ve tanıtım bilgisinden marka/profil tahmini."""
from __future__ import annotations

import re

_PROFILES: list[tuple[str, str]] = [
    ("bdcom", r"bdcom|baud data"),
    # D-Link: her aile ayrı. Smart modellerde /ME ve R sürümleri komut satırlıdır.
    ("dlink_1210me", r"DGS-1100-06\S*ME"),
    ("dlink_smart_dgs1100", r"DGS-1100"),
    ("dlink_1210me", r"D[EG]S-1210\S*/?ME\b"),
    ("dlink_1210r", r"DGS-1210.*(?:\bR[12]\b|\bBuild \S*R\d)"),
    ("dlink_smart", r"DGS-1210"),
    ("dlink_smart_des1210", r"DES-1210"),
    ("dlink_smart_dgs1500", r"DGS-1500"),
    ("dlink_dgs1250", r"DGS-1250"),
    ("dlink_dxs1210", r"DXS-1210"),
    ("dlink_dgs1510", r"DGS-1510"),
    ("dlink_dgs1520", r"DGS-1520"),
    ("dlink_dgs3130", r"DGS-3130"),
    ("dlink_dgs3630", r"DGS-3630"),
    ("dlink_dgs3000", r"DGS-3000"),
    ("dlink_dgs3120", r"DGS-3(?:120|420|620)"),
    ("dlink_des3200", r"DES-3(?:000|0[12]\d|200|528|552)"),
    ("dlink_ios", r"D[GX]S-3(?:410|400)"),
    ("dlink", r"d-?link|D[EG]S-\d"),
    ("cisco_ios", r"cisco"),
    ("juniper", r"juniper|junos"),
    ("mikrotik", r"mikrotik|routeros|routerboard"),
    ("ruijie", r"ruijie|rgos"),
    ("tplink", r"tp-?link|jetstream"),
    ("extreme_exos", r"extremexos|extreme networks|\bexos\b"),
    ("ubiquiti_edgeswitch", r"edgeswitch"),
    ("huawei_ce", r"\bCE\d{3,5}|cloudengine 1?[0-9]{4,5}"),
    ("huawei", r"huawei|quidway|\bVRP\b"),
    ("hp_comware", r"comware|h3c|hangzhou"),
    ("aruba_aoscx", r"aos-?cx|arubaos-cx"),
    ("hp_procurve", r"procurve|\bJ[LE]?\d{3,4}A\b|mocana|hewlett|\bhpe?\b"),
]


def guess_profile(*texts: str) -> str:
    """İlk kesin eşleşme; metinler güvenilirlik sırasıyla verilir. Bulunamazsa ''."""
    for t in texts:
        for pid, pattern in _PROFILES:
            if t and re.search(pattern, t, re.I):
                return pid
    return ""


def vendor_of(mac: str) -> str:
    """OUI eşleşmesi (Scapy'nin yerleşik üretici listesi; Npcap gerektirmez)."""
    try:
        from scapy.data import MANUFDB

        first = int(mac[:2], 16)
        if first & 2:
            return "Yerel (rastgele) MAC"
        name = MANUFDB.lookup(mac)[1]
        return "" if name.lower() == mac.lower() else name
    except Exception:  # liste yüklenemezse keşif yine çalışsın
        return ""
