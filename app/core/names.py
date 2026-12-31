"""MAC adresi ve port adı yazım farklarını ortak biçime çevirme."""
from __future__ import annotations

import re
from typing import Iterable, Mapping, Optional

MAC = r"(?:[0-9A-Fa-f]{1,2}[:\-]){5}[0-9A-Fa-f]{1,2}|[0-9A-Fa-f]{4}[.\-][0-9A-Fa-f]{4}[.\-][0-9A-Fa-f]{4}|[0-9A-Fa-f]{6}-[0-9A-Fa-f]{6}"


def mac_hex(text: str) -> str:
    """Yazım biçiminden bağımsız, yalnızca onaltılık haneler."""
    if re.fullmatch(r"(?:[0-9A-Fa-f]{1,2}[:\-]){5}[0-9A-Fa-f]{1,2}", text.strip()):
        return "".join(p.zfill(2) for p in re.split(r"[:\-]", text.strip())).lower()
    return re.sub(r"[^0-9a-f]", "", text.lower())


def mac_norm(text: str) -> str:
    h = mac_hex(text)
    return ":".join(h[i : i + 2] for i in range(0, 12, 2)) if len(h) == 12 else ""


def _parts(name: str) -> tuple[str, str]:
    m = re.match(r"^([A-Za-z\-]*)\s*(.*?)(?:\.0)?$", name.strip())
    return (m[1].lower().replace("-", ""), m[2].lower()) if m else ("", name.lower())


class PortNames:
    """Cihazın kısaltmalarını (Gi1/0/1, XGE1/0/1, g0/1) bilinen port adına çevirir."""

    def __init__(self, names: Iterable[str], alias: Mapping[str, str] | None = None) -> None:
        self._by_num: dict[str, list[tuple[str, str]]] = {}
        self._exact: dict[str, str] = {}
        for n in names:
            self._exact[n.lower()] = n
            for long, short in (alias or {}).items():
                if n.startswith(long):
                    self._exact.setdefault((short + n[len(long):]).lower(), n)
            pre, num = _parts(n)
            self._by_num.setdefault(num, []).append((pre, n))

    def find(self, text: str) -> Optional[str]:
        t = re.sub(r"\s+", "", text.strip())
        if hit := self._exact.get(t.lower()):
            return hit
        pre, num = _parts(t)
        near = self._by_num.get(num, [])
        same = [n for p, n in near if pre and p and (p.startswith(pre) or pre.startswith(p))]
        if len(same) == 1:
            return same[0]
        # Kısaltma tanınmadı ama bu numarada tek port var (GE1/0/5 gibi). Yığın/LAG adları hariç.
        if len(near) == 1 and near[0][0] and pre and not re.match(r"^(?:po|lag|trk|trunk|ethtrunk|bridge|bagg|ae|vl|lo|cpu|mgmt)", pre) and pre[0] == _initial(near[0][0], pre):
            return near[0][1]
        return None


def _initial(full: str, short: str) -> str:
    """GE/XGE gibi 'Ethernet' kısaltmaları ilk harften eşleşir (Ten-Gigabit için X veya T)."""
    if full.startswith("ten") and short.startswith(("x", "t")):
        return short[0]
    return full[0]
