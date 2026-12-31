"""Profil kimliğinden sürücü üretir."""
from __future__ import annotations

from pathlib import Path
from typing import Mapping

from ..core.errors import ProfileError
from .base import SwitchDriver
from .block import BlockConfigDriver
from .dlink_smart import DlinkSmartDriver
from .junos import JunosDriver
from .profile import Profile, load_profiles
from .vlan_centric import DlinkDriver, ProcurveDriver

DRIVERS: dict[str, type[SwitchDriver]] = {
    "block": BlockConfigDriver,
    "dlink": DlinkDriver,
    "dlink_smart": DlinkSmartDriver,
    "procurve": ProcurveDriver,
    "junos": JunosDriver,
}
BUILTIN = Path(__file__).parent / "profiles"


class Registry:
    def __init__(self, user_folder: Path | None = None) -> None:
        folders = [BUILTIN] + ([user_folder] if user_folder else [])
        self.profiles, self.warnings = load_profiles(*folders)

    def get(self, profile_id: str) -> Profile:
        try:
            return self.profiles[profile_id]
        except KeyError:
            raise ProfileError(f"'{profile_id}' profili bulunamadı.") from None

    def driver(self, profile_id: str, overrides: Mapping[str, str] | None = None) -> SwitchDriver:
        p = self.get(profile_id)
        if p.driver not in DRIVERS:
            raise ProfileError(f"{p.id}: bilinmeyen driver '{p.driver}'")
        return DRIVERS[p.driver](p, overrides)

    def ordered(self) -> list[Profile]:
        return sorted(self.profiles.values(), key=lambda p: (p.vendor, p.label))
