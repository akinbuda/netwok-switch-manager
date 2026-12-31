"""Hazır port profilleri: tek tıkla VLAN, PoE, hız, açıklama ve açık/kapalı ayarı."""
from __future__ import annotations

from pathlib import Path
from typing import Literal, Optional

from pydantic import Field, model_validator

from ..core.errors import Unsupported
from ..core.intents import Intent, PortAccess, PortAdmin, PortDescription, PortPoe, PortSpeed, PortTrunk, SafeText, VlanId
from ..core.models import DeviceState
from ..drivers.profile import Profile
from .json_store import JsonStore, Named


class PortProfile(Named):
    id: str = Field(pattern=r"^[a-z0-9\-]{1,40}$")
    name: str = Field(min_length=1, max_length=40)
    mode: Literal["keep", "access", "trunk"] = "keep"
    vlan: Optional[VlanId] = None
    """Boşsa uygularken sorulur (VLAN numaraları her sahada farklıdır)."""
    tagged: list[VlanId] = []
    enabled: Optional[bool] = None
    poe: Optional[bool] = None
    speed: Optional[Literal["auto", "100-full", "100-half", "10-full", "10-half"]] = None
    description: SafeText = ""
    clear_description: bool = False

    @model_validator(mode="after")
    def _not_empty(self) -> "PortProfile":
        if self.mode == "keep" and (self.enabled, self.poe, self.speed) == (None, None, None) and not self.description and not self.clear_description:
            raise ValueError("Profil hiçbir ayarı değiştirmiyor")
        return self


DEFAULTS = [
    PortProfile(id="ip-kamera", name="IP Kamera", mode="access", enabled=True, poe=True, speed="auto", description="IP Kamera"),
    PortProfile(id="access-point", name="Access Point", mode="trunk", enabled=True, poe=True, speed="auto", description="Access Point"),
    PortProfile(id="kullanici-pc", name="Kullanıcı PC", mode="access", enabled=True, speed="auto", description="Kullanici PC"),
    PortProfile(id="bos-port", name="Kapalı / Boş Port", mode="keep", enabled=False, poe=False, description="BOS"),
]


def store(folder: Path) -> JsonStore[PortProfile]:
    return JsonStore(folder / "port-profilleri.json", PortProfile, DEFAULTS)


def expand(p: PortProfile, ports: list[str], vlan: Optional[int], tagged: list[int], state: DeviceState, brand: Profile) -> tuple[list[Intent], list[str]]:
    """Seçili portlar için niyetler ve atlanan ayarların açıklaması."""
    vlan, tagged = vlan or p.vlan, tagged or p.tagged
    if not ports:
        raise Unsupported("Port seçmediniz.", hint="Port görünümünden en az bir port seçin.")
    if p.mode == "access" and not vlan:
        raise Unsupported(f"'{p.name}' profili için VLAN numarası girin.")
    if p.mode == "trunk" and not tagged:
        raise Unsupported(f"'{p.name}' profili için etiketli VLAN'ları girin.", hint="Örnek: 20,30")
    out: list[Intent] = []
    notes: list[str] = []
    for name in ports:
        if name not in state.ports:
            raise Unsupported(f"Cihazda '{name}' portu yok.")
        if p.mode == "access":
            assert vlan
            out.append(PortAccess(port=name, vlan=vlan))
        elif p.mode == "trunk":
            out.append(PortTrunk(port=name, native=vlan or 1, tagged=tagged))
        if p.description or p.clear_description:
            out.append(PortDescription(port=name, text=p.description))
        for kind, make in (("port_poe", p.poe is not None and PortPoe(port=name, enabled=bool(p.poe))), ("port_speed", p.speed and PortSpeed(port=name, speed=p.speed))):
            if not make:
                continue
            if kind in brand.commands:
                out.append(make)
            elif (note := f"{'PoE' if kind == 'port_poe' else 'Hız'} ayarı bu markada desteklenmediği için atlandı.") not in notes:
                notes.append(note)
        if p.enabled is not None:
            out.append(PortAdmin(port=name, enabled=p.enabled))
    return out, notes
