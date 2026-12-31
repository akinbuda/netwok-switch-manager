"""Kullanıcının Jinja2 komut şablonları (toplu işlem için)."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from jinja2 import StrictUndefined, TemplateError, UndefinedError, meta
from jinja2.sandbox import SandboxedEnvironment
from pydantic import Field, ValidationError, field_validator

from ..core.errors import Unsupported
from ..core.intents import RunCommands
from ..core.models import Device, DeviceState
from .json_store import JsonStore, Named

_env = SandboxedEnvironment(undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
BUILTIN = {"cihaz": "kayıtlı ad", "ip": "IP adresi", "model": "model", "hostname": "cihazın kendi adı", "portlar": "port adları", "vlanlar": "VLAN numaraları"}
"""Her cihaz için kendiliğinden doldurulan değişkenler."""


class CommandTemplate(Named):
    id: str = Field(pattern=r"^[a-z0-9\-]{1,40}$")
    name: str = Field(min_length=1, max_length=50)
    profiles: list[str] = Field(min_length=1)
    """Komut dili markaya özeldir; yalnızca bu profillerdeki cihazlara gönderilir."""
    body: str = Field(min_length=1, max_length=8000)

    @field_validator("body")
    @classmethod
    def _parses(cls, v: str) -> str:
        try:
            _env.parse(v)
        except TemplateError as e:
            raise ValueError(f"Şablon yazımı hatalı (satır {getattr(e, 'lineno', '?')}): {e.message}") from e
        return v.replace("\r\n", "\n")

    @property
    def variables(self) -> list[str]:
        """Kullanıcıya sorulacak değerler."""
        return sorted(meta.find_undeclared_variables(_env.parse(self.body)) - set(BUILTIN) - {"range"})


DEFAULTS = [
    CommandTemplate(id="huawei-snmp", name="Huawei: SNMP okuma aç", profiles=["huawei"],
                    body="snmp-agent\nsnmp-agent sys-info version v2c\nsnmp-agent community read cipher {{ topluluk }}\nsnmp-agent sys-info location {{ konum }}\n"),
    CommandTemplate(id="cisco-snmp", name="Cisco: SNMP okuma aç", profiles=["cisco_ios"], body="snmp-server community {{ topluluk }} RO\nsnmp-server location {{ konum }}\n"),
]


def store(folder: Path) -> JsonStore[CommandTemplate]:
    return JsonStore(folder / "komut-sablonlari.json", CommandTemplate, DEFAULTS)


def render(t: CommandTemplate, d: Device, st: DeviceState, values: Mapping[str, str]) -> RunCommands:
    ctx: dict[str, Any] = {**values, "cihaz": d.name, "ip": d.host, "model": st.facts.model, "hostname": st.facts.hostname,
                           "portlar": list(st.ports), "vlanlar": sorted(st.vlans)}
    try:
        text = _env.from_string(t.body).render(ctx)
        lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if not lines:
            raise Unsupported("Şablon bu cihaz için komut üretmedi.")
        return RunCommands(title=t.name, lines=lines)
    except UndefinedError as e:
        raise Unsupported(f"Şablonda değeri olmayan değişken: {e.message}") from e
    except ValidationError as e:
        raise Unsupported(e.errors()[0]["msg"].removeprefix("Value error, ")) from None
    except (TemplateError, TypeError, ValueError, ArithmeticError) as e:
        raise Unsupported(f"Şablon işlenemedi: {e}") from e
