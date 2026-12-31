"""Markadan bağımsız niyetler ("5. portu VLAN 10 access yap").

Buradaki doğrulama aynı zamanda güvenlik sınırıdır: hiçbir alan satır sonu
içeremez, dolayısıyla form alanından cihaza ek komut sızdırılamaz.
"""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Interface
from typing import Annotated, Literal, Optional, Union

from pydantic import AfterValidator, BaseModel, Field, SecretStr, TypeAdapter, field_validator, model_validator

from . import extras

VlanId = Annotated[int, Field(ge=1, le=4094)]
PortName = Annotated[str, Field(pattern=r"^(?:[0-9]{0,3}[A-Za-z][A-Za-z\-]* ?)?[0-9][0-9/:.]*$", max_length=48)]
VlanName = Annotated[str, Field(pattern=r"^[A-Za-z0-9_\-]{1,32}$")]


def _safe_text(v: str) -> str:
    v = v.strip()
    # '?' CLI'da yardım tuşudur, tırnak ve ters bölü komutu bozar.
    if any(ord(c) < 32 or ord(c) > 126 or c in "\"'?\\" for c in v):
        raise ValueError("Yalnızca Türkçe karakter içermeyen düz metin kullanın; tırnak, ? ve \\ kullanılamaz")
    return v


SafeText = Annotated[str, AfterValidator(_safe_text), Field(max_length=64)]


class SetHostname(BaseModel):
    kind: Literal["hostname"] = "hostname"
    name: Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9_\-]{0,31}$")]


class CreateVlan(BaseModel):
    kind: Literal["vlan_create"] = "vlan_create"
    vlan: Annotated[int, Field(ge=2, le=4094)]
    name: VlanName


class DeleteVlan(BaseModel):
    kind: Literal["vlan_delete"] = "vlan_delete"
    vlan: Annotated[int, Field(ge=2, le=4094)]


class PortAccess(BaseModel):
    kind: Literal["port_access"] = "port_access"
    port: PortName
    vlan: VlanId


class PortTrunk(BaseModel):
    """İstenen SON durum: listede olmayan etiketli VLAN'lar porttan kaldırılır."""

    kind: Literal["port_trunk"] = "port_trunk"
    port: PortName
    native: VlanId = 1
    tagged: list[VlanId] = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def _clean(self) -> "PortTrunk":
        self.tagged = sorted(set(self.tagged))
        if self.native in self.tagged:
            raise ValueError("Etiketsiz (native) VLAN aynı anda etiketli listede olamaz")
        return self


class PortDescription(BaseModel):
    kind: Literal["port_description"] = "port_description"
    port: PortName
    text: SafeText = ""


class PortAdmin(BaseModel):
    kind: Literal["port_admin"] = "port_admin"
    port: PortName
    enabled: bool


class PortPoe(BaseModel):
    kind: Literal["port_poe"] = "port_poe"
    port: PortName
    enabled: bool


class PortSpeed(BaseModel):
    """1000 sabitlenemez: bakır gigabit standardı otomatik anlaşmayı zorunlu tutar."""

    kind: Literal["port_speed"] = "port_speed"
    port: PortName
    speed: Literal["auto", "100-full", "100-half", "10-full", "10-half"]


def _unicast(v: IPv4Address) -> IPv4Address:
    if v.is_multicast or v.is_unspecified or v.is_reserved:
        raise ValueError("Bu adres bir cihaza verilemez")
    return v


HostIp = Annotated[IPv4Address, AfterValidator(_unicast)]


class DnsServer(BaseModel):
    kind: Literal["dns"] = "dns"
    server: HostIp


class NtpServer(BaseModel):
    kind: Literal["ntp"] = "ntp"
    server: HostIp


class AdminUser(BaseModel):
    kind: Literal["user"] = "user"
    username: Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9_\-.]{0,14}$")]
    password: SecretStr

    @field_validator("password")
    @classmethod
    def _strong(cls, v: SecretStr) -> SecretStr:
        p = v.get_secret_value()
        if not 8 <= len(p) <= 15:
            raise ValueError("8-15 karakter olmalı (eski cihazların üst sınırı 15)")
        if any(not 33 <= ord(c) <= 126 or c in "\"'?\\" for c in p):
            raise ValueError("boşluk, Türkçe karakter, tırnak, ? ve \\ kullanılamaz")
        if not (any(c.isalpha() for c in p) and any(c.isdigit() for c in p)):
            raise ValueError("en az bir harf ve bir rakam içermeli")
        return v


class EnableSsh(BaseModel):
    kind: Literal["ssh"] = "ssh"
    username: Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9_\-.]{0,31}$")]


class ManagementIp(BaseModel):
    kind: Literal["mgmt_ip"] = "mgmt_ip"
    vlan: VlanId = 1
    address: IPv4Interface
    gateway: Optional[IPv4Address] = None

    @model_validator(mode="after")
    def _check(self) -> "ManagementIp":
        _unicast(self.address.ip)
        net = self.address.network
        if not 8 <= net.prefixlen <= 30:
            raise ValueError("Alt ağ maskesi /8 ile /30 arasında olmalı")
        if self.address.ip in (net.network_address, net.broadcast_address):
            raise ValueError("Bu adres ağ veya yayın adresi, cihaza verilemez")
        if self.gateway is not None and (self.gateway not in net or self.gateway == self.address.ip):
            raise ValueError("Ağ geçidi aynı alt ağda ve cihaz IP'sinden farklı olmalı")
        return self


class RemoveManagementIp(BaseModel):
    """Yalnızca aptal mod üretir; tek başına kullanılırsa cihaza ağdan erişim biter."""

    kind: Literal["mgmt_remove"] = "mgmt_remove"
    vlan: VlanId


class ManagementDhcp(BaseModel):
    """Sabit yönetim IP'sini bırakıp adresi DHCP'den aldırır. Yeni adres önceden bilinmez."""

    kind: Literal["mgmt_dhcp"] = "mgmt_dhcp"
    vlan: VlanId = 1


class DeleteUser(BaseModel):
    kind: Literal["user_delete"] = "user_delete"
    username: Annotated[str, Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_\-.@]{0,63}$")]


class SnmpAdd(BaseModel):
    """Yalnızca okuma yetkisi verilir."""

    kind: Literal["snmp_add"] = "snmp_add"
    community: Annotated[str, Field(pattern=r"^[A-Za-z0-9_\-.]{8,32}$")]

    @field_validator("community")
    @classmethod
    def _mixed(cls, v: str) -> str:
        if not (any(c.isalpha() for c in v) and any(c.isdigit() for c in v)):
            raise ValueError("en az bir harf ve bir rakam içermeli")
        return v


class SnmpDelete(BaseModel):
    kind: Literal["snmp_delete"] = "snmp_delete"
    community: Annotated[str, Field(pattern=r"^[!#-&(-;=@-\[\]-~]{1,64}$")]


class LagCreate(BaseModel):
    """LACP port grubu. Ad ve varsayılan kip markanın profilinden gelir."""

    kind: Literal["lag_create"] = "lag_create"
    group: Annotated[int, Field(ge=1, le=8)]
    ports: Annotated[list[PortName], Field(min_length=2, max_length=8)]
    name: Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z\- ]*[0-9]+$")]
    mode: Literal["access", "trunk", "hybrid"] = "access"


class LagDelete(BaseModel):
    kind: Literal["lag_delete"] = "lag_delete"
    name: Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z\- ]*[0-9]+$")]


class PortSecurity(BaseModel):
    """Porta en çok `max` cihaz takılabilir; ilk görülenler öğrenilir, sonrakiler engellenir."""

    kind: Literal["port_security"] = "port_security"
    port: PortName
    enabled: bool
    max: Annotated[int, Field(ge=1, le=8)] = 1


class DhcpGuard(BaseModel):
    """DHCP snooping: yalnızca güvenilen portlardan gelen sunucu yanıtları geçer."""

    kind: Literal["dhcp_guard"] = "dhcp_guard"
    enabled: bool
    trusted: Annotated[list[PortName], Field(max_length=32)] = []

    @model_validator(mode="after")
    def _some(self) -> "DhcpGuard":
        if self.enabled and not self.trusted:
            raise ValueError("Modem, router veya DHCP sunucusunun bağlı olduğu portu seçin. Seçilmezse kimse IP alamaz")
        return self


class RestoreLines(BaseModel):
    """Yedekten geri yüklenen, ayrı bir işlemi olmayan satırlar (cihazın kendi yazımıyla)."""

    kind: Literal["restore"] = "restore"
    title: str
    lines: Annotated[list[str], Field(min_length=1)]
    want: list[tuple[str, str]] = []
    """Uygulamadan sonra yapılandırmada bulunması gereken (başlık, satır) çiftleri."""
    gone: list[tuple[str, str]] = []


class Feature(BaseModel):
    """STP, loop koruması gibi bir özelliği açar/kapatır; komutlar profildeki `features` bölümünden gelir."""

    kind: Literal["feature"] = "feature"
    feature: Literal["stp", "loop_guard", "storm", "lldp", "igmp"]
    enabled: bool


class Unrestrict(BaseModel):
    """Profildeki `strip` kurallarından üretilmiş kısıt temizliği (yalnızca aptal mod)."""

    kind: Literal["unrestrict"] = "unrestrict"
    title: str
    lines: Annotated[list[str], Field(min_length=1)]
    gone: list[tuple[str, str]]
    """Uygulamadan sonra yapılandırmada kalmaması gereken (başlık, satır) çiftleri."""


class Extra(BaseModel):
    """core/extras.py'deki özelliklerden biri. Değerler orada doğrulanıp tek biçime çevrilir."""

    kind: Literal["extra"] = "extra"
    what: str
    values: dict[str, str] = {}
    secret: SecretStr = SecretStr("")
    remove: bool = False

    @model_validator(mode="after")
    def _clean(self) -> "Extra":
        self.values = extras.clean(self.what, self.values, self.remove)
        s = self.secret.get_secret_value()
        if any(f.type == "secret" for f in extras.EXTRAS[self.what].fields) and not self.remove:
            if not re.fullmatch(r"[A-Za-z0-9_\-.@#%+=]{8,31}", s):
                raise ValueError("Paylaşılan anahtar: 8-31 karakter olmalı. Harf, rakam ve _ - . @ # % + = kullanılabilir")
        return self


FORBIDDEN = (r"^\s*(?:do\s+)?(?:wr(?:i(?:te?)?)?\b|save\b|commit\b|copy\b|relo\w*|reb\w*|reset\b|erase\b|del\w*\s+(?:/|flash|startup|nvram)|format\b|boot\b|"
             r"factory|restore\b|rollback\b|load\b|ip\s+address\b|crypto\s+key\s+zeroize|config(?:ure)?\s+(?:replace|ipif)\b|request\s+system|"
             r"(?:no|undo)\s+(?:username|local-user|startup|ip\s+address|interface\s+vlan\w*)\b|(?:set|delete)\s+(?:interfaces\s+(?:irb|vlan|me0)|system\s+(?:services|login))\b)")
"""Şablonda yasak: kaydetme/yeniden başlatma/silme. Kaydetmek yalnızca doğrulamadan
sonra programın işidir; diğerleri geri dönülemez."""


class RunCommands(BaseModel):
    """Kullanıcı şablonundan üretilmiş, markaya özel ayar komutları."""

    kind: Literal["raw"] = "raw"
    title: Annotated[str, Field(max_length=60)]
    lines: Annotated[list[Annotated[str, Field(min_length=1, max_length=400)]], Field(min_length=1, max_length=200)]

    @field_validator("lines")
    @classmethod
    def _safe(cls, v: list[str]) -> list[str]:
        for ln in v:
            if any(ord(c) < 32 or ord(c) > 126 for c in ln) or "?" in ln:
                raise ValueError(f"Komutta Türkçe karakter veya ? kullanılamaz: {ln}")
            if re.match(FORBIDDEN, ln, re.I):
                raise ValueError(f"Bu komut şablonda kullanılamaz: {ln}. Kaydetme, silme, yeniden başlatma ve IP değişikliği kapalıdır")
        return v


Intent = Annotated[
    Union[SetHostname, CreateVlan, DeleteVlan, PortAccess, PortTrunk, PortDescription, PortAdmin,
          PortPoe, PortSpeed, DnsServer, NtpServer, AdminUser, EnableSsh, ManagementIp, RunCommands, RemoveManagementIp, Unrestrict, Feature, ManagementDhcp, RestoreLines,
          DeleteUser, SnmpAdd, SnmpDelete, LagCreate, LagDelete, PortSecurity, DhcpGuard, Extra],
    Field(discriminator="kind"),
]
IntentAdapter: TypeAdapter[Intent] = TypeAdapter(Intent)

INTENT_LABELS: dict[str, str] = {
    "hostname": "Cihaz adı",
    "vlan_create": "VLAN ekle",
    "vlan_delete": "VLAN sil",
    "port_access": "Port: access",
    "port_trunk": "Port: trunk",
    "port_description": "Port açıklaması",
    "port_admin": "Port aç / kapa",
    "port_poe": "PoE aç / kapa",
    "port_speed": "Hız / duplex",
    "dns": "DNS sunucusu",
    "ntp": "Saat (NTP) sunucusu",
    "user": "Yönetici kullanıcı",
    "ssh": "SSH erişimi",
    "mgmt_ip": "Yönetim IP adresi",
    "raw": "Şablon komutları",
    "user_delete": "Kullanıcı sil",
    "snmp_add": "SNMP topluluğu ekle",
    "snmp_delete": "SNMP topluluğu sil",
    "lag_create": "Port grubu kur",
    "lag_delete": "Port grubu sil",
    "port_security": "Port güvenliği",
    "dhcp_guard": "Sahte DHCP koruması",
    "extra": "Ek özellik",
}
