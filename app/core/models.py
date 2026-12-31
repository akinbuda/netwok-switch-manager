"""Uygulama genelinde kullanılan veri modelleri."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, field_validator


class Protocol(str, Enum):
    SSH = "ssh"
    TELNET = "telnet"
    SERIAL = "serial"
    SNMP = "snmp"
    """Komut satırı olmayan D-Link Smart modeller. Şifre alanı yazma yetkili topluluk adını tutar."""


PROTOCOL_LABELS = {Protocol.SSH: "SSH", Protocol.TELNET: "Telnet", Protocol.SERIAL: "Konsol", Protocol.SNMP: "SNMP"}


class Status(str, Enum):
    UNKNOWN = "unknown"
    CONNECTED = "connected"
    AUTH = "auth"
    UNREACHABLE = "unreachable"
    ERROR = "error"


STATUS_LABELS: dict[Status, str] = {
    Status.UNKNOWN: "Henüz denenmedi",
    Status.CONNECTED: "Bağlandı",
    Status.AUTH: "Yetki hatası",
    Status.UNREACHABLE: "Ulaşılamıyor",
    Status.ERROR: "Hata",
}


class PendingIp(BaseModel):
    """Cihaza gönderilmiş ama yeni adresten henüz doğrulanmamış IP değişikliği."""

    host: str
    finish: list[str] = Field(default_factory=list)
    """Yeni adresten bağlanınca çalıştırılacak tamamlayıcı komutlar."""
    since: datetime = Field(default_factory=datetime.now)


class Device(BaseModel):
    id: str
    name: str = Field(min_length=1, max_length=64)
    host: str = Field(min_length=1, max_length=253, pattern=r"^[A-Za-z0-9._:\-]+$")
    port: int = Field(ge=1, le=65535)
    protocol: Protocol = Protocol.SSH
    profile_id: str
    username: str = Field(default="", max_length=64)
    baud: int = Field(default=9600, ge=300, le=921600)
    """Yalnızca konsol bağlantısında; host alanı COM port adını tutar."""
    options: dict[str, str] = Field(default_factory=dict)
    """Kullanıcının elle seçtiği lehçe ayarları (yalnızca varsayılandan farklı olanlar)."""
    status: Status = Status.UNKNOWN
    status_detail: str = ""
    last_seen: Optional[datetime] = None
    model: str = ""
    hostname: str = ""
    version: str = ""
    serial_no: str = ""
    mac: str = ""
    """Son okumadaki envanter bilgisi; cihaz kapalıyken de dışa aktarılabilir."""
    site: str = Field(default="", max_length=40)
    """Müşteri veya şube; listeyi gruplar."""
    watch: Optional[list[str]] = None
    """Kopunca haber verilecek portlar. None: bağlantısı olan trunk portlar."""
    port_names: list[str] = Field(default_factory=list)
    vlan_names: dict[int, str] = Field(default_factory=dict)
    """Son okunan portlar ve VLAN adları (Cisco adları yapılandırmaya yazmaz); switch bozulunca yedeği başka switch'e taşırken gerekir."""
    unsaved: bool = False
    """Bu araçla yapılmış, kalıcı kaydedilmemiş değişiklik var."""
    pending: Optional[PendingIp] = None

    @property
    def serial(self) -> bool:
        return self.protocol is Protocol.SERIAL

    @property
    def address(self) -> str:
        return f"{self.host}, {self.baud} baud" if self.serial else f"{self.host}:{self.port}"

    @field_validator("name", "host", "username", "site", mode="before")
    @classmethod
    def _strip(cls, v: object) -> object:
        return v.strip() if isinstance(v, str) else v

    @field_validator("name", "username", "site")
    @classmethod
    def _no_control(cls, v: str) -> str:
        if any(ord(c) < 32 or ord(c) == 127 for c in v):
            raise ValueError("Kontrol karakteri içeremez")
        return v


class Facts(BaseModel):
    hostname: str = ""
    model: str = ""
    version: str = ""
    serial: str = ""
    mac: str = ""


class PortMode(str, Enum):
    ACCESS = "access"
    TRUNK = "trunk"
    HYBRID = "hybrid"


class Port(BaseModel):
    name: str
    enabled: bool = True
    link: Optional[bool] = None
    mode: PortMode = PortMode.ACCESS
    pvid: Optional[int] = 1
    """Etiketsiz (untagged / native) VLAN. Üye değilse None."""
    tagged: list[int] = Field(default_factory=list)
    description: str = ""
    special: str = ""
    """Doluysa port basit access/trunk modeline uymuyor (LAG üyesi vb.); araç değiştirmez."""
    combo: bool = False
    """Aynı numaranın hem RJ45 (T) hem SFP (S) girişi var; ikisinden yalnızca biri çalışır."""
    media: str = ""
    """Combo portta kullanılan giriş: 'S', 'T' veya bilinmiyorsa boş."""
    speed: str = ""
    """Bağlantı hızı, cihazın yazdığı gibi (1000FDx, a-full a-1000)."""
    secure: Optional[int] = None
    """Port güvenliği açıksa izin verilen cihaz sayısı."""


class Poe(BaseModel):
    """Bir portun ağ kablosundan verdiği güç."""

    admin: Optional[bool] = None
    status: str = "unknown"
    """delivering | searching | off | fault | unknown"""
    raw: str = ""
    """Cihazın kendi ifadesi."""
    watts: Optional[float] = None
    limit: Optional[float] = None
    cls: str = ""
    priority: str = ""


class Vlan(BaseModel):
    id: int
    name: str = ""


class Group(Port):
    """Port grubu (LACP / Eth-Trunk / Port-channel). VLAN ayarı grup arayüzündedir."""

    num: int
    members: list[str] = Field(default_factory=list)


class Community(BaseModel):
    name: str = ""
    """Cihaz şifreli gösteriyorsa boş."""
    write: bool = False


class DeviceState(BaseModel):
    facts: Facts = Field(default_factory=Facts)
    vlans: dict[int, Vlan] = Field(default_factory=dict)
    ports: dict[str, Port] = Field(default_factory=dict)
    groups: dict[str, Group] = Field(default_factory=dict)
    users: list[str] = Field(default_factory=list)
    snmp: list[Community] = Field(default_factory=list)
    features: dict[str, str] = Field(default_factory=dict)
    """Koruma özellikleri: on | off | part | unknown"""
    dhcp_guard: str = ""
    """Sahte DHCP koruması: on | off, okunamıyorsa boş."""
    dhcp_trusted: list[str] = Field(default_factory=list)
    """Gerçek DHCP sunucusunun gelebileceği portlar."""
    poe: dict[str, Poe] = Field(default_factory=dict)
    """Boşsa switch PoE vermiyor ya da okunamadı."""
    poe_budget: tuple[Optional[float], Optional[float]] = (None, None)
    """(toplam, kullanılan) watt"""
    extras: dict[str, list[dict[str, str]]] = Field(default_factory=dict)
    """Ek özellik -> cihazdaki kayıtları (core/extras.py)."""
    svis: dict[int, list[str]] = Field(default_factory=dict)
    """VLAN -> yönetim adresleri ("192.168.1.2/24")."""
    gateway: str = ""
    config: str = ""
    read_at: datetime = Field(default_factory=datetime.now)
    warnings: list[str] = Field(default_factory=list)

    def find(self, name: str) -> Optional[Port]:
        """Port veya port grubu."""
        return self.ports.get(name) or self.groups.get(name)

    def links(self) -> list[Port]:
        """VLAN üyeliği ayrı ayrı yönetilenler: gruptaki portlar yerine grubun kendisi."""
        inside = {m for g in self.groups.values() for m in g.members}
        return [*(p for p in self.ports.values() if p.name not in inside), *self.groups.values()]


class MacEntry(BaseModel):
    mac: str
    vlan: Optional[int] = None
    port: str


class Neighbor(BaseModel):
    port: str
    name: str = ""
    chassis: str = ""
    remote_port: str = ""
    model: str = ""
    ip: str = ""
    endpoint: bool = False
    """Bilgisayar gibi uç cihaz: port adı yerine kendi MAC adresini bildirir."""
    protocol: str = "LLDP"


class PortErrors(BaseModel):
    """None: cihaz bu sayacı göstermiyor."""

    port: str
    rx: Optional[int] = None
    crc: Optional[int] = None
    tx: Optional[int] = None
    drops: Optional[int] = None

    @property
    def total(self) -> int:
        return sum(x or 0 for x in (self.rx if self.rx is not None else self.crc, self.tx, self.drops))


class LoopFinding(BaseModel):
    port: str
    level: str
    """loop: kesin, suspect: şüpheli, log: yalnızca eski kayıt, side: kesin loop'un olası yan etkisi, info: normal durum bilgisi."""
    signal: str
    text: str


class LoopReport(BaseModel):
    findings: list[LoopFinding] = Field(default_factory=list)
    checked: list[str] = Field(default_factory=list)
    unread: list[str] = Field(default_factory=list)
    stp: Optional[bool] = None
    """None: okunamadı."""
    pairs: list[tuple[str, str]] = Field(default_factory=list)
    """Aynı kablonun iki ucu olduğu kesin bilinen portlar."""
    was_open: list[str] = Field(default_factory=list)
    """Kontrol sırasında açık olan şüpheli portlar."""

    @property
    def verdict(self) -> str:
        levels = {f.level for f in self.findings}
        return next((v for v in ("loop", "suspect", "log") if v in levels), "clean")

    @property
    def ports(self) -> dict[str, str]:
        """Port -> en ağır bulgu (bilgi satırları hariç)."""
        out: dict[str, str] = {}
        for f in self.findings:  # ağırdan hafife sıralı
            if f.level not in ("info", "side"):
                out.setdefault(f.port, f.level)
        return out

    def of(self, port: str) -> list[LoopFinding]:
        return [f for f in self.findings if f.port == port and f.level not in ("info", "side")]


class Diag(BaseModel):
    """None: bu bölüm okunamadı ya da istenmedi; nedeni `notes` içindedir."""

    macs: Optional[list[MacEntry]] = None
    neighbors: Optional[list[Neighbor]] = None
    errors: Optional[list[PortErrors]] = None
    arp: dict[str, str] = Field(default_factory=dict)
    """IP -> MAC. Switch'in ağ geçidi olduğu VLAN'larda doludur."""
    loop: Optional[LoopReport] = None
    poe: dict[str, Poe] = Field(default_factory=dict)
    """Yalnızca SNMP ile okunduysa dolu; CLI sonucu DeviceState.poe içindedir."""
    notes: list[str] = Field(default_factory=list)
    source: str = ""
    read_at: datetime = Field(default_factory=datetime.now)


class ApplyResult(BaseModel):
    commands: list[str]
    output: str
    lost: bool = False
    """Yönetim adresi değişince oturumun kopması (beklenen durum)."""
