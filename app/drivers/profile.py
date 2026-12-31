"""Marka profili (YAML) şeması ve lehçe (komut farkı) çözümleme."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal, Mapping, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from ..core.errors import ProfileError
from ..core.models import Facts


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")  # YAML'daki yazım hatası sessizce geçmesin


def _regex(v: Any) -> Any:
    for p in v if isinstance(v, list) else [v]:
        if isinstance(p, str):
            try:
                re.compile(p)
            except re.error as e:
                raise ValueError(f"Geçersiz regex {p!r}: {e}") from e
    return v


class Answer(_Strict):
    """Cihazın sorduğu soruya verilecek yanıt. `send: ""` = yalnızca Enter."""

    expect: str
    send: str
    """Şablon olabilir; `{{ password }}` yalnızca kullanıcı oluştururken geçerlidir."""
    _v = field_validator("expect")(_regex)


class SessionSpec(_Strict):
    prompt: str
    config_prompt: str = ""
    config_enter: list[str] = Field(default_factory=list)
    config_exit: str = ""
    teardown: list[str] = []
    """Çıkmadan önce geri alınacak oturum ayarları."""
    logout: str = "exit"
    abort: list[str] = Field(default_factory=list)
    """Hata olursa yapılandırma kipinden çıkmadan önce (aday yapılandırmayı silmek gibi)."""
    setup: list[str] = Field(default_factory=list)
    enable: bool = False
    more: str = r"-{2,}\s*\(?more\)?.*"
    _v = field_validator("prompt", "config_prompt", "more")(_regex)


class DetectSpec(_Strict):
    command: str
    regex: str
    _v = field_validator("regex")(_regex)


class FactsSpec(_Strict):
    commands: list[str]
    hostname: str = ""
    model: str = ""
    version: str = ""
    serial: str = ""
    mac: str = ""
    _v = field_validator("hostname", "model", "version", "serial", "mac")(_regex)


class ParseSpec(_Strict):
    """Girintili blok yapısındaki running-config için okuma kuralları."""

    config: str
    status: str = ""
    status_row: str = ""
    port_alias: dict[str, str] = Field(default_factory=dict)
    port_format: str = "{}"
    vlan_table: str = ""
    """Bazı cihazlar VLAN'ları running-config'te göstermez (Cisco VTP sunucusu)."""
    vlan_row: str = ""
    vlan_list: str = ""
    vlan_header: str = ""
    vlan_name: str = ""
    interface_header: str = ""
    mode: str = ""
    access_vlan: str = ""
    trunk_native: str = ""
    trunk_allowed: str = ""
    trunk_removed: str = ""
    default_mode: Literal["access", "trunk", "hybrid"] = "access"
    trunk_default: Literal["none", "one", "all"] = "one"
    description: str = r"^description (.+)$"
    shutdown: str = r"^shutdown$"
    special: str = ""
    svi_header: str = ""
    svi_ip: str = r"^ip address (\d+\.\d+\.\d+\.\d+)[/ ](\S+)"
    gateway: str = ""


class Choice(_Strict):
    label: str
    evidence: str = ""
    """running-config'te eşleşirse bu seçenek otomatik seçilir."""
    _v = field_validator("evidence")(_regex)


class Option(_Strict):
    label: str
    help: str = ""
    default: str
    choices: dict[str, Choice]

    @model_validator(mode="after")
    def _default_exists(self) -> "Option":
        if self.default not in self.choices:
            raise ValueError(f"default '{self.default}' choices içinde yok")
        return self


class Preset(_Strict):
    label: str
    model: str = ""
    version: str = ""
    options: dict[str, str]
    _v = field_validator("model", "version")(_regex)

    def matches(self, f: Facts) -> bool:
        checks = [(self.model, f.model), (self.version, f.version)]
        active = [(p, v) for p, v in checks if p]
        return bool(active) and all(re.search(p, v, re.I) for p, v in active)


class TableSpec(_Strict):
    """Tablo okuma kuralı. `row`: satır başına regex; `split`: kayıt başlangıcı,
    `fields`: kaydın içinde aranan değerler."""

    command: str | list[str]
    """Liste ise cihazın kabul ettiği ilk komut kullanılır. {{ ports }} tüm port aralığı,
    {{ up }} bağlantısı olan portlardır."""
    row: str | list[str] = []
    split: str = ""
    fields: dict[str, str] = {}
    same_port: bool = False
    """Aynı porttaki ikinci kayıtta port adı tekrar yazılmıyorsa öncekinden alınır."""
    _v = field_validator("row", "split")(_regex)

    @field_validator("fields")
    @classmethod
    def _fields(cls, v: dict[str, str]) -> dict[str, str]:
        _regex(list(v.values()))
        return v


class DiagSpec(_Strict):
    macs: Optional[TableSpec] = None
    lldp: Optional[TableSpec] = None
    cdp: Optional[TableSpec] = None
    errors: Optional[TableSpec] = None
    arp: str = ""
    """IP - MAC eşlemesini gösteren komut; sütun düzeni önemli değildir."""
    traffic: Optional[TableSpec] = None
    """Port başına toplam bayt: port, rx, tx."""


class CableSpec(_Strict):
    """Kablo testi (TDR). Portun bağlantısını birkaç saniye keser, ayar değiştirmez."""

    start: list[str] = Field(min_length=1)
    """Son komutun çıktısı `show` yoksa sonuçtur. {{ port }} port adıdır."""
    config: bool = False
    """Komutlar yapılandırma kipinde çalışır (Huawei, Comware)."""
    wait: float = 0
    show: str = ""
    answers: list[Answer] = []
    row: str = ""
    """Çift başına satır: pair, status, length. Tek satırda bütün sonuç varsa pair olmayabilir."""
    _v = field_validator("row")(_regex)


class GuardSpec(_Strict):
    """Port güvenliği ve DHCP koruması nasıl okunur. Komutlar `commands.port_security / dhcp_guard`."""

    port_on: str = ""
    """Portun altındaki satır."""
    port_max: str = ""
    port_line: str = ""
    """Portun altında değil genel ayarda ise: (?P<ports>...) ve (?P<max>...)."""
    dhcp_on: str = ""
    trust: str = ""
    """Portun altındaki güven satırı."""
    trust_line: str = ""
    """Genel ayardaki güven satırı: (?P<ports>...)."""
    blocked: bool = False
    """trust_line güvenilenleri değil, engellenenleri sayıyorsa (klasik D-Link)."""
    _v = field_validator("port_on", "port_max", "port_line", "dhcp_on", "trust", "trust_line")(_regex)


class ExtraSpec(_Strict):
    """Ek özelliğin (core/extras.py) bu markadaki komutları ve okunuşu."""

    add: str
    remove: str
    each: list[str] = []
    """Her eşleşme bir kayıttır. Blok altındaki satır 'başlık > satır' biçiminde aranır."""
    also: list[str] = []
    """Kaydın geçerli olması için bulunması gereken diğer satırlar; <<alan>> önce okunan değerdir."""
    may: list[str] = []
    """Varsa ek bilgi veren satırlar."""
    hide: list[str] = []
    """Bu markada kullanılmayan form alanları."""
    note: str = ""

    @field_validator("each", "also", "may")
    @classmethod
    def _rx(cls, v: list[str]) -> list[str]:
        _regex([re.sub(r"<<\w+>>", "x", p) for p in v])
        return v


class PoeSpec(_Strict):
    """PoE durumu. Tablolar port adına göre birleştirilir: admin, status, watt | mw, limit | limit_mw, cls, priority."""

    tables: list[TableSpec]
    total: str = ""
    used: str = ""
    """İlk tablonun çıktısındaki toplam ve kullanılan güç (watt)."""
    _v = field_validator("total", "used")(_regex)


class LoopSpec(_Strict):
    """Loop kontrolü. Hepsi yalnızca okuma komutudur; cihazın tanımadığı atlanır."""

    guard: Optional[TableSpec] = None
    """Markanın loop koruması: port, status."""
    guard_hit: str = r"loop|yes"
    """`status` bu desene uyuyorsa loop yakalanmıştır."""
    stp: Optional[TableSpec] = None
    """port, status; varsa role (backup) ya da bridge (designated bridge)."""
    err_down: Optional[TableSpec] = None
    """Korumanın kapattığı portlar: port, cause."""
    counters: Optional[TableSpec] = None
    """Gelen paket sayaçları: port, bcast; ayrı verilmiyorsa both (broadcast + multicast)."""
    log: str | list[str] = []
    clear_log: str | list[str] = []
    """Cihaz kayıtlarını silen komut; listede ilk kabul edilen kullanılır."""
    _v = field_validator("guard_hit")(_regex)


class StripRule(_Strict):
    """Aptal modda kaldırılacak kısıt: yapılandırmada `match` satırı varsa `undo` gönderilir."""

    title: str
    match: str
    """Adlandırılmış gruplar `undo` içinde kullanılır; {{ line }} satırın tamamıdır."""
    undo: str
    scope: Literal["port", "global"] = "port"
    covers: str = ""
    """Bu kısıtla birlikte etkisini yitiren yan satırlar (elle bakılacaklar listesine girmez)."""
    _v = field_validator("match", "covers")(_regex)


class FactorySpec(_Strict):
    """Fabrika ayarına sıfırlama. '-' ile başlayan komutun hatası önemsizdir.
    Son komut cihazı yeniden başlatır."""

    commands: list[str] = Field(min_length=1)
    answers: list[Answer] = []
    note: str = ""


class SpaceSpec(_Strict):
    command: str
    regex: str
    """İlk grup: boş alan."""
    unit: int = 1
    _v = field_validator("regex")(_regex)


class SlotSpec(_Strict):
    """İki imaj alanlı cihazlar: çalışan alan bulunur, dosya diğerine yazılır."""

    command: str
    running: str
    names: list[str] = Field(min_length=2, max_length=2)
    optional: bool = False
    """Alan bilgisi okunamayan sürümlerde dosya adıyla çalışılabiliyorsa True."""
    _v = field_validator("running")(_regex)


class FirmwareSpec(_Strict):
    """Yazılım güncelleme. Şablon değişkenleri: server, file, slot, version, md5, re_file, re_version, re_size.
    'a || b' sürüme göre değişen yazımlardır; cihaz ilkini tanımazsa ikincisi denenir."""

    ext: list[str] = []
    space: Optional[SpaceSpec] = None
    slots: Optional[SlotSpec] = None
    upload: str
    verify: str
    verified: str
    """verify çıktısında bulunması gereken desen."""
    activate: list[str] = []
    reboot: str
    answers: list[Answer] = []
    keeps: str
    """Eski sürüme ne olduğu (kullanıcıya gösterilir)."""
    note: str = ""


class FeatureSpec(_Strict):
    """Açılıp kapatılabilen koruma özelliği. Açıklamaları features.py içindedir."""

    id: Literal["stp", "loop_guard", "storm", "lldp", "igmp"]
    on_line: str = ""
    """Yapılandırmada açık olduğunu gösteren satır."""
    off_line: str = ""
    default: Literal["on", "off", "unknown"] = "off"
    """İki satır da yoksa geçerli durum."""
    per: Literal["device", "port", "vlan"] = "device"
    """port / vlan: satır her port ya da VLAN için ayrı yazılır."""
    enable: str
    disable: str
    note: str = ""
    _v = field_validator("on_line", "off_line")(_regex)


class LagSpec(_Strict):
    """LACP port grupları. Komutlar `commands.lag_create / lag_delete` altındadır."""

    name: str
    """Grup arayüzünün adı: Port-channel{}"""
    header: str = ""
    """Yapılandırmada grup arayüzünün başlığı (numara 1. grup)."""
    member: str = ""
    """Portun altındaki üyelik satırı (numara 1. grup)."""
    vlan_on: Literal["group", "members"] = "group"
    """Klasik D-Link'te grup arayüzü yoktur, VLAN üye portlara verilir."""
    reset: bool = True
    """Üye portlar gruba girmeden önce VLAN 1'e alınır."""
    _v = field_validator("header", "member")(_regex)


class AccountSpec(_Strict):
    users: str = ""
    snmp: str = ""
    """(?P<name>...) ve isteğe bağlı (?P<cipher>...); satırın kalanı yetkiyi anlatır."""
    snmp_write: str = r"\b(?:rw|write|unrestricted|read_write|read-write)\b"
    _v = field_validator("users", "snmp", "snmp_write")(_regex)


class RebootSpec(_Strict):
    command: str
    answers: list[Answer] = []
    """Kaydetme sorusuna her zaman hayır denir; kaydetme kararı kullanıcınındır."""


class ComboSpec(_Strict):
    """Çift girişli (RJ45 + SFP) portlar: model deseni ve port aralığı."""

    model: str
    ports: str
    _v = field_validator("model")(_regex)


class SaveSpec(_Strict):
    enter: list[str] = []
    exit: list[str] = []
    command: str
    answers: list[Answer] = Field(default_factory=list)
    success: str = ""
    """Boşsa cihaz sessizdir; yalnızca hata metni aranır."""
    timeout: float = 120
    _v = field_validator("success")(_regex)


class Profile(_Strict):
    id: str = Field(pattern=r"^[a-z0-9_]+$")
    vendor: str
    label: str
    note: str = ""
    verified: Literal["simulator", "field", "none"] = "none"
    driver: str = "block"
    netmiko_type: str
    factory_login: str = ""
    """Fabrika girişi için ipucu; ilk kurulumda gösterilir."""
    protocols: list[Literal["ssh", "telnet", "snmp"]] = ["ssh", "telnet"]
    session: SessionSpec
    detect: Optional[DetectSpec] = None
    facts: FactsSpec
    parse: Optional[ParseSpec] = None
    options: dict[str, Option] = Field(default_factory=dict)
    presets: list[Preset] = Field(default_factory=list)
    answers: list[Answer] = Field(default_factory=list)
    errors: list[str]
    commands: dict[str, str] = {}
    """Boşsa profil salt okunurdur: okuma, yedek ve teşhis yapılır, ayar yapılmaz."""
    diag: DiagSpec = DiagSpec()
    poe: Optional[PoeSpec] = None
    loop: LoopSpec = Field(default_factory=LoopSpec)
    combo: list[ComboSpec] = []
    features: list[FeatureSpec] = []
    strip: list[StripRule] = []
    factory: Optional[FactorySpec] = None
    lag: Optional[LagSpec] = None
    accounts: AccountSpec = AccountSpec()
    reboot: Optional[RebootSpec] = None
    cable: Optional[CableSpec] = None
    extras: dict[str, Optional[ExtraSpec]] = {}
    guard: GuardSpec = GuardSpec()
    firmware: Optional[FirmwareSpec] = None
    firmware_note: str = ""
    """Güncelleme desteklenmiyorsa nedeni."""
    rollback_minutes: int = 0
    """Cihaz, onaylanmayan değişikliği bu süre sonunda kendisi geri alır (Junos)."""
    commit: str = ""
    mgmt_finish: str = ""
    """Yönetim IP'si değişip yeni adresten bağlanılınca çalışacak komutlar."""
    user_replaces_login: bool = False
    """Cihazda tek yönetici hesabı varsa yeni kullanıcı mevcut girişin yerine geçer."""
    warnings: dict[str, str] = Field(default_factory=dict)
    """İşlem türü -> önizlemede gösterilecek markaya özel uyarı."""
    save: SaveSpec = SaveSpec(command="")
    _v = field_validator("errors")(_regex)

    @field_validator("guard", mode="before")
    @classmethod
    def _no_guard(cls, v: Any) -> Any:
        return v or {}

    @field_validator("commands", mode="before")
    @classmethod
    def _dropped(cls, v: Any) -> Any:
        """Türetilen profilde `komut: null` üst profildeki komutu kaldırır."""
        return {k: x for k, x in v.items() if x is not None} if isinstance(v, dict) else v

    @property
    def read_only(self) -> bool:
        return not self.commands

    @model_validator(mode="after")
    def _check_presets(self) -> "Profile":
        for p in self.presets:
            for k, v in p.options.items():
                if k not in self.options or v not in self.options[k].choices:
                    raise ValueError(f"'{p.label}' ön ayarında bilinmeyen seçenek: {k}={v}")
        return self


class ResolvedOption(BaseModel):
    value: str
    source: Literal["manual", "config", "preset", "default"]
    detail: str = ""


def resolve_options(
    profile: Profile, facts: Facts, config: str = "", overrides: Mapping[str, str] | None = None
) -> dict[str, ResolvedOption]:
    """Öncelik: elle seçim > cihazın kendi yapılandırması > model/sürüm > varsayılan."""
    overrides = overrides or {}
    preset = next((p for p in profile.presets if p.matches(facts)), None)
    out: dict[str, ResolvedOption] = {}
    for key, opt in profile.options.items():
        manual = overrides.get(key)
        if manual in opt.choices:
            out[key] = ResolvedOption(value=manual, source="manual")
            continue
        found = [k for k, c in opt.choices.items() if c.evidence and re.search(c.evidence, config, re.M)]
        if len(found) == 1:
            out[key] = ResolvedOption(value=found[0], source="config")
        elif preset and key in preset.options:
            out[key] = ResolvedOption(value=preset.options[key], source="preset", detail=preset.label)
        else:
            out[key] = ResolvedOption(value=opt.default, source="default")
    return out


def _merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in over.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_profiles(*folders: Path) -> tuple[dict[str, Profile], list[str]]:
    """Profilleri yükler; sonraki klasör öncekini ezer. (profiller, uyarılar) döner.

    Aynı id'li kullanıcı dosyası yerleşik profilin ÜZERİNE uygulanır; yani
    yalnızca değişen satırları yazmak yeterlidir. İlk klasördeki (yerleşik) hata
    ölümcüldür, kullanıcı dosyasındaki hata uyarıya dönüşür.
    """
    raw: dict[str, dict[str, Any]] = {}
    profiles: dict[str, Profile] = {}
    warnings: list[str] = []
    for level, folder in enumerate(folders):
        files = sorted(folder.glob("*.yaml")) + sorted(folder.glob("*.yml"))
        layer: dict[str, dict[str, Any]] = {}
        for f in files:
            try:
                data = yaml.safe_load(f.read_text(encoding="utf-8"))
                if not isinstance(data, dict) or not isinstance(data.get("id"), str):
                    raise ValueError("Dosyada 'id' alanı yok")
                layer[data["id"]] = data
            except (yaml.YAMLError, ValueError, OSError) as e:
                if level == 0:
                    raise ProfileError(f"{f.name}: {e}") from e
                warnings.append(f"{f.name} yüklenemedi: {e}")
        candidate = dict(raw)
        for pid, data in layer.items():
            candidate[pid] = _merge(raw[pid], data) if pid in raw else data
        # Önce bu katmanda değişenler: hatalıysa geri alınır, ondan türeyenler etkilenmez.
        for pid in [*layer, *(p for p in raw if p not in layer)]:
            try:
                profiles[pid] = Profile.model_validate(_expand(pid, candidate))
            except (ValidationError, ProfileError, TypeError) as e:
                if level == 0:
                    raise ProfileError(f"{pid}: {e}") from e
                warnings.append(f"'{pid}' profili geçersiz, yok sayıldı: {e}")
                if pid in raw:
                    candidate[pid] = raw[pid]
                else:
                    candidate.pop(pid)
        raw = candidate
    return profiles, warnings


def _expand(pid: str, raw: Mapping[str, dict[str, Any]], seen: tuple[str, ...] = ()) -> dict[str, Any]:
    if pid in seen or pid not in raw:
        raise ProfileError(f"extends zinciri hatalı: {' > '.join((*seen, pid))}")
    data = dict(raw[pid])
    parent = data.pop("extends", None)
    return _merge(_expand(parent, raw, (*seen, pid)), data) if parent else data
