"""Koruma ve kolaylık özellikleri (STP, loop koruması...): ortak açıklamalar ve durum okuma.

Komutlar markanın YAML profilindeki `features` bölümündedir.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..core.models import DeviceState
from .profile import Profile


@dataclass(frozen=True)
class About:
    title: str
    what: str
    when: str
    on_note: str = ""
    """Açarken gösterilecek uyarı."""
    off_note: str = ""
    recommended: bool = False


ABOUT: dict[str, About] = {
    "stp": About(
        "STP (loop önleme)",
        "Switch'ler arasında bir döngü oluşursa fazla olan bağlantıyı kendiliğinden bekletir. Ağ çökmez, yalnızca o kablo devre dışı kalır.",
        "Hemen her ağda açık olmalı.",
        "Açılınca portlar kısa süre bekletilir: ağ ve bu bağlantı 30 saniyeye kadar kesilebilir. Başka switch'lerle bağlıysa trafiğin yolu değişebilir, yoğun saatte açmayın.",
        "STP kapanınca tek bir yanlış kablo bütün ağı durdurabilir.", True),
    "loop_guard": About(
        "Loop koruması",
        "Switch kendi gönderdiği test paketini geri alırsa o portta loop olduğunu anlar ve önlem alır. Masadaki ucuz bir switch'in kendine takılması gibi, STP'nin kaçırabildiği durumları da yakalar.",
        "STP ile birlikte açılması önerilir.",
        "Şu an loop varsa ilgili port kapanabilir. Bağlı olduğunuz port loop'un parçasıysa erişiminiz kesilir.",
        "Kapanınca uç portlardaki loop'lar fark edilmeyebilir.", True),
    "storm": About(
        "Broadcast fırtınası sınırı",
        "Bir porttan gelen broadcast trafiğini port hızının %10'u ile sınırlar. Bozuk bir cihaz veya loop bütün ağı doldurmaz.",
        "Kalabalık ağlarda faydalıdır. STP'nin yerine geçmez.",
        "Çok yoğun broadcast kullanan özel sistemler varsa etkilenebilir.",
        "Kapanınca bir porttaki yayın fırtınası bütün ağa yayılabilir."),
    "lldp": About(
        "LLDP (komşu tanıma)",
        "Switch, bağlı switch, telefon ve access point'lerle adını ve port numarasını paylaşır. Hangi kablonun nereye gittiğini böyle görürsünüz.",
        "Arıza aramayı kolaylaştırır. Bu programın loop kontrolü de kullanır.",
        "Switch'in adı ve modeli bağlı cihazlara görünür.",
        "Kapanınca program komşuları ve kendine dönen kabloyu LLDP ile göremez."),
    "igmp": About(
        "IGMP snooping (yayın trafiği)",
        "Kamera ve IPTV gibi multicast yayınları yalnızca izleyen portlara gönderir, diğer portları yormaz.",
        "Multicast kullanan kamera veya IPTV sistemi varsa işe yarar.",
        "Ağda IGMP sorgulayıcı (querier) yoksa bazı yayınlar birkaç dakika sonra kesilebilir. Açtıktan sonra görüntüleri kontrol edin.",
        "Kapanınca yayın trafiği bütün portlara gider."),
}


def members(state: DeviceState) -> list[str]:
    """Port bazlı özelliklerin uygulanacağı portlar. Port grubu üyelerine tek tek dokunulmaz."""
    return [p.name for p in state.ports.values() if not p.special]


def read_features(profile: Profile, state: DeviceState) -> dict[str, str]:
    """Özellik -> on | off | part | unknown (yapılandırma metninden)."""
    out: dict[str, str] = {}
    for f in profile.features:
        on = len(re.findall(f.on_line, state.config, re.M | re.I)) if f.on_line else 0
        if not state.config.strip():
            out[f.id] = "unknown"
        elif f.per != "device":
            want = len(members(state)) if f.per == "port" else len(state.vlans)
            out[f.id] = "off" if not on else "on" if on >= want else "part"
        elif f.off_line and re.search(f.off_line, state.config, re.M | re.I):
            out[f.id] = "off"
        else:
            out[f.id] = "on" if on else f.default
    return out
