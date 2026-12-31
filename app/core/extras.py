"""Ek yönetim özellikleri: telefon VLAN'ı, yalıtım, STP, yönlendirme, DHCP, erişim kuralı...

Her özellik burada BİR kez tanımlanır. Form, komut üretimi, cihazdan okuma ve doğrulama bu
tanımdan çalışır; markanın komutları YAML profilindeki `extras` bölümündedir.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Literal

Type = Literal["port", "vlan", "ip", "iface", "net", "int", "choice", "secret"]


@dataclass(frozen=True)
class Field:
    key: str
    label: str
    type: Type
    help: str = ""
    default: str = ""
    choices: tuple[tuple[str, str], ...] = ()
    lo: int = 0
    hi: int = 0
    many: bool = False
    """Formda birden çok port yazılabilir; her port ayrı işlem olur."""
    optional: bool = False


@dataclass(frozen=True)
class About:
    id: str
    group: str
    title: str
    what: str
    fields: tuple[Field, ...]
    key: tuple[str, ...]
    """Kaydı tanıtan alanlar: aynı anahtarla eklenince öncekinin yerine geçer. Boşsa cihazda tek kayıt vardır."""
    warn: str = ""
    off_warn: str = ""
    cuts: bool = False
    """Yönetim bağlantısını kesebilir."""


GROUPS = {
    "port": ("Port özellikleri", "Seçtiğiniz portlara uygulanır."),
    "stp": ("STP yönetimi", "Loop önlemenin düzenli çalışması için ana switch ve uç port ayarları."),
    "l3": ("Yönlendirme ve DHCP", "VLAN'lar arası geçiş için switch'in L3 desteklemesi gerekir."),
    "security": ("Erişim ve kayıt", "Ağlar arası erişim, kullanıcı doğrulama ve merkezi kayıt."),
}

_PORTS = Field("port", "Portlar", "port", many=True)
_PRIORITY = tuple((str(n), t) for n, t in ((0, "0 (kesinlikle ana switch)"), (4096, "4096 (ana switch, önerilen)"), (8192, "8192 (yedek ana switch)"), (16384, "16384"), (32768, "32768 (varsayılan)"), (61440, "61440 (hiç ana switch olmasın)")))

EXTRAS: dict[str, About] = {a.id: a for a in (
    About("voice", "port", "Telefon VLAN'ı (voice VLAN)",
          "IP telefon ve arkasındaki bilgisayar aynı portta ayrı VLAN'larda çalışır. Telefon VLAN numarasını switch'ten öğrenir.",
          (_PORTS, Field("vlan", "Telefon VLAN'ı", "vlan")), ("port",),
          "Telefon, VLAN'ı öğrenmek için LLDP veya CDP kullanır. Telefon yeniden başlatılınca yeni ağa geçer."),
    About("isolate", "port", "Port yalıtımı",
          "Yalıtılan portlar birbirini göremez, yalnızca yalıtılmamış portlarla (modem, sunucu, uplink) konuşur. Otel odaları, kameralar ve misafir ağı için kullanılır.",
          (_PORTS, Field("uplink", "Erişebilecekleri port", "port", "Modem, router veya ana switch'in takılı olduğu port.", optional=True)), ("port",),
          "Uplink portunu yalıtmayın. Yazıcı veya dosya paylaşımı kullanan bilgisayarlar birbirini göremez.", cuts=True),
    About("mirror", "port", "Port aynalama (mirror)",
          "Bir portun bütün trafiğini başka bir porta kopyalar. O porta takılı bilgisayarda Wireshark gibi programlarla inceleyebilirsiniz.",
          (Field("source", "İzlenecek port", "port"), Field("dest", "Kopyanın gideceği port", "port", "İnceleme yapacak bilgisayarın takılı olduğu port.")), (),
          "Hedef porttaki bilgisayar aynalama sürerken ağa erişemeyebilir. Switch'e o porttan bağlanmayın. İşiniz bitince kaldırın.", cuts=True),
    About("rate", "port", "Hız sınırı",
          "Portun gelen ve giden hızını sınırlar. Misafir ağı veya kiracılar için kullanılır.",
          (_PORTS, Field("mbps", "Sınır (Mbit/s)", "int", lo=1, hi=1000, default="20")), ("port",),
          "Sınır, porttaki bütün trafiğe uygulanır."),
    About("priority", "port", "Trafik önceliği (QoS)",
          "Porttan gelen trafiğe öncelik verir. Hat dolduğunda ses ve görüntü önce geçer.",
          (_PORTS, Field("level", "Öncelik", "choice", choices=(("5", "5: ses"), ("4", "4: görüntü"), ("3", "3: önemli veri"), ("1", "1: düşük")), default="5")), ("port",)),
    About("root", "stp", "Ana switch önceliği (STP root)",
          "STP ağın merkezini önceliği en küçük olan switch'e verir. Merkezdeki switch'i siz seçmezseniz eski ve yavaş bir switch merkez olabilir.",
          (Field("priority", "Öncelik", "choice", "Omurga switch'te 4096, yedeğinde 8192 seçin. Diğerlerine dokunmayın.", choices=_PRIORITY, default="4096"),), (),
          "Ana switch değişirken ağ 30 saniyeye kadar kesilebilir. Yoğun saatte yapmayın."),
    About("edge", "stp", "Uç port ve BPDU koruması",
          "Bilgisayar, kamera ve yazıcı portları takılınca beklemeden açılır. O porta yanlışlıkla switch takılırsa port kapanır, loop oluşmaz.",
          (_PORTS,), ("port",),
          "Başka switch'e giden portlara uygulamayın, o port kapanır ve arkasındaki ağ kesilir.", cuts=True),
    About("svi", "l3", "VLAN'a IP adresi ver",
          "Switch o VLAN'da ağ geçidi olur. En az iki VLAN'a IP verince aralarında geçiş yapılabilir.",
          (Field("vlan", "VLAN", "vlan"), Field("address", "IP adresi / maske", "iface", "Örnek: 192.168.20.1/24")), ("vlan",),
          "Bu VLAN'daki cihazların ağ geçidi olarak bu adresi kullanması gerekir. Aynı adresi modem veya router kullanmamalı.",
          "Bu VLAN'daki cihazlar diğer ağlara çıkamaz. DHCP ve erişim kuralları da çalışmaz."),
    About("routing", "l3", "VLAN'lar arası yönlendirme",
          "Switch, IP verdiğiniz VLAN'lar arasında trafiği kendisi geçirir. Router'a gitmediği için hızlıdır.",
          (), (),
          "Açılınca VLAN'lar birbirini görür. Görmemesi gerekenler için erişim kuralı ekleyin. Bazı modellerde yönetim ağ geçidi yerine varsayılan rota gerekir: switch'e başka bir ağdan bağlıysanız erişiminiz kesilebilir.",
          "Kapatılınca VLAN'lar arası geçiş durur.", cuts=True),
    About("route", "l3", "Statik rota",
          "Belirli bir ağa hangi cihaz üzerinden gidileceğini söyler. Örneğin şube ağı için VPN cihazı.",
          (Field("net", "Hedef ağ", "net", "Örnek: 10.20.0.0/16"), Field("via", "Üzerinden geçilecek cihaz", "ip", "Switch'in doğrudan ulaşabildiği bir IP adresi.")), ("net",)),
    About("dhcp", "l3", "DHCP sunucusu",
          "Switch, seçtiğiniz VLAN'daki cihazlara IP dağıtır. Ağ geçidi olarak switch'in o VLAN'daki adresi verilir.",
          (Field("vlan", "VLAN", "vlan", "Önce bu VLAN'a IP adresi verin."), Field("dns", "DNS sunucusu", "ip", default="8.8.8.8"),
           Field("keep", "Baştan ayrılacak adres", "int", "Sabit IP verdiğiniz cihazlar için dağıtılmayacak ilk adresler.", lo=0, hi=200, default="20")), ("vlan",),
          "Bu VLAN'da başka DHCP sunucusu (modem, sunucu) olmamalı. İki sunucu varsa cihazlar yanlış adres alır.",
          "Bu VLAN'daki cihazlar, adres süreleri dolunca IP alamaz."),
    About("relay", "l3", "DHCP yönlendirme (relay)",
          "Merkezdeki DHCP sunucusu başka bir ağdaysa, bu VLAN'dan gelen istekleri ona iletir.",
          (Field("vlan", "VLAN", "vlan", "Bu VLAN'da switch'in IP adresi olmalı."), Field("server", "DHCP sunucusu", "ip")), ("vlan", "server"),
          "Sunucuda bu VLAN için ayrı bir adres aralığı tanımlı olmalı."),
    About("block", "security", "Ağlar arası erişim kuralı",
          "Bir VLAN'daki cihazların başka bir ağa erişmesini engeller. Örneğin misafir ağı sunuculara ulaşamaz, internete çıkmaya devam eder.",
          (Field("vlan", "Engellenecek VLAN", "vlan", "Bu VLAN'da switch'in IP adresi olmalı."), Field("net", "Erişemeyeceği ağ", "net", "Örnek: 192.168.1.0/24")), ("vlan", "net"),
          "Bilgisayarınız bu VLAN'daysa ve switch'in adresi engellenen ağdaysa erişiminiz kesilir. DNS veya DHCP sunucusu o ağdaysa cihazlar internete çıkamaz.", cuts=True),
    About("radius", "security", "RADIUS sunucusu",
          "802.1X ile ağa girişte kullanıcı adını ve şifreyi kontrol eden sunucu (Windows NPS gibi).",
          (Field("server", "Sunucu IP adresi", "ip"), Field("secret", "Paylaşılan anahtar", "secret", "Sunucuda bu switch için yazdığınız anahtarın aynısı.")), ("server",),
          "Yalnızca port doğrulamasında kullanılır. Switch'e giriş yine switch'in kendi kullanıcılarıyla yapılır."),
    About("dot1x", "security", "Porta girişte doğrulama (802.1X)",
          "Porta takılan cihaz, kullanıcı adı ve şifresi doğrulanmadan ağa giremez.",
          (_PORTS,), ("port",),
          "Önce RADIUS sunucusunu ekleyip tek bir portta deneyin. Yazıcı, kamera gibi 802.1X bilmeyen cihazlar ağa giremez. Uplink portuna uygulamayın.", cuts=True),
    About("syslog", "security", "Merkezi kayıt sunucusu (syslog)",
          "Switch kayıtlarını ağdaki bir sunucuya gönderir. Switch kapansa da kayıtlar sunucuda kalır.",
          (Field("server", "Sunucu IP adresi", "ip"),), ("server",)),
)}

_PORT = re.compile(r"(?:[0-9]{0,3}[A-Za-z][A-Za-z\-]* ?)?[0-9][0-9/:.]*")


def clean(what: str, raw: dict[str, str], remove: bool) -> dict[str, str]:
    """Alanları doğrular ve tek biçime çevirir. Buradan geçen değer tek satırdır ve komut bozamaz."""
    about = EXTRAS.get(what)
    if about is None:
        raise ValueError("Bilinmeyen özellik")
    out: dict[str, str] = {}
    for f in about.fields:
        v = str(raw.get(f.key, "")).strip()
        if f.type == "secret":
            continue
        if not v:
            if f.optional or remove and f.key not in about.key:
                continue
            raise ValueError(f"{f.label}: boş bırakılamaz")
        try:
            out[f.key] = _one(f, v)
        except ValueError as e:
            raise ValueError(f"{f.label}: {e}") from None
    if what == "mirror" and not remove and out["source"] == out["dest"]:
        raise ValueError("İzlenecek port ile hedef port aynı olamaz")
    if what == "isolate" and out.get("uplink") == out["port"]:
        raise ValueError("Yalıtılacak port ile erişeceği port aynı olamaz")
    return out


def _one(f: Field, v: str) -> str:
    if f.type == "port":
        if len(v) > 48 or not _PORT.fullmatch(v):
            raise ValueError("port adı geçersiz")
        return v
    if f.type in ("vlan", "int"):
        lo, hi = (1, 4094) if f.type == "vlan" else (f.lo, f.hi)
        if not (v.isascii() and v.isdigit() and lo <= int(v) <= hi):
            raise ValueError(f"{lo} ile {hi} arasında bir sayı yazın")
        return str(int(v))
    if f.type == "choice":
        if v not in {k for k, _ in f.choices}:
            raise ValueError("listeden bir değer seçin")
        return v
    if f.type == "net":
        try:
            net = IPv4Network(v)
        except ValueError:
            raise ValueError("10.20.0.0/16 gibi bir ağ yazın (adres ağın başlangıcı olmalı)") from None
        if not net.prefixlen:
            raise ValueError("varsayılan rota için Temel ayarlar'daki ağ geçidini kullanın")
        if net.is_multicast or net.is_loopback and net.prefixlen < 8:
            raise ValueError("bu ağ kullanılamaz")
        return str(net)
    if f.type == "iface":
        if "/" not in v:
            raise ValueError("maskeyi de yazın, örneğin 192.168.20.1/24")
        try:
            i = IPv4Interface(v)
        except ValueError:
            raise ValueError("geçerli bir adres yazın, örneğin 192.168.20.1/24") from None
        if not 8 <= i.network.prefixlen <= 30 or i.ip in (i.network.network_address, i.network.broadcast_address) or i.ip.is_multicast or i.ip.is_unspecified:
            raise ValueError("bu adres bir cihaza verilemez")
        return str(i)
    try:
        ip = IPv4Address(v)
    except ValueError:
        raise ValueError("geçerli bir IP adresi yazın") from None
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise ValueError("bu adres bir sunucuya ait olamaz")
    return str(ip)


def text(what: str, v: dict[str, str]) -> str:
    """Listelerde ve önizlemede okunacak kısa anlatım."""
    port = v.get("port", "")
    return {
        "voice": lambda: f"{port}: telefon VLAN'ı {v.get('vlan', '')}",
        "isolate": lambda: f"{port} yalıtılır" + (f", yalnızca {v['uplink']} ile konuşur" if v.get("uplink") else ""),
        "mirror": lambda: f"{v.get('source', '')} trafiği {v.get('dest', '')} portuna kopyalanır",
        "rate": lambda: f"{port}: en çok {v.get('mbps', '')} Mbit/s",
        "priority": lambda: f"{port}: öncelik {v.get('level', '')}",
        "root": lambda: f"STP önceliği {v.get('priority', '')}",
        "edge": lambda: f"{port}: uç port, BPDU koruması açık",
        "svi": lambda: f"VLAN {v['vlan']}: {v.get('address', '')}",
        "routing": lambda: "VLAN'lar arası yönlendirme",
        "route": lambda: f"{v['net']} ağına {v.get('via', '')} üzerinden",
        "dhcp": lambda: f"VLAN {v['vlan']} için DHCP" + (f", DNS {v['dns']}" if v.get("dns") else ""),
        "relay": lambda: f"VLAN {v['vlan']} DHCP istekleri {v['server']} adresine",
        "block": lambda: f"VLAN {v['vlan']} → {v['net']} engellenir",
        "radius": lambda: f"RADIUS sunucusu {v['server']}",
        "dot1x": lambda: f"{port}: girişte doğrulama",
        "syslog": lambda: f"Kayıtlar {v['server']} sunucusuna gönderilir",
    }[what]()
