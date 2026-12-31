"""Paket izleme: bilgisayarın ağ kartına ulaşan paketler canlı toplanır, özetlenir ve dosyaya kaydedilir.

Hiçbir şey göndermez. Paketler yalnızca bellekte tutulur.
"""
from __future__ import annotations

import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Optional

from ..core.errors import AppError
from ..discovery.identify import vendor_of
from ..discovery.packets import Packet, decode, matches
from ..platform_win.adapters import Adapter
from ..provisioning.lab import Lab, LoopTap

KEEP = 20000
MAX_BYTES = 64 * 1024 * 1024
MAX_KEYS = 4000
FORGOTTEN = 900
"""Saniye. Sayfası kapatılmış izleme bu süre sonunda kendiliğinden durur."""


@dataclass
class Notice:
    title: str
    text: str
    look: str = ""
    """Bu paketleri gösteren süzgeç."""
    bad: bool = False


@dataclass
class Session:
    card: Adapter
    started: float = field(default_factory=time.time)
    ended: float = 0.0
    packets: deque[Packet] = field(default_factory=deque)
    held: int = 0
    total: int = 0
    size: int = 0
    protos: Counter[str] = field(default_factory=Counter)
    talkers: Counter[str] = field(default_factory=Counter)
    pairs: Counter[tuple[str, str, str]] = field(default_factory=Counter)
    cast: Counter[str] = field(default_factory=Counter)
    names: dict[str, str] = field(default_factory=dict)
    """IP -> MAC (aynı ağdaki)"""
    owners: dict[str, set[str]] = field(default_factory=dict)
    """ARP'ta bir IP'yi sahiplenen MAC'ler"""
    dhcp: set[str] = field(default_factory=set)
    seconds: dict[int, list[int]] = field(default_factory=dict)
    """saniye -> [paket, bayt]"""
    error: str = ""
    sampled: bool = False
    """Trafik çok yoğundu; bilgisayar kilitlenmesin diye bir kısmı okundu."""

    @property
    def running(self) -> bool:
        return not self.ended

    @property
    def lasted(self) -> float:
        return (self.ended or time.time()) - self.started


class PacketWatch:
    def __init__(self, lab: Lab) -> None:
        self.lab = lab
        self.now: Optional[Session] = None
        self._tap: Optional[LoopTap] = None
        self._lock = threading.RLock()
        self._asked = 0.0

    def start(self, card_id: str) -> Session:
        self.stop()
        if problem := self.lab.blocked("listen"):
            raise problem
        card = next((a for a in self.lab.adapters() if a.id == card_id), None)
        if card is None:
            raise AppError("Bir ağ kartı seçin.")
        s = Session(card)
        self._asked = time.monotonic()
        with self._lock:
            self.now = s
            try:
                self._tap = self.lab.tap(card, lambda frame, at: self._add(s, frame, at), every=True, on_flood=lambda took, at: setattr(s, "sampled", True))
            except BaseException:
                self.now = None
                raise
        return s

    def stop(self) -> None:
        with self._lock:
            tap, self._tap = self._tap, None
            if self.now and self.now.running:
                self.now.ended = time.time()
        if tap:
            tap.stop()

    def poll(self) -> Optional[Session]:
        """Kart çıkarıldıysa izleme de biter."""
        self._asked = time.monotonic()
        if self._tap and self._tap.failure and self.now and self.now.running:
            self.now.error = self._tap.failure
            self.stop()
        return self.now

    def _add(self, s: Session, frame: bytes, at: float) -> None:
        if s.ended:
            return
        if time.monotonic() - self._asked > FORGOTTEN:
            s.ended = at
            threading.Thread(target=self.stop, daemon=True).start()  # durdurma, bu iş parçacığını bekler
            return
        p = decode(frame, at)
        with self._lock:  # sayfa aynı sayaçları okuyor
            s.total += 1
            s.size += p.size
            p.no = s.total
            s.packets.append(p)
            s.held += len(p.raw)
            while len(s.packets) > KEEP or s.held > MAX_BYTES:
                s.held -= len(s.packets.popleft().raw)
            s.protos[p.proto] += p.size
            s.cast[p.cast] += 1
            s.talkers[p.a] += p.size
            x, y = sorted((p.a, p.b))
            s.pairs[x, y, p.proto] += p.size
            for c in (s.talkers, s.pairs):  # tarama ya da saldırıda bellek şişmesin
                if len(c) > MAX_KEYS:
                    for key, _ in c.most_common()[MAX_KEYS // 2 :]:
                        del c[key]  # type: ignore[attr-defined]
            if p.proto == "ARP" and p.src not in ("", "0.0.0.0") and len(s.owners) < MAX_KEYS:
                s.owners.setdefault(p.src, set()).add(p.src_mac)
                s.names[p.src] = p.src_mac
            if p.proto == "DHCP" and p.sport == 67:
                s.dhcp.add(p.src)
            sec = s.seconds.setdefault(int(at), [0, 0])
            sec[0] += 1
            sec[1] += p.size
            if len(s.seconds) > 90:
                del s.seconds[min(s.seconds)]

    # --- görünüm
    def rows(self, text: str = "", limit: int = 200) -> list[Packet]:
        """En yeni paketler önce."""
        out: list[Packet] = []
        for p in reversed(self.all()):
            if not text or matches(p, text):
                out.append(p)
                if len(out) == limit:
                    break
        return out

    def all(self, text: str = "") -> list[Packet]:
        with self._lock:
            items = list(self.now.packets) if self.now else []
        return [p for p in items if matches(p, text)] if text else items

    def get(self, no: int) -> Optional[Packet]:
        return next((p for p in self.all() if p.no == no), None)

    def pace(self) -> list[tuple[int, int, int]]:
        """Son 60 saniye: (kaç saniye önce, paket, bayt)."""
        s = self.now
        if s is None:
            return []
        end = int(s.ended or time.time()) - 1  # içinde olunan saniye henüz dolmadı
        with self._lock:
            return [(end - t, *s.seconds.get(t, (0, 0))) for t in range(end - 59, end + 1)]

    def top(self) -> tuple[list[tuple[str, int]], list[tuple[str, str, int]], list[tuple[str, str, str, int]]]:
        """Protokoller, en çok gönderenler (ad, üretici), konuşmalar."""
        s = self.now
        if s is None:
            return [], [], []
        with self._lock:
            return (s.protos.most_common(10), [(k, vendor_of(s.names.get(k, k) if "." in k else k if len(k) == 17 else ""), n) for k, n in s.talkers.most_common(10)],
                    [(*k, n) for k, n in s.pairs.most_common(10)])

    def notices(self) -> list[Notice]:
        s = self.now
        if s is None or not s.total:
            return []
        out = []
        with self._lock:
            owners, dhcp = {ip: set(m) for ip, m in s.owners.items() if len(m) > 1}, set(s.dhcp)
            recent = [p for p in s.packets if p.at > (s.ended or time.time()) - 5]
        for ip, macs in list(owners.items())[:5]:
            out.append(Notice(f"IP çakışması: {ip}", f"Bu adresi {len(macs)} ayrı cihaz kullanıyor: {', '.join(f'{m} ({vendor_of(m)})' if vendor_of(m) else m for m in sorted(macs))}. Birinin adresini değiştirin.", f"arp {ip}", True))
        if len(dhcp) > 1:
            out.append(Notice("Birden çok DHCP sunucusu", f"IP dağıtanlar: {', '.join(sorted(dhcp))}. Biri fazladan takılmış bir modem olabilir.", "dhcp", True))
        flood = Counter(p.src_mac for p in recent if p.cast != "tekil")
        if sum(flood.values()) > 5 * 300:
            mac, n = flood.most_common(1)[0]
            out.append(Notice("Çok fazla yayın paketi", f"Saniyede {sum(flood.values()) // 5} yayın paketi var, en çoğu {mac} adresinden ({n // 5}/sn). Loop olabilir, Hızlı loop kontrolü sayfasından bakın.", mac, True))
        if s.lasted > 15 and s.cast["tekil"] and not any(_foreign(p, s.card) for p in recent):
            out.append(Notice("Yalnızca bu bilgisayarın trafiği görünüyor", "Switch, başka cihazların paketlerini bu porta göndermez. Onları görmek için aşağıdaki port aynalama adımını uygulayın."))
        return out


def _foreign(p: Packet, card: Adapter) -> bool:
    """Bu bilgisayarla ilgisi olmayan tekil paket: port aynalanıyor demektir."""
    return p.cast == "tekil" and card.mac not in (p.src_mac, p.dst_mac)

