"""Switch'e girmeden loop arama: laptop'un gördüğü paketlerden sonuç çıkarır.

Switch, bir porttan gelen yayın paketini aynı porta geri vermez. Bizim gönderdiğimiz paket
geri dönüyorsa ağda kapalı bir çevrim vardır. Buradaki kod kütüphanesizdir ve karta dokunmaz.
"""
from __future__ import annotations

import os
import struct
import threading
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Optional

from .frames import Heard, mac_text, parse

BROADCAST = b"\xff" * 6
ETHERTYPE = b"\x88\xb5"  # IEEE'nin yerel denemelere ayırdığı tür: hiçbir cihaz işlemez
MARK = b"SWITCH-ARACI-LOOP"
WINDOW = 3
"""Son kaç saniyeye bakıldığı."""
MIN_PROBES = 4
RETURNS = 3
"""Bir paketin bu kadar kopyası: biri kendi gönderimimiz olabilir, ikincisi yansıma olabilir, üçüncüsü loop'tur."""
SAME_LOOP, SAME_SUSPECT = 100, 20  # aynı paketin saniyedeki kopyası
STORM = 1000  # saniyedeki broadcast


@dataclass
class Bridge:
    """STP duyurusu yapan switch."""

    mac: str
    root: str
    port: int
    """Laptop'un takılı olduğu portun switch'teki STP numarası."""
    version: str


@dataclass
class Report:
    verdict: str = "checking"  # checking | clean | suspect | loop | deaf
    reasons: list[str] = field(default_factory=list)
    broadcast: int = 0
    """Son saniyelerde görülen broadcast/saniye."""
    multicast: int = 0
    copies: int = 0
    talkers: list[tuple[str, int]] = field(default_factory=list)
    bridge: Optional[Bridge] = None
    switch: Optional[Heard] = None
    topology: int = 0
    """STP 'ağ değişti' duyurusu sayısı."""
    roots: int = 0


@dataclass
class _Second:
    broadcast: int = 0
    multicast: int = 0
    returned: int = 0
    double: int = 0
    learned: int = 0
    scale: float = 1.0
    """Fırtınada paketlerin yalnızca bir kısmı okunur; hızlar bununla tamamlanır."""
    """Bu saniyede çözümlenen switch duyuruları."""
    same: Counter[bytes] = field(default_factory=Counter)
    who: Counter[bytes] = field(default_factory=Counter)


def parse_bpdu(frame: bytes) -> Optional[tuple[Bridge, bool]]:
    """(duyuran switch, 'ağ değişti' işareti)"""
    b = frame[14:]
    if frame[:6] == bytes.fromhex("01000ccccccd"):
        b = b[5:]  # Cisco PVST: SNAP başlığı
    if len(b) < 7 or b[3:5] != b"\0\0":
        return None
    kind = b[6]
    if kind == 0x80:
        return Bridge(mac_text(frame[6:12]), "", 0, "STP"), True
    if kind not in (0, 2) or len(b) < 30:
        return None
    flags, root, bridge, port = b[7], b[8:16], b[20:28], struct.unpack_from("!H", b, 28)[0]
    return Bridge(mac_text(bridge[2:]), mac_text(root[2:]), port & 0x0FFF, {0: "STP", 2: "RSTP", 3: "MSTP"}.get(b[5], "STP")), bool(flags & 1)


class Analyzer:
    def __init__(self, mac: str) -> None:
        self.mac = bytes.fromhex(mac.replace(":", ""))
        self.token = os.urandom(8)
        self._lock = threading.Lock()
        self._seconds: dict[int, _Second] = {}
        self._copies: Counter[int] = Counter()
        self._sent: list[tuple[int, float]] = []
        self._last_return = 0.0
        self._any = False
        self._bridge: Optional[Bridge] = None
        self._switch: Optional[Heard] = None
        self._roots: set[str] = set()
        self._changes = 0

    def probe(self, now: float) -> bytes:
        with self._lock:
            seq = len(self._sent) + 1
            self._sent.append((seq, now))
        return (BROADCAST + self.mac + ETHERTYPE + MARK + self.token + struct.pack("!I", seq)).ljust(60, b"\0")

    def feed(self, frame: bytes, now: float) -> None:
        if len(frame) < 14:
            return
        probe = self._probe_no(frame)
        with self._lock:
            sec = self._seconds.setdefault(int(now), _Second())
            if len(self._seconds) > WINDOW + 2:
                for k in sorted(self._seconds)[: -(WINDOW + 2)]:
                    del self._seconds[k]
            self._any = True
            if probe:
                self._copies[probe] += 1
                n = self._copies[probe]
                if n >= RETURNS:
                    sec.returned, self._last_return = sec.returned + 1, now
                elif n == 2:
                    sec.double += 1
                return
            if frame[6:12] == self.mac:
                return  # laptop'un kendi trafiği
            if frame[:6] == BROADCAST:
                sec.broadcast += 1
                sec.who[frame[6:12]] += 1
                sec.same[frame[:200]] += 1
            else:
                sec.multicast += 1
            # Switch duyuruları özel adreslere gider ve seyrektir; fırtına onları gölgelememeli.
            notice = frame[:5] == b"\x01\x80\xc2\x00\x00" or frame[:5] == b"\x01\x00\x0c\xcc\xcc"
            sec.learned += notice
            if notice and sec.learned < 100 or not notice and sec.broadcast + sec.multicast < 200:
                self._learn(frame)

    def flood(self, took: float, now: float) -> None:
        """Bu saniyenin paketleri yalnızca `took` saniyede geldi, gerisi okunmadı."""
        with self._lock:
            sec = self._seconds.setdefault(int(now), _Second())
            sec.scale = max(sec.scale, 1 / min(max(took, 0.001), 1.0))

    def _probe_no(self, frame: bytes) -> int:
        body = frame[14:]
        kind = frame[12:14]
        if kind == b"\x81\x00":
            kind, body = body[2:4], body[4:]
        n = len(MARK)
        if kind != ETHERTYPE or body[:n] != MARK or body[n : n + 8] != self.token or len(body) < n + 12:
            return 0
        return int(struct.unpack_from("!I", body, n + 8)[0])

    def _learn(self, frame: bytes) -> None:
        try:
            if frame[:6] in (bytes.fromhex("0180c2000000"), bytes.fromhex("01000ccccccd")):
                if got := parse_bpdu(frame):
                    b, changed = got
                    self._changes += changed
                    if b.root:
                        self._bridge = b
                        self._roots.add(b.root)
                return
            h = parse(frame)
            if h and h.protocol in ("LLDP", "CDP", "MNDP") and (h.name or h.model):
                old = self._switch
                self._switch = replace(h, port=h.port or old.port) if old and old.mac == h.mac else old or h
        except (IndexError, struct.error, ValueError):
            return  # bozuk paket: bilgi eksik kalır

    def looping(self, now: float) -> bool:
        with self._lock:
            return now - self._last_return < 2 if self._last_return else False

    def report(self, now: float) -> Report:
        with self._lock:
            # İçinde bulunulan saniye henüz dolmadı; hızlar tamamlanmış saniyelerden hesaplanır.
            full = [s for k, s in self._seconds.items() if int(now) - WINDOW <= k < int(now)]
            every = [s for k, s in self._seconds.items() if k >= int(now) - WINDOW]
            r = Report(bridge=self._bridge, switch=self._switch, topology=self._changes, roots=len(self._roots))
            r.broadcast = max((round(s.broadcast * s.scale) for s in full), default=0)
            r.multicast = max((round(s.multicast * s.scale) for s in full), default=0)
            # Başka bir cihazın paketi de aynı süzgeçten geçer: aynı paket saniyede defalarca geliyorsa dönüyordur.
            top = max((round(n * s.scale) if n >= 10 else n for s in every for n in s.same.values()), default=0)
            who: Counter[bytes] = Counter()
            for s in every:
                who.update(s.who)
            r.talkers = [(mac_text(m), n) for m, n in who.most_common(3)]
            r.copies = max((self._copies[q] for q, t in self._sent if now - t < 30), default=0)
            back, double = sum(s.returned for s in every), sum(s.double for s in every)
            settled = [q for q, t in self._sent if t > self._last_return and now - t >= 0.5]
            heard = any(self._copies.values()) or self._any
        if back:
            r.reasons.append("Gönderilen deneme paketi defalarca geri döndü. Loop olmayan bir ağda hiç dönmez.")
        if top >= SAME_LOOP:
            r.reasons.append(f"Aynı paket saniyede {top} kez geldi. Bir paket ağda dönüp duruyor.")
        if r.reasons:
            r.verdict = "loop"
            return r
        if top >= SAME_SUSPECT:
            r.reasons.append(f"Aynı paket saniyede {top} kez geldi.")
        if r.broadcast >= STORM:
            r.reasons.append(f"Saniyede {r.broadcast} broadcast paketi var. Normal bir ağda bu sayı genelde 100'ün altındadır.")
        if double >= 2:
            r.reasons.append("Deneme paketleri birer kez geri geldi. Loop koruması devrede olabilir ya da bilgisayardaki bir sanal ağ programı paketi çoğaltıyor olabilir.")
        if r.reasons:
            r.verdict = "suspect"
        elif len(settled) >= MIN_PROBES:
            r.verdict = "clean" if heard else "deaf"
        return r
