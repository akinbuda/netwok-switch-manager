"""Loop (döngü) kontrolü. Yalnızca okur.

Tek bir işaret yanıltabilir: STP'nin engellediği port yedekli bağlantıda normaldir,
kablosuz gezinme MAC taşınması gibi görünür. Bu yüzden her bulgu, hangi işaretten
çıktığı ve ne kadar güvenilir olduğuyla birlikte raporlanır.
"""
from __future__ import annotations

import re
import time
from collections import defaultdict
from typing import Callable, Optional

from ..core.errors import ReadTimeoutError
from ..core.logging_setup import log
from ..core.models import DeviceState, LoopFinding, LoopReport, Neighbor
from ..core.names import mac_norm
from ..transport.session import CliSession
from .base import SwitchDriver
from .diag import DiagReader, records
from .profile import TableSpec

INTERVAL = 4.0
"""İki sayaç okuması arasındaki en kısa süre (saniye)."""
BCAST_LIMIT, BOTH_LIMIT = 1000, 5000
"""Saniyede paket. Multicast'i ayıramayan cihazda eşik yüksektir: kamera ve IPTV yayını da multicast'tir."""

_PORT = r"((?:\d*[A-Za-z][A-Za-z\-]*)?\d+(?:[/:]\d+)*)"
_LOG_PORT = re.compile(rf"\b(?:ports?|interfaces?|intf|ifname|on|from|to|and|between)\b\s*[:=\[]?\s*{_PORT}|\b(\d*[A-Za-z][A-Za-z\-]*\d+(?:/\d+)+)", re.I)
_LOG_STRONG = re.compile(
    r"loop\S*\s+(?:\w+\s+)?(?:detect|occur|found)|detect\w*\s+(?:a\s+)?loop|loop-?protect\S*.*(?:disabl|detect)|mac\S*[ _-]?(?:move|flap)|(?:mac|host)\b.*\bflap"
    r"|excessive broadcast|broadcast storm|storm[ _-]?control|storm\b.*(?:detect|occur)|err-?disable|error-?down|err-down", re.I)
_LOG_SKIP = re.compile(r"no loop|not detect|link[ _-]?flap|recover|\benabled by\b", re.I)


LOG_SECONDS, LOG_LIMIT = 6, 20
"""Binlerce satırlık cihaz kaydı sonuna kadar beklenmez; en yeni satırlar yeter."""
MIDDLE = 1.5
"""MAC tablosu bu kadar saniyeden kısa sürede geliyorsa araya bir okuma daha eklenir."""

_PROOF = ("LLDP", "STP", "Loop koruması", "Kilitlenen port")
_INDIRECT = ("MAC taşınması", "Broadcast artışı", "İki işaret birlikte", "Cihaz kaydı")


class LoopReader:
    def __init__(self, driver: SwitchDriver, state: DeviceState, interval: float = INTERVAL, ignore: frozenset[str] | set[str] = frozenset()) -> None:
        self.ignore = ignore
        self.driver, self.state, self.interval = driver, state, interval
        self.spec = driver.profile.loop
        self.diag = DiagReader(driver, state)
        self.report = LoopReport()

    # --- yardımcılar ------------------------------------------------------
    def _add(self, port: str, level: str, signal: str, text: str) -> None:
        if not any((f.port, f.signal) == (port, signal) for f in self.report.findings):
            self.report.findings.append(LoopFinding(port=port, level=level, signal=signal, text=text))

    def _table(self, s: CliSession, label: str, spec: Optional[TableSpec]) -> Optional[list[dict[str, str]]]:
        if spec is None:
            self.report.unread.append(label)
            return None
        try:
            rows = []
            for r in records(spec, self.diag._run(s, spec)):
                if name := self.diag.names.find(r.get("port", "")):
                    rows.append({**r, "port": name})
        except LookupError:
            self.report.unread.append(label)
            return None
        self.report.checked.append(label)
        return rows

    def _where(self, s: CliSession) -> dict[tuple[str, Optional[int]], set[str]]:
        spec = self.driver.profile.diag.macs
        out: dict[tuple[str, Optional[int]], set[str]] = defaultdict(set)
        if spec:
            for m in self.diag.macs(self.diag._run(s, spec)):
                if m.port in self.state.ports:
                    out[(m.mac, m.vlan)].add(m.port)
        return out

    def _counts(self, s: CliSession) -> tuple[float, dict[str, tuple[Optional[int], Optional[int]]]]:
        assert self.spec.counters
        text = self.diag._run(s, self.spec.counters)
        at, out = time.monotonic(), {}
        for r in records(self.spec.counters, text):
            if name := self.diag.names.find(r.get("port", "")):
                a, b = (int(x) if (x := re.sub(r"\D", "", r.get(k, ""))) else None for k in ("bcast", "both"))
                out[name] = (a, b)
        return at, out

    # --- akış ----------------------------------------------------------------
    def read(self, s: CliSession, neighbors: Optional[list[Neighbor]]) -> LoopReport:
        rep, tries = self.report, []

        def attempt(label: str, fn: Callable[[], object]) -> object:
            try:
                return fn()
            except LookupError:
                if label not in rep.unread:
                    rep.unread.append(label)
                return None

        begun = time.monotonic()
        first = attempt("Broadcast sayaçları", lambda: self._counts(s)) if self.spec.counters else None
        if not self.spec.counters:
            rep.unread.append("Broadcast sayaçları")
        asked = time.monotonic()
        if self.driver.profile.diag.macs:
            tries.append(attempt("MAC taşınması", lambda: self._where(s)))
        started = time.monotonic()
        slow = started - asked > MIDDLE
        self._neighbors(neighbors)
        self._guard(s)
        self._stp(s)
        self._err_down(s)
        if tries and tries[0] is not None and not slow:
            tries.append(attempt("MAC taşınması", lambda: self._where(s)))
        time.sleep(max(0.0, self.interval - (time.monotonic() - (first[0] if first else started))))  # type: ignore[index]
        if tries and tries[0] is not None:
            tries.append(attempt("MAC taşınması", lambda: self._where(s)))
            rep.checked.append("MAC taşınması")
        elif not tries:
            rep.unread.append("MAC taşınması")
        moved = self._moves([t for t in tries if t])  # type: ignore[misc]
        storm: set[str] = set()
        if first and first[1]:  # type: ignore[index]
            second = attempt("Broadcast sayaçları", lambda: self._counts(s))
            if second:
                rep.checked.append("Broadcast sayaçları")
                storm = self._storm(first, second)  # type: ignore[arg-type]
        elif first:
            rep.unread.append("Broadcast sayaçları")
        for p in moved & storm:
            self._add(p, "loop", "İki işaret birlikte", "Hem MAC adresleri port değiştiriyor hem de broadcast aşırı artıyor. Bu ikisi birlikte loop demektir.")
        self._parallel(neighbors)
        self._log(s)
        self._settle()
        order = {n: i for i, n in enumerate(self.state.ports)}
        rank = {"loop": 0, "suspect": 1, "log": 2, "side": 3, "info": 4}
        rep.findings.sort(key=lambda f: (rank[f.level], order.get(f.port, 999)))
        log.info("Loop işaretleri %.1f saniyede okundu.", time.monotonic() - begun)
        return rep

    def _settle(self) -> None:
        """Loop'un yeri kesinse diğer portlardaki dolaylı belirtiler suçlu gibi gösterilmez:
        loop, bilgisayarın takılı olduğu portta bile MAC taşınması ve broadcast artışı yapar."""
        sure = {f.port for f in self.report.findings if f.level == "loop" and f.signal in _PROOF}
        for f in self.report.findings:
            if sure and f.port not in sure and f.signal in _INDIRECT:
                f.level = "side"

    # --- işaretler --------------------------------------------------------------
    def _rank(self, port: str) -> int:
        return list(self.state.ports).index(port) if port in self.state.ports else 999

    def _own(self) -> str:
        return mac_norm(self.state.facts.mac)

    def _neighbors(self, neighbors: Optional[list[Neighbor]]) -> None:
        if neighbors is None:
            self.report.unread.append("LLDP komşuları")
            return
        self.report.checked.append("LLDP komşuları")
        own = self._own()
        for n in neighbors:
            here = self.state.ports.get(n.port)
            if own and mac_norm(n.chassis) == own and here and here.link is not False:  # kablo çıkınca kayıt bir süre kalır
                other = self.diag.names.find(n.remote_port) or ""
                if other and other != n.port and (pair := (min(n.port, other, key=self._rank), max(n.port, other, key=self._rank))) not in self.report.pairs:
                    self.report.pairs.append(pair)
                self._add(n.port, "loop", "LLDP", f"Switch bu portta kendi kendini görüyor: porttan çıkan kablo {other + ' numaralı porttan ' if other and other != n.port else ''}yine bu switch'e giriyor.")

    def _parallel(self, neighbors: Optional[list[Neighbor]]) -> None:
        by: dict[str, set[str]] = defaultdict(set)
        for n in neighbors or []:
            mac = mac_norm(n.chassis)
            port = self.state.ports.get(n.port)
            # Uç cihaz loop yapmaz; kablosu taşınan bilgisayarın eski kaydı diğer portta bir saat kadar kalabilir.
            if mac and mac != self._own() and port and not port.special and port.link is not False and not n.endpoint:
                by[mac].add(n.port)
        names = {mac_norm(n.chassis): n.name for n in neighbors or []}
        for mac, ports in by.items():
            if len(ports) < 2:
                continue
            for p in ports:
                rest = ", ".join(sorted(ports - {p}))
                if self.report.stp:
                    self._add(p, "info", "Yedekli bağlantı", f"{names[mac]} cihazına {rest} ile birlikte birden çok kablo gidiyor. STP açık olduğu için normaldir.")
                else:
                    self._add(p, "suspect", "Çift bağlantı", f"{names[mac]} cihazına {rest} ile birlikte birden çok kablo gidiyor ve STP açık görünmüyor.")

    def _guard(self, s: CliSession) -> None:
        for r in self._table(s, "Loop koruması", self.spec.guard) or []:
            if re.search(self.spec.guard_hit, r.get("status", ""), re.I):
                self._add(r["port"], "loop", "Loop koruması", "Switch'in kendi loop koruması bu portta loop yakaladı.")

    def _stp(self, s: CliSession) -> None:
        rows = self._table(s, "STP", self.spec.stp)
        if rows is None:
            return
        self.report.stp = bool(rows)
        for r in rows:
            port = self.state.ports[r["port"]]
            if not port.link:
                continue
            blocked = re.search(r"block|discard|\bblk\b|\bbkn?\b|\bdis[ck]\b", r.get("status", ""), re.I)
            mine = bool(self._own()) and mac_norm(r.get("bridge", "")) == self._own()
            if re.match(r"ba?c?k", r.get("role", ""), re.I) or blocked and mine:
                self._add(r["port"], "loop", "STP", "Bu porta giden kablo yine bu switch'e dönüyor. STP portu engellediği için ağ şu an çalışıyor, ama kablo hatalı.")
            elif blocked:
                self._add(r["port"], "info", "STP", "STP bu portu yedekte tutuyor. Yedekli bağlantıda normaldir.")

    def _err_down(self, s: CliSession) -> None:
        if self.spec.err_down is None:
            return
        for r in self._table(s, "Kilitlenen portlar", self.spec.err_down) or []:
            why = r.get("cause", "")
            if re.search(r"loop", why, re.I):
                self._add(r["port"], "loop", "Kilitlenen port", f"Switch bu portu loop yüzünden kapatmış ({why}).")
            elif re.search(r"bpdu|storm|flap", why, re.I) and not re.search(r"link", why, re.I):
                self._add(r["port"], "suspect", "Kilitlenen port", f"Switch bu portu korumaya almış ({why}).")

    def _log(self, s: CliSession) -> None:
        try:
            text = self.log_text(s, LOG_LIMIT, LOG_SECONDS)
        except ReadTimeoutError:  # son komut olduğu için yarım kalması başka okumayı bozmaz
            text = None
        if text is None:
            self.report.unread.append("Cihaz kayıtları")
            return
        self.report.checked.append("Cihaz kayıtları")
        for ln in self.log_lines(text):
            if ln in self.ignore:
                continue
            for m in _LOG_PORT.finditer(ln):
                if name := self.diag.names.find(m[1] or m[2]):
                    self._add(name, "log", "Cihaz kaydı", f"Kayıtlarda geçiyor, eski olabilir, saatine bakın: {ln[:200]}")

    @staticmethod
    def log_lines(text: str) -> list[str]:
        """Loop'a işaret eden satırlar."""
        return [" ".join(ln.split()) for ln in text.splitlines() if _LOG_STRONG.search(ln) and not _LOG_SKIP.search(ln)]

    def log_text(self, s: CliSession, timeout: float = 120, enough: float = 0) -> Optional[str]:
        for cmd in [self.spec.log] if isinstance(self.spec.log, str) else self.spec.log:
            text = s.run(cmd, timeout=timeout, enough=enough)
            if not self.driver.find_error(text[:600]):
                return text
        return None

    def _moves(self, reads: list[dict[tuple[str, Optional[int]], set[str]]]) -> set[str]:
        seen: dict[tuple[str, Optional[int]], set[str]] = defaultdict(set)
        for r in reads:
            for k, ports in r.items():
                seen[k] |= ports
        with_: dict[str, set[str]] = defaultdict(set)
        macs: dict[str, set[str]] = defaultdict(set)
        for (mac, _), ports in seen.items():
            if len(ports) > 1:
                for p in ports:
                    with_[p] |= ports - {p}
                    macs[p].add(mac)
        for p, others in with_.items():
            self._add(p, "suspect", "MAC taşınması", f"{len(macs[p])} MAC adresi birkaç saniye içinde bu port ile {', '.join(sorted(others))} arasında gidip geliyor.")
        return set(with_)

    def _storm(self, a: tuple[float, dict[str, tuple[Optional[int], Optional[int]]]], b: tuple[float, dict[str, tuple[Optional[int], Optional[int]]]]) -> set[str]:
        out, took = set(), max(b[0] - a[0], 0.5)
        for p, now in b[1].items():
            for i, limit, what in ((0, BCAST_LIMIT, "broadcast"), (1, BOTH_LIMIT, "broadcast/multicast")):
                old = a[1].get(p, (None, None))[i]
                if now[i] is None or old is None:
                    continue
                rate = (now[i] - old) / took  # type: ignore[operator]
                if rate >= limit:  # sayaç sıfırlanırsa fark eksi çıkar, sayılmaz
                    out.add(p)
                    self._add(p, "suspect", "Broadcast artışı", f"Bu porttan saniyede yaklaşık {f'{int(rate):,}'.replace(',', '.')} {what} paketi giriyor. Normalde birkaç yüzü geçmez.")
        return out
