"""Web arayüzlü D-Link Smart switch'lerin sahtesi: komut satırı yoktur, SNMP ile okunur ve ayarlanır.

Yazma yetkili topluluk adı cihazın şifresidir, "public" yalnızca okur, başka ada yanıt verilmez.
Kurallar bilerek katıdır: gerçek cihazın reddettiği sıra burada da reddedilir.
"""
from __future__ import annotations

import socket
import threading
import time
from bisect import bisect_right
from typing import Any, Callable, Iterator

from ..services import snmp as s
from ..services.snmp import Oid, enc_int, oid
from ..transport.snmp_link import DLINK, PRIME, PRIME_V2, QBRIDGE, SET, SPEEDS, from_bits, octets, to_bits
from .devices import SimConfig, SimDevice, SimPort
from .netview import base_mac, guard_on, looping, power, stp, stp_on
from .snmp_agent import COMMUNITY, common

NO_ACCESS, WRONG_TYPE, WRONG_VALUE, INCONSISTENT, NOT_WRITABLE = 6, 7, 10, 12, 17


BOOT_SECONDS = 9.0
"""Yeniden başlayan switch bu süre yanıt vermez."""


class Refuse(Exception):
    def __init__(self, code: int) -> None:
        self.code = code


def _s(v: str) -> bytes:
    return octets(v.encode())


def _need(ok: object, code: int = INCONSISTENT) -> None:
    if not ok:
        raise Refuse(code)


class SmartSim(SimDevice):
    """DGS-1210 A-F, DES-1210 ve DGS-1500 düzeni."""

    def __init__(self, title: str, config: SimConfig, *, model: str, version: str, root: str, product: str = "", kind: str = "dlink_smart", traits: tuple[str, ...] = ()) -> None:
        super().__init__(kind, title, config, model=model, version=version, traits=traits)
        self.root: Oid = (*DLINK, *oid(root))
        self.product: Oid = (*DLINK, *oid(product or root))
        self.half: dict[int, dict[int, Any]] = {}
        """Oluşturulmuş ama henüz etkinleştirilmemiş VLAN satırları."""
        self.testing = 0
        self.asleep = ""
        """"slow_ip" bayrağı: yazılan adres yeniden başlayınca geçerli olur."""
        self.fixed = "127.90.90.90"
        """DHCP'deyken içinde kayıtlı duran sabit adres; DHCP kapanınca switch buna geçer."""
        self.size = (len(config.ports) + 7) // 8

    def at(self, tail: str) -> Oid:
        return (*self.root, *oid(tail))

    @property
    def ip_tails(self) -> list[Oid]:
        """Mod, adres, maske, geçit. Üretime göre üç ayrı yerde (resmî MIB dosyaları)."""
        base, first = ("2", 4) if self.root[7:9] == (11, 153) or self.root[7:9] == (10, 126) else ("2.5", 1) if self.root[-1] == 1 else ("2", 1)
        return [(*oid(base), first + n, 0) for n in range(4)]

    def ports(self) -> Iterator[tuple[int, SimPort]]:
        return enumerate(self.running.ports.values(), 1)

    # --- okuma
    def mib(self) -> dict[Oid, bytes]:
        c, t = self.running, self.traits
        out: dict[Oid, bytes] = {s.SYS_OBJECT: s.enc_oid(self.product), oid("1.3.6.1.2.1.1.3.0"): enc_int(12345, 0x43), oid("1.3.6.1.2.1.17.1.1.0"): octets(bytes.fromhex(base_mac(self).replace(":", "")))}
        for ips in c.svis.values():
            for a in ips:
                ip, pre = a.split("/")
                out[(*oid("1.3.6.1.2.1.4.20.1.3"), *socket.inet_aton(ip))] = s._tlv(0x40, ((0xFFFFFFFF << 32 - int(pre)) & 0xFFFFFFFF).to_bytes(4))
        if c.gateway:
            out[oid("1.3.6.1.2.1.4.21.1.7.0.0.0.0")] = s._tlv(0x40, socket.inet_aton(c.gateway))
        for i, (_n, role, blocked) in ((list(c.ports).index(r[0]) + 1, r) for r in stp(self)):
            out[(*oid("1.3.6.1.2.1.17.2.15.1.3"), i)] = enc_int(2 if blocked else 5)
            out[(*oid("1.3.6.1.2.1.17.2.15.1.8"), i)] = octets(b"\x80\x00" + bytes.fromhex(base_mac(self).replace(":", "")))
        out |= self.private(c, "dgs1500" in t)
        return out

    def private(self, c: SimConfig, old: bool) -> dict[Oid, bytes]:
        at, out = self.at, {}
        out |= {at("1.1.0"): _s(c.hostname), at("1.2.0"): _s("C1"), at("1.3.0"): _s(self.version), at("1.10.0" if old else "1.9.0"): enc_int(2), at("1.11.0" if old else "1.10.0"): enc_int(2),
                at("8.1.2.0"): enc_int(1 if c.trunks else 2), at("17.1.0"): enc_int(1 if guard_on(self) else 2), at("51.1.1.0" if "two" in self.traits or old else "6.1.1.0"): enc_int(1 if stp_on(self) else 2),
                at("14.7.1.0"): octets(to_bits(self._screen(), self.size)), at("37.1.0"): enc_int(self.testing)}
        if "two" in self.traits:
            out[at("1.43.0")] = enc_int(1)
        if "no_ip_mib" not in self.traits:
            ip, pre = next(iter(next((v for v in c.svis.values() if v), ["0.0.0.0/0"]))).split("/")
            if self.asleep:
                ip = self.asleep
            for tail, v in zip(self.ip_tails, (enc_int(2 if c.lease else 1), s._tlv(0x40, socket.inet_aton(self.fixed if c.lease else ip)), s._tlv(0x40, ((0xFFFFFFFF << 32 - int(pre)) & 0xFFFFFFFF).to_bytes(4)),
                                                 s._tlv(0x40, socket.inet_aton(c.gateway or "0.0.0.0")))):
                out[(*self.root, *tail)] = v
            if self.ip_tails[0] == (2, 4, 0):
                out |= {at("2.1.0"): _s("System"), at("2.2.0"): _s(c.vlans.get(next(iter(c.svis), 1), "")), at("2.3.0"): enc_int(1)}
        if self.testing:
            broken = self.testing == 7
            for k in range(4):
                out[at(f"37.{2 + 2 * k}.0")], out[at(f"37.{3 + 2 * k}.0")] = enc_int(1 if broken and k == 0 else 0), enc_int(12 if broken and k == 0 else 23)
        lp = looping(self)
        for n, p in self.ports():
            on = p.link and p.enabled
            out |= {(*at("1.13.1.2"), n): enc_int(self._speed(p)), (*at("1.13.1.3"), n): enc_int(2 if on else 1), (*at("17.5.1.2"), n): enc_int(1),
                    (*at("17.5.1.3"), n): enc_int(2 if lp and lp.guarded and p.name == lp.b else 1), (*(at("30.5.1.2") if old else at("7.7.1.1")), n): enc_int(p.access)}
            if not old:
                out[(*at("1.16.1.2"), n)] = _s(p.description)
        if "poe" in self.traits:
            for n, (_, allowed, state, watt) in enumerate(power(self), 1):
                for col, v in ((3, enc_int(1 if allowed else 2)), (5, enc_int(1)), (6, enc_int(1)), (9, _s(f"{watt:.1f}")), (12, _s("Class 2" if watt else "N/A")), (99, _s("POWER ON" if state == "on" else "OVERLOAD" if state == "fault" else "POWER OFF"))):
                    out[(*at("22.1.1"), col, 1, n)] = v
        for vid, name in c.vlans.items():
            member, plain = self._bits(vid)
            for col, v in ((1, _s(name)), (2, octets(member)), (3, octets(bytes(self.size))), (4, octets(plain)), (6 if old else 5, enc_int(1))):
                out[(*at("7.6.1"), col, vid)] = v
        for g in range(1, 9):
            names = list(c.ports)
            out[(*at("8.1.3.1.2"), g)] = octets(to_bits((names.index(x) + 1 for x in c.trunks.get(g, [])), self.size))
            out[(*at("8.1.3.1.3"), g)] = enc_int(1 if g in c.trunks else 3)
        return out

    @staticmethod
    def _speed(p: SimPort) -> int:
        want = "auto" if p.speed == "auto" else f"{p.speed}-{p.duplex}"
        return next(k for k, v in SPEEDS.items() if v == want) if p.enabled else 7

    def _screen(self) -> list[int]:
        return [int(x) for ln in self.running.limits if ln.startswith("screen ") for x in ln.split()[1].split(",")]

    def _bits(self, vid: int) -> tuple[bytes, bytes]:
        plain = [n for n, p in self.ports() if p.untagged == vid]
        return to_bits([*plain, *(n for n, p in self.ports() if vid in p.tagged)], self.size), to_bits(plain, self.size)

    def flag(self, line: str, on: bool) -> None:
        own = self.running.limits
        own[:] = [x for x in own if x != line] + ([line] if on else [])

    # --- yazma
    def write(self, o: Oid, v: Any) -> None:
        _need(o[: len(self.root)] == self.root, NO_ACCESS)
        tail, old, two = o[len(self.root):], "dgs1500" in self.traits, "two" in self.traits
        ports = list(self.running.ports.values())
        text = v.decode() if isinstance(v, bytes) and (tail == (1, 1, 0) or tail[:4] == (1, 16, 1, 2)) else ""

        def truth() -> bool:
            _need(v in (1, 2), WRONG_VALUE)
            return bool(v == 1)
        port = ports[tail[-1] - 1] if 1 <= tail[-1] <= len(ports) else None
        if tail == (1, 1, 0):
            _need(isinstance(v, bytes) and len(v) <= 20, WRONG_VALUE)
            self.running.hostname = text
        elif tail == ((1, 11, 0) if old else (1, 10, 0)):
            _need(v in ((3, 4) if two else (1,)), WRONG_VALUE)
            self.commit_startup()
        elif tail == ((1, 10, 0) if old else (1, 9, 0)):
            _need(v == 1, WRONG_VALUE)
            self.reboot()
        elif tail[:4] == (1, 13, 1, 2) and port:
            _need(v in (*SPEEDS, 7), WRONG_VALUE)
            port.enabled = v != 7
            if v != 7:
                port.speed, port.duplex = (SPEEDS[v].split("-") if v != 6 else ("auto", "auto"))
        elif tail[:4] == (1, 16, 1, 2) and port and not old:
            _need(len(v) <= 32, WRONG_VALUE)
            port.description = text
        elif tail[:4] == ((30, 5, 1, 2) if old else (7, 7, 1, 1)) and port:
            _need(v in self.running.vlans, WRONG_VALUE)
            port.access = v
        elif tail[:3] == (7, 6, 1) and len(tail) == 5:
            self._vlan(tail[3], tail[4], v, 6 if old else 5)
        elif "no_ip_mib" not in self.traits and tail in self.ip_tails:
            self._ip(self.ip_tails.index(tail) + 1, v)
        elif tail == (17, 1, 0):
            self.flag("loopdetect enable", truth())
        elif tail[:4] == (17, 5, 1, 2) and port:
            truth()
        elif tail == ((51, 1, 1, 0) if two or old else (6, 1, 1, 0)):
            self.flag("stp enable", truth())
        elif tail == (14, 7, 1, 0):
            _need(isinstance(v, bytes) and len(v) == self.size, WRONG_VALUE)
            self.running.limits[:] = [x for x in self.running.limits if not x.startswith("screen ")] + ([f"screen {','.join(map(str, sorted(from_bits(v))))}"] if any(v) else [])
        elif tail == (8, 1, 2, 0):
            truth()
        elif tail[:4] == (8, 1, 3, 1) and 1 <= tail[-1] <= 8:
            self._lag(tail, v, tail[-1], self.running.trunks)
        elif tail[:5] == (22, 1, 1, 3, 1) and port and "poe" in self.traits:
            port.poe = truth()
        elif tail == (37, 1, 0):
            _need(isinstance(v, int) and 1 <= v <= len(ports), WRONG_VALUE)
            self.testing = v
        else:
            raise Refuse(NOT_WRITABLE)

    def _ip(self, what: int, v: Any) -> None:
        c = self.running
        vlan = next(iter(c.svis), 1)
        ip, pre = (c.svis.get(vlan) or ["0.0.0.0/24"])[0].split("/")
        if what == 1:
            _need(v in (1, 2), WRONG_VALUE)
            if v == 1 and c.lease:
                c.svis[vlan] = [f"{self.fixed}/24"]
            c.lease = "" if v == 1 or "no_dhcp" in self.traits else f"127.0.210.{sum(map(ord, self.title)) % 200 + 10}"
            if v == 2:
                c.svis[vlan] = [f"{c.lease}/24"] if c.lease else []
            return
        _need(isinstance(v, str) and not (c.lease and "dhcp_locks_ip" in self.traits), WRONG_VALUE)
        if c.lease and what in (2, 3):
            self.fixed = v if what == 2 else self.fixed
            return
        if what == 2 and "slow_ip" in self.traits:
            self.asleep = v
        elif what == 2:
            c.svis[vlan] = [f"{v}/{pre}"]
        elif what == 3:
            c.svis[vlan] = [f"{ip}/{int.from_bytes(socket.inet_aton(v)).bit_count()}"]
        else:
            c.gateway = "" if v == "0.0.0.0" else v

    def _lag(self, tail: Oid, v: Any, g: int, trunks: dict[int, list[str]]) -> None:
        if tail[4] == 2:
            names = [n for i, n in enumerate(self.running.ports, 1) if i in from_bits(v)]
            _need(not any(n in x for k, x in trunks.items() if k != g for n in names))
            trunks.pop(g, None)
            if names:
                trunks[g] = names
        else:
            _need(tail[4] == 3 and v in (1, 2, 3), WRONG_VALUE)

    def _vlan(self, col: int, vid: int, v: Any, row: int) -> None:
        c = self.running
        if col == row:
            if v == 5:
                _need(vid not in c.vlans and vid not in self.half and 2 <= vid <= 4094)
                self.half[vid] = {}
            elif v == 4:
                _need("create_and_go" in self.traits)
                _need(vid not in c.vlans)
                c.vlans[vid] = self.half.pop(vid, {}).get(1, b"").decode()
            elif v == 1 and vid in self.half:
                r = self.half.pop(vid)
                _need({1, 2, 4} <= set(r))
                c.vlans[vid] = r[1].decode()
            elif v == 6:
                _need(vid != 1 and (vid in c.vlans or vid in self.half))
                self.half.pop(vid, None)
                c.vlans.pop(vid, None)
                for _, p in self.ports():
                    p.tagged.discard(vid)
                    if p.untagged == vid:
                        p.untagged = None
            else:
                _need(v == 1 and vid in c.vlans)
            return
        if vid in self.half or col == 1 and vid not in c.vlans and "create_and_go" in self.traits:
            self.half.setdefault(vid, {})[col] = v
            return
        _need(vid in c.vlans, 18)
        if col == 1:
            _need(len(v) <= 20 and v.decode() not in (n for k, n in c.vlans.items() if k != vid), WRONG_VALUE)
            c.vlans[vid] = v.decode()
            return
        _need(isinstance(v, bytes) and len(v) == self.size, WRONG_VALUE)
        want = from_bits(v)
        if col == 2:
            _need(all(n in want for n, p in self.ports() if p.untagged == vid))  # etiketsiz port üyelikten doğrudan çıkarılamaz
            for n, p in self.ports():
                if n not in want:
                    p.tagged.discard(vid)
                elif p.untagged != vid:
                    p.tagged.add(vid)
        elif col == 4:
            for n, p in self.ports():
                _need(n not in want or p.untagged == vid or p.untagged is None and vid in p.tagged)
            for n, p in self.ports():
                if n in want:
                    p.untagged = vid
                    p.tagged.discard(vid)
                elif p.untagged == vid:
                    p.untagged = None
                    p.tagged.add(vid)
        else:
            raise Refuse(NOT_WRITABLE)
        for _, p in self.ports():
            p.mode = "trunk" if p.tagged else ""


class PrimeSim(SmartSim):
    """DGS-1100 düzeni. "v2" bayrağı A1 donanımının kökünü ve numaralarını kullanır."""

    @property
    def base(self) -> Oid:
        return PRIME_V2 if "v2" in self.traits else PRIME

    def private(self, c: SimConfig, old: bool) -> dict[Oid, bytes]:
        lp, base = looping(self), self.base
        out: dict[Oid, bytes] = {(*base, 3, 1, 4, 0): _s(self.version), (*base, 3, 1, 5, 0): _s("B1"), (*base, 3, 1, 6, 0): _s(self.serial), (*base, 7, 1, 1, 0): enc_int(1 if guard_on(self) else 2),
                                 (*base, 18, 1, 1, 1, 0): enc_int(1 if stp_on(self) else 2)}
        for n, p in self.ports():
            mode = 1 if p.mode != "hybrid" and not p.tagged else 2
            tag, plain = ([v for v in p.tagged] if mode == 2 else []), ([p.untagged] if p.untagged and mode == 2 else [])
            for col, val in ((1, enc_int(mode)), (4, octets(to_bits((v for v in tag if v <= 2048), 256))), (5, octets(to_bits((v - 2048 for v in tag if v > 2048), 256))),
                             (6, octets(to_bits((v for v in plain if v <= 2048), 256))), (7, octets(to_bits((v - 2048 for v in plain if v > 2048), 256)))):
                out[(*base, 26, 1, 1, 1, col, n)] = val
            on = p.link and p.enabled
            out |= {(*QBRIDGE, 5, 1, 1, n): enc_int(p.access, 0x42), (*base, 7, 1, 5, 1, 2, n): enc_int(1), (*base, 7, 1, 5, 1, 3, n): enc_int(2 if lp and lp.guarded and p.name == lp.b else 1),
                    (*oid("1.3.6.1.2.1.2.2.1.7"), n): enc_int(1 if p.enabled else 2), (*oid("1.3.6.1.2.1.2.2.1.8"), n): enc_int(1 if on else 2),
                    (*oid("1.3.6.1.2.1.31.1.1.1.15"), n): enc_int(1000 if on else 0, 0x42), (*oid("1.3.6.1.2.1.31.1.1.1.18"), n): _s(p.description)}
        for n, (_, allowed, state, watt) in enumerate(power(self), 1):
            for col, num in (((1, 1, 1), 1 if allowed else 2), ((2, 1, 1, 1), {"off": 1, "search": 2, "on": 4, "fault": 5}[state]), ((2, 2, 1, 1), int(watt * 1000))):
                out[(*base, 11, 1, 2 if "v2" in self.traits else 1, *col, n)] = enc_int(num)
        for vid, name in c.vlans.items():
            out[(*QBRIDGE, 3, 1, 1, vid)] = _s(name)
            out[(*QBRIDGE, 3, 1, 5, vid)] = enc_int(1)
        return out

    def write(self, o: Oid, v: Any) -> None:
        c, ports = self.running, list(self.running.ports.values())
        port = ports[o[-1] - 1] if 1 <= o[-1] <= len(ports) else None
        if o == s.SYS_NAME:
            c.hostname = v.decode()
        elif o == (*self.base, 22, 1, 6, 0):
            _need(v == 1, WRONG_VALUE)
            self.commit_startup()
        elif o == (*self.base, 22, 1, 7 if "v2" in self.traits else 5, 0):
            self.reboot()
        elif o == (*PRIME_V2, 22, 1, 5, 0):  # gerçek cihazda fabrika ayarına sıfırlar
            self.wipe()
            self.reboot()
        elif o[:-1] == (*QBRIDGE, 3, 1, 1):
            if o[-1] in c.vlans:
                c.vlans[o[-1]] = v.decode()
            else:
                self.half[o[-1]] = {1: v}
        elif o[:-1] == (*QBRIDGE, 3, 1, 5):
            if v == 4:
                _need(o[-1] in self.half)
                c.vlans[o[-1]] = self.half.pop(o[-1])[1].decode()
            else:
                _need(v == 6 and o[-1] in c.vlans and o[-1] != 1)
                del c.vlans[o[-1]]
                for p in ports:
                    p.tagged.discard(o[-1])
                    if p.untagged == o[-1]:
                        p.untagged = p.access = 1
        elif port and o[:-1] == (*QBRIDGE, 5, 1, 1):
            _need(v in c.vlans, WRONG_VALUE)
            port.access = v
            if port.mode != "hybrid":
                port.untagged = v
        elif port and o[:-2] == (*self.base, 26, 1, 1, 1):
            self._mode(port, o[-2], v)
        elif port and o[:-1] == oid("1.3.6.1.2.1.2.2.1.7"):
            port.enabled = v == 1
        elif port and o[:-1] == oid("1.3.6.1.2.1.31.1.1.1.18"):
            port.description = v.decode()
        elif port and o[:-1] == (*self.base, 11, 1, 2 if "v2" in self.traits else 1, 1, 1, 1):
            port.poe = v == 1
        elif o == (*self.base, 7, 1, 1, 0):
            self.flag("loopdetect enable", v == 1)
        elif o == (*self.base, 18, 1, 1, 1, 0):
            self.flag("stp enable", v == 1)
        elif not (port and o[:-1] == (*self.base, 7, 1, 5, 1, 2)):
            raise Refuse(NOT_WRITABLE)

    def _mode(self, p: SimPort, col: int, v: Any) -> None:
        if col == 1:
            if v == 1:
                p.mode, p.tagged, p.untagged = "", set(), p.access
            else:
                _need(v == 2, WRONG_VALUE)
                p.mode = "hybrid"
            return
        _need(p.mode == "hybrid" or p.tagged)
        high = {4: 0, 5: 2048, 6: 0, 7: 2048}[col]
        got = {x + high for x in from_bits(v)}
        _need(got <= set(self.running.vlans), WRONG_VALUE)
        if col in (4, 5):
            _need(p.untagged not in got)
            p.tagged = {x for x in p.tagged if (x > 2048) != bool(high)} | got
        else:
            _need(not got & p.tagged)
            keep = {p.untagged} - {None} if p.untagged and (p.untagged > 2048) != bool(high) else set()
            p.untagged = next(iter(got or keep), None)


class SmartServer:
    """Sahte switch'in UDP ucu. SimServer ile aynı alanları sunar."""

    protocol = "snmp"

    def __init__(self, dev: SmartSim) -> None:
        self.dev = dev
        self.host = min(dev.running.addresses, default="127.0.0.1")
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((self.host, 0))
        self.port = self._sock.getsockname()[1]
        self.down_until = 0.0
        self.drop: Callable[[s.Message], bool] = lambda m: False
        """Testler için: True dönen istek yanıtsız kalır."""
        threading.Thread(target=self._serve, args=(self._sock,), daemon=True).start()

    def sync(self) -> None:
        """Adres değiştiyse yeni adreste dinler. Bilgisayarın ulaşamadığı ağa geçen switch yanıtsız kalır."""
        now = self.dev.running.addresses
        if self.host in now:
            return
        self._sock.close()
        self.host = next((a for a in now if a.startswith("127.")), "")
        if self.host:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.bind((self.host, self.port))
            threading.Thread(target=self._serve, args=(self._sock,), daemon=True).start()

    def reboot(self) -> None:
        self.dev.reboot()
        self.sync()

    def _serve(self, sock: socket.socket) -> None:
        while True:
            try:
                data, addr = sock.recvfrom(65535)
                reply = self.answer(data)
                if self.host not in self.dev.running.addresses:  # yanıt eski adresten çıkmaz
                    return self.sync()
                if reply:
                    sock.sendto(reply, addr)
            except ConnectionResetError:
                continue
            except OSError:
                return

    def answer(self, data: bytes) -> bytes | None:
        try:
            m = s.decode(data)
        except ValueError:
            return None
        d = self.dev
        if time.monotonic() < self.down_until:
            return None
        if m.community not in (COMMUNITY, d.password) or self.drop(m):
            return None
        with d.lock:
            if m.kind == SET:
                d.history += [f"set {'.'.join(map(str, o))} = {v!r}" for o, v in m.items]
                if m.community == COMMUNITY:
                    return s.encode(m.community, s.RESPONSE, m.rid, [(o, s.NULL) for o, _ in m.items], NO_ACCESS, 1)
                boots = d.boots
                for i, (o, v) in enumerate(m.items, 1):
                    try:
                        d.write(o, v)
                    except Refuse as e:
                        return s.encode(m.community, s.RESPONSE, m.rid, [(x, s.NULL) for x, _ in m.items], e.code, i)
                if d.boots != boots:
                    self.down_until = time.monotonic() + BOOT_SECONDS
                    return None
                return s.encode(m.community, s.RESPONSE, m.rid, [(o, s.NULL) for o, _ in m.items])
            view = common(d) | d.mib()
        items: list[tuple[Oid, bytes]] = []
        order = sorted(view)
        for o, _ in m.items:
            if m.kind == s.GET:
                items.append((o, view.get(o, b"\x80\x00")))
                continue
            at = bisect_right(order, o)
            got = order[at : at + (m.b if m.kind == s.GETBULK else 1)]
            items += [(x, view[x]) for x in got] or [(o, b"\x82\x00")]
        return s.encode(m.community, s.RESPONSE, m.rid, items)

    def close(self) -> None:
        self._sock.close()
