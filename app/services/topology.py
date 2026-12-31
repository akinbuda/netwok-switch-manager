"""Ağ haritası: kim kime hangi porttan bağlı.

Kayıtlı switch'lerin LLDP/CDP komşuları ve MAC tabloları okunur. İstenirse ağ da taranır: kayıtlı olmayan
switch'ler SNMP "public" ile okunabiliyorsa bağlantılarıyla, okunamıyorsa görüldükleri portla çizilir.
"""
from __future__ import annotations

import re
import threading
import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime
from ipaddress import IPv4Address
from typing import Callable, Iterable, Mapping, Optional, Protocol, Sequence

from ..core.errors import AppError
from ..core.logging_setup import log
from ..core.models import Device, DeviceState, Diag, Facts, Neighbor
from ..core.models import Protocol as Transport
from ..core.names import PortNames, mac_hex
from ..discovery.factory_ips import Found
from ..discovery.identify import vendor_of
from ..discovery.netscan import surely_switch
from .diagnostics import DiagService
from .inventory import Row, merge
from .live import LiveService

W, H, GAP_X, GAP_Y = 210, 58, 190, 26
PANEL_W, HEAD, LINE = 380, 38, 22
PANEL_MAX = 100
"""Bir kutuda en çok bu kadar cihaz yazılır; tamamı IP ve cihaz listesinde."""
CROWD = 3
"""Tek portun arkasında en az bu kadar cihaz varsa arada görünmeyen bir switch ya da access point vardır."""
COMMUNITY = "public"
MIN_BRIDGE_PORTS = 4


@dataclass
class Leaf:
    """Uç cihaz: bilgisayar, kamera, yazıcı…"""

    port: str
    name: str
    ip: str
    hint: str = ""
    mac: str = ""

    @property
    def short_port(self) -> str:
        return _cut(self.port, 11)


@dataclass
class Node:
    key: str
    name: str
    sub: str = ""
    ip: str = ""
    device_id: str = ""
    """Boşsa listede kayıtlı olmayan komşu."""
    profile_id: str = ""
    kind: str = "neighbor"  # own | switch (kayıtlı değil) | neighbor (LLDP komşusu) | hidden (varlığı tahmin edilen) | panel (uç cihazlar)
    leaves: list[Leaf] = field(default_factory=list)
    error: str = ""
    x: int = 0
    y: int = 0

    @property
    def w(self) -> int:
        return PANEL_W if self.kind == "panel" else W

    @property
    def h(self) -> int:
        shown = min(len(self.leaves), PANEL_MAX)
        return max(H, HEAD + LINE * (shown + (len(self.leaves) > PANEL_MAX)) + 8) if self.kind == "panel" else H

    @property
    def short(self) -> str:
        return self.name if len(self.name) <= 23 else self.name[:22] + "…"


@dataclass
class Link:
    a: str
    b: str
    ports: list[tuple[str, str]] = field(default_factory=list)
    """(a tarafındaki port, b tarafındaki port); bilinmeyen boş."""
    guess: bool = False
    """LLDP'den değil, MAC adresinin görüldüğü porttan."""
    tree: bool = False
    path: str = ""
    marks: list[tuple[int, int, str, str]] = field(default_factory=list)

    @property
    def text(self) -> str:
        return ", ".join(f"{p or '?'} – {q or '?'}" for p, q in self.ports)


@dataclass
class Map:
    nodes: list[Node]
    links: list[Link]
    at: datetime = field(default_factory=datetime.now)
    width: int = 0
    height: int = 0

    problems: list[str] = field(default_factory=list)

    @property
    def cables(self) -> list[Link]:
        return [k for k in self.links if self.node(k.b).kind != "panel"]

    @property
    def strangers(self) -> list[Node]:
        return [n for n in self.nodes if n.kind == "switch"]

    @property
    def leaves(self) -> int:
        return sum(len(n.leaves) for n in self.nodes)

    def bare(self) -> "Map":
        """Uç cihazlar olmadan, yeniden yerleştirilmiş kopya."""
        keep = {n.key for n in self.nodes if n.kind != "panel"}
        m = Map([replace(n) for n in self.nodes if n.key in keep], [replace(k, tree=False) for k in self.links if k.a in keep and k.b in keep], self.at, problems=self.problems)
        _layout(m)
        return m

    def node(self, key: str) -> Node:
        return next(n for n in self.nodes if n.key == key)


Item = tuple[Device, Optional[DeviceState], Sequence[Neighbor], str]


def build(items: Iterable[Item], strange: Mapping[str, Iterable[str]] = {}) -> Map:
    """strange: kayıtlı olmayan switch'lerin geçici kimliği -> bilinen MAC adresleri."""
    items = list(items)
    nodes = {d.id: Node(d.id, d.name, d.model or d.hostname, d.host, "" if d.id in strange else d.id, error=err, profile_id=d.profile_id, kind="switch" if d.id in strange else "own") for d, _, _, err in items}
    names = {d.id: PortNames(st.ports) for d, st, _, _ in items if st}
    by_ip = {d.host: d.id for d, *_ in items}
    by_mac: dict[str, str] = {}
    by_name: dict[str, set[str]] = {}
    for d, st, _, _ in items:
        if st:
            by_ip |= {ip.split("/")[0]: d.id for ips in st.svis.values() for ip in ips}
        if len(m := mac_hex((st.facts.mac if st else "") or d.mac)) == 12:
            by_mac[m] = d.id
        by_mac |= {mac_hex(x): d.id for x in strange.get(d.id, ()) if x}
        if host := ((st.facts.hostname if st else "") or d.hostname).lower():
            by_name.setdefault(host, set()).add(d.id)

    def who(n: Neighbor) -> str:
        if found := by_mac.get(mac_hex(n.chassis)) or by_ip.get(n.ip):
            return found
        same = by_name.get(n.name.lower(), set()) or by_name.get(n.name.lower().split(".")[0], set())
        if len(same) == 1:  # aynı adlı iki switch varsa tahmin edilmez
            return next(iter(same))
        key = "x:" + (mac_hex(n.chassis) or n.name.lower() or n.ip)
        if key not in nodes:
            nodes[key] = Node(key, n.name or n.ip or n.chassis, n.model.strip(), n.ip)
        elif n.ip and not nodes[key].ip:
            nodes[key].ip = n.ip
        return key

    seen: list[list[str]] = []  # [a, a portu, b, b portu]
    for d, _, near, _ in items:
        for n in near:
            if n.endpoint or not (n.name or n.chassis or n.ip):
                continue
            other = who(n)
            if other == d.id:
                continue  # kendi kendine bağlı: loop, haritada değil Teşhis'te gösterilir
            far = (names[other].find(n.remote_port) or n.remote_port) if other in names else n.remote_port
            seen.append([d.id, n.port, other, far])
    cables: list[list[str]] = []
    for a, pa, b, pb in seen:  # aynı kabloyu iki uç da bildirir
        for c in cables:
            if c[0] == b and c[2] == a and c[3] in (pa, "") and c[1] in (pb, "") or c[0] == b and c[2] == a and c[3] == pa:
                c[3] = pa
                break
            if c == [a, pa, b, pb]:
                break
        else:
            cables.append([a, pa, b, pb])
    links: dict[tuple[str, str], Link] = {}
    for a, pa, b, pb in cables:
        if (b, a) in links:
            links[b, a].ports.append((pb, pa))
        else:
            links.setdefault((a, b), Link(a, b)).ports.append((pa, pb))
    m = Map(list(nodes.values()), list(links.values()))
    _layout(m)
    return m


def _layout(m: Map) -> None:
    """Soldan sağa ağaç: en çok bağlantısı olan switch solda. Döngü kuran fazladan hatlar kesik çizilir."""
    near: dict[str, list[tuple[str, Link]]] = {n.key: [] for n in m.nodes}
    for k in m.links:
        near[k.a].append((k.b, k))
        near[k.b].append((k.a, k))
    nodes = {n.key: n for n in m.nodes}
    order = sorted(m.nodes, key=lambda n: (n.kind == "panel", not near[n.key], -len(near[n.key]) if n.device_id else 0, n.name.lower()))
    placed: dict[str, int] = {}
    row = 0
    for root in order:
        if root.key in placed:
            continue
        kids: dict[str, list[str]] = {}
        placed[root.key], queue = 0, [root.key]
        while queue:
            k = queue.pop(0)
            for other, link in sorted(near[k], key=lambda x: nodes[x[0]].name.lower()):
                if other not in placed:
                    placed[other], link.tree = placed[k] + 1, True
                    kids.setdefault(k, []).append(other)
                    queue.append(other)
        done: dict[str, int] = {}
        stack = [root.key]
        while stack:  # çocuklar yerleşmeden üst yerleşmez
            k = stack[-1]
            todo = [c for c in kids.get(k, []) if c not in done]
            if todo:
                stack.append(todo[0])
                continue
            stack.pop()
            if below := [done[c] for c in kids.get(k, [])]:
                done[k] = (below[0] + below[-1]) // 2
            else:
                done[k] = row + nodes[k].h // 2
                row += nodes[k].h + GAP_Y
        for k, y in done.items():  # y: kutunun ortası
            nodes[k].x, nodes[k].y = 8 + placed[k] * (W + GAP_X), 8 + y - nodes[k].h // 2
    for link in m.links:
        a, b = nodes[link.a], nodes[link.b]
        if a.x > b.x:
            a, b = b, a
        flip = a.key != link.a
        near_ports = ", ".join(dict.fromkeys((q if flip else p) or "?" for p, q in link.ports))
        far_ports = ", ".join(dict.fromkeys((p if flip else q) or "?" for p, q in link.ports))
        ay, by = a.y + a.h // 2, b.y + b.h // 2
        if a.x == b.x:  # aynı sütun: sağdan dolaş
            x = a.x + a.w
            link.path = f"M{x} {ay}C{x + 60} {ay} {x + 60} {by} {x} {by}"
            link.marks = [(x + 8, ay - 6, "start", _cut(near_ports)), (x + 8, by - 6, "start", _cut(far_ports))]
        else:
            x1, x2 = a.x + a.w, b.x
            mid = (x1 + x2) // 2 if x2 - x1 <= GAP_X else x2 - GAP_X // 2
            link.path = f"M{x1} {ay}C{mid} {ay} {mid} {by} {x2} {by}"
            # Port adları kutuların dibinde: birden çok hat aynı kutudan çıkınca baştaki yazılar üst üste binmesin.
            link.marks = [(x2 - 8, by - 7, "end", _cut(f"{near_ports} – {far_ports}", 26))] if link.ports else []
    m.width = max((n.x + n.w for n in m.nodes), default=0) + 80
    m.height = max((n.y + n.h for n in m.nodes), default=0) + 8


def _cut(text: str, n: int = 14) -> str:
    """Haritada kısa port adı; tam adı tabloda ve ipucunda görünür."""
    text = re.sub(r"(?:Ten-?|T|X|Hundred|Forty)?Giga?(?:bit)?Ethernet", lambda m: "Gi" if m[0][0] == "G" else m[0][:1] + "Gi", text)
    return text if len(text) <= n else text[: n - 1] + "…"


@dataclass
class Survey:
    """Ağ taramasının sonucu."""

    found: list[Found] = field(default_factory=list)
    arp: dict[str, str] = field(default_factory=dict)
    """IP -> MAC: bağlantı noktası kapalı ama ağda yanıt veren cihazlar da buradadır."""
    names: dict[str, str] = field(default_factory=dict)


Stranger = tuple[Device, DeviceState, Diag, set[str]]


def infer(tables: Mapping[str, Mapping[str, str]], macs: Mapping[str, Iterable[str]], links: Iterable[tuple[str, str]]) -> list[tuple[str, str, str, str]]:
    """LLDP'siz bağlantılar, MAC tablolarından: (a, a portu, b, b portu). Bilinmeyen port boştur.

    İki switch arasında üçüncüsü varsa, o ikisini farklı portlarında görür; bu çift doğrudan bağlı değildir.
    Switch'ler birbirinin adresini çoğu zaman öğrenmez, o yüzden yön, iki tarafın da gördüğü cihazlardan bulunur.
    """
    port: dict[tuple[str, str], str] = {}
    for x, seen in tables.items():
        for y, own in macs.items():
            if x != y and (p := next((seen[a] for a in own if a in seen), "")):
                port[x, y] = p
    for _ in range(2):  # ilk turda bulunan yön ikincisinde başka bir çifte yarayabilir
        for (x, y), p in list(port.items()):
            if y in tables and (y, x) not in port:
                votes = Counter(tables[y][a] for a, q in tables[x].items() if q != p and a in tables[y])
                if votes:
                    port[y, x] = votes.most_common(1)[0][0]

    def between(x: str, y: str) -> bool:
        return any(z not in (x, y) and (z, x) in port and (z, y) in port and port[z, x] != port[z, y] for z in tables)

    size = {x: Counter(seen.values()) for x, seen in tables.items()}
    group = {k: k for k in macs}

    def root(k: str) -> str:
        while group.setdefault(k, k) != k:
            k = group[k]
        return k

    for a, b in links:
        group[root(a)] = root(b)
    pairs = {tuple(sorted(k)) for k in port}
    ranked = []
    for a, b in pairs:
        pa, pb = port.get((a, b), ""), port.get((b, a), "")
        # İki yönü de bilinen çiftler önce; sonra arkasında en az cihaz olan, yani en yakın port.
        ranked.append((between(a, b), not (pa and pb), min(size[x][p] for x, p in ((a, pa), (b, pb)) if p), a, b, pa, pb))
    out = []
    for _, _, _, a, b, pa, pb in sorted(ranked):  # araya girenler en sona kalır, yalnızca tablolar çelişirse kullanılır
        if root(a) != root(b):
            group[root(a)] = root(b)
            out.append((a, pa, b, pb) if pa else (b, pb, a, pa))
    return out


def chart(items: Sequence[Item], seen: Sequence[tuple[Device, Optional[DeviceState], Diag]], strangers: Sequence[Stranger], net: Survey) -> Map:
    """build'e ek olarak: LLDP'siz switch'leri MAC tablosundan yerleştirir, uç cihazları portlarıyla ekler."""
    macs: dict[str, set[str]] = {d.id: {mac_hex(x) for x in got if x} for d, _, _, got in strangers}
    m = build([*items, *((d, st, g.neighbors or [], "") for d, st, g, _ in strangers)], macs)
    tables = [*seen, *((d, st, g) for d, st, g, _ in strangers)]
    for d, st, *_ in items:
        macs[d.id] = {mac_hex(x) for x in (d.mac, st.facts.mac if st else "", net.arp.get(d.host, "")) if x}
    nodes = {n.key: n for n in m.nodes}
    for n in m.nodes:
        if n.key not in macs:  # LLDP ile öğrenilen telefon, access point, okunamayan switch
            macs[n.key] = {x for x in (n.key[2:], mac_hex(net.arp.get(n.ip, ""))) if len(x) == 12}
    far: dict[tuple[str, str], str] = {}  # (switch, port) -> kablonun ucundaki kutu
    for k in m.links:
        for p, q in k.ports:
            far[k.a, p], far[k.b, q] = k.b, k.a
    late: dict[tuple[str, str], list[str]] = {}
    for a, pa, b, pb in infer({d.id: {mac_hex(e.mac): e.port for e in g.macs or []} for d, _, g in tables}, macs, [(k.a, k.b) for k in m.links]):
        up, down = far.get((a, pa), "") if pa else "", far.get((b, pb), "") if pb else ""
        if up and up != b:  # LLDP bu portta başka birini gösteriyor: yeni switch onun arkasındadır
            a, pa = up, ""
        elif down and down != a:
            b, pb = down, ""
        if a == b:
            continue
        m.links.append(Link(a, b, [(pa, pb)], guess=True))
        for key, other in (((a, pa), b), ((b, pb), a)):
            if key[1]:
                late.setdefault(key, []).append(other)
    far |= {k: v[0] for k, v in late.items() if len(v) == 1}

    known, ips = {x for v in macs.values() for x in v}, {n.ip for n in m.nodes if n.ip}
    about = {f.ip: f for f in net.found}
    rows = [r for r in merge(tables, net.arp, net.names) if mac_hex(r.mac) not in known and not ips & set(r.ips)]
    have = {ip for r in rows for ip in r.ips} | ips
    rows += [Row(f.mac, [f.ip], net.names.get(f.ip, ""), f.vendor) for f in net.found if f.ip not in have and not (f.mac and mac_hex(f.mac) in known)]
    behind: dict[tuple[str, str], list[Row]] = {}
    for r in rows:
        behind.setdefault((r.device_id, r.port), []).append(r)
    panels: dict[str, list[Leaf]] = {}
    for (dev, port), group in behind.items():
        home = far.get((dev, port), "") if dev else ""
        if dev and not home and len(group) >= CROWD:
            home = f"h:{dev}:{port}"
            m.nodes.append(Node(home, "Görünmeyen switch veya AP", f"Arkasında {len(group)} cihaz", kind="hidden"))
            m.links.append(Link(dev, home, [(port, "")], guess=True))
        for r in group:
            panels.setdefault(home or dev, []).append(_leaf(r, "" if home else port, about))
    for home, leaves in panels.items():
        leaves.sort(key=lambda x: ([int(t) if t.isdigit() else -1 for t in re.split(r"(\d+)", x.port)], IPv4Address(x.ip) if x.ip else IPv4Address(2**32 - 1), x.name))
        m.nodes.append(Node("d:" + home, f"{len(leaves)} cihaz" if home else f"Yeri bilinmeyen {len(leaves)} cihaz", kind="panel", leaves=leaves))
        if home:
            m.links.append(Link(home, "d:" + home))
    for k in m.links:
        k.tree = False
    _layout(m)
    return m


def _leaf(r: Row, port: str, about: Mapping[str, Found]) -> Leaf:
    f = next((about[i] for i in r.ips if i in about), None)
    title = f.banner.strip() if f else ""
    name = r.name or title or r.vendor or "Bilinmeyen cihaz"
    hint = [name, ", ".join(r.ips), r.mac, r.vendor, title if title != name else "", "Açık: " + ", ".join(f.services) if f and f.services else "", f"VLAN {r.vlan}" if r.vlan else ""]
    return Leaf(port, name if len(name) <= 22 else name[:21] + "…", r.ips[0] if r.ips else "", " · ".join(dict.fromkeys(x for x in hint if x)), r.mac)


class Progress(Protocol):
    done: int


@dataclass
class Job:
    total: int
    done: int = 0
    running: bool = True
    hosts: int = 0
    asked: int = 0
    """Taranan adres sayısı."""
    step: str = ""


@dataclass
class Event:
    """Harita açıkken bir porta kablo takıldı ya da çıkarıldı."""

    device_id: str
    device: str
    port: str
    up: bool
    who: str = ""
    at: str = field(default_factory=lambda: datetime.now().strftime("%H:%M:%S"))


@dataclass
class Basis:
    """Haritanın çizildiği okumalar; canlı izleme yalnızca değişeni tazeler."""

    items: list[Item]
    seen: list[tuple[Device, Optional[DeviceState], Diag]]
    strangers: list[Stranger]
    net: Survey
    problems: list[str] = field(default_factory=list)


Finder = Callable[[Sequence[str], Callable[[int], None]], Survey]


def _shape(g: Diag) -> set[tuple[str, str]]:
    return {(x.mac, x.port) for x in g.macs or []} | {(x.chassis or x.name, x.port) for x in g.neighbors or []}


class TopologyService:
    def __init__(self, diag: DiagService) -> None:
        self.diag, self.devices = diag, diag.devices
        self.job: Optional[Job] = None
        self.map: Optional[Map] = None
        self.finder: Optional[Finder] = None
        """Ağı tarayan işlev; tarama sayfası kurulurken verilir."""
        self.arp: Callable[[], dict[str, str]] = dict
        self.wake: Callable[[Sequence[str]], None] = lambda hosts: None
        """Adreslere küçük bir paket gönderir ki bilgisayar MAC adreslerini öğrensin."""
        self.live: Optional[LiveService] = None
        self.version = 0
        self.events: deque[Event] = deque(maxlen=30)
        self._basis: Optional[Basis] = None
        self._hosts: Sequence[str] = ()
        self._asked = 0.0
        self._watching = False
        self._lock = threading.Lock()

    def start(self, hosts: Sequence[str] = ()) -> None:
        """hosts boşsa yalnızca kayıtlı switch'ler okunur."""
        with self._lock:
            if self.job and self.job.running:
                return
            devices = [d for d in self.devices.store.list() if not d.serial]
            job = self.job = Job(len(devices), hosts=len(hosts))
            self._hosts = hosts
            for d in devices if self.live else ():
                self.live.reset(d.id)  # type: ignore[union-attr]
        threading.Thread(target=self._run, args=(devices, hosts, job), daemon=True, name="topology").start()

    def _run(self, devices: list[Device], hosts: Sequence[str], job: Job) -> None:
        try:
            self.map = self.explore(devices, hosts, job)
            self.version += 1
        except Exception:
            log.exception("Ağ haritası")
            job.step = "Harita çıkarılamadı. Ayrıntısı Kayıtlar sayfasında."
        finally:
            job.running = False

    def explore(self, devices: Sequence[Device], hosts: Sequence[str], job: Job) -> Map:
        problems: list[str] = []

        def look() -> Survey:
            if not hosts or not self.finder:
                return Survey()
            try:
                return self.finder(hosts, lambda n: setattr(job, "asked", n))
            except AppError as e:
                problems.append(e.detail or e.title)
            except Exception:
                log.exception("Ağ haritası, tarama")
                problems.append("Ağ taraması yarıda kaldı.")
            return Survey()

        with ThreadPoolExecutor(7) as ex:
            net_job = ex.submit(look)
            read = list(ex.map(lambda d: self._deep(d, job), devices))
            net = net_job.result()
        items = [x for x, _ in read]
        seen = [(d, st, g) for (d, st, _, _), g in read if g]
        own_ip = {ip.split("/")[0] for _, st, _ in seen if st for ips in st.svis.values() for ip in ips}
        own_mac = {mac_hex(x) for d, st, _ in seen for x in (d.mac, st.facts.mac if st else "") if x} | {mac_hex(d.mac) for d in devices if d.mac}
        # 127.x: simülasyonda birçok switch aynı adresin farklı kapılarındadır
        at = {(d.host, d.port if d.host.startswith("127.") else 0) for d in devices}
        new = [f for f in net.found if f.ip not in own_ip and mac_hex(f.mac or "-") not in own_mac
               and not any((f.ip, p if f.ip.startswith("127.") else 0) in at for p in f.services.values())]
        job.step = "Bulunan switch'lerin bağlantıları okunuyor"
        with ThreadPoolExecutor(8) as ex:
            strangers = [x for x in ex.map(self._stranger, new) if x]
        if (more := self.arp()):  # kayıtlı switch taranan aralığın dışında olabilir
            net.arp = {**{d.host: more[d.host] for d in devices if d.host in more}, **net.arp}
        self._basis = Basis(items, seen, strangers, net, problems)
        m = self._draw(self._basis)
        log.info("Ağ haritası: %d kayıtlı switch, %d yeni switch, %d cihaz", len(items), len(m.strangers), m.leaves)
        return m

    @staticmethod
    def _draw(b: Basis) -> Map:
        m = chart(b.items, b.seen, b.strangers, b.net)
        m.problems = b.problems
        return m

    # --- canlı izleme ---------------------------------------------------------------
    WATCH_MAX = 24
    """Aynı anda açık tutulan oturum sayısı."""
    IDLE = 15.0

    def watch(self) -> bool:
        """Harita sayfası açıkken birkaç saniyede bir çağrılır; kablo takılıp çıkarılınca harita kendiliğinden yenilenir."""
        self._asked = time.monotonic()
        with self._lock:
            busy = self.job is not None and self.job.running
            if self._basis is None or self.live is None or busy or self._watching:
                return self._watching
            self._watching = True
        threading.Thread(target=self._watch, daemon=True, name="map-watch").start()
        return True

    def _watch(self) -> None:
        slow = time.monotonic()
        links: dict[str, dict[str, bool]] = {}
        try:
            while time.monotonic() - self._asked < self.IDLE:
                b = self._basis
                if b is None or self.job and self.job.running:
                    links.clear()
                    time.sleep(0.5)
                    continue
                late = time.monotonic() - slow > 30
                if late:
                    slow = time.monotonic()
                self._follow(b, links, late)
                time.sleep(1)
        except Exception:
            log.exception("Harita izleme")
        finally:
            self._watching = False

    def _follow(self, b: Basis, links: dict[str, dict[str, bool]], late: bool) -> None:
        assert self.live
        changed = False
        tables = {d.id: g for d, _, g in b.seen}
        for n, (d, st, near, err) in enumerate(b.items):
            if err and not st or n >= self.WATCH_MAX or self.devices.store.get(d.id) is None:
                continue
            self.live.ask(d)
            now = self.devices.live(d.id).state
            if now is None:
                continue
            up = {p.name: p.link and p.enabled for p in now.links()}
            was = links.setdefault(d.id, up)
            for port, on in up.items():
                if port in was and was[port] != on:
                    self.events.appendleft(Event(d.id, d.name, port, on, "" if on else self._who(d.id, port)))
                    log.info("Harita: %s, port %s: %s", d.name, port, "takıldı" if on else "çıkarıldı")
                    changed = True
            links[d.id] = up
            g = self.diag.port_data(d.id) or tables.get(d.id)
            if g and g.macs is not None:
                g = g.model_copy(update={"macs": [x for x in g.macs if up.get(x.port, True)], "neighbors": [x for x in g.neighbors or [] if up.get(x.port, True)]})
                old = tables.get(d.id)
                if old is None or _shape(old) != _shape(g):
                    tables[d.id], changed = g, True
                    b.items[n] = (d, now, g.neighbors or near, err)
        if late:
            fresh = [self._again(x) for x in b.strangers]
            changed = changed or [_shape(x[2]) for x in fresh] != [_shape(x[2]) for x in b.strangers]
            b.strangers = fresh
        if not changed:
            return
        known = {x.mac for t in tables.values() for x in t.macs or []}
        if known - set(b.net.arp.values()):  # yeni takılan cihazın IP'si için
            self.wake(self._hosts)
            allowed = set(self._hosts)
            b.net.arp |= {ip: mac for ip, mac in self.arp().items() if ip in allowed}
        b.seen = [(d, self.devices.live(d.id).state or st, tables[d.id]) for d, st, _, _ in b.items if d.id in tables]
        self.map = self._draw(b)
        for e in self.events:
            if e.up and not e.who:
                e.who = self._who(e.device_id, e.port)
        self.version += 1

    def _who(self, device_id: str, port: str) -> str:
        """Porta takılı görünen cihaz ya da switch."""
        if self.map is None:
            return ""
        for k in self.map.cables:
            for mine, other, side in ((k.a, k.b, 0), (k.b, k.a, 1)):
                if mine == device_id and any(p[side] == port for p in k.ports):
                    return self.map.node(other).name
        return ", ".join(f"{x.name} {x.ip}".strip() for n in self.map.nodes if n.key == "d:" + device_id for x in n.leaves if x.port == port)[:120]

    def _again(self, x: Stranger) -> Stranger:
        d, st, g, macs = x
        if g.macs is None:
            return x
        try:
            return d, st, self.diag.snmp.diag(d.host, COMMUNITY, None, ("neighbors", "macs")), macs
        except (AppError, OSError, ValueError):
            return x

    def _stranger(self, f: Found) -> Optional[Stranger]:
        """Kayıtlı olmayan switch; switch değilse None. Yalnızca SNMP "public" ile okunur, giriş denenmez."""
        name, base, g = "", "", Diag()
        sure = surely_switch(f)
        if "SNMP" in f.services:
            try:
                name, base, ports = self.diag.snmp.bridge(f.ip, COMMUNITY)
                sure = sure or ports >= MIN_BRIDGE_PORTS and not re.search(r"linux|windows|printer|laserjet|jetdirect|camera", f.banner, re.I)
                if sure:
                    g = self.diag.snmp.diag(f.ip, COMMUNITY, None, ("neighbors", "macs"))
            except (AppError, OSError, ValueError) as e:
                log.info("Harita, %s SNMP ile okunamadı: %s", f.ip, e)
        if not sure:
            return None
        vendor = f.vendor or (vendor_of(base) if base else "")
        label = (name or f.banner or vendor or f.ip).strip()[:64]
        d = Device(id="s:" + f.ip + ":" + str(next(iter(f.services.values()), 0)), name=label, host=f.ip, port=next(iter(f.services.values()), 0) or 22,
                   protocol=Transport.SNMP, profile_id=f.profile_id, model=(f.banner or vendor)[:60])
        return d, DeviceState(facts=Facts(hostname=name, mac=base or f.mac)), g, {x for x in (base, f.mac) if x}

    def _deep(self, d: Device, job: Job) -> tuple[Item, Optional[Diag]]:
        """Komşular ve MAC tablosu."""
        near, err, g = self._read(d, ("neighbors", "macs", "arp"))
        job.done += 1
        return (self.devices.store.get(d.id) or d, self.devices.live(d.id).state, near, err), g

    def scan(self, devices: Sequence[Device], job: Progress) -> Map:
        with ThreadPoolExecutor(6) as ex:
            return build(ex.map(lambda d: self._one(d, job), devices))

    def _one(self, d: Device, job: Progress) -> Item:
        near, err = self.neighbors(d)
        job.done += 1
        return d, self.devices.live(d.id).state, near, err

    def neighbors(self, d: Device) -> tuple[list[Neighbor], str]:
        return self._read(d, ("neighbors",))[:2]

    def _read(self, d: Device, sections: Sequence[str]) -> tuple[list[Neighbor], str, Optional[Diag]]:
        if d.pending:
            return [], "Yeni IP adresi henüz doğrulanmadı.", None
        try:
            g = self.diag.read(d, sections)
        except AppError as e:
            return [], e.title, None
        except Exception as e:
            log.exception("Komşular: %s", d.name)
            return [], type(e).__name__, None
        return (g.neighbors, "", g) if g.neighbors is not None else ([], "Komşu bilgisi okunamadı. LLDP kapalı olabilir.", g)
