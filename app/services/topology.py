"""Ağ haritası: kim kime hangi porttan bağlı.

Kayıtlı switch'lerin LLDP/CDP komşuları ve MAC tabloları okunur. İstenirse ağ da taranır: kayıtlı olmayan
switch'ler SNMP "public" ile okunabiliyorsa bağlantılarıyla, okunamıyorsa görüldükleri portla çizilir.
"""
from __future__ import annotations

import re
import threading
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
from .inventory import Row, merge, places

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
    where = {mac_hex(mac): at for mac, at in places(tables).items()}
    far = {}  # (switch, port) -> kablonun ucundaki kutu
    for k in m.links:
        for p, q in k.ports:
            far[k.a, p], far[k.b, q] = k.b, k.a
    linked = {x for k in m.links for x in (k.a, k.b)}
    late: dict[tuple[str, str], list[str]] = {}
    for n in list(m.nodes):
        if n.key in linked:
            continue
        at = next((where[x] for x in sorted(macs[n.key]) if x in where and where[x][0].id != n.key), None)
        if at is None:
            continue
        d, hit = at
        up = far.get((d.id, hit.port))
        if up == n.key:
            continue
        m.links.append(Link(up or d.id, n.key, [("" if up else hit.port, "")], guess=True))
        linked |= {n.key, d.id}
        if not up:
            late.setdefault((d.id, hit.port), []).append(n.key)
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
    return Leaf(port, name if len(name) <= 22 else name[:21] + "…", r.ips[0] if r.ips else "", " · ".join(dict.fromkeys(x for x in hint if x)))


class Counter(Protocol):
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


Finder = Callable[[Sequence[str], Callable[[int], None]], Survey]


class TopologyService:
    def __init__(self, diag: DiagService) -> None:
        self.diag, self.devices = diag, diag.devices
        self.job: Optional[Job] = None
        self.map: Optional[Map] = None
        self.finder: Optional[Finder] = None
        """Ağı tarayan işlev; tarama sayfası kurulurken verilir."""
        self._lock = threading.Lock()

    def start(self, hosts: Sequence[str] = ()) -> None:
        """hosts boşsa yalnızca kayıtlı switch'ler okunur."""
        with self._lock:
            if self.job and self.job.running:
                return
            devices = [d for d in self.devices.store.list() if not d.serial]
            job = self.job = Job(len(devices), hosts=len(hosts))
        threading.Thread(target=self._run, args=(devices, hosts, job), daemon=True, name="topology").start()

    def _run(self, devices: list[Device], hosts: Sequence[str], job: Job) -> None:
        try:
            self.map = self.explore(devices, hosts, job)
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
        m = chart(items, seen, strangers, net)
        m.problems = problems
        log.info("Ağ haritası: %d kayıtlı switch, %d yeni switch, %d cihaz", len(items), len(m.strangers), m.leaves)
        return m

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

    def scan(self, devices: Sequence[Device], job: Counter) -> Map:
        with ThreadPoolExecutor(6) as ex:
            return build(ex.map(lambda d: self._one(d, job), devices))

    def _one(self, d: Device, job: Counter) -> Item:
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
