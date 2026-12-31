"""Ağ haritası: switch'lerin LLDP/CDP komşularından kim kime hangi porttan bağlı."""
from __future__ import annotations

import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Optional, Protocol, Sequence

from ..core.errors import AppError
from ..core.logging_setup import log
from ..core.models import Device, DeviceState, Neighbor
from ..core.names import PortNames, mac_hex
from .diagnostics import DiagService

W, H, GAP_X, GAP_Y = 210, 58, 190, 26


@dataclass
class Node:
    key: str
    name: str
    sub: str = ""
    ip: str = ""
    device_id: str = ""
    """Boşsa listede kayıtlı olmayan komşu."""
    error: str = ""
    x: int = 0
    y: int = 0

    @property
    def short(self) -> str:
        return self.name if len(self.name) <= 23 else self.name[:22] + "…"


@dataclass
class Link:
    a: str
    b: str
    ports: list[tuple[str, str]] = field(default_factory=list)
    """(a tarafındaki port, b tarafındaki port); bilinmeyen boş."""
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

    def node(self, key: str) -> Node:
        return next(n for n in self.nodes if n.key == key)


Item = tuple[Device, Optional[DeviceState], Sequence[Neighbor], str]


def build(items: Iterable[Item]) -> Map:
    items = list(items)
    nodes = {d.id: Node(d.id, d.name, d.model or d.hostname, d.host, d.id, err) for d, _, _, err in items}
    names = {d.id: PortNames(st.ports) for d, st, _, _ in items if st}
    by_ip = {d.host: d.id for d, *_ in items}
    by_mac: dict[str, str] = {}
    by_name: dict[str, set[str]] = {}
    for d, st, _, _ in items:
        if st:
            by_ip |= {ip.split("/")[0]: d.id for ips in st.svis.values() for ip in ips}
        if len(m := mac_hex((st.facts.mac if st else "") or d.mac)) == 12:
            by_mac[m] = d.id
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
    order = sorted(m.nodes, key=lambda n: (not near[n.key], -len(near[n.key]) if n.device_id else 0, n.name.lower()))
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
                done[k] = row * (H + GAP_Y)
                row += 1
        for k, y in done.items():
            nodes[k].x, nodes[k].y = 8 + placed[k] * (W + GAP_X), 8 + y
    for link in m.links:
        a, b = nodes[link.a], nodes[link.b]
        if a.x > b.x:
            a, b = b, a
        flip = a.key != link.a
        near_ports = ", ".join(dict.fromkeys((q if flip else p) or "?" for p, q in link.ports))
        far_ports = ", ".join(dict.fromkeys((p if flip else q) or "?" for p, q in link.ports))
        ay, by = a.y + H // 2, b.y + H // 2
        if a.x == b.x:  # aynı sütun: sağdan dolaş
            x = a.x + W
            link.path = f"M{x} {ay}C{x + 60} {ay} {x + 60} {by} {x} {by}"
            link.marks = [(x + 8, ay - 6, "start", _cut(near_ports)), (x + 8, by - 6, "start", _cut(far_ports))]
        else:
            x1, x2 = a.x + W, b.x
            mid = (x1 + x2) // 2 if x2 - x1 <= GAP_X else x2 - GAP_X // 2
            link.path = f"M{x1} {ay}C{mid} {ay} {mid} {by} {x2} {by}"
            # Port adları kutuların dibinde: birden çok hat aynı kutudan çıkınca baştaki yazılar üst üste binmesin.
            link.marks = [(x2 - 8, by - 7, "end", _cut(f"{near_ports} – {far_ports}", 26))]
    m.width = max((n.x for n in m.nodes), default=0) + W + 80
    m.height = max((n.y for n in m.nodes), default=0) + H + 8


def _cut(text: str, n: int = 14) -> str:
    """Haritada kısa port adı; tam adı tabloda ve ipucunda görünür."""
    text = re.sub(r"(?:Ten-?|T|X|Hundred|Forty)?Giga?(?:bit)?Ethernet", lambda m: "Gi" if m[0][0] == "G" else m[0][:1] + "Gi", text)
    return text if len(text) <= n else text[: n - 1] + "…"


class Counter(Protocol):
    done: int


@dataclass
class Job:
    total: int
    done: int = 0
    running: bool = True


class TopologyService:
    def __init__(self, diag: DiagService) -> None:
        self.diag, self.devices = diag, diag.devices
        self.job: Optional[Job] = None
        self.map: Optional[Map] = None
        self._lock = threading.Lock()

    def start(self) -> None:
        with self._lock:
            if self.job and self.job.running:
                return
            devices = [d for d in self.devices.store.list() if not d.serial]
            job = self.job = Job(len(devices))
        threading.Thread(target=self._run, args=(devices, job), daemon=True, name="topology").start()

    def _run(self, devices: list[Device], job: Job) -> None:
        try:
            self.map = self.scan(devices, job)
        except Exception:
            log.exception("Ağ haritası")
        finally:
            job.running = False

    def scan(self, devices: Sequence[Device], job: Counter) -> Map:
        with ThreadPoolExecutor(6) as ex:
            return build(ex.map(lambda d: self._one(d, job), devices))

    def _one(self, d: Device, job: Counter) -> Item:
        near, err = self.neighbors(d)
        job.done += 1
        return d, self.devices.live(d.id).state, near, err

    def neighbors(self, d: Device) -> tuple[list[Neighbor], str]:
        if d.pending:
            return [], "Yeni IP adresi henüz doğrulanmadı."
        try:
            found = self.diag.read(d, ("neighbors",)).neighbors
        except AppError as e:
            return [], e.title
        except Exception as e:
            log.exception("Komşular: %s", d.name)
            return [], type(e).__name__
        return (found, "") if found is not None else ([], "Komşu bilgisi okunamadı. LLDP kapalı olabilir.")
