"""Ağ geneli VLAN: VLAN'ı seçilen switch'lere ve aralarındaki hatlara ekler.

Hatlar LLDP komşularından bulunur (ağ haritası). Önce plan gösterilir, kullanıcı portları
düzeltebilir; uygulama BulkService'ten geçer: önce tek switch, hata olursa durur.
"""
from __future__ import annotations

import re
import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Mapping, Optional, Sequence

from ..core.errors import AppError, Unsupported
from ..core.intents import CreateVlan, Intent
from ..core.logging_setup import log
from ..core.models import Device, DeviceState
from ..core.names import PortNames
from ..drivers.vlan_centric import expand_ports
from . import manage
from .topology import Map, TopologyService


@dataclass
class Step:
    device_id: str
    name: str
    ports: list[str]
    """VLAN'ın etiketli taşınacağı, diğer switch'lere giden portlar."""
    added: bool = False
    """Kullanıcı seçmedi, iki seçili switch'in arasında kaldığı için eklendi."""


@dataclass
class NetPlan:
    steps: list[Step] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def carrier(st: DeviceState, port: str) -> Optional[str]:
    """Port bir grubun üyesiyse grubun adı; VLAN gruba verilir."""
    names = PortNames(st.ports)
    n = port if port in st.ports or port in st.groups else names.find(port)
    if n is None:
        return None
    return next((g.name for g in st.groups.values() if n in g.members and any(x.name == g.name for x in st.links())), n)


def make_plan(m: Map, chosen: Sequence[Device], known: Mapping[str, Device], states: Mapping[str, Optional[DeviceState]]) -> NetPlan:
    near: dict[str, set[str]] = {n.key: set() for n in m.nodes}
    for k in m.links:
        near[k.a].add(k.b)
        near[k.b].add(k.a)
    want = [d.id for d in chosen]
    part: set[str] = set(want)
    plan = NetPlan()
    lost = []
    if want:
        came: dict[str, str] = {want[0]: ""}
        todo = deque([want[0]])
        while todo:
            k = todo.popleft()
            for o in sorted(near.get(k, ()), key=lambda o: (o not in part, o not in known)):
                if o not in came:
                    came[o] = k
                    todo.append(o)
        for t in want[1:]:
            if t not in came:
                lost.append(t)
                continue
            while t:
                part.add(t)
                t = came[t]
    name = {n.key: n.name for n in m.nodes} | {d.id: d.name for d in chosen}
    if lost:
        plan.notes.append(f"{', '.join(name[t] for t in lost)}: {name[want[0]]} ile aradaki hat bulunamadı. LLDP kapalı olabilir. Diğer switch'e giden portu elle yazın.")
    for k in sorted(part - set(known), key=lambda k: name[k]):
        plan.notes.append(f"{name[k]} arada kalıyor ama programda kayıtlı değil. VLAN'ı o cihaza ayrıca ekleyin.")
    ports: dict[str, list[str]] = {k: [] for k in part}
    for link in m.links:  # yedek hatlar dahil: STP başka hatta geçince VLAN kopmasın
        if link.a not in part or link.b not in part:
            continue
        for pair in link.ports:
            for key, port in zip((link.a, link.b), pair):
                st = states.get(key)
                if key not in known:
                    continue
                n = carrier(st, port) if st and port else None
                if n is None:
                    other = name[link.b if key == link.a else link.a]
                    plan.notes.append(f"{name[key]}: {other} tarafına giden port anlaşılamadı, elle yazın.")
                elif n not in ports[key]:
                    ports[key].append(n)
    for k in [*want, *sorted(part - set(want), key=lambda k: name[k])]:
        if k in known:
            plan.steps.append(Step(k, name[k], ports[k], k not in want))
    plan.notes = list(dict.fromkeys(plan.notes))
    return plan


def add_intents(st: DeviceState, vlan: int, name: str, text: str) -> list[Intent]:
    """text: virgüllü port listesi; aralık (1-4) yazılabilir."""
    out: list[Intent] = [] if vlan in st.vlans else [CreateVlan(vlan=vlan, name=name or f"VLAN{vlan}")]
    free = {p.name for p in st.links()}
    for part in filter(None, re.split(r"[,;\s]+", text)):
        for n in [carrier(st, part)] if carrier(st, part) else expand_ports(part, list(st.ports)) or [None]:
            if n is None:
                raise Unsupported(f"Cihazda '{part}' portu yok.")
            if n not in free:
                raise Unsupported(f"{n}: özel ayarlı port, VLAN buradan eklenemez.")
            p = st.find(n)
            assert p
            if p.pvid == vlan and not p.tagged:
                raise Unsupported(f"{n} portunda VLAN {vlan} etiketsiz. Etiketli hatta çevirmek bağlantıyı kesebilir.", hint="Portu Portlar sekmesinden ayarlayın.")
            if manage.role(p, vlan) == "" and (i := manage.move(p, vlan, "t")):
                out.append(i)
    return out


@dataclass
class Draft:
    vlan: int
    name: str
    devices: list[Device]
    total: int
    done: int = 0
    running: bool = True
    plan: Optional[NetPlan] = None
    error: str = ""


class NetVlanService:
    def __init__(self, topology: TopologyService) -> None:
        self.topology, self.devices = topology, topology.devices
        self.draft: Optional[Draft] = None
        self._lock = threading.Lock()

    def start(self, vlan: int, name: str, chosen: list[Device]) -> Draft:
        """Bütün switch'lerin komşularını okur; ayar değiştirmez."""
        known = [d for d in self.devices.store.list() if not d.serial]
        with self._lock:
            if self.draft and self.draft.running:
                raise AppError("Hatlar zaten araştırılıyor.", hint="Bitmesini bekleyin.")
            draft = self.draft = Draft(vlan, name, chosen, len(known))
        threading.Thread(target=self._run, args=(draft, known), daemon=True, name="netvlan").start()
        return draft

    def _run(self, draft: Draft, known: list[Device]) -> None:
        try:
            m = self.topology.scan(known, draft)
            draft.plan = make_plan(m, draft.devices, {d.id: d for d in known}, {d.id: self.devices.live(d.id).state for d in known})
        except Exception:
            log.exception("Ağ geneli VLAN")
            draft.error = "Hatlar araştırılamadı. Ayrıntısı Kayıtlar sayfasında."
        finally:
            draft.running = False
