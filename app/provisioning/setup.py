"""Yeni switch kurulumu: önizle -> uygula -> doğrula -> kaydet -> ağdan bağlan.

Yazma işlerinin hepsi ChangeService'ten geçer; yedek, yeniden bağlanma ve
"doğrulanmadan kaydetme yok" kuralları burada da aynen geçerlidir.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Optional, Sequence

from ..core.errors import AppError, Unsupported
from ..core.intents import AdminUser, CreateVlan, EnableSsh, Intent, ManagementIp, SetHostname
from ..core.logging_setup import log
from ..core.models import Device, Protocol, Status
from ..services.changes import ChangeService, Outcome, Plan
from .lab import Lab


@dataclass
class SetupPlan:
    intents: list[Intent]
    phases: list[list[Intent]]
    plans: list[Plan]
    join: bool
    """Yeni ağdan bilgisayara geçici adres verilsin mi."""
    device_id: str = ""
    notes: list[str] = field(default_factory=list)

    @property
    def token(self) -> str:
        return "-".join(p.digest[:16] for p in self.plans)


@dataclass
class Step:
    text: str
    state: str  # ok | bad | skip
    detail: str = ""


@dataclass
class SetupResult:
    ok: bool
    steps: list[Step] = field(default_factory=list)
    outcome: Optional[Outcome] = None
    device_id: str = ""


class SetupService:
    def __init__(self, changes: ChangeService, lab: Lab) -> None:
        self.changes, self.devices, self.lab = changes, changes.devices, lab
        self._plans: dict[str, SetupPlan] = {}

    def pending(self, device_id: str) -> Optional[SetupPlan]:
        return self._plans.get(device_id)

    def plan(self, device: Device, *, hostname: Optional[SetHostname], user: Optional[AdminUser], ssh: bool,
             address: Optional[ManagementIp], join: bool = False, extra: Sequence[Intent] = (), notes: Sequence[str] = ()) -> SetupPlan:
        """address None ise yönetim IP'sine hiç dokunulmaz."""
        state = self.devices.live(device.id).state
        if state is None:
            raise Unsupported("Cihazın güncel durumu gerekli.", hint="Önce cihaza bağlanın.")
        profile = self.devices.registry.get(device.profile_id)
        basic: list[Intent] = [hostname] if hostname else []
        if user:
            basic.append(user)
        if ssh and "ssh" in profile.commands:
            basic.append(EnableSsh(username=user.username if user else device.username or "admin"))
        basic += extra
        if address is None and not basic:
            raise Unsupported("Değiştirilecek bir şey girmediniz.", hint="Cihaz adı veya şifre girin. Hiçbir ayar gerekmiyorsa kurulumu kapatıp switch'i olduğu gibi kullanabilirsiniz.")
        if address and address.vlan not in state.vlans:
            basic.append(CreateVlan(vlan=address.vlan, name="YONETIM"))
        last: list[Intent] = [address] if address else []
        phases = [[*basic, *last]] if device.serial else [p for p in (basic, last) if p]
        driver = self.devices.registry.driver(device.profile_id, device.options)
        plans = []
        for phase in phases:
            plans.append(self.changes.plan(device, phase, state))
            for i in phase:
                state = driver.project(i, state)
        self._plans[device.id] = SetupPlan([i for p in phases for i in p], phases, plans, join and address is not None and not device.serial, device.id, list(notes))
        return self._plans[device.id]

    def run(self, device: Device, token: str) -> SetupResult:
        sp = self._plans.get(device.id)
        if sp is None or sp.token != token:
            raise Unsupported("Onayladığınız önizleme artık geçerli değil.", hint="Bilgileri yeniden gözden geçirip tekrar onaylayın.")
        self._plans.pop(device.id)
        res = SetupResult(False, device_id=device.id)
        address = next((i for i in sp.intents if i.kind == "mgmt_ip"), None)
        user = next((i for i in sp.intents if i.kind == "user"), None)
        for phase, plan in zip(sp.phases, sp.plans):
            if address and sp.join and address in phase:
                try:
                    res.steps.append(Step(f"Bilgisayara geçici adres verildi: {self.lab.join(device.host, address.address)}", "ok"))
                except AppError as e:
                    res.steps.append(Step("Bilgisayara geçici adres verilemedi", "bad", f"{e.detail or e.title} {e.hint} IP adresi değiştirilmedi."))
                    return res
            self.changes.remove(device)
            current = self.changes.add(device, phase)
            if not current.commands:
                continue
            if current.commands != plan.commands or current.finish != plan.finish:
                self.changes.remove(device)
                res.steps.append(Step("Cihazın durumu önizlemeden farklı, kurulum durduruldu", "bad", "Yeniden önizleyip onaylayın."))
                return res
            res.outcome = self.changes.apply(device, current.digest, adopt_user=True)
            good = res.outcome.kind == "ok"
            res.steps += [Step(text, "bad" if r == "bad" else "ok", "" if r != "sent" else "Cihaz kabul etti") for text, r in res.outcome.checks]
            if not good:
                if not res.outcome.checks:
                    res.steps.append(Step(res.outcome.title, "bad", res.outcome.text))
                return res
            device = self._get(device.id)
        res.steps.append(Step("Sıfırdan yeniden bağlanıldı ve ayarlar okundu", "ok"))
        saved = self.changes.save(device)
        res.steps.append(Step(saved.title, "ok" if saved.kind == "saved" else "bad", "" if saved.kind == "saved" else saved.text))
        if saved.kind != "saved":
            res.outcome = saved
            return res
        res.ok = True
        if address is None:
            res.steps.append(Step("Yönetim IP'si verilmedi" if device.serial else "IP ayarına dokunulmadı", "ok",
                                  "Switch bu haliyle kullanılabilir. Sonraki ayarlar için konsol kablosu gerekir." if device.serial else ""))
        elif device.serial:
            self._to_network(device, address, user, any(i.kind == "ssh" for i in sp.intents), res)
        return res

    def _get(self, device_id: str) -> Device:
        d = self.devices.store.get(device_id)
        if d is None:
            raise AppError("Cihaz listeden silinmiş.")
        return d

    def _to_network(self, console: Device, address: ManagementIp, user: Optional[AdminUser], ssh: bool, res: SetupResult) -> None:
        """Konsoldan kurulan cihazı ağ adresiyle listeye ekler ve bir kez dener."""
        profile = self.devices.registry.get(console.profile_id)
        proto = "ssh" if ssh or "telnet" not in profile.protocols else "telnet"
        username, password = console.username, self.devices.secrets(console)[0]
        if user:
            username, password = user.username, user.password.get_secret_value()
        net = self.devices.save(Device(id=uuid.uuid4().hex, name=console.name, host=str(address.address.ip), protocol=Protocol(proto),
                                       port=self.lab.network_port(console, proto), profile_id=console.profile_id, username=username,
                                       options=console.options, model=console.model), password, blank_password=not password)
        live = self.devices.refresh(net)
        if live.error is None:
            self.devices.delete(console)
            res.device_id = net.id
            res.steps.append(Step(f"{net.host} adresinden {proto.upper()} ile bağlanıldı", "ok"))
            return
        res.device_id = net.id
        log.info("Konsol kurulumu bitti, ağdan erişim henüz yok: %s", net.host)
        why = "Bilgisayarınız bu ağda olmayabilir. Switch'i ağa takıp cihaz sayfasından Bağlan düğmesine basın." \
            if self._get(net.id).status is Status.UNREACHABLE else live.error.hint
        res.steps.append(Step(f"{net.host} adresinden henüz bağlanılamadı", "skip", why))
