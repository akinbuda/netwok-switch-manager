"""Modem bulma ve bütün switch'leri modemin IP bloğunda sıralama."""
from __future__ import annotations

import threading
from ipaddress import IPv4Address, IPv4Interface
from typing import Any, Callable, Optional

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from ..core.errors import AppError, Unsupported
from ..core.intents import Intent, ManagementDhcp, ManagementIp
from ..core.logging_setup import log
from ..core.models import Device, DeviceState
from ..discovery.netscan import arp_table, wake
from ..provisioning.lab import Lab
from ..provisioning.modems import Modem, first_free, lay_out
from ..services.bulk import BulkService
from ..services.changes import ChangeService


class Search:
    def __init__(self, lab: Lab) -> None:
        self.lab = lab
        self.step, self.running = "", False
        self.found: Optional[list[Modem]] = None
        self.error: Optional[AppError] = None
        self._lock = threading.Lock()

    def start(self) -> None:
        with self._lock:
            if self.running:
                return
            self.step, self.error, self.running = "Arama başlıyor", None, True
        threading.Thread(target=self._go, daemon=True, name="modems").start()

    def _go(self) -> None:
        try:
            self.found = self.lab.modems(lambda text: setattr(self, "step", text))
            log.info("Modem araması: %s", ", ".join(m.ip for m in self.found) or "bulunamadı")
        except AppError as e:
            self.error = e
        except Exception as e:
            log.exception("Modem araması")
            self.error = AppError(f"Arama yapılamadı: {type(e).__name__}")
        finally:
            self.running = False


def home_vlan(d: Device, st: DeviceState) -> int:
    """Switch'e ulaştığımız adresin VLAN'ı."""
    return next((v for v, ips in st.svis.items() if any(ip.split("/")[0] == d.host for ip in ips)), next(iter(st.svis), 1))


def register(app: FastAPI, page: Callable[..., HTMLResponse], explain: Callable[[ValidationError], list[str]], changes: ChangeService, lab: Lab, bulk: BulkService) -> None:
    devices, search = changes.devices, Search(lab)
    app.state.modem_search = search

    def eligible() -> list[Device]:
        reg = devices.registry.profiles
        out = [d for d in devices.store.list() if not d.serial and d.profile_id in reg and not reg[d.profile_id].read_only and {"mgmt_ip", "mgmt_dhcp"} & set(reg[d.profile_id].commands)]
        return sorted(out, key=lambda d: (tuple(map(int, d.host.split("."))) if d.host.replace(".", "").isdigit() else (999,), d.name))

    def in_use(m: Modem) -> dict[str, str]:
        """Modemin ağında yanıt veren adresler. Simülasyonda gerçek ağa sorulmaz."""
        if changes.simulation:
            return {}
        net = IPv4Interface(m.net).network
        hosts = [str(net.network_address + k) for k in range(1, min(net.num_addresses - 1, 1024))]
        wake(hosts)
        return {ip: mac for ip, mac in arp_table().items() if IPv4Address(ip) in net}

    def known(ip: str) -> Modem:
        m = next((x for x in search.found or [] if x.ip == ip), None)
        if m is None:
            raise AppError("Modem listede yok.", hint="Yeniden arayın.")
        return m

    def results(request: Request, **ctx: Any) -> HTMLResponse:
        return page(request, "_modems.html", search=search, leftovers=lab.leftovers(), count=len(eligible()), **ctx)

    def plan(request: Request, m: Modem, start: str = "", **ctx: Any) -> HTMLResponse:
        items = eligible()
        net = IPv4Interface(m.net)
        near = lab.in_reach(net)
        new: dict[str, str] = {}
        error = ctx.pop("error", None)
        start = start or first_free(m, len(items))
        if near and items and "typed" not in ctx:
            try:
                new = lay_out([(d.id, d.host) for d in items], net, start, set(in_use(m)))
            except (AppError, ValueError) as e:
                error = e if isinstance(e, AppError) else AppError("Başlangıç adresi geçersiz.")
        reg = devices.registry.profiles
        return page(request, "_modem_plan.html", m=m, items=items, near=near, new=ctx.pop("typed", new), start=start, error=error, commands={d.id: reg[d.profile_id].commands for d in items}, **ctx)

    @app.get("/modem")
    def index(request: Request) -> HTMLResponse:
        return page(request, "modems.html", nav="modem", search=search, leftovers=lab.leftovers(), count=len(eligible()), npcap=lab.blocked("listen") is None)

    @app.post("/modem/ara")
    def look(request: Request) -> HTMLResponse:
        search.start()
        return results(request)

    @app.get("/modem/durum")
    def state(request: Request) -> HTMLResponse:
        return results(request)

    @app.post("/modem/temizle")
    def clean(request: Request) -> HTMLResponse:
        try:
            left = lab.clean()
            return results(request, error=AppError(f"Kaldırılamadı: {', '.join(left)}") if left else None)
        except AppError as e:
            return results(request, error=e)

    async def fields(request: Request) -> tuple[dict[str, str], list[str]]:
        f = await request.form()
        return {k: str(v).strip() for k, v in f.items()}, [str(x) for x in f.getlist("sec")]

    @app.post("/modem/sirala")
    async def order(request: Request) -> HTMLResponse:
        f, _ = await fields(request)
        try:
            return await run_in_threadpool(plan, request, known(f.get("ip", "")), f.get("baslangic", ""))
        except AppError as e:
            return page(request, "_modem_plan.html", m=None, error=e)

    @app.post("/modem/katil")
    async def join(request: Request) -> HTMLResponse:
        """Kullanıcı onayladı: bilgisayara modemin ağından geçici adres verilir."""
        f, _ = await fields(request)
        try:
            m = known(f.get("ip", ""))
        except AppError as e:
            return page(request, "_modem_plan.html", m=None, error=e)
        try:
            items = eligible()
            if not items:
                raise Unsupported("Önce listeye switch ekleyin.")
            added = await run_in_threadpool(lab.join, items[0].host, IPv4Interface(m.net))
            m.reachable = True
        except AppError as e:
            return await run_in_threadpool(lambda: plan(request, m, error=e))
        return await run_in_threadpool(lambda: plan(request, m, joined=added))

    @app.post("/modem/uygula")
    async def apply(request: Request) -> Response:
        f, picked = await fields(request)
        return await run_in_threadpool(_apply, request, f, picked)

    def _apply(request: Request, f: dict[str, str], picked: list[str]) -> Response:
        try:
            m = known(f.get("ip", ""))
        except AppError as e:
            return page(request, "_modem_plan.html", m=None, error=e)
        net, reg = IPv4Interface(m.net), devices.registry.profiles
        chosen = [d for d in eligible() if d.id in picked]
        typed = {d.id: f.get("adres_" + d.id, "") for d in eligible()}
        dhcp, errors = f.get("nasil") == "dhcp", []
        if not chosen:
            errors.append("En az bir switch seçin.")
        if not lab.in_reach(net):
            errors.append("Bilgisayar bu ağda değil. Önce geçici adres ekleyin.")
        intents: dict[str, ManagementIp] = {}
        kind = "mgmt_dhcp" if dhcp else "mgmt_ip"
        errors += [f"{d.name}: bu modelde {'DHCP' if dhcp else 'IP ayarı'} programdan yapılamıyor, işaretini kaldırın." for d in chosen if kind not in reg[d.profile_id].commands]
        if not dhcp and not errors:
            taken, mine = in_use(m), {d.host for d in chosen}
            for d in chosen:
                ip = typed[d.id]
                try:
                    if IPv4Address(ip) not in net.network:
                        errors.append(f"{d.name}: {ip} adresi {net.network} ağında değil.")
                        continue
                    intents[d.id] = ManagementIp(address=IPv4Interface(f"{ip}/{net.network.prefixlen}"), gateway=IPv4Address(m.ip))
                    if ip != d.host and ip in mine:
                        errors.append(f"{d.name}: {ip} adresini şu an seçtiğiniz başka bir switch kullanıyor. Boş bir adres yazın.")
                    elif ip != d.host and ip in taken:
                        errors.append(f"{d.name}: {ip} adresinde başka bir cihaz var ({taken[ip]}).")
                except ValidationError as e:
                    errors += [f"{d.name}: {x}" for x in explain(e)]
                except ValueError:
                    errors.append(f"{d.name}: IP adresi geçersiz.")
            want = [typed[d.id] for d in chosen]
            errors += [f"{ip} adresi birden çok switch'e yazılmış." for ip in sorted({x for x in want if want.count(x) > 1 and x})]
        if errors:
            return plan(request, m, f.get("baslangic", ""), errors=errors, typed=typed, picked=picked, dhcp=dhcp)

        def build(d: Device, st: DeviceState) -> list[Intent]:
            vlan = home_vlan(d, st)
            return [ManagementDhcp(vlan=vlan)] if dhcp else [intents[d.id].model_copy(update={"vlan": vlan})]

        job = bulk.prepare(f"Switch'leri {net.network} ağına alma" + (" (DHCP)" if dhcp else ""), chosen, build, moves=True)
        return Response(status_code=204, headers={"HX-Redirect": f"/toplu/is/{job.id}"})
