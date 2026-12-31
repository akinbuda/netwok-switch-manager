"""Portlara takılı cihazlar: kim oldukları, IP listesi ve kamera IP'sini değiştirme."""
from __future__ import annotations

from typing import Any, Callable, Optional

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError

from ..core.errors import AppError
from ..core.intents import ManagementIp
from ..core.logging_setup import log
from ..core.models import Device, MacEntry
from ..discovery.whois import Identity
from ..services.changes import ChangeService
from ..services.deviceip import IpChanger, Job
from ..services.diagnostics import DiagService
from ..services.portwho import MOST, PortWho, neighbor
from ..services.snmp import Snmp


def register(app: FastAPI, page: Callable[..., HTMLResponse], need: Callable[[str], Device], explain: Callable[[ValidationError], list[str]], changes: ChangeService, snmp: Snmp,
             diag: DiagService, card_ctx: Callable[[Device, str], dict[str, Any]]) -> None:
    service, world = changes.devices, None
    if changes.simulation:
        from ..simulator.whosim import World
        world = World()
        who = PortWho(service.store.list, ask=world.answer, arp=world.arp, stir=lambda: None, nets=world.nets)
        changer = IpChanger(who, opener=world.open, touch=lambda ips: None, seconds=3)
    else:
        who = PortWho(service.store.list, snmp)
        changer = IpChanger(who)
    app.state.who, app.state.device_ip = who, changer

    def on_port(d: Device, name: str, again: bool = False) -> dict[str, Any]:
        """Bir portun arkasındakiler. Yanıtlar geldikçe tamamlanır."""
        ctx = card_ctx(d, name)
        if not ctx["port"]:
            return {}
        seen: list[MacEntry] = ctx.get("all_macs", [])
        items, busy = [neighbor(n, service.store.list()) for n in ctx.get("near", []) if not n.endpoint], False
        behind = len(seen) > MOST or any(i.kind.startswith("Switch") for i in items)
        if not behind:
            own = {i.mac for i in items}
            if world:
                world.seen(seen)
            rep, poe = diag.loop_of(d.id), ctx.get("poe")
            more, busy = who.of([m.mac for m in seen if m.mac not in own], arp=diag.arp(), poe=bool(poe and poe.status == "delivering"), calm=not (rep and rep.ports), again=again,
                                lldp=next((n.model for n in ctx.get("near", []) if n.endpoint and n.model), ""))
            items += more
        return {"d": d, "port": ctx["port"], "items": items, "busy": busy, "vlans": {m.mac: m.vlan for m in seen}, "crowd": len(seen) if behind else 0}

    def card(request: Request, d: Device, name: str, again: bool = False) -> HTMLResponse:
        ctx = on_port(d, name, again)
        return page(request, "_who.html", **ctx) if ctx else HTMLResponse("")

    def fresh(d: Device) -> Optional[AppError]:
        try:
            diag.ports(d)
        except AppError as e:  # son bilinen tablolarla devam edilir
            log.info("%s: port tabloları tazelenemedi: %s", d.name, e.title)
            return e
        return None

    @app.get("/cihaz/{device_id}/port/takili")
    def plugged(request: Request, device_id: str, ad: str = "") -> HTMLResponse:
        return card(request, need(device_id), ad)

    @app.post("/cihaz/{device_id}/port/takili")
    def plugged_again(request: Request, device_id: str, ad: str = Form("")) -> HTMLResponse:
        d = need(device_id)
        fresh(d)
        return card(request, d, ad, again=True)

    # --- bütün portlar
    def table(request: Request, d: Device, error: Optional[AppError] = None) -> HTMLResponse:
        st = service.live(d.id).state
        rows = [r for p in (st.ports if st else ()) if (r := on_port(d, p)) and (r["items"] or r["crowd"])]
        return page(request, "_gadgets.html", d=d, rows=rows, busy=any(r["busy"] for r in rows), error=error)

    @app.post("/cihaz/{device_id}/takililar")
    def all_ports(request: Request, device_id: str) -> HTMLResponse:
        d = need(device_id)
        return table(request, d, fresh(d))

    @app.get("/cihaz/{device_id}/takililar")
    def all_state(request: Request, device_id: str) -> HTMLResponse:
        return table(request, need(device_id))

    # --- IP değiştirme
    def known(mac: str) -> Identity:
        i = who.get(mac)
        if i is None or not i.settable:
            raise AppError("Bu cihazın IP'si programdan değiştirilemiyor.", hint="Yeniden tanı düğmesine basıp tekrar deneyin.")
        return i

    def form(request: Request, mac: str, error: Optional[AppError] = None, **ctx: Any) -> HTMLResponse:
        return page(request, "_gadget_ip.html", mac=mac, i=who.get(mac), job=changer.get(mac), error=error, **ctx)

    @app.get("/takili-ip")
    def ip_form(request: Request, mac: str = "", yeni: str = "") -> HTMLResponse:
        if yeni:
            changer.drop(mac)
        try:
            if not changer.get(mac):
                known(mac)
        except AppError as e:
            return form(request, mac, e, closed=True)
        return form(request, mac)

    @app.post("/takili-ip")
    def ip_prepare(request: Request, mac: str = Form(""), nasil: str = Form("sabit"), ip: str = Form(""), maske: str = Form("24"), gecit: str = Form(""),
                   kullanici: str = Form(""), sifre: str = Form("")) -> HTMLResponse:
        typed = {"ip": ip, "maske": maske, "gecit": gecit, "kullanici": kullanici, "nasil": nasil}
        try:
            want = None if nasil == "dhcp" else ManagementIp.model_validate({"address": f"{ip.strip()}/{maske.strip()}", "gateway": gecit.strip() or None})
            changer.prepare(known(mac), kullanici.strip(), sifre, want)
        except ValidationError as e:
            return form(request, mac, AppError(" ".join(explain(e)), hint=""), typed=typed)
        except AppError as e:
            return form(request, mac, e, typed=typed)
        return form(request, mac)

    def step(fn: Callable[[str, str], Job]) -> Callable[..., HTMLResponse]:
        def go(request: Request, mac: str = Form(""), job: str = Form("")) -> HTMLResponse:
            try:
                fn(mac, job)
            except AppError as e:
                return form(request, mac, e)
            return form(request, mac)
        return go

    app.post("/takili-ip/uygula")(step(changer.apply))
    app.post("/takili-ip/yeniden-baslat")(step(changer.reboot))
