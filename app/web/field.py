"""Saha sayfaları: teşhis, MAC arama, SNMP keşfi, dışa aktarma ve port profilleri."""
from __future__ import annotations

import re
from datetime import date, datetime
from typing import Any, Callable, Optional

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import ValidationError

from ..core.errors import AppError, Unsupported
from ..core.models import Device
from ..core.names import PortNames
from ..drivers.base import parse_vlan_ids
from ..discovery.identify import vendor_of
from ..services import port_profiles, sheets
from ..services.changes import ChangeService
from ..services.diagnostics import DiagService
from ..services.live import LiveService
from ..services.monitor import watched
from ..services.json_store import JsonStore
from ..services.snmp import Snmp, SnmpError, parse_range
from . import gadgets as gadget_pages

XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def slug(name: str, taken: set[str]) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.translate(sheets._TR).lower()).strip("-")[:34] or "profil"
    out, n = base, 2
    while out in taken:
        out, n = f"{base}-{n}", n + 1
    return out


def attachment(name: str, kind: str, title: str, header: list[str], rows: list[list[str]]) -> Response:
    data = sheets.to_xlsx(title, header, rows) if kind == "xlsx" else sheets.to_csv(header, rows)
    return Response(data, media_type=XLSX if kind == "xlsx" else "text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}-{date.today():%Y-%m-%d}.{kind}"'})


def register(app: FastAPI, page: Callable[..., HTMLResponse], need: Callable[[str], Device], explain: Callable[[ValidationError], list[str]],
             changes: ChangeService, snmp: Snmp, changes_panel: Callable[..., HTMLResponse]) -> DiagService:
    service = changes.devices
    diag = DiagService(service, snmp)
    profiles: JsonStore[port_profiles.PortProfile] = port_profiles.store(service.paths.root)

    # --- teşhis sayfası --------------------------------------------------------
    def searchable(d: Device) -> bool:
        p = service.registry.profiles.get(d.profile_id)
        return bool(p and not d.serial and (p.diag.macs or service.community(d)))

    def field_page(request: Request, **ctx: Any) -> HTMLResponse:
        return page(request, "field.html", nav="field", search=diag.search, loop_devices=[d for d in service.store.list() if d.profile_id in service.registry.profiles], count=sum(map(searchable, service.store.list())), **ctx)

    @app.get("/teshis")
    def field(request: Request) -> HTMLResponse:
        return field_page(request)

    @app.post("/teshis/mac")
    async def find(request: Request) -> HTMLResponse:
        text = str((await request.form()).get("mac", "")).strip()
        try:
            diag.find_mac(text, [d for d in service.store.list() if searchable(d)])
        except AppError as e:
            return page(request, "_mac.html", search=diag.search if diag.search and diag.search.running else None, error=e)
        return page(request, "_mac.html", search=diag.search)

    @app.get("/teshis/mac")
    def progress(request: Request) -> HTMLResponse:
        return page(request, "_mac.html", search=diag.search)

    @app.post("/teshis/snmp")
    async def discover(request: Request) -> HTMLResponse:
        from starlette.concurrency import run_in_threadpool

        f = await request.form()
        community = str(f.get("community", ""))
        found, error = None, None
        try:
            if not community:
                raise SnmpError("Topluluk adı boş bırakılamaz.", hint="Cihazlarda tanımlı salt okunur topluluk adını yazın.")
            found = await run_in_threadpool(snmp.discover, parse_range(str(f.get("range", ""))), community)
        except AppError as e:
            error = e
        return page(request, "_snmp.html", found=found, error=error, known={d.host: d for d in service.store.list()})

    @app.post("/cihaz/{device_id}/teshis")
    def read(request: Request, device_id: str) -> HTMLResponse:
        d, error = need(device_id), None
        try:
            diag.refresh(d)
        except AppError as e:
            error = e
        return panel(request, need(device_id), error)

    def card_ctx(d: Device, name: str, error: Optional[AppError] = None, reload: bool = False) -> dict[str, Any]:
        st = service.live(d.id).state
        port = st.ports.get(name) if st else None
        ctx: dict[str, Any] = {"d": d, "st": st, "port": port, "p": service.registry.profiles.get(d.profile_id), "watched": name in watched(d, st)}
        if st is None or port is None:
            return ctx
        data, rep = diag.port_data(d.id), diag.loop_of(d.id)
        old = data or diag.last(d.id)
        macs = [m for m in old.macs or [] if m.port == name] if old else []
        return ctx | dict(poe=st.poe.get(name), data=data, old=old, error=error,
                          macs=[(m, vendor_of(m.mac)) for m in macs[:12]], all_macs=macs, mac_count=len(macs), near=[n for n in (old.neighbors if old else None) or [] if n.port == name],
                          errs=next((e for e in (old.errors if old else None) or [] if e.port == name), None), loops=rep.of(name) if rep else [],
                          loading=reload and data is None and error is None, hosts={x.host: x for x in service.store.list()})

    def port_card(request: Request, d: Device, name: str, error: Optional[AppError] = None, reload: bool = False) -> HTMLResponse:
        ctx = card_ctx(d, name, error, reload)
        return page(request, "_port.html", **ctx) if ctx["port"] else HTMLResponse("")

    app.state.port_card = port_card

    gadget_pages.register(app, page, need, explain, changes, snmp, diag, card_ctx)
    live = LiveService(service, diag)
    app.state.live = live

    @app.get("/cihaz/{device_id}/canli")
    def live_view(request: Request, device_id: str, ad: str = "") -> HTMLResponse:
        d = need(device_id)
        if d.pending or service.live(d.id).state is None:
            return HTMLResponse("")
        w = live.ask(d)
        return page(request, "_live.html", watch=w, at=datetime.fromtimestamp(w.at).strftime("%H:%M:%S") if w.at else "", loop_report=diag.loop_of(d.id), **card_ctx(d, ad))

    @app.post("/cihaz/{device_id}/kayit-sil")
    def clear_log(request: Request, device_id: str) -> HTMLResponse:
        d = need(device_id)
        try:
            note = diag.clear_log(d)
        except AppError as e:
            return panel(request, d, e)
        return panel(request, need(device_id), log_note=note)

    @app.get("/cihaz/{device_id}/port")
    def port_info(request: Request, device_id: str, ad: str = "") -> HTMLResponse:
        return port_card(request, need(device_id), ad, reload=True)

    @app.post("/cihaz/{device_id}/port")
    def port_live(request: Request, device_id: str, ad: str = Form(""), yenile: str = Form("")) -> HTMLResponse:
        d, error = need(device_id), None
        try:
            diag.ports(d, 0 if yenile == "1" else 60)
        except AppError as e:
            error = e
        return port_card(request, need(device_id), ad, error)

    @app.post("/teshis/loop")
    async def quick_loop(request: Request) -> HTMLResponse:
        from starlette.concurrency import run_in_threadpool

        d, error = need(str((await request.form()).get("device", ""))), None
        try:
            await run_in_threadpool(diag.refresh, d, True)
        except AppError as e:
            error = e
        return page(request, "_loop_quick.html", d=need(d.id), error=error, loop_report=diag.loop_of(d.id))

    def panel(request: Request, d: Device, error: Optional[AppError] = None, log_note: str = "") -> HTMLResponse:
        """Teşhis sekmesi; ön paneldeki kırmızı portları da birlikte yeniler."""
        return page(request, "_diag.html", d=d, log_note=log_note, diag_error=error, diag_oob=True, st=service.live(d.id).state, p=service.registry.profiles.get(d.profile_id), **diag_ctx(d))

    app.state.diag_panel, app.state.loop_of, app.state.forget_loop = panel, diag.loop_of, diag.forget_loop
    app.state.forget_ports = diag.forget_ports

    def diag_ctx(d: Device) -> dict[str, Any]:
        prof = service.registry.profiles.get(d.profile_id)
        return {"diag": diag.last(d.id), "loop_report": diag.loop_of(d.id), "can_shut": bool(prof and "port_admin" in prof.commands and not d.pending), "hosts": {x.host: x for x in service.store.list()}, "port_profiles": profiles.list()}

    app.state.diag_ctx = diag_ctx

    # --- dışa aktarma ------------------------------------------------------------
    @app.get("/disa-aktar/envanter.{kind}")
    def inventory(kind: str) -> Response:
        if kind not in ("csv", "xlsx"):
            return RedirectResponse("/", 303)
        return attachment("envanter", kind, "Envanter", sheets.INVENTORY, sheets.inventory(service.store.list(), service.registry))

    @app.get("/disa-aktar/portlar.{kind}")
    def ports(kind: str, cihaz: str = "") -> Response:
        if kind not in ("csv", "xlsx"):
            return RedirectResponse("/", 303)
        devices = [need(cihaz)] if cihaz else service.store.list()
        items = [(d, st) for d in devices if (st := service.live(d.id).state)]
        return attachment("portlar", kind, "Portlar", sheets.PORTS, sheets.port_rows(items))

    # --- port profilleri -----------------------------------------------------------
    @app.post("/cihaz/{device_id}/profil")
    async def use(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await request.form()
        p, st = profiles.get(str(f.get("profile", ""))), service.live(device_id).state
        try:
            if p is None or st is None:
                raise Unsupported("Profil veya cihaz bilgisi bulunamadı.", hint="Sayfayı yenileyin.")
            names, chosen = PortNames(st.ports), []
            for t in filter(None, re.split(r"[,;\s]+", str(f.get("ports", "")))):
                name = names.find(t)
                if name is None:
                    raise Unsupported(f"Cihazda '{t}' portu yok.")
                if name not in chosen:
                    chosen.append(name)
            vlan = str(f.get("vlan", "")).strip()
            if vlan and not (vlan.isdigit() and 1 <= int(vlan) <= 4094):
                raise Unsupported("VLAN numarası 1-4094 arasında olmalı.")
            intents, notes = port_profiles.expand(p, chosen, int(vlan) if vlan else None, sorted(parse_vlan_ids(str(f.get("tagged", "")))), st, service.registry.get(d.profile_id))
            intents = changes.needed(d, intents, changes.projected(d))
            if not intents:
                raise Unsupported("Seçili portlar zaten bu durumda.")
            changes.add(d, intents)
        except ValidationError as e:
            return changes_panel(request, d, explain(e))
        except AppError as e:
            return changes_panel(request, d, [e.detail or e.title], e.hint)
        return changes_panel(request, d, notes=notes)

    def profile_page(request: Request, status: int = 200, **ctx: Any) -> HTMLResponse:
        return page(request, "port_profiles.html", status, nav="ports", items=profiles.list(), **ctx)

    @app.get("/port-profilleri")
    def manage(request: Request, duzenle: str = "") -> HTMLResponse:
        p = profiles.get(duzenle)
        return profile_page(request, v=p.model_dump() if p else {})

    @app.post("/port-profilleri")
    async def store_profile(request: Request) -> Response:
        f = {k: str(v).strip() for k, v in (await request.form()).items()}
        tri = {"": None, "1": True, "0": False}
        raw: dict[str, Any] = {
            "id": f.get("id") or slug(f.get("name", ""), {x.id for x in profiles.list()}), "name": f.get("name", ""), "mode": f.get("mode", "keep"),
            "vlan": f.get("vlan") or None, "tagged": sorted(parse_vlan_ids(f.get("tagged", ""))), "enabled": tri.get(f.get("enabled", "")), "poe": tri.get(f.get("poe", "")),
            "speed": f.get("speed") or None, "description": f.get("description", "").translate(sheets._TR), "clear_description": f.get("clear") == "1"}
        try:
            profiles.save(port_profiles.PortProfile.model_validate(raw))
        except ValidationError as e:
            return profile_page(request, 422, v=raw | {"id": f.get("id", "")}, errors=explain(e))
        return RedirectResponse("/port-profilleri", 303)

    @app.post("/port-profilleri/{item}/sil")
    def drop(item: str) -> Response:
        profiles.delete(item)
        return RedirectResponse("/port-profilleri", 303)

    return diag
