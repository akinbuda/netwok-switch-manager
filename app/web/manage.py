"""VLAN ve port yönetimi: sekmelerin içindeki ekle / düzenle / sil formları."""
from __future__ import annotations

import re
from typing import Any, Callable, Iterable

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import ValidationError

from ..core.errors import AppError, Unsupported
from ..core.models import Device
from ..drivers.base import ranges
from ..core.intents import SnmpAdd, SnmpDelete
from ..services import manage
from ..services.reboot import RebootService
from ..services.changes import ChangeService


def span(names: Iterable[str]) -> str:
    """1, 2, 3, 24 -> "1-3, 24"; GE0/0/1, GE0/0/2 -> "GE0/0/1-2"."""
    groups: dict[str, list[int]] = {}
    for n in names:
        m = re.match(r"(.*?)(\d+)$", n)
        groups.setdefault(m[1] if m else n, []).extend([int(m[2])] if m else [])
    return ", ".join(p + ranges(nums, ", " + p, "-") for p, nums in groups.items())


def register(app: FastAPI, page: Callable[..., HTMLResponse], need: Callable[[str], Device], explain: Callable[[ValidationError], list[str]],
             changes: ChangeService, changes_panel: Callable[..., HTMLResponse]) -> None:
    def brand(d: Device) -> Any:
        return changes.devices.registry.get(d.profile_id)

    def queue(request: Request, d: Device, make: Callable[[], Any]) -> HTMLResponse:
        try:
            changes.add(d, make())
        except ValidationError as e:
            return changes_panel(request, d, explain(e))
        except AppError as e:
            return changes_panel(request, d, [e.detail or e.title], e.hint)
        return changes_panel(request, d)

    def number(text: Any) -> int:
        t = str(text or "").strip()
        if not (t.isascii() and t.isdigit() and 1 <= int(t) <= 4094):
            raise Unsupported("VLAN numarası 1-4094 arasında olmalı.")
        return int(t)

    def failed(e: AppError) -> HTMLResponse:
        from html import escape
        return HTMLResponse(f'<div class="notice bad" role="alert">{escape(e.detail or e.title)} {escape(e.hint or "")}</div>')

    @app.get("/cihaz/{device_id}/vlan")
    def vlan_form(request: Request, device_id: str, no: str = "") -> HTMLResponse:
        d = need(device_id)
        try:
            st = changes.projected(d)
            vlan = st.vlans.get(number(no)) if no else None
            if no and vlan is None:
                raise Unsupported(f"Cihazda VLAN {no} yok.")
        except AppError as e:
            return failed(e)
        return page(request, "_vlan_form.html", d=d, st=st, v=vlan, suggest=manage.next_vlan(st), rename=manage.can_rename(brand(d)),
                    roles={p.name: manage.role(p, vlan.id) if vlan else "" for p in [*st.ports.values(), *st.groups.values()]})

    @app.post("/cihaz/{device_id}/vlan")
    async def vlan_save(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await request.form()

        def make() -> Any:
            vlan, st = number(f.get("vlan")), changes.projected(d)
            if f.get("yeni") and vlan in st.vlans:
                raise Unsupported(f"VLAN {vlan} zaten var.", hint="Listeden Düzenle düğmesine basın.")
            members = dict(str(x).rsplit("|", 1) for x in f.getlist("uye") if "|" in str(x))
            return manage.vlan_save(st, brand(d), vlan, str(f.get("name", "")).strip(), members)
        return queue(request, d, make)

    @app.post("/cihaz/{device_id}/vlan/sil")
    async def vlan_remove(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await request.form()
        return queue(request, d, lambda: manage.vlan_remove(changes.projected(d), number(f.get("vlan"))))

    @app.get("/cihaz/{device_id}/port-ayar")
    def port_form(request: Request, device_id: str) -> HTMLResponse:
        d, names = need(device_id), request.query_params.getlist("sec")
        try:
            st = changes.projected(d)
            ports = [p for n in dict.fromkeys(names) if (p := st.find(n))]
            if not ports:
                raise Unsupported("Önce tablodan en az bir port işaretleyin.")
        except AppError as e:
            return failed(e)
        return page(request, "_port_form.html", d=d, st=st, p=brand(d), ports=ports, group=any(p.name in st.groups for p in ports), one=ports[0] if len(ports) == 1 else None, title=span(p.name for p in ports))

    @app.post("/cihaz/{device_id}/port-ayar")
    async def port_save(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await request.form()

        def make() -> Any:
            text = str(f.get("text", ""))
            if f.get("mode"):
                number(f.get("vlan" if f["mode"] == "access" else "native"))
            return manage.port_save(changes.projected(d), [str(x) for x in f.getlist("sec")], {k: str(v) for k, v in f.items()},
                                    [number(x) for x in f.getlist("tagged")], text if "tek" in f or text.strip() else None)
        return queue(request, d, make)

    # --- port grubu, kullanıcı, SNMP ---------------------------------------------------
    @app.get("/cihaz/{device_id}/grup")
    def lag_form(request: Request, device_id: str) -> HTMLResponse:
        d = need(device_id)
        try:
            return page(request, "_lag_form.html", d=d, st=changes.projected(d))
        except AppError as e:
            return failed(e)

    @app.post("/cihaz/{device_id}/grup")
    async def lag_save(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await request.form()
        mode = "trunk" if f.get("mode") == "trunk" else "access"
        return queue(request, d, lambda: manage.lag_save(changes.projected(d), brand(d), [str(x) for x in f.getlist("sec")], mode,
                                                         number(f.get("native" if mode == "trunk" else "vlan")), [number(x) for x in f.getlist("tagged")]))

    @app.post("/cihaz/{device_id}/grup/sil")
    async def lag_remove(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await request.form()
        return queue(request, d, lambda: manage.lag_remove(changes.projected(d), str(f.get("ad", "")), f.get("kapat") == "1"))

    @app.post("/cihaz/{device_id}/kullanici/sil")
    async def user_remove(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await request.form()
        return queue(request, d, lambda: manage.user_remove(changes.projected(d), d, brand(d), str(f.get("ad", ""))))

    @app.post("/cihaz/{device_id}/snmp-ayar")
    async def snmp_save(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await request.form()
        name = str(f.get("topluluk", "")).strip()
        return queue(request, d, lambda: [SnmpDelete(community=name) if f.get("sil") else SnmpAdd(community=name)])

    # --- yeniden başlatma ---------------------------------------------------------------
    reboots = RebootService(changes)
    app.state.reboots = reboots

    def reboot_view(request: Request, d: Device, error: AppError | None = None) -> HTMLResponse:
        return page(request, "_reboot.html", d=d, job=reboots.job(d.id), error=error)

    @app.get("/cihaz/{device_id}/yeniden-baslat")
    def reboot_form(request: Request, device_id: str) -> HTMLResponse:
        return reboot_view(request, need(device_id))

    @app.post("/cihaz/{device_id}/yeniden-baslat")
    async def reboot(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await request.form()
        try:
            reboots.start(d, lose=f.get("sil") == "1")
        except AppError as e:
            return reboot_view(request, d, e)
        return reboot_view(request, d)

    @app.post("/cihaz/{device_id}/yeniden-baslat/kapat")
    def reboot_close(device_id: str) -> Response:
        reboots.dismiss(need(device_id).id)
        app.state.live.reset(device_id)
        return RedirectResponse(f"/cihaz/{device_id}", status_code=303)
