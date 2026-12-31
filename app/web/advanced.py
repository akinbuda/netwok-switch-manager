"""Gelişmiş ayarlar sekmesi ve port kopyalama formu."""
from __future__ import annotations

from typing import Any, Callable

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError

from ..core import extras
from ..core.errors import AppError, Unsupported
from ..core.intents import Extra
from ..core.models import Device
from ..services import advanced
from ..services.changes import ChangeService


AUTO = "Bu markada yönlendirme ayrıca açılmaz: switch L3 destekliyorsa IP verdiğiniz VLAN'lar birbirini hemen görür. Görmemesi gerekenleri düşünerek ekleyin."


def register(app: FastAPI, page: Callable[..., HTMLResponse], need: Callable[[str], Device], explain: Callable[[ValidationError], list[str]],
             changes: ChangeService, changes_panel: Callable[..., HTMLResponse]) -> None:
    app.state.advanced = advanced
    app.state.extra_text = extras.text

    def brand(d: Device) -> Any:
        return changes.devices.registry.get(d.profile_id)

    def queue(request: Request, d: Device, make: Callable[[], Any]) -> HTMLResponse:
        try:
            intents = changes.needed(d, make(), changes.projected(d))
            if not intents:
                raise Unsupported("Zaten böyle, değişen bir şey yok.")
            changes.add(d, intents)
        except ValidationError as e:
            return changes_panel(request, d, explain(e))
        except AppError as e:
            return changes_panel(request, d, [e.detail or e.title], e.hint)
        return changes_panel(request, d)

    def failed(e: AppError) -> HTMLResponse:
        from html import escape
        return HTMLResponse(f'<div class="notice bad" role="alert">{escape(e.detail or e.title)} {escape(e.hint or "")}</div>')

    @app.get("/cihaz/{device_id}/ek")
    def form(request: Request, device_id: str, ne: str = "") -> HTMLResponse:
        d, about = need(device_id), extras.EXTRAS.get(ne)
        try:
            if about is None:
                raise Unsupported("Bilinmeyen özellik.")
            st, spec = changes.projected(d), brand(d).extras.get(ne)
        except AppError as e:
            return failed(e)
        return page(request, "_extra_form.html", d=d, st=st, about=about, hide=spec.hide if spec else [], note=" ".join(x for x in (spec.note if spec else "", AUTO if ne == "svi" and advanced.auto_routing(brand(d)) else "") if x), by_tag=ne == "voice" and spec is None)

    @app.post("/cihaz/{device_id}/ek")
    async def save(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await request.form()
        what = str(f.get("ne", ""))
        fields = {k.removeprefix("a_"): str(v).strip() for k, v in f.items() if k.startswith("a_")}
        spec = brand(d).extras.get(what)
        for x in extras.EXTRAS[what].fields if what in extras.EXTRAS else ():
            if spec and x.key in spec.hide:
                fields.setdefault(x.key, x.default)
        return queue(request, d, lambda: advanced.extra_save(changes.projected(d), brand(d), what, fields, [str(x) for x in f.getlist("sec")], str(f.get("secret", ""))))

    @app.post("/cihaz/{device_id}/ek/sil")
    async def remove(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await request.form()
        keys = {x.key for x in extras.EXTRAS[str(f.get("ne"))].fields} if f.get("ne") in extras.EXTRAS else set()
        return queue(request, d, lambda: [Extra(what=str(f.get("ne", "")), values={k: str(v) for k, v in f.items() if k in keys}, remove=True)])

    @app.get("/cihaz/{device_id}/kopyala")
    def copy_form(request: Request, device_id: str, sec: str = "") -> HTMLResponse:
        d = need(device_id)
        try:
            return page(request, "_copy_form.html", d=d, st=changes.projected(d), p=brand(d), source=sec, kinds=advanced.COPY)
        except AppError as e:
            return failed(e)

    @app.post("/cihaz/{device_id}/kopyala")
    async def copy(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await request.form()
        return queue(request, d, lambda: advanced.port_copy(changes.projected(d), brand(d), str(f.get("kaynak", "")), [str(x) for x in f.getlist("sec")], {str(x) for x in f.getlist("ne")}))
