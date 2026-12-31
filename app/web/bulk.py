"""Toplu işlem ve komut şablonu sayfaları."""
from __future__ import annotations

from typing import Any, Callable, Optional

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import ValidationError
from starlette.datastructures import FormData, UploadFile

from ..core.errors import AppError, Unsupported
from ..core.intents import INTENT_LABELS, CreateVlan, Intent, IntentAdapter
from ..core.models import Device
from ..services import manage, sheets, templates as command_templates
from ..services.bulk import BulkService, Job
from ..services.changes import ChangeService
from ..services.json_store import JsonStore
from ..services.netvlan import NetVlanService, add_intents
from .field import slug


def register(app: FastAPI, page: Callable[..., HTMLResponse], explain: Callable[[ValidationError], list[str]], changes: ChangeService) -> BulkService:
    service, bulk = changes.devices, BulkService(changes)
    library: JsonStore[command_templates.CommandTemplate] = command_templates.store(service.paths.root)

    def eligible() -> list[Device]:
        reg = service.registry.profiles
        return [d for d in service.store.list() if not d.serial and d.profile_id in reg and not reg[d.profile_id].read_only]

    def start_page(request: Request, status: int = 200, **ctx: Any) -> HTMLResponse:
        return page(request, "bulk.html", status, nav="bulk", devices=eligible(), templates_=library.list(), jobs=bulk.jobs(), **ctx)

    def chosen(form: FormData) -> list[Device]:
        ids = {str(x) for x in form.getlist("device")}
        return [d for d in eligible() if d.id in ids]

    @app.get("/toplu")
    def index(request: Request) -> HTMLResponse:
        return start_page(request)

    # --- iş hazırlama ---------------------------------------------------------------
    @app.post("/toplu/ortak")
    async def common(request: Request) -> Response:
        form = await request.form()
        f = {k: str(v) if "password" in k else str(v).strip() for k, v in form.items() if isinstance(v, str)}
        raw: list[dict[str, Any]] = []
        if f.get("vlan") or f.get("vlan_name"):
            raw.append({"kind": "vlan_create", "vlan": f.get("vlan", ""), "name": f.get("vlan_name", "")})
        raw += [{"kind": k, "server": f[k]} for k in ("ntp", "dns") if f.get(k)]
        errors: list[str] = []
        if f.get("username") or f.get("password"):
            raw.append({"kind": "user", "username": f.get("username", ""), "password": f.get("password", "")})
            if f.get("password") != f.get("password2"):
                errors.append("Yeni şifre: iki alan aynı değil.")
        intents: list[Intent] = []
        for item in raw:
            try:
                intents.append(IntentAdapter.validate_python(item))
            except ValidationError as e:
                errors += [f"{INTENT_LABELS[item['kind']]}: {x}" for x in explain(e)]
        devices = chosen(form)
        if not raw:
            errors.append("En az bir ayar girin.")
        if not devices:
            errors.append("En az bir cihaz seçin.")
        if errors:
            return start_page(request, 422, errors=errors, tab="common", v=f, picked={d.id for d in devices})
        title = ", ".join(INTENT_LABELS[i.kind] for i in intents)
        return go(bulk.prepare(title, devices, lambda d, st: list(intents)))

    # --- ağ geneli VLAN -------------------------------------------------------------
    net = NetVlanService(app.state.topology)

    def net_page(request: Request, **ctx: Any) -> HTMLResponse:
        return page(request, "_netvlan.html", draft=net.draft, **ctx)

    @app.get("/toplu/ag-vlan")
    def net_state(request: Request) -> HTMLResponse:
        return net_page(request)

    @app.post("/toplu/ag-vlan")
    async def net_start(request: Request) -> Response:
        form = await request.form()
        devices, errors = chosen(form), []
        vlan, name, remove = str(form.get("vlan", "")).strip(), str(form.get("vlan_name", "")).strip(), form.get("ne") == "sil"
        if not (vlan.isascii() and vlan.isdigit() and 2 <= int(vlan) <= 4094):
            errors.append("VLAN numarası 2-4094 arasında olmalı.")
        elif not remove:
            try:
                CreateVlan(vlan=int(vlan), name=name or f"VLAN{vlan}")
            except ValidationError as e:
                errors += explain(e)
        if not devices:
            errors.append("En az bir cihaz seçin.")
        if errors:
            return page(request, "_netvlan.html", draft=None, errors=errors)
        if remove:
            job = bulk.prepare(f"VLAN {vlan} kaldırma", devices, lambda d, st: manage.vlan_remove(st, int(vlan)) if int(vlan) in st.vlans else [])
            return Response(status_code=204, headers={"HX-Redirect": f"/toplu/is/{job.id}"})
        try:
            net.start(int(vlan), name, devices)
        except AppError as e:
            return page(request, "_netvlan.html", draft=net.draft, errors=[f"{e.title} {e.hint}"])
        return net_page(request)

    @app.post("/toplu/ag-vlan/uygula")
    async def net_apply(request: Request) -> Response:
        form, draft = await request.form(), net.draft
        if draft is None or draft.plan is None:
            return page(request, "_netvlan.html", draft=None, errors=["Plan bulunamadı. Yeniden hazırlayın."])
        on = {str(x) for x in form.getlist("device")}
        ports = {s.device_id: str(form.get("p_" + s.device_id, "")) for s in draft.plan.steps if s.device_id in on}
        devices = [d for d in eligible() if d.id in ports]
        if not devices:
            return page(request, "_netvlan.html", draft=draft, errors=["En az bir cihaz seçin."])
        vlan, name = draft.vlan, draft.name
        job = bulk.prepare(f"VLAN {vlan} {name}".strip() + ", bütün ağ", devices, lambda d, st: add_intents(st, vlan, name, ports[d.id]))
        return Response(status_code=204, headers={"HX-Redirect": f"/toplu/is/{job.id}"})

    @app.post("/toplu/dosya")
    async def upload(request: Request) -> Response:
        up = (await request.form()).get("file")
        if not isinstance(up, UploadFile) or not up.filename:
            return start_page(request, 422, errors=["Bir dosya seçin."], tab="file")
        try:
            sheet = sheets.parse_ports(sheets.read_table(up.filename[:60], await up.read(sheets.MAX_BYTES + 1)), eligible())
        except AppError as e:
            return start_page(request, 422, errors=[" ".join(x for x in (e.detail, e.hint) if x)], tab="file")
        if sheet.errors:
            more = [f"… ve {len(sheet.errors) - 20} hata daha."] if len(sheet.errors) > 20 else []
            return start_page(request, 422, errors=sheet.errors[:20] + more, tab="file")
        devices = [d for d in eligible() if d.id in sheet.rows]
        count = sum(map(len, sheet.rows.values()))
        return go(bulk.prepare(f"{up.filename[:60]} ({count} port)", devices, lambda d, st: sheets.intents_for(sheet.rows[d.id], st)))

    @app.get("/toplu/sablon")
    def template_form(request: Request, sablon: str = "") -> HTMLResponse:
        return page(request, "_template_form.html", t=library.get(sablon), devices=eligible())

    @app.post("/toplu/sablon")
    async def from_template(request: Request) -> Response:
        form = await request.form()
        t = library.get(str(form.get("sablon", "")))
        if t is None:
            return start_page(request, 422, errors=["Bir şablon seçin."], tab="template")
        values = {v: str(form.get("d_" + v, "")).strip() for v in t.variables}
        errors = [f"{k}: boş bırakılamaz." for k, v in values.items() if not v] + [f"{k}: tek satır olmalı." for k, v in values.items() if "\n" in v or "\r" in v]
        devices = [d for d in chosen(form) if d.profile_id in t.profiles]
        if not devices:
            errors.append("En az bir cihaz seçin.")
        if errors:
            return start_page(request, 422, errors=errors, tab="template", t=t, v=values, picked={d.id for d in devices})
        return go(bulk.prepare(t.name, devices, lambda d, st: [command_templates.render(t, d, st, values)]))

    def go(job: Job) -> Response:
        return RedirectResponse(f"/toplu/is/{job.id}", 303)

    # --- işin kendisi ------------------------------------------------------------------
    @app.get("/toplu/is/{job_id}")
    def show(request: Request, job_id: str) -> Response:
        job = bulk.get(job_id)
        return page(request, "bulk_job.html", nav="bulk", job=job) if job else RedirectResponse("/toplu", 303)

    def panel(request: Request, job_id: str, act: Optional[Callable[[Job], object]] = None) -> Response:
        job, error = bulk.get(job_id), None
        if job is None:
            return Response(status_code=204, headers={"HX-Redirect": "/toplu"})
        try:
            result = act(job) if act else None
        except AppError as e:
            result, error = None, e
        if isinstance(result, Job):
            return Response(status_code=204, headers={"HX-Redirect": f"/toplu/is/{result.id}"})
        return page(request, "_bulk_job.html", job=job, error=error)

    @app.get("/toplu/is/{job_id}/durum")
    def status(request: Request, job_id: str) -> Response:
        return panel(request, job_id)

    @app.post("/toplu/is/{job_id}/basla")
    async def start(request: Request, job_id: str) -> Response:
        canary = str((await request.form()).get("canary", ""))
        return panel(request, job_id, lambda j: bulk.start(j, canary))

    @app.post("/toplu/is/{job_id}/onayla")
    def approve(request: Request, job_id: str) -> Response:
        return panel(request, job_id, bulk.proceed)

    @app.post("/toplu/is/{job_id}/durdur")
    def stop(request: Request, job_id: str) -> Response:
        return panel(request, job_id, bulk.cancel)

    @app.post("/toplu/is/{job_id}/yeniden")
    def again(request: Request, job_id: str) -> Response:
        return panel(request, job_id, bulk.again)

    # --- şablon yönetimi ------------------------------------------------------------------
    def template_page(request: Request, status: int = 200, **ctx: Any) -> HTMLResponse:
        writable = [p for p in service.registry.ordered() if not p.read_only]
        return page(request, "templates.html", status, nav="bulk", items=library.list(), profiles=writable, builtin=command_templates.BUILTIN, **ctx)

    @app.get("/sablonlar")
    def manage(request: Request, duzenle: str = "") -> HTMLResponse:
        t = library.get(duzenle)
        return template_page(request, v=t.model_dump() if t else {})

    @app.post("/sablonlar")
    async def store_template(request: Request) -> Response:
        f = await request.form()
        name = str(f.get("name", "")).strip()
        raw = {"id": str(f.get("id", "")) or slug(name, {x.id for x in library.list()}), "name": name, "profiles": [str(x) for x in f.getlist("profiles")], "body": str(f.get("body", ""))}
        try:
            t = command_templates.CommandTemplate.model_validate(raw)
            if any(p not in service.registry.profiles for p in t.profiles):
                raise Unsupported("Bilinmeyen profil.")
            library.save(t)
        except ValidationError as e:
            return template_page(request, 422, v=raw | {"id": str(f.get("id", ""))}, errors=explain(e))
        except AppError as e:
            return template_page(request, 422, v=raw, errors=[e.detail])
        return RedirectResponse("/sablonlar", 303)

    @app.post("/sablonlar/{item}/sil")
    def drop(item: str) -> Response:
        library.delete(item)
        return RedirectResponse("/sablonlar", 303)

    return bulk
