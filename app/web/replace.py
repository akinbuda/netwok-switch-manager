"""Switch değiştirme sihirbazı."""
from __future__ import annotations

from typing import Any, Callable

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from starlette.concurrency import run_in_threadpool

from ..core.errors import AppError, Unsupported
from ..core.models import Device
from ..services.changes import ChangeService, describe
from ..services.replace import ReplaceService


def register(app: FastAPI, page: Callable[..., HTMLResponse], changes: ChangeService) -> None:
    service, devices = ReplaceService(changes), changes.devices

    @app.get("/degistir")
    def show(request: Request) -> HTMLResponse:
        every, reg = devices.store.list(), devices.registry.profiles
        olds = [(d, changes.backups.list(d.id)[:3]) for d in every if d.profile_id in reg]
        return page(request, "replace.html", nav="replace", olds=[x for x in olds if x[1]], news=[d for d in every if d.profile_id in reg and not reg[d.profile_id].read_only])

    def pick(f: Any) -> tuple[Device, str, Device]:
        old_id, _, backup = str(f.get("eski", "")).partition("/")
        old, new = devices.store.get(old_id), devices.store.get(str(f.get("yeni", "")))
        if old is None or new is None:
            raise Unsupported("Eski switch'in yedeğini ve yeni switch'i seçin.")
        return old, backup, new

    @app.post("/degistir/plan")
    async def plan(request: Request) -> HTMLResponse:
        return await run_in_threadpool(_plan, request, await request.form())

    def _plan(request: Request, f: Any) -> HTMLResponse:
        try:
            old, backup, new = pick(f)
            mapping = {k.removeprefix("m_"): str(v) for k, v in f.items() if k.startswith("m_")} or None
            if mapping is None:  # ilk hazırlıkta yeni switch'in güncel hali okunur
                live = devices.refresh(new)
                if live.error:
                    raise live.error
            swap = service.plan(old, backup, new, mapping)
        except AppError as e:
            return page(request, "_replace.html", swap=None, error=e)
        st = devices.live(new.id).state
        return page(request, "_replace.html", swap=swap, old=old, backup=backup, new=new, ports=[p.name for p in st.ports.values() if not p.special] if st else [], lines=[describe(i, st) for i in swap.intents] if st else [])

    @app.post("/degistir/ekle")
    async def add(request: Request) -> Response:
        return await run_in_threadpool(_add, request, await request.form())

    def _add(request: Request, f: Any) -> Response:
        try:
            old, backup, new = pick(f)
            swap = service.plan(old, backup, new, {k.removeprefix("m_"): str(v) for k, v in f.items() if k.startswith("m_")})
            if not swap.intents:
                raise Unsupported("Taşınacak bir ayar yok.")
            changes.add(new, swap.intents)
        except AppError as e:
            return page(request, "_replace.html", swap=None, error=e)
        return Response(status_code=204, headers={"HX-Redirect": f"/cihaz/{new.id}"})
