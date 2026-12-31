"""Şifresiz loop kontrolü sayfası."""
from __future__ import annotations

import time
from typing import Any, Callable, Optional

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from starlette.concurrency import run_in_threadpool

from ..core.errors import AppError
from ..core.logging_setup import log
from ..discovery.identify import vendor_of
from ..provisioning.lab import Lab
from ..services.quickloop import QuickLoop
from ..services.snmp import Snmp


def register(app: FastAPI, page: Callable[..., HTMLResponse], lab: Lab, snmp: Snmp, saved: Callable[[], list[str]] = list) -> None:
    service = app.state.quickloop = QuickLoop(lab, snmp, saved)

    def view(request: Request, error: Optional[AppError] = None) -> HTMLResponse:
        return page(request, "_quickloop.html", **ctx(error))

    def ctx(error: Optional[AppError] = None) -> dict[str, Any]:
        run = service.run
        if run:
            run.seen = time.monotonic()
        r = run.report if run else None
        return {"run": run, "r": r, "error": error or (run.error if run else None), "talkers": [(m, vendor_of(m), n) for m, n in r.talkers] if r else [],
                "maker": vendor_of(r.bridge.mac) if r and r.bridge else ""}

    @app.get("/loop")
    def quick(request: Request) -> HTMLResponse:
        problem: Optional[AppError] = None
        try:
            cards = lab.adapters(quick=True)
        except (AppError, OSError) as e:
            log.warning("Ağ kartları okunamadı: %s", e)
            cards, problem = [], e if isinstance(e, AppError) else AppError("Ağ kartları okunamadı.")
        return page(request, "quickloop.html", nav="loop", cards=cards, exact=lab.blocked("listen") is None, **ctx(problem))

    @app.post("/loop/basla")
    async def start(request: Request) -> HTMLResponse:
        card = str((await request.form()).get("adapter", ""))
        try:
            await run_in_threadpool(service.start, card)
        except (AppError, OSError) as e:
            service.run = None
            return view(request, e if isinstance(e, AppError) else AppError(f"Kontrol başlatılamadı: {e}"))
        return view(request)

    @app.post("/loop/durdur")
    def stop(request: Request) -> HTMLResponse:
        service.stop()
        return view(request)

    @app.post("/loop/kablo")
    async def pulled(request: Request) -> HTMLResponse:
        port = str((await request.form()).get("port", ""))
        try:
            await run_in_threadpool(service.pulled, port)
        except AppError as e:
            return page(request, "_cable_error.html", error=e)
        return page(request, "_cable_error.html", error=None)

    @app.get("/loop/durum")
    def state(request: Request) -> HTMLResponse:
        return view(request)
