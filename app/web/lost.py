"""Kayıp switch'i bulma sayfası."""
from __future__ import annotations

from typing import Any, Callable, Optional

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, Response

from ..core.errors import AppError
from ..core.models import Device
from ..discovery.identify import vendor_of
from ..provisioning.lab import Lab
from ..services.changes import ChangeService
from ..services.lost import LostFinder


def register(app: FastAPI, page: Callable[..., HTMLResponse], need: Callable[[str], Device], changes: ChangeService, lab: Lab, modems: Callable[[], list[str]]) -> None:
    finder = app.state.lost = LostFinder(lab)
    changes.spot = finder.spot

    def view(request: Request, error: Optional[AppError] = None, **ctx: Any) -> HTMLResponse:
        h = finder.last
        return page(request, "_lost.html", hunt=h, error=error or (h.error if h else None), vendor_of=vendor_of, now={d.id: d for d in changes.devices.store.list()}, **ctx)

    @app.get("/bul")
    def index(request: Request) -> HTMLResponse:
        h = finder.last
        return page(request, "lost.html", nav="devices", hunt=h, error=h.error if h else None, vendor_of=vendor_of, now={d.id: d for d in changes.devices.store.list()},
                    npcap=lab.blocked("listen") is None)

    @app.post("/bul")
    def look(request: Request) -> HTMLResponse:
        finder.start(changes.devices.store.list(), modems())
        return view(request)

    @app.get("/bul/durum")
    def state(request: Request) -> HTMLResponse:
        return view(request)

    @app.post("/bul/baglan")
    def connect(request: Request, cihaz: str = Form("")) -> Response:
        """Kullanıcı onayladı: gerekirse karta geçici adres verilir ve switch bulunduğu adresten açılır."""
        d = need(cihaz)
        s = next((x for x in (finder.last.seen if finder.last else []) if x.device.id == d.id), None)
        if s is None:
            return view(request, AppError("Bu switch'in yeri artık bilinmiyor.", hint="Yeniden arayın."))
        try:
            if s.shared:
                raise AppError(f"{s.ip} adresini iki cihaz birden kullanıyor.", hint="Diğer switch'in ağ kablosunu çıkarıp yeniden arayın.")
            lab.reach(next((c for c in lab.adapters() if c.id == s.card.id), s.card), s.ip)
            out = changes.found_at(d, s.ip)
        except AppError as e:
            return view(request, e)
        if out.kind != "ok":
            return view(request, AppError(out.title, detail=out.title, hint=" ".join(x for x in (out.error.detail if out.error else "", out.text) if x)))
        return Response(status_code=204, headers={"HX-Redirect": f"/cihaz/{d.id}"})
