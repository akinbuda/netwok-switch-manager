"""IP ve cihaz listesi sayfası."""
from __future__ import annotations

from ipaddress import IPv4Network
from typing import Any, Callable, Optional, Sequence

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..discovery.netscan import arp_table, local_networks, scan
from ..services import sheets
from ..services.inventory import HEADER, InventoryService, to_rows, to_xlsx


def register(app: FastAPI, page: Callable[..., HTMLResponse], simulation: bool, sims: Optional[Sequence[Any]]) -> InventoryService:
    def wake() -> None:
        scan([str(h) for n in local_networks()[:3] for h in IPv4Network(n).hosts()], timeout=0.4)

    service = InventoryService(app.state.diag, dict, lambda: None, lambda ips: {}) if simulation else InventoryService(app.state.diag, arp_table, wake)

    @app.get("/cihaz-listesi")
    def show(request: Request) -> HTMLResponse:
        return page(request, "inventory.html", nav="inventory", job=service.job, count=len(app.state.diag.devices.store.list()))

    @app.post("/cihaz-listesi")
    def start(request: Request) -> HTMLResponse:
        return page(request, "_inventory.html", job=service.start())

    @app.get("/cihaz-listesi/durum")
    def state(request: Request) -> HTMLResponse:
        return page(request, "_inventory.html", job=service.job)

    @app.get("/cihaz-listesi/indir.{kind}")
    def download(kind: str) -> Response:
        job = service.job
        if kind not in ("xlsx", "csv") or job is None or job.running:
            return RedirectResponse("/cihaz-listesi", 303)
        data = to_xlsx(job) if kind == "xlsx" else sheets.to_csv(HEADER, to_rows(job.rows))
        media = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" if kind == "xlsx" else "text/csv"
        return Response(data, media_type=media, headers={"Content-Disposition": f'attachment; filename="cihaz-listesi-{job.at:%Y-%m-%d}.{kind}"'})

    return service
