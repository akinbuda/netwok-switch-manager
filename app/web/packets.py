"""Paket izleme sayfası: bilgisayarın gördüğü paketler ve bütün switch'lerin en yoğun portları."""
from __future__ import annotations

import time
from datetime import datetime
from typing import Any, Callable, Optional

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from starlette.concurrency import run_in_threadpool

from ..core.errors import AppError
from ..core.logging_setup import log
from ..discovery.packets import hexdump, pcap
from ..provisioning.lab import Lab
from ..services.live import rates
from ..services.packetwatch import PacketWatch

BUSY_MAX = 24
"""Aynı anda sayaçları okunan switch sayısı."""


def amount(n: float) -> str:
    for unit in ("bayt", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "bayt" or n >= 100 else f"{n:.1f} {unit}".replace(".", ",")
        n /= 1000
    return ""


def speed(n: float) -> str:
    for unit in ("bit/sn", "Kbit/sn", "Mbit/sn", "Gbit/sn"):
        if n < 1000 or unit == "Gbit/sn":
            return f"{n:.0f} {unit}" if unit == "bit/sn" or n >= 100 else f"{n:.1f} {unit}".replace(".", ",")
        n /= 1000
    return ""


def register(app: FastAPI, page: Callable[..., HTMLResponse], lab: Lab, devices: Any) -> None:
    watch = app.state.packets = PacketWatch(lab)

    def ctx(q: str = "", error: Optional[AppError] = None) -> dict[str, Any]:
        s = watch.poll()
        protos, talkers, pairs = watch.top()
        pace = watch.pace()
        return {"s": s, "error": error, "q": q, "rows": watch.rows(q), "protos": protos, "talkers": talkers, "pairs": pairs, "pace": pace, "peak": max((b * 8 for _, _, b in pace), default=0),
                "now": pace[-1] if pace else (0, 0, 0), "notices": watch.notices(), "amount": amount, "speed": speed, "clock": lambda t: datetime.fromtimestamp(t).strftime("%H:%M:%S.%f")[:-3]}

    @app.get("/paket")
    def index(request: Request) -> HTMLResponse:
        problem: Optional[AppError] = None
        try:
            cards = lab.adapters(quick=True)
        except (AppError, OSError) as e:
            log.warning("Ağ kartları okunamadı: %s", e)
            cards, problem = [], e if isinstance(e, AppError) else AppError("Ağ kartları okunamadı.")
        reg = devices.registry.profiles
        mirrors = [d for d in devices.store.list() if d.profile_id in reg and "mirror" in reg[d.profile_id].extras]
        return page(request, "packets.html", nav="packets", cards=cards, blocked=lab.blocked("listen"), mirrors=mirrors, count=len(devices.store.list()), **ctx(error=problem))

    @app.post("/paket/basla")
    async def start(request: Request) -> HTMLResponse:
        f = await request.form()
        try:
            await run_in_threadpool(watch.start, str(f.get("adapter", "")))
        except (AppError, OSError) as e:
            return page(request, "_packets.html", **ctx(error=e if isinstance(e, AppError) else AppError(f"İzleme başlatılamadı: {e}")))
        return page(request, "_packets.html", **ctx())

    @app.post("/paket/durdur")
    def stop(request: Request, q: str = "") -> HTMLResponse:
        watch.stop()
        return page(request, "_packets.html", **ctx(q))

    @app.get("/paket/canli")
    def live(request: Request, q: str = "") -> HTMLResponse:
        return page(request, "_packets.html", **ctx(q[:200].strip()))

    @app.get("/paket/ayrinti/{no}")
    def detail(request: Request, no: int) -> HTMLResponse:
        p = watch.get(no)
        return page(request, "_packet.html", p=p, dump=hexdump(p.raw) if p else "")

    @app.get("/paket/kaydet.pcap")
    def save(q: str = "") -> Response:
        name = f"paketler-{datetime.now():%Y%m%d-%H%M%S}.pcap"
        return Response(pcap(watch.all(q[:200].strip())), media_type="application/vnd.tcpdump.pcap", headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/paket/portlar")
    def ports(request: Request) -> HTMLResponse:
        """Bütün switch'lerin en yoğun portları. Sayaçlar yalnızca bu bölüm açıkken okunur."""
        rows, waiting, problems = [], [], []
        known = [d for d in devices.store.list() if not d.pending]
        for d in known[:BUSY_MAX]:
            st = devices.live(d.id).state
            if st is None:
                waiting.append(d.name)
                continue
            w = app.state.live.traffic(d)
            if w.traffic_error or w.error:
                problems.append(f"{d.name}: {w.traffic_error or w.error.title}")
                continue
            recent = [x for x in w.samples if time.time() - x[0] < 60][-3:]
            rows += [(d, st.ports[n], r[-1][1], r[-1][2]) for n in st.ports if (r := rates(recent, n))]
        rows.sort(key=lambda r: r[2] + r[3], reverse=True)
        return page(request, "_busy_ports.html", rows=rows[:20], waiting=waiting, problems=problems, count=len(known), speed=speed)
