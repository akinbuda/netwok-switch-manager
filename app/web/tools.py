"""Port işleri, trafik, ağ haritası, uyarılar, otomatik yedek, rapor ve ayarlar."""
from __future__ import annotations

import re
import time
from datetime import datetime
from typing import Any, Callable, Optional

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import ValidationError
from starlette.datastructures import UploadFile

from ..core.errors import AppError, Unsupported
from ..core.intents import DhcpGuard
from ..discovery.netscan import local_networks
from ..core.models import Device
from ..platform_win import toast
from ..services import sheets
from ..services.alerts import Alerts
from ..services.autobackup import AutoBackup
from ..services.changes import ChangeService
from ..services.live import rates
from ..services.monitor import Monitor, watched
from ..services.portjobs import PortJobService
from ..services.report import LOGO, ReportService, save_logo
from ..services.settings import Settings
from ..services.snmp import SnmpError, parse_range
from ..services.topology import TopologyService

DAYS = ("Pazartesi", "Salı", "Çarşamba", "Perşembe", "Cuma", "Cumartesi", "Pazar")
KINDS = ("poe", "cable")


def register(app: FastAPI, page: Callable[..., HTMLResponse], need: Callable[[str], Device], explain: Callable[[ValidationError], list[str]],
             changes: ChangeService, changes_panel: Callable[..., HTMLResponse], settings: Settings) -> None:
    devices = changes.devices
    jobs = PortJobService(changes)
    alerts = Alerts(devices.paths.root, settings, toast.show)
    backup = AutoBackup(changes, settings, alerts)
    monitor = Monitor(changes, app.state.diag, app.state.live, settings, alerts, backup)
    topology = TopologyService(app.state.diag)
    topology.live = app.state.live
    reports = ReportService(topology)
    logo = devices.paths.root / LOGO
    app.state.port_jobs, app.state.alerts, app.state.auto_backup, app.state.monitor, app.state.topology, app.state.reports = jobs, alerts, backup, monitor, topology, reports

    async def form(request: Request) -> dict[str, str]:
        return {k: str(v).strip() for k, v in (await request.form()).items()}

    # --- PoE kapat/aç ve kablo testi ----------------------------------------------------
    def job_view(request: Request, d: Device, kind: str = "", port: str = "", error: Optional[AppError] = None) -> HTMLResponse:
        lines: list[str] = []
        cautions: list[str] = []
        if kind and not error:
            try:
                lines, cautions = jobs.commands(d, kind, port), jobs.cautions(d, kind, port)
            except AppError as e:
                error = e
        return page(request, "_portjob.html", d=d, job=None if kind else jobs.job(d.id), kind=kind, port=port, lines=lines, cautions=cautions, error=error)

    @app.get("/cihaz/{device_id}/port-isi")
    def job_form(request: Request, device_id: str, tur: str = "", ad: str = "") -> HTMLResponse:
        d, now = need(device_id), jobs.job(device_id)
        return job_view(request, d, tur if tur in KINDS and not (now and now.stage == "running") else "", ad)

    @app.post("/cihaz/{device_id}/port-isi")
    async def job_start(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await form(request)
        try:
            if f.get("tur") not in KINDS:
                raise Unsupported("Bir işlem seçin.")
            app.state.forget_ports(device_id)
            jobs.start(d, f["tur"], f.get("ad", ""), int(f["sure"]) if f.get("sure", "").isdigit() else 10)
        except AppError as e:
            return job_view(request, d, f.get("tur", ""), f.get("ad", ""), e)
        return job_view(request, d)

    @app.post("/cihaz/{device_id}/port-isi/kapat")
    def job_close(device_id: str) -> HTMLResponse:
        jobs.dismiss(need(device_id).id)
        return HTMLResponse("")

    @app.post("/cihaz/{device_id}/izle")
    async def watch(request: Request, device_id: str) -> HTMLResponse:
        d, name = need(device_id), (await form(request)).get("ad", "")
        now = watched(d, devices.live(d.id).state)
        devices.store.save(d.model_copy(update={"watch": [x for x in now if x != name] if name in now else [*now, name]}))
        return app.state.port_card(request, need(device_id), name)  # type: ignore[no-any-return]

    # --- sahte DHCP koruması ----------------------------------------------------------------
    @app.post("/cihaz/{device_id}/dhcp-koruma")
    async def dhcp(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await request.form()
        try:
            changes.add(d, [DhcpGuard(enabled=not f.get("kapat"), trusted=[] if f.get("kapat") else [str(x) for x in f.getlist("guven")])])
        except ValidationError as e:
            return changes_panel(request, d, explain(e))
        except AppError as e:
            return changes_panel(request, d, [e.detail or e.title], e.hint)
        return changes_panel(request, d)

    # --- trafik ---------------------------------------------------------------------------------
    @app.get("/cihaz/{device_id}/trafik.json")
    def traffic(device_id: str, ad: str = "") -> Response:
        d = need(device_id)
        st = devices.live(d.id).state
        if st is None or d.pending:
            return JSONResponse({"error": "Önce Bağlan düğmesine basın.", "ports": [], "points": []})
        w = app.state.live.traffic(d)
        error = w.traffic_error or (f"{w.error.title}. Yenile düğmesiyle yeniden başlar." if w.error else "")
        recent = [x for x in w.samples if time.time() - x[0] < 60]
        now = {n: r[-1] for n in st.ports if (r := rates(recent[-3:], n))}
        busiest = max(now, key=lambda n: now[n][1] + now[n][2], default="")
        name = ad if ad in st.ports else busiest
        return JSONResponse({"error": error, "port": name, "ports": [{"name": n, "text": st.ports[n].description, "rx": r[1], "tx": r[2]} for n, r in now.items()],
                             "points": [[round(t, 1), round(a), round(b)] for t, a, b in rates(w.samples, name)] if name else []})

    # --- ağ haritası ------------------------------------------------------------------------------
    @app.get("/harita")
    def map_page(request: Request) -> HTMLResponse:
        nets = "127.0.0.0/24" if changes.simulation else ", ".join(local_networks()[:3])
        return page(request, "map.html", nav="map", networks=nets, count=len(devices.store.list()), **map_ctx())

    def map_ctx(leaves: bool = True) -> dict[str, Any]:
        m = topology.map
        return {"job": topology.job, "map": m if m is None or leaves else m.bare(), "leaves": leaves, "total": m.leaves if m else 0, "version": topology.version, "events": list(topology.events)[:8]}

    @app.post("/harita")
    async def map_start(request: Request) -> HTMLResponse:
        text = (await form(request)).get("aralik", "")
        try:
            hosts = list(dict.fromkeys(h for part in text.split(",") if part.strip() for h in parse_range(part)))
            hosts = hosts[:1] if changes.simulation else hosts  # sahte ağda adres taranmaz
            if len(hosts) > 4096:
                raise SnmpError("Aralık çok geniş (en çok 4096 adres).", hint="Daha küçük parçalara bölün.")
        except SnmpError as e:
            return page(request, "_map.html", error=e, **map_ctx())
        topology.start(hosts)
        return page(request, "_map.html", **map_ctx())

    @app.get("/harita/canli")
    def map_live(request: Request, surum: str = "", cihaz: str = "1") -> Response:
        """Açık sayfa birkaç saniyede bir sorar; harita değişmediyse boş yanıt."""
        if topology.job and topology.job.running or topology.map is None:
            return Response(status_code=204)
        topology.watch()
        return Response(status_code=204) if surum == str(topology.version) else page(request, "_map.html", **map_ctx(cihaz != "0"))

    @app.get("/harita/durum")
    def map_state(request: Request, cihaz: str = "1") -> HTMLResponse:
        return page(request, "_map.html", **map_ctx(cihaz != "0"))

    # --- uyarılar ------------------------------------------------------------------------------------
    @app.get("/uyarilar")
    def alert_page(request: Request) -> HTMLResponse:
        fresh = alerts.unread
        alerts.seen()
        return page(request, "alerts.html", nav="alerts", items=alerts.list(), fresh=fresh, last=monitor.last_round, known={d.id for d in devices.store.list()})

    @app.post("/uyarilar/temizle")
    def alert_clear() -> Response:
        alerts.clear()
        return RedirectResponse("/uyarilar", 303)

    # --- otomatik yedek --------------------------------------------------------------------------------
    @app.get("/oto-yedek")
    def backup_page(request: Request, kaydedildi: str = "") -> HTMLResponse:
        return page(request, "autobackup.html", nav="backup", run=backup.run, days=DAYS, saved=kaydedildi == "1", errors=[])

    @app.post("/oto-yedek/ayar")
    async def backup_save(request: Request) -> Response:
        f = await form(request)
        day = int(f["gun"]) if f.get("gun", "").isdigit() else settings["backup_day"]
        if not backup.schedule(f.get("ne", "off"), f.get("saat") or settings["backup_time"], day):
            return page(request, "autobackup.html", 422, nav="backup", run=backup.run, days=DAYS, saved=False, errors=["Saati 12:30 gibi yazın."])
        return RedirectResponse("/oto-yedek?kaydedildi=1", 303)

    @app.post("/oto-yedek/simdi")
    def backup_now(request: Request) -> HTMLResponse:
        backup.start()
        return page(request, "_autobackup.html", run=backup.run)

    @app.get("/oto-yedek/durum")
    def backup_state(request: Request) -> HTMLResponse:
        return page(request, "_autobackup.html", run=backup.run)

    # --- rapor ---------------------------------------------------------------------------------------------
    @app.get("/rapor")
    def report_page(request: Request) -> HTMLResponse:
        return page(request, "report.html", nav="report", devices=devices.store.list(), job=reports.job, logo=logo.is_file())

    @app.post("/rapor")
    async def report_start(request: Request) -> HTMLResponse:
        f = await request.form()
        picked = {str(x) for x in f.getlist("device")}
        chosen = [d for d in devices.store.list() if d.id in picked]
        if not chosen:
            return page(request, "_report.html", job=None, error="En az bir switch seçin.")
        company = str(f.get("firma", "")).strip()[:80]
        settings.save(company=company)
        reports.start(chosen, str(f.get("baslik", "")).strip()[:80] or "Ağ raporu", company, logo if f.get("logo") == "1" else None)
        return page(request, "_report.html", job=reports.job)

    def logo_view(request: Request, error: str = "") -> HTMLResponse:
        return page(request, "_logo.html", logo=logo.is_file(), logo_error=error, stamp=time.time_ns())

    @app.get("/rapor/logo.png")
    def logo_file() -> Response:
        return Response(logo.read_bytes(), media_type="image/png", headers={"Cache-Control": "no-store"}) if logo.is_file() else Response(status_code=404)

    @app.post("/rapor/logo")
    async def logo_save(request: Request) -> HTMLResponse:
        up = (await request.form()).get("dosya")
        if not isinstance(up, UploadFile) or not up.filename:
            return logo_view(request, "Bir resim dosyası seçin.")
        try:
            save_logo(logo.parent, await up.read(5_000_001))
        except AppError as e:
            return logo_view(request, f"{e.detail or e.title} {e.hint}".strip())
        return logo_view(request)

    @app.post("/rapor/logo/sil")
    def logo_remove(request: Request) -> HTMLResponse:
        logo.unlink(missing_ok=True)
        return logo_view(request)

    @app.get("/rapor/durum")
    def report_state(request: Request) -> HTMLResponse:
        return page(request, "_report.html", job=reports.job)

    @app.get("/rapor/indir.{kind}")
    def report_file(kind: str) -> Response:
        job = reports.job
        if kind not in ("pdf", "xlsx") or job is None or job.stage != "done":
            return RedirectResponse("/rapor", 303)
        name = re.sub(r"[^a-z0-9]+", "-", job.title.translate(sheets._TR).lower()).strip("-") or "rapor"
        media = "application/pdf" if kind == "pdf" else "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        return Response(job.pdf if kind == "pdf" else job.xlsx, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}-{job.at:%Y-%m-%d}.{kind}"'})

    # --- ayarlar -----------------------------------------------------------------------------------------------
    @app.get("/ayarlar")
    def settings_page(request: Request, kaydedildi: str = "") -> HTMLResponse:
        return page(request, "settings.html", nav="settings", saved=kaydedildi == "1")

    @app.post("/ayarlar")
    async def settings_save(request: Request) -> Response:
        f = await form(request)
        on = f.get("notify") == "1"
        settings.save(notify=on, **{k: f.get(k) == "1" for k in ("notify_down", "notify_port", "notify_loop", "notify_config")},
                      every=int(f["every"]) if f.get("every", "") in ("1", "2", "5", "10") else settings["every"])
        if not on:
            toast.unregister()
        return RedirectResponse("/ayarlar?kaydedildi=1", 303)

    @app.post("/ayarlar/deneme")
    def settings_try(request: Request) -> HTMLResponse:
        error = None
        try:
            toast.show("Switch Aracı", f"Deneme bildirimi, saat {datetime.now():%H:%M}. Uyarılar böyle görünecek.")
        except AppError as e:
            error = e
        return page(request, "_toast_try.html", error=error)
