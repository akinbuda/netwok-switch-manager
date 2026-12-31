"""Firmware kataloğu ve cihaz sayfasındaki güncelleme sekmesi."""
from __future__ import annotations

from typing import Any, Callable, Optional

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import ValidationError

from ..core.errors import AppError, Refused
from ..core.models import Device
from ..provisioning.lab import Lab
from ..services.changes import ChangeService
from ..services.firmware import FirmwareService
from ..services.tftp import TftpHost


def register(app: FastAPI, page: Callable[..., HTMLResponse], need: Callable[[str], Device], explain: Callable[[ValidationError], list[str]],
             changes: ChangeService, lab: Lab) -> FirmwareService:
    registry = changes.devices.registry
    if changes.simulation:
        from ..simulator.fwsim import SimTftpHost

        host: TftpHost = SimTftpHost()
    else:
        host = TftpHost(getattr(lab, "net", None))
    fw = FirmwareService(changes, host, changes.devices.paths.firmware)

    def catalog(request: Request, status_code: int = 200, **ctx: Any) -> HTMLResponse:
        return page(request, "firmware.html", status_code=status_code, nav="firmware", images=fw.catalog.list(), folder=str(fw.catalog.folder), profiles=registry.profiles,
                    choices=[p for p in registry.ordered() if p.firmware], closed=[p for p in registry.ordered() if not p.firmware], **ctx)

    @app.get("/firmware")
    def show(request: Request) -> HTMLResponse:
        return catalog(request)

    @app.post("/firmware")
    def add(request: Request, dosya: Optional[UploadFile] = File(None), marka: str = Form(""), model: str = Form(""), surum: str = Form(""), once: str = Form(""),
            ozet: str = Form(""), aciklama: str = Form("")) -> Response:
        p = registry.profiles.get(marka)
        v = {"marka": marka, "model": model, "surum": surum, "once": once, "ozet": ozet, "aciklama": aciklama}
        try:
            if p is None or p.firmware is None:
                raise Refused("Bir marka seçin.")
            if dosya is None or not dosya.filename:
                raise Refused("Firmware dosyasını seçin.")
            if not model.strip() or not surum.strip():
                raise Refused("Model ve sürüm boş bırakılamaz.")
            fw.catalog.add(dosya.file, dosya.filename, profile_id=marka, models=model, version=surum, needs=once, digest=ozet, note=aciklama, allowed=tuple(p.firmware.ext))
        except ValidationError as e:
            return catalog(request, 422, errors=explain(e), v=v)
        except AppError as e:
            return catalog(request, 422, errors=[e.detail or e.title], v=v)
        except OSError:
            return catalog(request, 422, errors=["Dosya kaydedilemedi. Bilgisayarda boş yer var mı?"], v=v)
        return RedirectResponse("/firmware", 303)

    @app.post("/firmware/{image_id}/sil")
    def remove(request: Request, image_id: str) -> Response:
        if fw.busy:
            return catalog(request, 422, errors=["Firmware işlemi sürerken dosya silinemez."])
        fw.catalog.remove(image_id)
        return RedirectResponse("/firmware", 303)

    def panel(request: Request, d: Device, **ctx: Any) -> HTMLResponse:
        return page(request, "_firmware.html", d=d, p=registry.profiles.get(d.profile_id), st=changes.devices.live(d.id).state, fw_job=fw.job(d.id), offers=fw.offers(d), **ctx)

    def act(request: Request, device_id: str, fn: Callable[[Device], object]) -> HTMLResponse:
        d = need(device_id)
        try:
            fn(d)
        except AppError as e:
            return panel(request, d, error=e)
        return panel(request, need(device_id))

    @app.get("/cihaz/{device_id}/firmware")
    def state(request: Request, device_id: str) -> HTMLResponse:
        return panel(request, need(device_id))

    @app.post("/cihaz/{device_id}/firmware/onizle")
    def preview(request: Request, device_id: str, imaj: str = Form("")) -> HTMLResponse:
        d = need(device_id)
        try:
            return panel(request, d, plan=fw.preview(d, imaj))
        except AppError as e:
            return panel(request, d, error=e)

    @app.post("/cihaz/{device_id}/firmware/yukle")
    def upload(request: Request, device_id: str, imaj: str = Form("")) -> HTMLResponse:
        return act(request, device_id, lambda d: fw.upload(d, imaj))

    @app.post("/cihaz/{device_id}/firmware/yeniden-baslat")
    def reboot(request: Request, device_id: str, onay: str = Form("")) -> HTMLResponse:
        def go(d: Device) -> None:
            if onay != "evet":
                raise Refused("Devam etmek için kesinti uyarısını işaretleyin.")
            fw.reboot(d)
        return act(request, device_id, go)

    @app.post("/cihaz/{device_id}/firmware/kapat")
    def dismiss(request: Request, device_id: str) -> HTMLResponse:
        j = fw.job(device_id)
        fw.dismiss(need(device_id).id)
        if j and j.stage == "done":  # sayfanın üstündeki sürüm bilgisi de yenilensin
            return HTMLResponse(status_code=204, headers={"HX-Redirect": f"/cihaz/{device_id}"})
        return panel(request, need(device_id))

    return fw
