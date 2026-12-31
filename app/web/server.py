"""FastAPI uygulaması. Yalnızca 127.0.0.1'de ve oturum anahtarıyla erişilir."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import secrets
from ipaddress import IPv4Address
from typing import Any, Callable, Optional

from fastapi import BackgroundTasks, FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from .. import __version__
from ..core.errors import AppError, Refused
from ..drivers.features import ABOUT
from ..core.intents import INTENT_LABELS, Intent, IntentAdapter
from ..core.logging_setup import tail
from ..core.models import STATUS_LABELS, Device, DeviceState, Port, Protocol, Status
from ..core.paths import RESOURCE_ROOT
from ..core.redact import redact
from ..drivers.base import parse_vlan_ids
from ..platform_win.checks import run_checks
from ..provisioning.discovery import Discovery
from ..discovery.netscan import local_networks
from ..provisioning.lab import Lab, WindowsLab
from ..provisioning.setup import SetupService
from ..services.backups import diff_lines
from ..services.changes import ChangeService, Outcome
from ..services.devices import DeviceService
from ..services.flatten import FlattenService
from ..services.restore import RestoreService
from ..transport.serial_link import VIRTUAL
from ..services.settings import Settings
from ..services.snmp import Snmp
from . import bulk as bulk_pages
from . import field as field_pages
from . import firmware as firmware_pages
from . import manage as manage_pages
from . import advanced as advanced_pages
from . import inventory as inventory_pages
from . import replace as replace_pages
from . import modems as modem_pages
from . import packets as packet_pages
from . import lost as lost_pages
from . import quickloop as loop_pages
from . import scan as scan_pages
from . import setup as setup_pages
from . import tools as tool_pages

WEB = RESOURCE_ROOT / "app" / "web"

FIELD_LABELS = {
    "name": "Ad", "host": "IP adresi", "port": "Port", "profile_id": "Marka / model ailesi", "username": "Kullanıcı adı",
    "vlan": "VLAN numarası", "native": "Etiketsiz VLAN", "tagged": "Etiketli VLAN'lar", "text": "Açıklama", "protocol": "Bağlantı türü",
    "server": "Sunucu adresi", "password": "Yeni şifre", "address": "Yeni IP adresi", "gateway": "Ağ geçidi", "speed": "Hız", "baud": "Hız (baud)",
}
FIELD_RULES = {
    ("name", "string_pattern_mismatch"): "yalnızca İngilizce harf, rakam, tire ve alt çizgi kullanın",
    ("username", "string_pattern_mismatch"): "harfle başlamalı; en çok 15 karakter, İngilizce harf, rakam, nokta, tire",
    ("host", "string_pattern_mismatch"): "geçerli bir IP adresi veya ad girin",
}
GENERIC_RULES = {
    "missing": "boş bırakılamaz", "string_too_short": "boş bırakılamaz", "too_short": "en az bir değer girin",
    "string_too_long": "çok uzun", "int_parsing": "sayı olmalı", "greater_than_equal": "izin verilen aralığın altında",
    "ip_v4_address": "geçerli bir IPv4 adresi girin", "ip_v4_interface": "geçerli bir IPv4 adresi girin",
    "literal_error": "listeden bir değer seçin",
    "less_than_equal": "izin verilen aralığın üstünde", "string_pattern_mismatch": "geçersiz karakter içeriyor",
}


PORT_KINDS = ("port_access", "port_trunk", "port_description", "port_admin", "port_poe", "port_speed", "vlan_create", "vlan_delete")


def explain(e: ValidationError) -> list[str]:
    """Pydantic hatalarını Türkçe, alan adıyla başlayan cümlelere çevirir."""
    out = []
    for err in e.errors():
        fields = [str(x) for x in err["loc"] if str(x) in FIELD_LABELS]
        name = fields[-1] if fields else ""
        msg = FIELD_RULES.get((name, err["type"])) or GENERIC_RULES.get(err["type"])
        msg = msg or err["msg"].removeprefix("Value error, ")
        line = f"{FIELD_LABELS[name]}: {msg}." if name else f"{msg}."
        if line not in out:
            out.append(line)
    return out


def create_app(service: DeviceService, token: str, *, changes: ChangeService, sim_servers: list[Any] | None = None,
               lab: Lab | None = None, snmp: Snmp | None = None, shutdown: Callable[[], None] = lambda: None) -> FastAPI:
    simulation = changes.simulation
    flat, restore = FlattenService(changes), RestoreService(changes)
    app = FastAPI(title="Switch Aracı", docs_url=None, redoc_url=None, openapi_url=None)
    stamp = hashlib.sha256(b"".join(f.read_bytes() for f in sorted((WEB / "static").glob("*.[cj]s*")))).hexdigest()[:10]
    app.mount("/static", StaticFiles(directory=WEB / "static"), name="static")
    templates = Jinja2Templates(directory=WEB / "templates")
    cookie = "sa_" + hashlib.sha256(token.encode()).hexdigest()[:10]
    templates.env.globals.update(
        simulation=simulation, status_labels=STATUS_LABELS, registry=service.registry, intent_labels={k: INTENT_LABELS[k] for k in PORT_KINDS},
        passwords_persist=service.creds.persistent)
    app.state.can_close = False
    settings = Settings(service.paths.root)

    def counts() -> dict[str, int]:
        ds = service.store.list()
        good = sum(d.status is Status.CONNECTED for d in ds)
        return {"all": len(ds), "connected": good, "unsaved": sum(d.unsaved for d in ds), "problem": sum(d.status not in (Status.CONNECTED, Status.UNKNOWN) for d in ds)}

    def away(host: str) -> bool:
        """Bilgisayarın bu adresin ağında hiç adresi yok."""
        try:
            return not changes._local_network_has(IPv4Address(host))
        except ValueError:
            return False

    templates.env.globals.update(away=away, app_state=app.state, settings=settings, counts=counts, state_of=lambda i: service.live(i).state, loop_of=lambda i: app.state.loop_of(i), version=__version__, stamp=stamp)
    templates.env.filters["faces"] = faces
    templates.env.filters["mask"] = redact
    templates.env.filters["portspan"] = manage_pages.span

    @app.middleware("http")
    async def guard(request: Request, call_next: Any) -> Response:
        # Host denetimi: DNS rebinding ile dış sitelerin bu arayüze ulaşmasını engeller.
        host = request.headers.get("host", "")
        if host.rsplit(":", 1)[0] not in ("127.0.0.1", "localhost"):
            return PlainTextResponse("Geçersiz adres", 400)
        if request.url.path == "/giris":
            if not secrets.compare_digest(request.query_params.get("anahtar", "").encode(), token.encode()):
                return PlainTextResponse("Geçersiz oturum anahtarı", 403)
            r: Response = RedirectResponse("/", 303)
            r.set_cookie(cookie, token, httponly=True, samesite="strict")
            return r
        if not secrets.compare_digest(request.cookies.get(cookie, "").encode(), token.encode()):
            return PlainTextResponse("Oturum bulunamadı. Uygulamayı yeniden başlatın.", 403)
        origin = request.headers.get("origin")
        if request.method != "GET" and origin and origin != f"http://{host}":
            return PlainTextResponse("Geçersiz kaynak", 403)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"  # no-referrer, formlarda Origin: null gönderir
        # Statik dosyaların adresinde sürüm yazar (?v=), bu yüzden her sayfada yeniden sorulmaları gerekmez.
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable" if request.url.path.startswith("/static") and response.status_code == 200 else "no-store"
        return response

    def page(request: Request, name: str, status_code: int = 200, **ctx: Any) -> HTMLResponse:
        return templates.TemplateResponse(request, name, ctx, status_code=status_code)

    class NotFound(Exception):
        pass

    def need(device_id: str) -> Device:
        d = service.store.get(device_id)
        if d is None:
            raise NotFound
        return d

    @app.exception_handler(NotFound)
    async def _nf(request: Request, exc: NotFound) -> Response:
        if request.headers.get("hx-request"):
            return Response(status_code=204, headers={"HX-Redirect": "/"})
        return RedirectResponse("/", 303)

    # --- cihaz listesi ---------------------------------------------------
    def sites() -> list[str]:
        return sorted({d.site for d in service.store.list() if d.site}, key=str.lower)

    @app.get("/")
    def index(request: Request) -> HTMLResponse:
        return page(request, "devices.html", nav="devices", devices=service.store.list(), sites=sites(), checks=run_checks())

    @app.post("/cihaz/{device_id}/dene")
    def try_row(request: Request, device_id: str) -> HTMLResponse:
        live = service.refresh(need(device_id))
        app.state.forget_loop(device_id)
        return page(request, "_row.html", d=need(device_id), error=live.error)

    # --- ekleme / düzenleme ------------------------------------------------
    def form_page(request: Request, values: dict[str, Any], errors: list[str], editing: Optional[Device]) -> HTMLResponse:
        return page(request, "device_form.html", 422 if errors else 200, nav="devices", v=values, errors=errors, editing=editing,
                    networks="127.0.0.0/24" if simulation else ", ".join(local_networks()[:3]), scan=app.state.netscan.last, sites=sites(),
                    has_enable=bool(editing and service.has_enable(editing)), has_community=bool(editing and service.community(editing)))

    @app.get("/cihaz/yeni")
    def new(request: Request, host: str = "", name: str = "", profile_id: str = "") -> HTMLResponse:
        return form_page(request, {"protocol": "ssh", "port": 22, "username": "admin", "host": host, "name": name, "profile_id": profile_id}, [], None)

    @app.get("/cihaz/{device_id}/duzenle")
    def edit(request: Request, device_id: str) -> HTMLResponse:
        d = need(device_id)
        return form_page(request, d.model_dump(mode="json"), [], d)

    async def _submit(request: Request, editing: Optional[Device]) -> Response:
        from starlette.concurrency import run_in_threadpool

        form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
        base = editing.model_dump() if editing else {"id": ""}
        password = form.pop("password", "")
        enable = form.pop("enable_password", "")
        clear = form.pop("clear_enable", "") == "1"
        community = form.pop("community", "").strip()
        drop_community = form.pop("clear_community", "") == "1"
        allowed = {k: form.get(k, "") for k in ("name", "host", "port", "protocol", "profile_id", "username", "baud", "site") if k in form or k not in ("baud", "site")}
        try:
            device = Device.model_validate(base | allowed)
            snmp_only = device.protocol is Protocol.SNMP
            errors = [] if password or editing else ["Yazma yetkili topluluk adı: boş bırakılamaz." if snmp_only else "Şifre: boş bırakılamaz."]
            if snmp_only and password == "public":
                errors.append("Topluluk adı: public herkesçe bilinir ve genellikle yalnızca okur. Web arayüzünden yazma yetkili ayrı bir ad ekleyin.")
            if not errors:
                saved = await run_in_threadpool(service.save, device, password, enable, clear)
                if community or drop_community:
                    service.set_community(saved.id, community)
                return RedirectResponse(f"/cihaz/{saved.id}", 303)
        except ValidationError as e:
            errors = explain(e)
        except AppError as e:
            errors = [e.detail or e.title]
        return form_page(request, allowed, errors, editing)

    @app.post("/cihaz/yeni")
    async def create(request: Request) -> Response:
        return await _submit(request, None)

    @app.post("/cihaz/{device_id}/duzenle")
    async def update(request: Request, device_id: str) -> Response:
        return await _submit(request, need(device_id))

    @app.post("/cihaz/{device_id}/sil")
    def delete(device_id: str) -> Response:
        service.delete(need(device_id))
        return RedirectResponse("/", 303)

    # --- değişiklikler ------------------------------------------------------
    def _sim(d: Device) -> Any:
        """Simülasyonda bu kaydın arkasındaki sahte cihaz."""
        return next((s for s in sim_servers or () if s.port == (int(VIRTUAL[d.host].rsplit(":", 1)[1]) if d.host in VIRTUAL else d.port)), None)

    def change_ctx(d: Device, errors: list[str] | None = None, hint: str = "") -> dict[str, Any]:
        plan, draft = None, changes.draft(d.id)
        if draft:
            try:
                plan = changes.plan(d)
            except AppError as e:  # cihaz bu arada değişmiş, liste artık geçersiz
                errors, hint = [*(errors or []), e.detail or e.title], "Listeyi temizleyip yeniden oluşturun."
        return dict(plan=plan, draft=draft, outcome=changes.outcome(d.id), errors=errors or [], hint=hint)

    def changes_panel(request: Request, d: Device, errors: list[str] | None = None, hint: str = "", notes: list[str] | None = None) -> HTMLResponse:
        return page(request, "_changes.html", d=d, notes=notes, **change_ctx(d, errors, hint))

    def try_add(request: Request, d: Device, raw: list[dict[str, Any]], errors: list[str]) -> HTMLResponse:
        intents: list[Intent] = []
        for item in raw:
            try:
                intents.append(IntentAdapter.validate_python(item))
            except ValidationError as e:
                errors += [f"{INTENT_LABELS[item['kind']]}: {x}" if len(raw) > 1 else x for x in explain(e)]
        if errors:
            return changes_panel(request, d, errors)
        try:
            changes.add(d, intents)
        except AppError as e:
            return changes_panel(request, d, [e.detail or e.title], e.hint)
        return changes_panel(request, d)

    async def _form(request: Request) -> dict[str, Any]:
        return {k: str(v).strip() if k not in ("password", "password2") else str(v) for k, v in (await request.form()).items()}

    @app.post("/cihaz/{device_id}/degisiklik")
    async def add_change(request: Request, device_id: str) -> HTMLResponse:
        form = await _form(request)
        if form.get("kind") not in PORT_KINDS:
            return changes_panel(request, need(device_id), ["Bir işlem seçin."])
        if "tagged" in form:
            form["tagged"] = sorted(parse_vlan_ids(form["tagged"]))
        return try_add(request, need(device_id), [form], [])

    @app.post("/cihaz/{device_id}/temel")
    async def add_basic(request: Request, device_id: str) -> HTMLResponse:
        """Yalnızca doldurulan alanlar değişiklik listesine eklenir."""
        f, d, errors = await _form(request), need(device_id), []
        raw: list[dict[str, Any]] = [{"kind": k, key: f[k]} for k, key in (("hostname", "name"), ("dns", "server"), ("ntp", "server")) if f.get(k)]
        if f.get("username") or f.get("password"):
            raw.append({"kind": "user", "username": f.get("username", ""), "password": f.get("password", "")})
            if f.get("password") != f.get("password2"):
                errors.append("Yeni şifre: iki alan aynı değil.")
        if f.get("ssh") == "1":
            raw.append({"kind": "ssh", "username": f.get("username") or d.username})
        return try_add(request, d, raw, errors)

    @app.post("/cihaz/{device_id}/yonetim-ip")
    async def add_mgmt(request: Request, device_id: str) -> HTMLResponse:
        f = await _form(request)
        if f.get("nasil") == "dhcp":
            return try_add(request, need(device_id), [{"kind": "mgmt_dhcp", "vlan": f.get("vlan")}], [])
        return try_add(request, need(device_id), [{"kind": "mgmt_ip", "vlan": f.get("vlan"), "address": f"{f.get('ip', '')}/{f.get('prefix', '')}",
                                                   "gateway": f.get("gateway") or None}], [])

    @app.post("/cihaz/{device_id}/degisiklik/cikar")
    async def drop_change(request: Request, device_id: str) -> HTMLResponse:
        d, i = need(device_id), str((await request.form()).get("sira", ""))
        try:
            changes.remove(d, int(i) if i.isdigit() else None)
        except AppError as e:
            return changes_panel(request, d, [f"Çıkarılamadı, listedeki başka bir değişiklik buna bağlı. {e.detail}"])
        return changes_panel(request, d)

    def run_action(request: Request, device_id: str, action: Any) -> HTMLResponse:
        d, failure = need(device_id), None
        app.state.forget_ports(device_id)
        try:
            action(d)
        except AppError as e:
            failure = Outcome("failed", e.title, e.detail or e.hint, error=e)
        ctx = detail_ctx(need(device_id))
        if failure:
            ctx["outcome"] = failure
        return page(request, "_device_body.html", **ctx)

    @app.post("/cihaz/{device_id}/uygula")
    def apply(request: Request, device_id: str, onay: str = Form("")) -> HTMLResponse:
        return run_action(request, device_id, lambda d: changes.apply(d, onay))

    @app.post("/cihaz/{device_id}/kaydet")
    def save(request: Request, device_id: str) -> HTMLResponse:
        return run_action(request, device_id, changes.save)

    @app.post("/cihaz/{device_id}/tekrar")
    def retry(request: Request, device_id: str, ip: str = Form("")) -> HTMLResponse:
        return run_action(request, device_id, lambda d: changes.retry(d, ip.strip()))

    @app.post("/cihaz/{device_id}/birak")
    def forget(request: Request, device_id: str) -> HTMLResponse:
        def go(d: Device) -> None:
            changes.forget_pending(d)
            service.refresh(need(d.id))
        return run_action(request, device_id, go)

    @app.post("/cihaz/{device_id}/koruma")
    async def protect(request: Request, device_id: str) -> HTMLResponse:
        """Listeye ekler; göndermek için her değişiklikte olduğu gibi onay gerekir."""
        d, f = need(device_id), await _form(request)
        if f.get("feature") != "onerilen":
            return try_add(request, d, [{"kind": "feature", "feature": f.get("feature"), "enabled": f.get("enabled") == "true"}], [])
        st, p = service.live(d.id).state, service.registry.profiles.get(d.profile_id)
        todo = [x.id for x in p.features if ABOUT[x.id].recommended and st and st.features.get(x.id) != "on"] if p else []
        if not todo:
            return changes_panel(request, d, ["Önerilen korumalar zaten açık."])
        return try_add(request, d, [{"kind": "feature", "feature": x, "enabled": True} for x in todo], [])

    # --- aptal mod ve fabrika ayarı ----------------------------------------------
    @app.post("/cihaz/{device_id}/aptal/onizle")
    async def flat_preview(request: Request, device_id: str) -> HTMLResponse:
        d, f = need(device_id), await _form(request)
        opening = f.get("ac") == "1"
        try:
            fp, error = flat.plan(d, keep_ip=f.get("yonetim") != "kaldir", open_ports=opening, dhcp=f.get("yonetim") == "dhcp"), None
        except AppError as e:
            fp, error = None, e
        return page(request, "_flat_plan.html", d=d, fp=fp, error=error, wizard=f.get("mode") == "flat")

    @app.post("/cihaz/{device_id}/aptal/uygula")
    def flat_apply(request: Request, device_id: str, onay: str = Form(""), yonetim: str = Form(""), ac: str = Form(""), anladim: str = Form(""),
                   sihirbaz: str = Form("")) -> Response:
        def go(d: Device) -> None:
            if yonetim in ("kaldir", "dhcp") and anladim != "1":
                raise Refused("Uzaktan erişimin kesileceğini onaylayan kutuyu işaretleyin.")
            app.state.forget_loop(device_id)
            flat.apply(d, onay, keep_ip=yonetim != "kaldir", open_ports=ac == "1", dhcp=yonetim == "dhcp")
        if sihirbaz != "1":
            return run_action(request, device_id, go)
        try:
            go(need(device_id))
        except AppError as e:
            return page(request, "_flat_plan.html", d=need(device_id), fp=None, error=e, wizard=True)
        return Response(status_code=204, headers={"HX-Redirect": f"/cihaz/{device_id}"})

    @app.post("/cihaz/{device_id}/fabrika-ayari")
    def factory(request: Request, device_id: str, ad: str = Form("")) -> HTMLResponse:
        def go(d: Device) -> None:
            if ad.strip() != d.name:
                raise Refused(f"Yazdığınız ad uyuşmuyor. Sıfırlamak için tam olarak {d.name} yazın.")
            app.state.forget_loop(device_id)
            changes.factory_reset(d)
        return run_action(request, device_id, go)

    @app.post("/cihaz/{device_id}/sim-yeniden-baslat")
    def sim_reboot(request: Request, device_id: str) -> HTMLResponse:
        def go(d: Device) -> None:
            if srv := _sim(d):
                srv.reboot()
                changes.forget_pending(d)
                service.refresh(need(d.id))
        return run_action(request, device_id, go)

    @app.post("/cihaz/{device_id}/sim-loop")
    def sim_loop(request: Request, device_id: str, tur: str = Form("")) -> HTMLResponse:
        d = need(device_id)
        if srv := _sim(d):
            srv.dev.plug_loop(tur == "korumali") if tur in ("korumali", "korumasiz") else srv.dev.unplug_loop()
            service.refresh(d)
            app.state.forget_loop(device_id)
        return app.state.diag_panel(request, need(device_id))

    # --- yedekler -------------------------------------------------------------
    @app.post("/cihaz/{device_id}/yedek")
    def backup(request: Request, device_id: str) -> HTMLResponse:
        d, error = need(device_id), None
        try:
            changes.backup_now(d)
        except AppError as e:
            error = e
        return page(request, "_backups.html", d=d, backups=changes.backups.list(d.id), backup_error=error, taken=error is None)

    @app.get("/cihaz/{device_id}/yedek/{name}")
    def show_backup(request: Request, device_id: str, name: str, kiyas: str = "") -> Response:
        d = need(device_id)
        try:
            text = changes.backups.read(d.id, name)
            other = changes.backups.read(d.id, kiyas) if kiyas else ""
        except AppError:
            raise NotFound from None
        st, every = service.live(d.id).state, changes.backups.list(d.id)
        pair = sorted((x for x in every if x.name in (name, kiyas)), key=lambda x: x.taken)
        texts = {name: text, kiyas: other}
        between = diff_lines(redact(texts[pair[0].name]), redact(texts[pair[1].name])) if len(pair) == 2 else []
        return page(request, "backup.html", nav="devices", d=d, b=next(x for x in every if x.name == name), others=[x for x in every if x.name != name], pair=pair, between=between,
                    can_restore=not service.registry.get(d.profile_id).read_only, text=redact(text), current=bool(st and st.config), diff=diff_lines(redact(text), redact(st.config)) if st and st.config else [])

    @app.get("/cihaz/{device_id}/yedek/{name}/indir")
    def download_backup(device_id: str, name: str) -> Response:
        try:
            return FileResponse(changes.backups.path(need(device_id).id, name), media_type="text/plain", filename=name)
        except AppError:
            raise NotFound from None

    @app.post("/cihaz/{device_id}/yedek-yukle")
    def upload_backup(request: Request, device_id: str, dosya: Optional[UploadFile] = File(None)) -> HTMLResponse:
        """Bilgisayardaki bir yedeği bu cihazın listesine ekler; cihaza bir şey göndermez."""
        d, error = need(device_id), None
        data = dosya.file.read(5_000_001) if dosya else b""
        try:
            if not data or len(data) > 5_000_000 or b"\0" in data:
                raise AppError("Dosya boş, çok büyük veya metin dosyası değil.", hint="Bu programın veya switch'in ürettiği düz metin yapılandırma dosyasını seçin.")
            try:
                text = data.decode("utf-8-sig")
            except UnicodeDecodeError:
                text = data.decode("cp1254", "replace")
            changes.backups.write(d.id, "dosya", text.replace("\r\n", "\n"), "dosyadan")
        except AppError as e:
            error = e
        return page(request, "_backups.html", d=d, backups=changes.backups.list(d.id), backup_error=error, uploaded=error is None)

    @app.post("/cihaz/{device_id}/yedek/{name}/geri/onizle")
    def restore_preview(request: Request, device_id: str, name: str, digerleri: str = Form("")) -> HTMLResponse:
        d, rp, error = need(device_id), None, None
        try:
            if service.live(d.id).state is None and (e := service.refresh(d).error):
                raise e
            rp = restore.plan(need(d.id), name, others=digerleri == "1")
        except AppError as e:
            error = e
        return page(request, "_restore_plan.html", d=need(device_id), backup_name=name, rp=rp, error=error, others=digerleri == "1")

    @app.post("/cihaz/{device_id}/yedek/{name}/geri/uygula")
    def restore_apply(request: Request, device_id: str, name: str, onay: str = Form(""), digerleri: str = Form("")) -> Response:
        d = need(device_id)
        app.state.forget_ports(device_id)
        app.state.forget_loop(device_id)
        try:
            restore.apply(d, name, onay, others=digerleri == "1")
        except AppError as e:
            return page(request, "_restore_plan.html", d=need(device_id), backup_name=name, rp=None, error=e, others=digerleri == "1")
        return Response(status_code=204, headers={"HX-Redirect": f"/cihaz/{device_id}"})

    # --- cihaz sayfası -----------------------------------------------------
    def detail_ctx(d: Device) -> dict[str, Any]:
        live = service.live(d.id)
        st = live.state
        return dict(d=d, p=service.registry.profiles.get(d.profile_id), live=live, st=st,
                    config=redact(st.config) if st else "", options=service.options(d) if d.profile_id in service.registry.profiles else {},
                    about=ABOUT, backups=changes.backups.list(d.id), can_reboot=bool(_sim(d)), **app.state.diag_ctx(d), **change_ctx(d))

    @app.get("/cihaz/{device_id}")
    def detail(request: Request, device_id: str) -> HTMLResponse:
        return page(request, "device.html", nav="devices", **detail_ctx(need(device_id)))

    @app.post("/cihaz/{device_id}/baglan")
    def connect(request: Request, device_id: str) -> HTMLResponse:
        app.state.forget_ports(device_id)
        app.state.live.reset(device_id)
        service.refresh(need(device_id))
        app.state.forget_loop(device_id)  # kablo değişmiş olabilir, eski uyarı yanıltmasın
        return page(request, "_device_body.html", **detail_ctx(need(device_id)))

    @app.post("/cihaz/{device_id}/kimlik-kabul")
    def accept_key(request: Request, device_id: str) -> HTMLResponse:
        service.accept_new_host_key(need(device_id))
        return connect(request, device_id)

    @app.post("/cihaz/{device_id}/lehce")
    async def dialect(request: Request, device_id: str) -> HTMLResponse:
        form = {k: str(v) for k, v in (await request.form()).items()}
        d = service.set_options(need(device_id), form)
        return page(request, "_dialect.html", saved=True, **detail_ctx(d))

    @app.post("/tema")
    def theme(theme: str = Form("")) -> Response:
        settings.set_theme(theme)
        return Response(status_code=204)

    @app.post("/kapat")
    def close(request: Request, tasks: BackgroundTasks) -> Response:
        """Tarayıcı modunda pencere kapatmanın karşılığı."""
        if not app.state.can_close or app.state.firmware.busy:
            return RedirectResponse("/", 303)
        tasks.add_task(shutdown)
        r = page(request, "closed.html")
        r.background = tasks
        return r

    # --- diğer sayfalar ------------------------------------------------------
    @app.get("/markalar")
    def brands(request: Request) -> HTMLResponse:
        return page(request, "brands.html", nav="brands", profiles=service.registry.ordered(),
                    warnings=service.registry.warnings, folder=str(service.user_profiles))

    @app.get("/kayitlar")
    def logs(request: Request) -> HTMLResponse:
        return page(request, "logs.html", nav="logs", lines=tail(service.paths.log_file), folder=str(service.paths.logs))

    snmp = snmp or Snmp(loopback_only=simulation)
    app.state.diag = field_pages.register(app, page, need, explain, changes, snmp, changes_panel)
    manage_pages.register(app, page, need, explain, changes, changes_panel)
    advanced_pages.register(app, page, need, explain, changes, changes_panel)
    tool_pages.register(app, page, need, explain, changes, changes_panel, settings)
    app.state.bulk = bulk_pages.register(app, page, explain, changes)
    lab = lab or WindowsLab(service.paths.root)
    app.state.firmware = firmware_pages.register(app, page, need, explain, changes, lab)
    app.state.discovery = Discovery(lab)
    loop_pages.register(app, page, lab, snmp, lambda: [d.host for d in service.store.list() if not d.serial])
    packet_pages.register(app, page, lab, service)
    modem_pages.register(app, page, explain, changes, lab, app.state.bulk)
    lost_pages.register(app, page, need, changes, lab, lambda: [m.ip for m in app.state.modem_search.found or []])
    app.state.inventory = inventory_pages.register(app, page, simulation, sim_servers)
    replace_pages.register(app, page, changes)
    scan_pages.register(app, page, service, changes, snmp, sim_servers, [lab.loopy] if hasattr(lab, "loopy") else [])
    setup_pages.register(app, page, need, explain, service, SetupService(changes, lab), flat, app.state.discovery, shutdown, str(service.paths.root))
    return app


def short_port(p: Port) -> str:
    """Ön panel çiziminde gösterilen kısa numara (son parça)."""
    return p.name.replace(":", "/").rsplit("/", 1)[-1]


@dataclass
class Face:
    """Paneldeki tek bir yuva. Combo portun iki yuvası vardır: RJ45 (T) ve SFP (S)."""

    port: Port
    label: str
    kind: str = "rj"
    side: str = ""
    active: bool = True
    note: str = ""


@dataclass
class Bay:
    kind: str
    faces: list[Face]


def faces(state: DeviceState) -> list[Bay]:
    """Portları gerçek paneldeki gibi 12'li bloklara ayırır."""
    def prefix(p: Port) -> str:
        return p.name[: len(p.name) - len(short_port(p))]

    ports, out = list(state.ports.values()), []
    last = ""
    for p in ports:
        kind = "sfp" if prefix(p) != prefix(ports[0]) else "rj"
        if not out or len(out[-1].faces) == 12 or prefix(p) != last:
            out.append(Bay(kind, []))
        last = prefix(p)
        f = Face(p, short_port(p), kind)
        if p.combo:
            f.label, f.side, f.active = f.label + "T", "T (RJ45)", p.media != "S"
            f.note = "SFP yuvasında modül takılı, bu RJ45 girişi çalışmaz" if p.media == "S" else ""
        out[-1].faces.append(f)
    if combo := [p for p in ports if p.combo]:
        out.append(Bay("sfp", [Face(p, short_port(p) + "S", "sfp", "S (SFP)", p.media == "S", "" if p.media == "S" else "SFP modülü görünmüyor") for p in combo]))
    return out
