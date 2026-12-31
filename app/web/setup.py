"""İlk kurulum sayfaları: keşif, bağlanma (konsol/ağ) ve kurulum sihirbazı."""
from __future__ import annotations

from typing import Any, Callable, Optional

from urllib.parse import urlencode

from fastapi import BackgroundTasks, FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from ..core.errors import AppError
from ..core.intents import AdminUser, Intent, IntentAdapter
from ..core.logging_setup import log
from ..core.models import Device
from ..platform_win.checks import relaunch_as_admin
from ..provisioning.discovery import Discovery
from ..provisioning.setup import SetupService
from ..services.devices import DeviceService
from ..services.flatten import FlattenService
from ..transport.serial_link import BAUDS, detect_baud

TOOLS = ("listen", "scan", "dhcp")


def register(app: FastAPI, page: Callable[..., HTMLResponse], need: Callable[[str], Device], explain: Callable[[ValidationError], list[str]],
             service: DeviceService, setup: SetupService, flat: FlattenService, disc: Discovery, shutdown: Callable[[], None], data_dir: str) -> None:
    lab = disc.lab

    def tools_ctx() -> dict[str, Any]:
        return {"view": disc.view(), "blocked": {t: lab.blocked(t) for t in TOOLS}, "leftovers": lab.leftovers()}

    async def fields(request: Request) -> dict[str, str]:
        return {k: str(v) if "password" in k else str(v).strip() for k, v in (await request.form()).items()}

    # --- keşif -----------------------------------------------------------
    @app.get("/ilk-kurulum")
    def start(request: Request) -> HTMLResponse:
        problem: Optional[AppError] = None
        try:
            adapters = lab.adapters(quick=True)
        except (AppError, OSError) as e:
            log.warning("Ağ kartları okunamadı: %s", e)
            adapters, problem = [], e if isinstance(e, AppError) else AppError("Ağ kartları okunamadı.")
        return page(request, "setup_start.html", nav="setup", adapters=adapters, problem_=problem, **tools_ctx())

    @app.get("/ilk-kurulum/durum")
    def status(request: Request) -> HTMLResponse:
        return page(request, "_discovery.html", **tools_ctx())

    @app.post("/ilk-kurulum/{action}")
    async def act(request: Request, action: str) -> Response:
        f = await fields(request)
        card = f.get("adapter", "")
        actions: dict[str, Callable[[], None]] = {
            "dinle": lambda: disc.listen(card), "tara": lambda: disc.scan(card), "dhcp": lambda: disc.start_dhcp(card),
            "dinlemeyi-durdur": disc.stop, "dhcp-durdur": disc.stop_dhcp, "temizle": disc.clean}
        if action == "ulas":
            ip = f.get("ip", "")
            found = await run_in_threadpool(disc.reach, card, ip)
            if found:
                kind = "telnet" if "Telnet" in found.services and "SSH" not in found.services else "ssh"
                q = urlencode({"ip": ip, "port": found.services.get("SSH") or found.services.get("Telnet") or 22, "tur": kind, "profil": f.get("profil", "")})
                return Response(status_code=204, headers={"HX-Redirect": f"/ilk-kurulum/baglan?{q}"})
            return await run_in_threadpool(status, request)
        if action not in actions:
            return Response(status_code=404)
        await run_in_threadpool(actions[action])
        return await run_in_threadpool(status, request)

    @app.post("/yonetici")
    def admin(request: Request, tasks: BackgroundTasks) -> HTMLResponse:
        """Yetkili kopya açılırsa bu kopya kapanır. Kullanıcı reddederse hiçbir şey değişmez."""
        started = relaunch_as_admin(["--data-dir", data_dir])
        if started:
            tasks.add_task(shutdown)
        r = page(request, "_admin.html", started=started)
        r.background = tasks
        return r

    # --- bağlanma ----------------------------------------------------------
    def connect_page(request: Request, name: str, v: dict[str, Any], errors: list[str] | None = None, error: AppError | None = None) -> HTMLResponse:
        ports = lab.com_ports() if v["protocol"] == "serial" else []
        return page(request, name, nav="setup", v=v, errors=errors or [], error=error, ports=ports, bauds=BAUDS)

    @app.get("/ilk-kurulum/konsol")
    def console(request: Request) -> HTMLResponse:
        return connect_page(request, "setup_connect.html", {"protocol": "serial", "baud": "auto"})

    @app.get("/ilk-kurulum/baglan")
    def network(request: Request, ip: str = "", port: int = 22, tur: str = "ssh", profil: str = "") -> HTMLResponse:
        return connect_page(request, "setup_connect.html", {"protocol": "telnet" if tur == "telnet" else "ssh", "host": ip, "port": port, "profile_id": profil,
                                                            "username": "admin"})

    @app.get("/ilk-kurulum/com")
    def com_list(request: Request) -> HTMLResponse:
        return page(request, "_com.html", ports=lab.com_ports(), v={})

    @app.post("/baglan-ilk")
    async def connect(request: Request) -> Response:
        return await run_in_threadpool(_connect, request, await fields(request))

    def _connect(request: Request, f: dict[str, str]) -> Response:
        """Bağlanabilirse cihazı listeye ekler; başarısız denemeden iz bırakmaz."""
        password, wired = f.pop("password", ""), f.get("protocol") == "serial"
        v = {"protocol": "ssh", **f}
        baud = v.get("baud", "")
        if not v.get("host"):
            return connect_page(request, "_connect_form.html", v, ["Bir COM port seçin." if wired else "IP adresi: boş bırakılamaz."])
        d: Optional[Device] = None
        old = next((x for x in service.store.list() if (x.protocol.value, x.host, x.port) == (v["protocol"], v["host"], int(v.get("port") or 1))), None) \
            if (v.get("port") or "1").isdigit() else None
        try:
            draft = Device.model_validate({
                "id": "", "name": f"{v['host']} (kurulum)", "host": v["host"], "protocol": v["protocol"], "port": 1 if wired else v.get("port"),
                "profile_id": v.get("profile_id", ""), "username": v.get("username", ""), "baud": int(baud) if baud.isdigit() else 9600})
            if not draft.profile_id:
                return connect_page(request, "_connect_form.html", v, ["Marka / model ailesi: boş bırakılamaz."])
            service.ensure_allowed(draft)
            if wired and not baud.isdigit():
                draft = draft.model_copy(update={"baud": detect_baud(draft.host)})
            d = service.save(draft, password, blank_password=not password)
        except ValidationError as e:
            return connect_page(request, "_connect_form.html", v, explain(e))
        except AppError as e:
            return connect_page(request, "_connect_form.html", v, error=e)
        live = service.refresh(d)
        if live.error or live.state is None:
            service.delete(d)
            return connect_page(request, "_connect_form.html", v, error=live.error or AppError("Cihaz okunamadı."))
        if old:  # aynı bağlantı için önceki kurulum denemesinden kalan kayıt
            service.delete(old)
        name = live.state.facts.hostname or live.state.facts.model
        if name:
            service.store.save(need(d.id).model_copy(update={"name": name[:64]}))
        return Response(status_code=204, headers={"HX-Redirect": f"/kurulum/{d.id}"})

    # --- kurulum sihirbazı ----------------------------------------------------
    @app.get("/kurulum/{device_id}")
    def wizard(request: Request, device_id: str) -> HTMLResponse:
        d = need(device_id)
        if service.live(d.id).state is None:
            service.refresh(d)
            d = need(device_id)
        live = service.live(d.id)
        return page(request, "setup_wizard.html", nav="setup", d=d, live=live, st=live.state, p=service.registry.profiles.get(d.profile_id),
                    must_user=_weak_login(d))

    def _weak_login(d: Device) -> bool:
        """Fabrika girişi açık kalmasın: boş şifreyle ya da konsoldan kurulan cihaza kullanıcı şart."""
        try:
            return d.serial or not service.secrets(d)[0]
        except AppError:
            return False

    @app.post("/kurulum/{device_id}/onizle")
    async def preview(request: Request, device_id: str) -> HTMLResponse:
        return await run_in_threadpool(_preview, request, need(device_id), await fields(request))

    def _preview(request: Request, d: Device, f: dict[str, str]) -> HTMLResponse:
        if f.get("mode") == "flat":
            keep, opening = f.get("yonetim") != "kaldir", f.get("ac") == "1"
            dhcp = f.get("yonetim") == "dhcp"
            try:
                return page(request, "_flat_plan.html", d=d, fp=flat.plan(d, keep_ip=keep, open_ports=opening, dhcp=dhcp), error=None, wizard=True)
            except AppError as e:
                return page(request, "_flat_plan.html", d=d, fp=None, error=e, wizard=True)
        errors: list[str] = []
        notes: list[str] = []
        with_ip = f.get("mode") != "noip"

        def make(raw: dict[str, Any]) -> Optional[Intent]:
            try:
                return IntentAdapter.validate_python(raw)
            except ValidationError as e:
                errors.extend(explain(e))
                return None

        host = make({"kind": "hostname", "name": f["name"]}) if f.get("name") else None
        user = None
        if f.get("username") or f.get("password"):
            user = make({"kind": "user", "username": f.get("username", ""), "password": f.get("password", "")})
            if f.get("password") != f.get("password2"):
                errors.append("Yeni şifre: iki alan aynı değil.")
        elif with_ip and _weak_login(d):
            errors.append("Kullanıcı adı ve yeni şifre: boş bırakılamaz. Cihaz fabrika girişiyle açık kalmamalı.")
        elif _weak_login(d):
            notes.append("Yönetici şifresi belirlenmedi. Switch'e fiziksel olarak ulaşan, ağdan IP alırsa ağdaki herkes ayarlarını değiştirebilir.")
        ntp = make({"kind": "ntp", "server": f["ntp"]}) if f.get("ntp") else None
        address = make({"kind": "mgmt_ip", "vlan": f.get("vlan") or 1, "address": f"{f.get('ip', '')}/{f.get('prefix', '')}", "gateway": f.get("gateway") or None}) if with_ip else None
        ssh = f.get("ssh") == "1" and (with_ip or not d.serial)  # IP'siz konsol kurulumunda SSH işe yaramaz
        if errors:
            return page(request, "_setup_plan.html", d=d, plan=None, errors=errors, error=None)
        try:
            assert user is None or isinstance(user, AdminUser)
            plan = setup.plan(d, hostname=host, user=user, ssh=ssh, address=address, join=f.get("join") == "1",  # type: ignore[arg-type]
                              extra=[ntp] if ntp else [], notes=notes)
        except AppError as e:
            return page(request, "_setup_plan.html", d=d, plan=None, errors=[], error=e)
        return page(request, "_setup_plan.html", d=d, plan=plan, errors=[], error=None)

    @app.post("/kurulum/{device_id}/uygula")
    async def run(request: Request, device_id: str) -> HTMLResponse:
        d, token = need(device_id), (await fields(request)).get("onay", "")

        def go() -> HTMLResponse:
            try:
                return page(request, "_setup_result.html", r=setup.run(d, token), d=d, error=None)
            except AppError as e:
                return page(request, "_setup_result.html", r=None, d=d, error=e)
        return await run_in_threadpool(go)
