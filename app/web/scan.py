"""Cihaz ekle sayfasındaki ağ taraması: bulunan switch'ler seçilip topluca eklenir."""
from __future__ import annotations

from typing import Any, Callable, Optional, Sequence

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from ..core.errors import AppError
from ..core.logging_setup import log
from ..core.models import Device, Protocol
from ..platform_win.adapters import _from_psutil
from ..discovery.factory_ips import Found
from ..discovery.identify import vendor_of
from ..discovery.netscan import NetScan, arp_table, is_switch, scan, wake
from ..services.changes import ChangeService
from ..services.devices import DeviceService
from ..services.inventory import host_names
from ..services.snmp import Snmp, SnmpError, parse_range
from ..services.topology import Survey


def register(app: FastAPI, page: Callable[..., HTMLResponse], service: DeviceService, changes: ChangeService, snmp: Snmp, sims: Optional[Sequence[Any]], extra: Sequence[Any] = ()) -> NetScan:
    """extra: simülasyonda yalnızca SNMP'ye yanıt veren, kayıtlı olmayan switch'ler."""
    def look(hosts: Sequence[str], progress: Callable[[int], None]) -> list[Found]:
        """Simülasyonda gerçek ağ taranmaz; yalnızca sahte switch'ler bulunur."""
        out = []
        for s in sims or ():
            if s.protocol not in ("console", "snmp") and s.host:
                mac = service_mac(s.dev)
                out.append(Found(s.host, services={"SSH" if s.protocol == "ssh" else "Telnet": s.port}, mac=mac, vendor=vendor_of(mac), banner=s.dev.model, profile_id=s.dev.kind))
        progress(len(hosts))
        return out

    def real(hosts: Sequence[str], progress: Callable[[int], None]) -> list[Found]:
        """SSH ve Telnet'in yanında web arayüzü ve SNMP ("public", yalnızca okuma): Smart modeller böyle bulunur."""
        got = {f.ip: f for f in scan(hosts, progress, web=True)}
        arp = arp_table()
        try:
            named = snmp.discover(hosts, "public")
        except (AppError, OSError) as e:  # genel adres aralığı gibi; diğer sonuçlar yine gösterilir
            log.info("Tarama, SNMP bölümü: %s", e)
            named = []
        for n in named:
            f = got.setdefault(n.host, Found(n.host, mac=arp.get(n.host, ""), vendor=vendor_of(arp[n.host]) if n.host in arp else ""))
            f.services["SNMP"] = 161
            f.banner = " ".join(x for x in (n.descr or n.name, f.banner) if x)[:200]
            f.profile_id = n.profile_id or f.profile_id
        return list(got.values())

    def survey(hosts: Sequence[str], progress: Callable[[int], None]) -> Survey:
        """Ağ haritası için: bulunan her cihaz, ARP tablosu ve adlar."""
        if changes.simulation:
            from ..simulator.netview import host_ip, hosts as plugged

            devs = {id(s.dev): s.dev for s in sims or ()} | {id(d): d for d in extra}
            found = look(hosts, progress)
            for d in extra:
                found.append(Found(min(d.running.addresses), services={"SNMP": snmp.port}, mac=service_mac(d), vendor=vendor_of(service_mac(d)), banner=d.model, profile_id=d.kind))
            return Survey(found, {host_ip(v, m): m for d in devs.values() for v, m, _ in plugged(d)})
        got, wanted = real(hosts, progress), set(hosts)
        arp = {ip: mac for ip, mac in arp_table().items() if ip in wanted}
        me = {str(i.ip): a.mac for a in _from_psutil() for i in a.ips if a.mac and str(i.ip) in wanted}
        ips = sorted({*arp, *(f.ip for f in got)} - set(me))
        return Survey([f for f in got if f.ip not in me], arp | me, host_names(ips) | dict.fromkeys(me, "Bu bilgisayar"))

    app.state.topology.finder = survey
    if not changes.simulation:
        app.state.topology.arp, app.state.topology.wake = arp_table, wake
    scanner = NetScan(look if changes.simulation else real)
    app.state.netscan = scanner
    if changes.simulation:
        changes.finder = lambda mac, old: [s.host for s in sims or () if s.protocol != "console" and s.host and service_mac(s.dev) == mac]

    def results(request: Request, **ctx: Any) -> HTMLResponse:
        known = {d.host: d for d in service.store.list() if not d.serial}
        ports = {(d.host, d.port): d for d in known.values()}
        job = scanner.last
        found = [(f, ports.get((f.ip, next(iter(f.services.values())))) if changes.simulation else known.get(f.ip)) for f in (job.found if job else [])]
        return page(request, "_scan.html", scan=job, switches=[x for x in found if is_switch(x[0])], rest=[x for x in found if not is_switch(x[0])], **ctx)

    @app.get("/ag-tara")
    def status(request: Request) -> HTMLResponse:
        return results(request)

    @app.post("/ag-tara")
    async def start(request: Request) -> HTMLResponse:
        f = await request.form()
        text = str(f.get("aralik", "")).strip()
        try:
            if changes.simulation:
                hosts = ["127.0.0.1"]
            else:
                hosts = list(dict.fromkeys(h for part in text.split(",") if part.strip() for h in parse_range(part)))
            if not hosts:
                raise SnmpError("Taranacak ağ boş.", hint="Örnek: 192.168.1.0/24")
            scanner.start(text, hosts)
        except AppError as e:
            return results(request, error=e)
        return results(request)

    @app.post("/ag-tara/ekle")
    async def add(request: Request) -> Response:
        f = await request.form()
        return await run_in_threadpool(_add, request, {k: str(v) for k, v in f.items()}, [str(x) for x in f.getlist("sec")])

    def _add(request: Request, f: dict[str, str], chosen: list[str]) -> Response:
        found = {f"{x.ip}:{next(iter(x.services.values()))}": x for x in (scanner.last.found if scanner.last else [])}
        user, password, community, errors = f.get("username", "").strip(), f.get("password", ""), f.get("community", "").strip(), []
        ready: list[tuple[Device, str]] = []
        for key in chosen:
            x = found.get(key)
            if x is None:
                continue
            name = x.ip
            pid = f.get("marka_" + key, "")
            prof = service.registry.profiles.get(pid)
            if prof is None:
                errors.append(f"{x.ip}: markayı seçin.")
                continue
            proto = "ssh" if "SSH" in x.services else "telnet" if "Telnet" in x.services else ""
            if not proto or prof.protocols == ["snmp"]:
                if "snmp" not in prof.protocols:
                    errors.append(f"{x.ip}: {prof.label} yalnızca web arayüzünden açık görünüyor. Web arayüzünden SSH veya Telnet'i açıp yeniden arayın.")
                    continue
                if not community:
                    errors.append(f"{x.ip}: Smart model için yazma yetkili topluluk adını yazın.")
                    continue
                ready.append((Device(id="", name=f"{prof.vendor} {name}"[:64], host=x.ip, protocol=Protocol.SNMP, port=161, profile_id=pid, username="snmp"), community))
                continue
            if proto not in prof.protocols and len({"SSH", "Telnet"} & set(x.services)) == 1:
                errors.append(f"{x.ip}: {prof.label} için {proto.upper()} desteklenmiyor.")
                continue
            proto = proto if proto in prof.protocols else next(iter(prof.protocols))
            try:
                ready.append((Device.model_validate({"id": "", "name": f"{prof.vendor} {name}"[:64], "host": x.ip, "protocol": proto,
                                                    "port": x.services["SSH" if proto == "ssh" else "Telnet"], "profile_id": pid, "username": user}), password))
            except (ValidationError, KeyError):
                errors.append(f"{x.ip}: kullanıcı adı geçersiz.")
        if not chosen:
            errors.append("En az bir switch seçin.")
        if not password and any(d.protocol is not Protocol.SNMP for d, _ in ready):
            errors.append("Şifre: boş bırakılamaz.")
        if errors:
            return results(request, errors=errors, picked=set(chosen), values=f)
        for d, secret in ready:
            service.save(d, secret)
        log.info("Ağ taramasından %d cihaz eklendi", len(ready))
        return Response(status_code=204, headers={"HX-Redirect": "/"})

    return scanner


def service_mac(dev: Any) -> str:
    from ..simulator.netview import base_mac

    return str(base_mac(dev))

