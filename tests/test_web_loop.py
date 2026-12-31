"""Loop uyarısı ve ön panel: web arayüzünden uçtan uca."""
from __future__ import annotations

import re

from app.simulator import fleet
from test_web import add, login, web  # noqa: F401


def jacks(html, cls):
    return re.findall(rf'class="jack [^"]*\b{cls}\b[^"]*" data-port="([^"]+)"', html)


def test_loop_ports_turn_red_and_clear(web, monkeypatch):  # noqa: F811
    import app.drivers.loop as loop
    monkeypatch.setattr(loop.LoopReader.__init__, "__defaults__", (1.0, frozenset()))
    login(web)
    sim = fleet.procurve()
    i = add(web, sim)
    web.post(f"/cihaz/{i}/baglan")
    page = web.get(f"/cihaz/{i}").text
    assert jacks(page, "sfp") == ["21", "22", "23", "24"] and ">21S<" in page and ">21T<" in page and not jacks(page, "loop")
    sim.plug_loop(False)
    out = web.post(f"/cihaz/{i}/teshis").text
    assert "Loop tespit edildi" in out and 'hx-swap-oob="true"' in out and sorted(jacks(out, "loop")) == ["10", "11"]
    assert "Portu kapatmayı hazırla" in out
    assert "Loop</span>" in web.get("/").text and sorted(jacks(web.get(f"/cihaz/{i}").text, "loop")) == ["10", "11"]
    # Kapatma yalnızca taslağa eklenir, onaysız gönderilmez
    r = web.post(f"/cihaz/{i}/degisiklik", data={"kind": "port_admin", "port": "10", "enabled": "false"}).text
    assert sim.running.ports["10"].enabled
    done = web.post(f"/cihaz/{i}/uygula", data={"onay": re.search(r'name="onay" value="([^"]+)"', r)[1]}).text
    assert not sim.running.ports["10"].enabled and not jacks(done, "loop") and "Loop tespit" not in done
    assert "Loop belirtisi yok" in web.post(f"/cihaz/{i}/teshis").text
    assert "Loop belirtisi yok" in web.post("/teshis/loop", data={"device": i}).text


def test_timeout_suggests_loop_only_for_known_device(web, monkeypatch):  # noqa: F811
    import app.services.devices as devices
    from app.core.errors import ConnectTimeout
    login(web)
    add(web, fleet.cisco())
    add(web, fleet.huawei())
    i, fresh = (next(d.id for d in web.svc.store.list() if d.profile_id == k) for k in ("cisco_ios", "huawei"))
    web.post(f"/cihaz/{i}/baglan")

    def dead(*a, **k):
        raise ConnectTimeout("yanıt yok")
    monkeypatch.setattr(devices, "open_session", dead)
    assert "broadcast fırtınası" in web.post(f"/cihaz/{i}/baglan").text
    assert "broadcast fırtınası" not in web.post(f"/cihaz/{fresh}/baglan").text  # hiç bağlanılmamış cihazda yanıltıcı olur


def test_dense_and_sfp_bays():
    from app.core.models import DeviceState, Port
    from app.web.server import faces
    st = DeviceState(ports={n: Port(name=n) for n in [f"GigaEthernet0/{i}" for i in range(1, 25)] + [f"TGigaEthernet0/{i}" for i in range(1, 5)]})
    assert [(b.kind, len(b.faces)) for b in faces(st)] == [("rj", 12), ("rj", 12), ("sfp", 4)]
