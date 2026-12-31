"""Firmware: katalog, TFTP, yükleme, ayrı onaylı yeniden başlatma. Hepsi sahte imaj ve sahte switch ile."""
from __future__ import annotations

import hashlib
import io
import re
import time

import pytest

from app.core.errors import AppError, Refused, Unsupported
from app.platform_win import temp_net
from app.services.firmware import Catalog, FirmwareService, compare
from app.services.tftp import TftpServer
from app.simulator import fwsim
from conftest import REG
from app.simulator import fleet
from test_changes import lab  # noqa: F401
from test_web import add, login, web  # noqa: F401

ALL = {f.__name__: (f, p.value) for f, p in fleet.FLEET}
FW = [f for f, _ in ALL.values() if REG.profiles[f().kind].firmware]


def newer(version):
    """Son sayıyı bir artırır, biçimi korur."""
    return re.sub(r"\d+(?=\D*$)", lambda m: str(int(m[0]) + 1).zfill(len(m[0])), version)


@pytest.fixture
def bench(lab, tmp_path):
    def make(sim, *traits, proto="ssh", version="", models="", size=300_000, body=None, **kw):
        sim.traits = {*sim.traits, *traits}
        x = lab(lambda: sim, proto)
        svc, ch, dev = x.svc, x.ch, x.dev
        svc.refresh(dev)
        fw = FirmwareService(ch, fwsim.SimTftpHost(), tmp_path / "fw")
        fw.settle_seconds, fw.poll_seconds, fw.boot_seconds = 0.5, 0.2, 40
        version = version or newer(sim.version)
        ext = REG.profiles[sim.kind].firmware.ext[0]
        im = fw.catalog.add(io.BytesIO(body or fwsim.make_image(sim.kind, version, size)), "yeni" + ext, profile_id=sim.kind,
                            models=models or svc.live(dev.id).state.facts.model, version=version, **kw)
        return fw, svc.store.get(dev.id), im
    return make


def wait(fw, dev):
    end = time.time() + 60
    while (j := fw.job(dev.id)).running and time.time() < end:
        time.sleep(0.05)
    return j


@pytest.mark.parametrize("factory", FW, ids=lambda f: f.__name__)
def test_full_update(factory, bench):
    sim = factory()
    old, boots = sim.version, sim.boots
    fw, dev, im = bench(sim, proto=ALL[factory.__name__][1])
    fw.preview(dev, im.id)
    fw.upload(dev, im.id)
    j = wait(fw, dev)
    assert j.stage == "ready", (j.step, j.text, j.error and j.error.detail)
    assert sim.boots == boots and sim.version == old and j.backup and j.percent == 100
    assert not sim.next_version, "onaydan önce açılış sürümü değişmemeli"
    fw.reboot(dev)
    j = wait(fw, dev)
    assert j.stage == "done", (j.step, j.text, j.error and j.error.detail)
    assert sim.version == im.version and sim.boots == boots + 1


def pick(kind):
    return next(f for f in FW if f().kind == kind)()


@pytest.mark.parametrize("kind", ["hp_procurve", "huawei", "cisco_ios"])
def test_cut_transfer_never_reaches_reboot(kind, bench):
    sim = pick(kind)
    fw, dev, im = bench(sim, "fw_cut")
    fw.upload(dev, im.id)
    j = wait(fw, dev)
    assert j.stage == "failed" and j.error
    with pytest.raises(Refused):
        fw.reboot(dev)
    assert sim.boots == 0 and not sim.next_version


def test_full_flash_stops_before_sending(bench):
    sim = pick("huawei")
    fw, dev, im = bench(sim, "flash_full", size=1_200_000)
    fw.upload(dev, im.id)
    j = wait(fw, dev)
    assert j.stage == "failed" and "yer yok" in j.error.detail and not any("tftp" in h for h in sim.history)


def test_image_of_another_product_is_rejected_by_switch(bench):
    sim = pick("hp_procurve")
    fw, dev, im = bench(sim, body=fwsim.make_image("huawei", "x"))
    fw.upload(dev, im.id)
    assert wait(fw, dev).stage == "failed" and sim.slots["primary"] == sim.version


def test_unreadable_running_slot_stops(bench):
    sim = pick("hp_procurve")
    fw, dev, im = bench(sim)
    sim.boot = "bilinmiyor"
    fw.upload(dev, im.id)
    j = wait(fw, dev)
    assert j.stage == "failed" and "hangi imajdan" in j.error.detail and not any(h.startswith("copy tftp") for h in sim.history)


def test_file_changed_on_disk(bench):
    sim = pick("hp_procurve")
    fw, dev, im = bench(sim)
    p = fw.catalog.path(im)
    p.write_bytes(p.read_bytes()[:-1] + b"X")
    fw.upload(dev, im.id)
    assert "bozulmuş" in wait(fw, dev).error.detail


def test_catalog_name_differs_from_reported_version(bench):
    sim = pick("cisco_ios")
    fw, dev, im = bench(sim)
    name, data = im.file, fwsim.make_image(sim.kind, newer(newer(sim.version)))
    fw.catalog.remove(im.id)
    im = fw.catalog.add(io.BytesIO(data), name, profile_id=sim.kind, models=im.models, version=im.version)
    fw.upload(dev, im.id)
    assert wait(fw, dev).stage == "ready"
    fw.reboot(dev)
    j = wait(fw, dev)
    assert j.stage == "done" and "katalogda" in j.text


def test_file_removed_between_upload_and_reboot(bench):
    sim = pick("huawei")
    fw, dev, im = bench(sim)
    fw.upload(dev, im.id)
    assert wait(fw, dev).stage == "ready"
    sim.files.clear()
    fw.reboot(dev)
    assert wait(fw, dev).stage == "failed" and sim.boots == 0


def test_switch_comes_back_with_old_version(bench):
    sim = pick("hp_procurve")
    fw, dev, im = bench(sim, "fw_bad_boot")
    fw.upload(dev, im.id)
    assert wait(fw, dev).stage == "ready"
    fw.reboot(dev)
    j = wait(fw, dev)
    assert j.stage == "failed" and "eski sürüm" in j.step


@pytest.mark.parametrize("kw,word", [({"version": "A.1.0"}, "farklı"), ({"version": "W.1.0"}, "daha yeni"), ({"needs": "W.98"}, "Önce en az")])
def test_unsuitable_versions_are_refused(kw, word, bench):
    fw, dev, im = bench(pick("hp_procurve"), **kw)
    with pytest.raises(Refused, match=word):
        fw.upload(dev, im.id)


def test_other_model_is_not_offered(bench):
    fw, dev, im = bench(pick("hp_procurve"), models="J0000A")
    assert not fw.offers(dev)
    with pytest.raises(Refused):
        fw.upload(dev, im.id)


def test_unsupported_brands_explain_themselves(lab, tmp_path):
    x = lab(*next(v for v in ALL.values() if v[0]().kind == "bdcom"))
    svc, ch, dev = x.svc, x.ch, x.dev
    svc.refresh(dev)
    fw = FirmwareService(ch, fwsim.SimTftpHost(), tmp_path / "fw")
    with pytest.raises(Unsupported):
        fw.upload(dev, "x")
    assert REG.profiles["bdcom"].firmware_note and REG.profiles["juniper"].firmware_note


def test_compare():
    assert compare("W.15.14.0018", "W.14.38") == 1 and compare("W.14.38", "W.14.38") == 0
    assert compare("K.15.1", "W.14.38") is None and compare("", "1") is None
    assert compare("15.2(7)E10", "15.2(7)E9") == 1


def test_catalog_checks(tmp_path):
    c = Catalog(tmp_path)
    data = b"x" * 5000
    kw = dict(profile_id="huawei", models="S5720", version="V2")
    with pytest.raises(AppError):
        c.add(io.BytesIO(data), "a.cc", digest="0" * 32, **kw)
    for bad in ("a b.cc", "ş.cc", "a.cc\nreload"):
        with pytest.raises(AppError):
            c.add(io.BytesIO(data), bad, **kw)
    with pytest.raises(AppError):
        c.add(io.BytesIO(data), "a.zip", allowed=(".cc",), **kw)
    assert not c.list() and not list(tmp_path.iterdir())
    im = c.add(io.BytesIO(data), "C:\\x\\a.cc", digest=hashlib.sha256(data).hexdigest().upper(), **kw)
    assert im.vendor_checked and im.file == "a.cc" and c.intact(im)
    c.remove(im.id)
    assert not c.list() and not c.path(im).parent.exists()


def test_tftp_block_wrap_and_guards(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(bytes(i % 253 for i in range(66_000 * 8)))
    with TftpServer(f, "a.bin", "127.0.0.1", "127.0.0.1", 0) as s:
        fwsim.PORT[0] = s.port
        assert fwsim.fetch("127.0.0.1", "a.bin", 8) == f.read_bytes() and s.complete  # 65535 bloktan sonra başa döner
        with pytest.raises(OSError):
            fwsim.fetch("127.0.0.1", "baska.bin")
    with TftpServer(f, "a.bin", "10.0.0.9", "127.0.0.1", 0) as s:
        fwsim.PORT[0] = s.port
        with pytest.raises(OSError):
            fwsim.fetch("127.0.0.1", "a.bin")
        assert "127.0.0.1" in s.refused


def test_firewall_rule_is_limited_and_removed(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(temp_net, "netsh", lambda *a: calls.append(a))
    monkeypatch.setattr(temp_net.TempNet, "_require_admin", staticmethod(lambda: None))
    net = temp_net.TempNet(tmp_path / "j.json")
    net.allow_tftp("10.0.0.5")
    assert "remoteip=10.0.0.5" in calls[0] and "TFTP" in net.leftovers()[0]
    net.clean("tftp")
    assert "delete" in calls[1] and f"name={temp_net.TFTP_RULE}" in calls[1] and not net.leftovers()


def test_web_flow(web):  # noqa: F811
    login(web)
    sim = pick("hp_procurve")
    i = add(web, sim)
    web.post(f"/cihaz/{i}/baglan")
    web.app.state.firmware.poll_seconds = 0.2
    v = newer(sim.version)
    form = {"marka": "hp_procurve", "model": sim.model.split()[0], "surum": v}
    r = web.post("/firmware", data=form | {"ozet": "0" * 64}, files={"dosya": ("w.swi", fwsim.make_image(sim.kind, v))})
    assert r.status_code == 422 and "uyuşmuyor" in r.text
    r = web.post("/firmware", data=form, files={"dosya": ("w.swi", fwsim.make_image(sim.kind, v))})
    assert r.status_code == 200 and v in r.text
    u = f"/cihaz/{i}/firmware"
    im = web.app.state.firmware.catalog.list()[0].id
    assert "Güncelleme mevcut" in web.get(u).text
    r = web.post(u + "/onizle", data={"imaj": im}).text
    assert "copy tftp flash &lt;bilgisayarın-IP-adresi&gt; w.swi &lt;boştaki-alan&gt;" in r
    web.post(u + "/yukle", data={"imaj": im})
    fw = web.app.state.firmware
    end = time.time() + 40
    while fw.busy and time.time() < end:
        time.sleep(0.1)
    assert "yeniden başlat" in web.get(u).text
    assert "işaretleyin" in web.post(u + "/yeniden-baslat").text and sim.boots == 0
    web.post(u + "/yeniden-baslat", data={"onay": "evet"})
    while fw.busy and time.time() < end:
        time.sleep(0.1)
    assert "sürümüyle açıldı" in web.get(u).text and sim.version == v
    assert web.post(u + "/kapat").headers["HX-Redirect"] == f"/cihaz/{i}" and v in web.get(f"/cihaz/{i}").text
