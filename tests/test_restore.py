"""Yedekten geri yükleme."""
from __future__ import annotations

import pytest

from app.core.errors import AppError, Refused, Unsupported
from app.services.restore import RestoreService
from app.simulator import fleet
from test_changes import ALL, lab  # noqa: F401


def damage(x):
    """Portlar, VLAN'lar ve ad değişmiş; sonra yedekten dönülecek."""
    c, names = x.sim.running, list(x.sim.running.ports)
    other = next(v for v in c.vlans if v != 1)
    for n in names[1:5]:
        p = c.ports[n]
        p.description = "BOZUK"
        p.access, p.untagged, p.tagged = 1, 1, set()
        if p.mode == "trunk":
            p.mode, p.allowed = "access", None
    c.ports[names[6]].enabled = not c.ports[names[6]].enabled
    c.vlans[777] = "FAZLA"
    c.vlans[other] = "DEGISTI"
    c.hostname = "BOZUK-SW"
    assert x.svc.refresh(x.dev).error is None


def shape(st):
    return ({n: (p.pvid or 1, tuple(p.tagged), p.description, p.enabled) for n, p in st.ports.items()}, {v.id: v.name for v in st.vlans.values()}, st.facts.hostname, st.svis, st.gateway)


@pytest.mark.parametrize("make,proto", ALL)
def test_parsed_backup_equals_live_state(lab, make, proto):
    x = lab(make, proto)
    drv = x.svc.registry.driver(x.sim.kind)
    a, b = shape(drv.parse_backup(x.st.config, x.st)), shape(x.st)
    assert a[0] == b[0] and a[2] == b[2] and a[3] == b[3]
    assert {v: n for v, n in a[1].items() if v != 1} == {v: n for v, n in b[1].items() if v != 1}


@pytest.mark.parametrize("make,proto", ALL)
def test_restore_brings_everything_back(lab, make, proto):
    x = lab(make, proto)
    name = x.ch.backup_now(x.dev)
    fixed = x.sim.kind in ("cisco_ios", "dlink")  # VLAN adı yedekten geri gelmez
    before = shape(x.st)
    damage(x)
    if fixed:
        c = x.sim.running
        c.vlans = {v: n for v, n in x.sim.startup.vlans.items()} | ({777: "FAZLA"} if x.sim.kind == "dlink" else {})
        x.svc.refresh(x.dev)
    assert shape(x.st) != before
    rs = RestoreService(x.ch)
    rp = rs.plan(x.dev, name)
    o = rs.apply(x.dev, name, rp.plan.digest, others=True)
    assert o.kind == "ok", (o, rp.plan.commands)
    assert shape(x.st) == before
    assert x.sim.unsaved is False or x.dev.unsaved, "kalıcı kaydetme ayrı onay ister"
    assert x.ch.save(x.dev).kind == "saved"
    again = rs.plan(x.dev, name)
    assert not again.intents, (again.plan.commands, again)


def test_extra_lines_secrets_and_ip(lab):
    x = lab(fleet.cisco)
    p = x.sim.running.ports["GigabitEthernet1/0/3"]
    p.limits = ["ip access-group KAMERA in"]
    x.sim.running.limits = ["snmp-server community gizli RO"]
    x.svc.refresh(x.dev)
    name = x.ch.backup_now(x.dev)
    p.limits, x.sim.running.limits = [], []
    x.svc.refresh(x.dev)
    rs = RestoreService(x.ch)
    rp = rs.plan(x.dev, name)
    assert "ip access-group KAMERA in" in rp.plan.commands
    assert any("community" in m for m in rp.manual) and not any("community" in c for c in rp.plan.commands)
    rp = rs.plan(x.dev, name, others=False)
    assert rp.plan is None and any("KAMERA" in m for m in rp.manual)


def test_management_ip_is_not_changed_over_network(lab):
    x = lab(fleet.huawei)
    text = x.st.config.replace(x.dev.host, "127.0.99.9")
    name = x.ch.backups.write(x.id, "dosya", text, "dosyadan")
    rp = RestoreService(x.ch).plan(x.dev, name)
    assert not rp.intents and "127.0.99.9" in rp.manual[0]


@pytest.mark.parametrize("text", ["", "merhaba\n" * 20])
def test_foreign_file_is_refused(lab, text):
    x = lab(fleet.huawei)
    name = x.ch.backups.write(x.id, "dosya", text, "dosyadan")
    with pytest.raises(Refused):
        RestoreService(x.ch).plan(x.dev, name)


def test_other_brand_file_is_refused(lab):
    x, y = lab(fleet.huawei), lab(fleet.cisco)
    name = x.ch.backups.write(x.id, "dosya", y.st.config, "dosyadan")
    with pytest.raises(Refused):
        RestoreService(x.ch).plan(x.dev, name)


def test_changed_device_or_pending_work_sends_nothing(lab):
    x = lab(fleet.procurve)
    name = x.ch.backup_now(x.dev)
    damage(x)
    rs = RestoreService(x.ch)
    digest = rs.plan(x.dev, name).plan.digest
    x.sim.running.vlans[888] = "YENI"
    x.sim.history.clear()
    with pytest.raises(Refused, match="değişmiş"):
        rs.apply(x.dev, name, digest, others=True)
    assert "configure terminal" not in x.sim.history
    x.svc.store.save(x.dev.model_copy(update={"unsaved": True}))
    with pytest.raises(AppError):
        rs.plan(x.dev, name)
    assert Unsupported


@pytest.mark.parametrize("make,proto", ALL)
def test_restore_onto_factory_reset_switch(lab, make, proto):
    """Sıfırlanmış switch'e yalnızca IP verilmiş; gerisi yedekten gelir."""
    x = lab(make, proto)
    name, before, svis = x.ch.backup_now(x.dev), shape(x.st), x.sim.running.svis
    x.sim.wipe()
    vlans = x.sim.running.vlans
    x.sim.reboot()
    x.sim.running.svis, x.sim.running.users = {1: next(iter(svis.values()))}, {"admin": x.sim.password}
    if x.sim.kind == "cisco_ios":
        x.sim.running.vlans = vlans
    x.srv.sync()
    assert x.svc.refresh(x.dev).error is None
    rs = RestoreService(x.ch)
    rp = rs.plan(x.dev, name)
    o = rs.apply(x.dev, name, rp.plan.digest, others=True)
    assert o.kind == "ok", (o, rp.plan.commands)
    assert shape(x.st)[:3] == before[:3], rp.manual
