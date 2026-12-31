"""Toplu işlem: önce tek cihaz, onay, ilk hatada dur, kalanlara dokunma."""
from __future__ import annotations

import time
import uuid

import pytest

from app.core.credentials import MemoryCredentials
from app.core.errors import AppError, Unsupported
from app.core.intents import CreateVlan, ManagementIp, NtpServer, PortAccess, PortDescription
from app.core.logging_setup import setup_logging
from app.core.models import Device, Protocol
from app.core.paths import DataPaths
from app.core.store import DeviceStore
from app.services import templates
from app.services.backups import BackupStore
from app.services.bulk import BulkService
from app.services.changes import ChangeService
from app.services.devices import DeviceService
from app.simulator import fleet
from app.simulator.server import SimServer
from conftest import REG


class Net:
    def __init__(self, tmp, sims):
        paths = DataPaths(tmp)
        setup_logging(paths.log_file)
        self.svc = DeviceService(paths, DeviceStore(paths.db), MemoryCredentials(), REG)
        self.ch = ChangeService(self.svc, BackupStore(paths.root / "y"), simulation=True)
        self.ch.reconnect_seconds = 1
        self.bulk = BulkService(self.ch)
        self.sims, self.ids = sims, []
        for n, s in enumerate(sims):
            srv = SimServer(s, "ssh")
            i = uuid.uuid4().hex
            self.svc.store.save(Device(id=i, name=f"sw{n}", host=srv.host, port=srv.port, protocol=Protocol.SSH, profile_id=s.kind, username="admin"))
            self.svc.creds.set(i, s.password)
            self.ids.append(i)

    @property
    def devs(self):
        return [self.svc.store.get(i) for i in self.ids]

    def wait(self, job, *stages):
        end = time.monotonic() + 30
        while job.stage not in stages:
            assert time.monotonic() < end, (job.stage, job.message, [(i.status, i.note) for i in job.items])
            time.sleep(0.02)

    def prepare(self, build, title="iş"):
        job = self.bulk.prepare(title, self.devs, build)
        self.wait(job, "ready", "done")
        return job


VLAN = lambda d, st: [CreateVlan(vlan=77, name="YENI")]  # noqa: E731


def has(sim, vlan=77):
    return vlan in sim.running.vlans, vlan in sim.startup.vlans


def test_canary_then_rest_in_mixed_brands(tmp_path):
    net = Net(tmp_path, [fleet.huawei(), fleet.cisco(), fleet.juniper()])
    job = net.prepare(VLAN)
    assert [i.status for i in job.items] == ["ready"] * 3 and not any(has(s)[0] for s in net.sims)
    net.bulk.start(job, net.ids[1])
    net.wait(job, "review")
    # yalnızca deneme cihazı değişti ve henüz kalıcı değil
    assert [has(s) for s in net.sims] == [(False, False), (True, False), (False, False)]
    assert net.sims[0].save_count == net.sims[2].save_count == 0
    net.bulk.proceed(job)
    net.wait(job, "done", "stopped")
    assert job.stage == "done" and [i.status for i in job.items] == ["saved"] * 3
    assert [has(s) for s in net.sims] == [(True, True)] * 3
    assert not any(d.unsaved for d in net.devs)


@pytest.mark.parametrize("bad", [0, 1])
def test_stops_at_first_failure(tmp_path, monkeypatch, bad):
    net = Net(tmp_path, [fleet.huawei() for _ in range(3)])
    job = net.prepare(VLAN)
    real = net.ch.apply

    def apply(d, digest, **kw):
        if d.id == net.ids[bad]:
            net.sims[bad].login_ok = lambda *a: False  # bağlantı kurulamaz
        return real(d, digest, **kw)

    monkeypatch.setattr(net.ch, "apply", apply)
    net.bulk.start(job, net.ids[0])
    net.wait(job, "review", "stopped")
    if bad:
        net.bulk.proceed(job)
        net.wait(job, "done", "stopped")
    assert job.stage == "stopped"
    assert [i.status for i in job.items] == (["failed", "skipped", "skipped"] if not bad else ["saved", "failed", "skipped"])
    assert has(net.sims[2]) == (False, False) and net.sims[2].history.count("system-view") == 0
    assert net.ch.draft(net.ids[bad]) == []
    with pytest.raises(AppError):
        net.bulk.proceed(job)
    again = net.bulk.again(job)
    net.wait(again, "ready", "done")
    assert [i.device_id for i in again.items] == [i.device_id for i in job.items if i.status == "skipped"] and again.canary


def test_device_changed_since_preview_gets_nothing(tmp_path):
    net = Net(tmp_path, [fleet.huawei(), fleet.huawei()])
    job = net.prepare(lambda d, st: [PortDescription(port="GigabitEthernet0/0/1", text="X"), PortAccess(port="GigabitEthernet0/0/2", vlan=20)])
    net.sims[0].running.ports["GigabitEthernet0/0/2"].mode = "trunk"
    net.bulk.start(job, net.ids[0])
    net.wait(job, "review", "stopped")
    assert job.stage == "stopped" and net.sims[0].running.ports["GigabitEthernet0/0/1"].description == ""


def test_busy_and_unsuitable_devices_are_left_out(tmp_path):
    net = Net(tmp_path, [fleet.huawei() for _ in range(4)])
    net.svc.store.save(net.devs[0].model_copy(update={"unsaved": True}))
    assert net.svc.refresh(net.devs[1]).error is None
    net.ch.add(net.devs[1], [CreateVlan(vlan=5, name="A")])
    net.sims[2].running.vlans[77] = net.sims[2].startup.vlans[77] = "YENI"
    job = net.prepare(VLAN)
    assert [i.status for i in job.items] == ["blocked", "blocked", "same", "ready"]
    assert net.ch.draft(net.ids[1])  # kullanıcının kendi listesi durur
    assert "Yönetim IP" in net.prepare(lambda d, st: [ManagementIp(vlan=1, address="127.9.9.9/24")]).items[3].note
    assert net.prepare(lambda d, st: 1 / 0).items[3].note == "ZeroDivisionError"


def test_cancel_before_and_after_canary(tmp_path):
    net = Net(tmp_path, [fleet.huawei(), fleet.huawei()])
    job = net.prepare(VLAN)
    net.bulk.cancel(job)
    assert job.stage == "stopped" and job.count("skipped") == 2
    with pytest.raises(Unsupported):
        net.bulk.start(job, net.ids[0])
    job = net.prepare(VLAN)
    net.bulk.start(job, net.ids[0])
    other = net.bulk.prepare("b", net.devs[1:], VLAN)
    net.wait(other, "ready")
    if job.stage == "canary":
        with pytest.raises(Unsupported):
            net.bulk.start(other, net.ids[1])
    net.wait(job, "review")
    net.bulk.cancel(job)
    assert "kalıcı kaydedilmedi" in job.message and net.devs[0].unsaved and has(net.sims[1]) == (False, False)


def test_ntp_already_there_is_skipped(tmp_path):
    net = Net(tmp_path, [fleet.huawei(), fleet.huawei()])
    net.sims[0].running.ntp.append("10.0.0.55")
    job = net.prepare(lambda d, st: [NtpServer(server="10.0.0.55")])
    assert [i.status for i in job.items] == ["same", "ready"]


# --- şablonlar -----------------------------------------------------------------------
def test_template_runs_and_is_marked_unverifiable(tmp_path):
    net = Net(tmp_path, [fleet.cisco()])
    t = next(x for x in templates.DEFAULTS if x.id == "cisco-snmp")
    assert t.variables == ["konum", "topluluk"]
    job = net.prepare(lambda d, st: [templates.render(t, d, st, {"topluluk": "okuma", "konum": "Depo"})])
    assert job.items[0].plan.commands[:1] and any("otomatik doğrulanamaz" in w for w in job.items[0].plan.warnings)
    net.bulk.start(job, net.ids[0])
    net.wait(job, "review", "stopped")
    assert job.stage == "review", job.message
    assert "snmp-server location Depo" in net.sims[0].running.ssh_lines and job.items[0].outcome.checks[0][1] == "sent"


@pytest.mark.parametrize("line", ["save", "write memory", "wr", "reload", "reboot", "reset saved-configuration", "copy running-config startup-config", "delete flash:/x",
                                  "ip address 1.1.1.1 255.255.255.0", "commit", "do write", "erase startup-config", "undo interface Vlanif1", "no ip address", "delete interfaces irb unit 1", "set system services telnet"])
def test_dangerous_template_lines_are_refused(line):
    from app.core.intents import RunCommands

    with pytest.raises(ValueError):
        RunCommands(title="x", lines=["vlan 5", line])


def test_template_errors_are_explained():
    from app.core.models import DeviceState

    d = Device(id="x", name="A", host="1.1.1.1", profile_id="huawei", username="admin", port=22)
    mk = lambda body: templates.CommandTemplate(id="a", name="A", profiles=["huawei"], body=body)  # noqa: E731
    with pytest.raises(ValueError):
        mk("{% for x %}")
    for body, vals in (("{{ yok }}", {}), ("{{ x.__class__.__mro__ }}", {"x": "1"}), ("# yorum", {}), ("sysname {{ 1/0 }}", {})):
        with pytest.raises(Unsupported):
            templates.render(mk(body), d, DeviceState(), vals)
    assert templates.render(mk("{% for p in portlar %}\ninterface {{ p }}\n{% endfor %}\nsysname {{ cihaz }}"), d, DeviceState(), {}).lines == ["sysname A"]


# --- Junos: onaylanmayan değişikliği cihaz geri alır --------------------------------------
def test_junos_rollback_is_noticed(tmp_path):
    import copy

    net = Net(tmp_path, [fleet.juniper()])
    sim, d = net.sims[0], net.devs[0]
    net.svc.refresh(d)
    before = copy.deepcopy(sim.running)
    plan = net.ch.add(d, [CreateVlan(vlan=77, name="YENI")])
    assert any("10 dakika" in w for w in plan.warnings)
    assert net.ch.apply(d, plan.digest).kind == "ok"
    sim.running = before  # süre doldu
    out = net.ch.save(net.devs[0])
    assert out.kind == "failed" and sim.save_count == 0 and not net.devs[0].unsaved
