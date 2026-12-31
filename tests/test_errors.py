"""Bağlantı ve oturum hataları anlaşılır biçimde raporlanmalı."""
from __future__ import annotations

import socket

import pytest
from pydantic import ValidationError

from app.core.errors import (
    AuthError, CommandRejected, ConnectTimeout, HostKeyChanged, PrivilegeError, SshNegotiationError, Unsupported, VendorMismatch,
)
from app.core.intents import CreateVlan, DeleteVlan, PortAccess, PortDescription, PortTrunk, SetHostname
from app.core.models import Device, Protocol
from app.core.redact import redact
from app.simulator import fleet
from app.simulator.server import SimServer
from app.transport.connect import forget_host_key, open_session
from conftest import REG


@pytest.mark.parametrize("make", [fleet.huawei, fleet.bdcom, fleet.dlink_old, fleet.procurve])
@pytest.mark.parametrize("proto", ["ssh", "telnet"])
def test_wrong_password(connect, make, proto):
    with pytest.raises(AuthError):
        with connect(make(), proto, password="yanlis"):
            pass


def _dev(port, proto="ssh", profile="huawei", host="127.0.0.1"):
    return Device(id="x", name="t", host=host, port=port, protocol=Protocol(proto), profile_id=profile, username="admin")


def _try(dev, tmp_path):
    with open_session(dev, REG.get(dev.profile_id), "x", "", tmp_path / "kh", timeout=2):
        pass


@pytest.mark.parametrize("proto", ["ssh", "telnet"])
def test_closed_port(tmp_path, proto):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        with pytest.raises(ConnectTimeout):
            _try(_dev(s.getsockname()[1], proto), tmp_path)


def test_ssh_port_that_is_not_ssh(tmp_path):
    srv = SimServer(fleet.huawei(), "telnet")
    with pytest.raises((SshNegotiationError, ConnectTimeout)):
        _try(_dev(srv.port, host=srv.host), tmp_path)


def test_changed_host_key_blocks_before_password(tmp_path):
    sim, kh = fleet.huawei(), tmp_path / "kh"
    a = SimServer(sim, "ssh")
    dev = _dev(a.port, host=a.host)
    def go():
        with open_session(dev, REG.get("huawei"), sim.password, "", kh, timeout=5):
            pass
    go()
    import paramiko
    a._key = paramiko.RSAKey.generate(2048)
    with pytest.raises(HostKeyChanged):
        go()
    forget_host_key(kh, dev.host, dev.port)
    go()


def test_known_host_does_not_downgrade_signature(tmp_path):
    """İkinci bağlantıda da SHA-2 kullanılmalı; eski cihaz ise yine bağlanabilmeli."""
    for sim, weak in ((fleet.huawei(), False), (fleet.dlink_new(), True)):
        srv = SimServer(sim, "ssh")
        dev = _dev(srv.port, profile=sim.kind, host=srv.host)
        for _ in range(2):
            with open_session(dev, REG.get(sim.kind), sim.password, "", tmp_path / "kh", timeout=5) as s:
                assert ("ssh-rsa" in s.weak_ssh) == weak
        srv.close()


def test_wrong_vendor(connect):
    with connect(fleet.comware(), profile="huawei") as (drv, s), pytest.raises(VendorMismatch):
        drv.read_state(s)


def test_bdcom_enable_password(connect):
    sim = fleet.bdcom()
    sim.enable_password = "gizli"
    with pytest.raises(PrivilegeError):
        with connect(sim):
            pass


def test_dlink_read_only_user(connect):
    from app.simulator.vendors import DlinkShell

    class RoShell(DlinkShell):
        def prompt(self):
            return "DES-3200-28:3>"

    sim = fleet.dlink_old()
    type(sim).shell, old = RoShell, type(sim).shell
    try:
        with pytest.raises(PrivilegeError):
            with connect(sim, "telnet"):
                pass
    finally:
        type(sim).shell = old


@pytest.mark.parametrize("make,on,cmd", [
    (fleet.huawei, None, "display current-configuration"), (fleet.dlink_old, "enable clipaging", "show vlan"),
    (fleet.dlink_old, "enable clipaging", "show ports description"), (fleet.procurve, None, "show interfaces brief"),
    (fleet.bdcom, None, "show running-config"), (fleet.aoscx, None, "show running-config"), (fleet.comware, None, "display current-configuration")])
def test_paging_that_cannot_be_disabled(connect, make, on, cmd):
    """Sayfalama açık kalsa da çıktı eksiksiz ve artık karaktersiz gelmeli."""
    sim = make()
    with connect(sim) as (drv, s):
        want = s.run(cmd)
        shells = []
    orig = type(sim).shell
    class Paged(orig):
        def set(self, **kw):
            return super().set(**{k: v for k, v in kw.items() if k != "paging"})
    type(sim).shell = Paged
    try:
        with connect(sim) as (drv, s):
            got = s.run(cmd)
    finally:
        type(sim).shell = orig
    assert [x for x in got.splitlines() if x.strip()] == [x for x in want.splitlines() if x.strip()]


def test_huawei_ce_failed_change_leaves_nothing_behind(connect):
    sim = fleet.huawei_ce()
    with connect(sim) as (drv, s):
        st = drv.read_state(s)
        drv.profile = drv.profile.model_copy(deep=True)
        drv.profile.commands["hostname"] = "sysname YARIM\nolmayan komut"
        with pytest.raises(CommandRejected):
            drv.apply(s, [SetHostname(name="X")], st)
        assert s.prompt == "<DC-SW1>"
    assert sim.running.hostname == "DC-SW1"


def test_render_refuses_bad_requests(connect):
    with connect(fleet.huawei()) as (drv, s):
        st = drv.read_state(s)
        p = "GigabitEthernet0/0/1"
        for bad in (PortAccess(port="GigabitEthernet0/0/99", vlan=10), PortAccess(port=p, vlan=77),
                    DeleteVlan(vlan=10), CreateVlan(vlan=50, name="OFIS")):
            with pytest.raises(Unsupported):
                drv.render(bad, st)
        st.ports[p].special = "eth-trunk 1"
        with pytest.raises(Unsupported, match="eth-trunk 1"):
            drv.render(PortAccess(port=p, vlan=10), st)


@pytest.mark.parametrize("make", [
    lambda: SetHostname(name="A\nreboot"), lambda: CreateVlan(vlan=10, name="a b"), lambda: CreateVlan(vlan=4095, name="x"),
    lambda: PortDescription(port="1", text="x\rreload"), lambda: PortDescription(port="1", text="yardim?"),
    lambda: PortAccess(port="1; reload", vlan=1), lambda: PortTrunk(port="1", native=10, tagged=[10])])
def test_input_cannot_inject_commands(make):
    with pytest.raises(ValidationError):
        make()


def test_redact():
    t = redact(" local-user admin password irreversible-cipher $1a$abc\nsnmp-server community gizli RO\nuser x Sim12345\ndescription ofis", ["Sim12345"])
    assert "abc" not in t and "gizli" not in t and "Sim12345" not in t and "description ofis" in t
