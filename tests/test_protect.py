"""Port güvenliği ve sahte DHCP koruması."""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.errors import Unsupported
from app.core.intents import DhcpGuard
from app.services import manage
from app.services.flatten import FlattenService
from app.simulator import fleet
from test_admin import brand, free
from test_changes import ALL, lab  # noqa: F401
from test_manage import go


@pytest.mark.parametrize("make,proto", ALL)
def test_port_security(lab, make, proto):
    x = lab(make, proto)
    if "port_security" not in brand(x).commands:
        pytest.skip("bu markada yok")
    a, b = free(x, 2)
    st = go(x, lambda s: manage.port_save(s, [a, b], {"mode": "access", "vlan": "10", "secure": "2"}, [], None))
    assert (st.ports[a].secure, st.ports[b].secure) == (2, 2) and sum(p.secure is not None for p in st.ports.values()) == 2
    st = go(x, lambda s: manage.port_save(s, [a], {"secure": "1"}, [], None))
    assert (st.ports[a].secure, st.ports[b].secure) == (1, 2)
    st = go(x, lambda s: manage.port_save(s, [a, b], {"secure": "off"}, [], None))
    assert all(p.secure is None for p in st.ports.values()) and st.ports[a].pvid == 10
    up = next(n for n, p in st.ports.items() if p.tagged)
    with pytest.raises(Unsupported, match="trunk"):
        manage.port_save(st, [up], {"secure": "1"}, [], None)


@pytest.mark.parametrize("make,proto", ALL)
def test_dhcp_guard(lab, make, proto):
    x = lab(make, proto)
    if "dhcp_guard" not in brand(x).commands:
        pytest.skip("bu markada yok")
    assert x.st.dhcp_guard == "off"
    names = list(x.st.ports)
    up, other = names[-1], names[8]
    st = go(x, lambda s: [DhcpGuard(enabled=True, trusted=[up, other])])
    assert st.dhcp_guard == "on" and set(st.dhcp_trusted) == {up, other}
    st = go(x, lambda s: [DhcpGuard(enabled=True, trusted=[up])])
    assert st.dhcp_trusted == [up]
    st = go(x, lambda s: [DhcpGuard(enabled=False)])
    assert st.dhcp_guard == "off" and (st.dhcp_trusted == [] or x.sim.kind == "dlink")


def test_trusting_a_group(lab):
    x = lab(fleet.cisco)
    a, b = free(x, 2)
    go(x, lambda s: manage.lag_save(s, brand(x), [a, b], "trunk", 1, [10]))
    st = go(x, lambda s: [DhcpGuard(enabled=True, trusted=["Port-channel1"])])
    assert st.dhcp_trusted == ["Port-channel1"]


def test_flat_mode_turns_guard_off(lab):
    x = lab(fleet.huawei)
    go(x, lambda s: [DhcpGuard(enabled=True, trusted=[list(s.ports)[-1]])])
    fp = FlattenService(x.ch).plan(x.dev)
    assert any("Sahte DHCP" in t for t in fp.summary) and "undo dhcp snooping enable" in fp.commands


def test_guard_needs_a_trusted_port():
    with pytest.raises(ValidationError, match="kimse IP alamaz"):
        DhcpGuard(enabled=True)
    assert DhcpGuard(enabled=False)
