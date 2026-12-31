"""D-Link / BDCOM lehçeleri: otomatik algılama, elle seçim, kullanıcı YAML'ı."""
from __future__ import annotations

import pytest

from app.core.errors import CommandRejected, SaveError
from app.core.intents import PortAccess, PortTrunk
from app.drivers.profile import resolve_options
from app.drivers.registry import Registry
from app.simulator import fleet


@pytest.mark.parametrize("make,expect", [(fleet.bdcom, "switchport pvid 30"), (fleet.bdcom_cisco, "switchport access vlan 30")])
def test_bdcom_detects_from_running_config(connect, make, expect):
    with connect(make()) as (drv, s):
        st = drv.read_state(s)
        assert expect in drv.render(PortAccess(port="GigaEthernet0/1", vlan=30), st)
        r = resolve_options(drv.profile, st.facts, st.config)
        assert r["access_vlan_cmd"].source == "config"


def test_bdcom_manual_choice_wins_and_rejection_is_clear(connect):
    sim = fleet.bdcom()
    with connect(sim, overrides={"access_vlan_cmd": "access_vlan"}) as (drv, s):
        st = drv.read_state(s)
        with pytest.raises(CommandRejected) as e:
            drv.apply(s, [PortAccess(port="GigaEthernet0/1", vlan=30)], st)
        assert "switchport access vlan 30" in e.value.detail and "Lehçe" in e.value.hint
        assert s.prompt == "SAHA-SW1#"  # yapılandırma kipinde takılı kalmadı


def test_bdcom_write_all(connect):
    sim = fleet.bdcom()
    sim.traits = ("write_all",)
    with connect(sim) as (drv, s), pytest.raises(SaveError):
        drv.save(s, drv.read_state(s))
    with connect(sim, overrides={"save_cmd": "write_all"}) as (drv, s):
        drv.save(s, drv.read_state(s))
    assert sim.save_count == 1


def test_dlink_old_and_new_command_forms(connect):
    old, new = fleet.dlink_old(), fleet.dlink_new()
    with connect(old, "telnet") as (drv, s):
        st = drv.read_state(s)
        assert drv.render(PortAccess(port="2", vlan=20), st) == ["config vlan OFIS delete 2", "config vlan KAMERA add untagged 2"]
        assert drv.save_command(st) == "save"
    with connect(new) as (drv, s):  # DGS-3120 ön ayarı modelden tanınır
        st = drv.read_state(s)
        assert drv.render(PortTrunk(port="1:2", native=1, tagged=[10]), st) == [
            "config vlan vlanid 10 delete 1:2", "config vlan vlanid 1 add untagged 1:2", "config vlan vlanid 10 add tagged 1:2"]
        assert drv.save_command(st) == "save all"


@pytest.mark.parametrize("make,wrong", [(fleet.dlink_old, "save_all"), (fleet.dlink_new, "save")])
def test_dlink_wrong_save_is_reported(connect, make, wrong):
    sim = make()
    with connect(sim, overrides={"save_cmd": wrong}) as (drv, s), pytest.raises(SaveError, match="Available commands"):
        drv.save(s, drv.read_state(s))
    assert sim.save_count == 0


@pytest.mark.parametrize("make,pvid,line", [(fleet.dlink_old, "gvrp", "config gvrp 2 pvid 20"), (fleet.dlink_new, "port_vlan", "config port_vlan 1:2 pvid 20")])
def test_dlink_pvid(connect, make, pvid, line):
    with connect(make(), overrides={"pvid_cmd": pvid}) as (drv, s):
        st = drv.read_state(s)
        r = drv.apply(s, [PortAccess(port=list(st.ports)[1], vlan=20)], st)
        assert r.commands[-1] == line


def test_dlink_unreadable_config_is_a_warning(connect):
    with connect(fleet.dlink_old(), overrides={"config_cmd": "effective"}) as (drv, s):
        st = drv.read_state(s)
        assert len(st.ports) == 28 and "Lehçesi" in st.warnings[0]


def test_user_yaml_changes_only_given_lines(tmp_path):
    (tmp_path / "bdcom.yaml").write_text(
        "id: bdcom\npresets:\n  - label: S3900 yeni\n    model: '^S39'\n    options: { access_vlan_cmd: access_vlan, save_cmd: write_all }\n", encoding="utf-8")
    (tmp_path / "yeni.yaml").write_text("id: bdcom_p\nextends: bdcom\nlabel: BDCOM P3310\n", encoding="utf-8")
    (tmp_path / "bozuk.yaml").write_text("id: huawei\noptionz: {}\n", encoding="utf-8")
    (tmp_path / "bozuk2.yaml").write_text("id: [", encoding="utf-8")
    r = Registry(tmp_path)
    from app.core.models import Facts
    got = resolve_options(r.get("bdcom"), Facts(model="S3900-24T4X"))
    assert (got["access_vlan_cmd"].value, got["access_vlan_cmd"].source, got["save_cmd"].value) == ("access_vlan", "preset", "write_all")
    assert resolve_options(r.get("bdcom"), Facts(model="S2900"))["access_vlan_cmd"].value == "pvid"
    assert r.get("bdcom_p").presets and r.get("bdcom_p").label == "BDCOM P3310"
    # Hatalı kullanıcı dosyası programı düşürmez, yerleşik profil kalır.
    assert r.get("huawei").label.startswith("Huawei S") and len(r.warnings) == 2
