"""Kalıcı kaydetme akışı: [Y/N] soruları, dosya adı, hata ve sessiz başarısızlık."""
from __future__ import annotations

import pytest

from app.core.errors import ReadTimeoutError, SaveError
from app.core.intents import SetHostname
from app.simulator import fleet
from app.simulator.vendors import HuaweiShell, HuaweiSim


def _save(connect, sim, proto="ssh", overrides=None):
    with connect(sim, proto, overrides) as (drv, s):
        st = drv.read_state(s)
        drv.apply(s, [SetHostname(name="DEGISTI")], st)
        assert sim.unsaved
        try:
            return drv.save(s, st)
        finally:
            # Hata olsa bile oturum tutarlı kalmalı
            if not isinstance(sim, _Weird):
                assert "KOMUT" not in s.run("display version")


@pytest.mark.parametrize("proto", ["ssh", "telnet"])
@pytest.mark.parametrize("traits", [(), ("first_save",), ("terse",), ("odd",), ("odd", "first_save")], ids="-".join)
@pytest.mark.parametrize("cmd", ["save", "save_all"])
def test_huawei_yn(connect, traits, proto, cmd):
    sim = fleet.huawei()
    sim.traits = traits
    text = _save(connect, sim, proto, {"save_cmd": cmd})
    assert "successfully" in text and "[Y/N]" in text
    assert sim.save_count == 1 and sim.startup.hostname == "DEGISTI"


def test_huawei_second_save_has_no_filename_question(connect):
    sim = fleet.huawei()  # first_save
    with connect(sim) as (drv, s):
        st = drv.read_state(s)
        assert "file name" in drv.save(s, st)
        assert "file name" not in drv.save(s, st)
    assert sim.save_count == 2


def test_huawei_flash_full(connect):
    sim = fleet.huawei()
    sim.traits = ("flash_full",)
    with pytest.raises(SaveError, match="storage is full"):
        _save(connect, sim)
    assert sim.save_count == 0


def test_huawei_answer_no_is_not_reported_as_saved(connect):
    sim = fleet.huawei()
    with connect(sim) as (drv, s):
        st = drv.read_state(s)
        drv.profile = drv.profile.model_copy(deep=True)
        drv.profile.save.answers[0].send = "n"
        with pytest.raises(SaveError, match="başarı mesajı görülmedi"):
            drv.save(s, st)
    assert sim.save_count == 0


class _WeirdShell(HuaweiShell):
    def do_save(self) -> str:
        return self.ask("This will ERASE the boot image. Proceed? (yes/no):", self._erase)

    def _erase(self, a: str) -> str:
        self.dev.erased = a.lower().startswith("y")
        return ""


class _Weird(HuaweiSim):
    shell = _WeirdShell
    erased = None


def test_unknown_question_is_never_confirmed(connect):
    src = fleet.huawei()
    sim = _Weird("huawei", "x", src.running, model=src.model, version=src.version)
    with pytest.raises(ReadTimeoutError, match="tanınmayan bir onay"):
        _save(connect, sim)
    import time
    time.sleep(0.2)
    assert sim.erased is False


@pytest.mark.parametrize("cmd", ["save", "force"])
def test_comware(connect, cmd):
    sim = fleet.comware()
    text = _save(connect, sim, "ssh", {"save_cmd": cmd})
    assert ("[Y/N]" in text) == (cmd == "save")
    assert sim.save_count == 1
