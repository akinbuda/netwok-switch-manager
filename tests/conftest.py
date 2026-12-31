from __future__ import annotations

import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.models import Device, Protocol  # noqa: E402
from app.drivers.registry import Registry  # noqa: E402
from app.simulator.server import SimServer  # noqa: E402
from app.transport.connect import open_session  # noqa: E402

REG = Registry()


@pytest.fixture(autouse=True)
def fast_settle(request, monkeypatch):
    """Yerel simülatörde kısa bekleme yeter; `real_settle` işaretli test gerçek değeri kullanır."""
    if "real_settle" not in request.keywords:
        monkeypatch.setattr("app.transport.session._SETTLE", 0.03)


@pytest.fixture
def connect(tmp_path):
    """connect(sim, 'ssh', overrides) -> (sürücü, oturum)"""
    servers = []

    @contextmanager
    def _open(sim, proto="ssh", overrides=None, password=None, profile=None, registry=REG):
        srv = SimServer(sim, proto)
        servers.append(srv)
        dev = Device(id="x", name="test", host=srv.host, port=srv.port, protocol=Protocol(proto),
                     profile_id=profile or sim.kind, username="admin")
        drv = registry.driver(dev.profile_id, overrides)
        with open_session(dev, drv.profile, password or sim.password, "", tmp_path / "kh", timeout=5) as s:
            yield drv, s

    yield _open
    for s in servers:
        s.close()
