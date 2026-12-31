"""Komut döngüsü: parça parça gelen çıktı ve isteme benzeyen satırlar."""
from __future__ import annotations

import time

import pytest

from app.core.errors import ReadTimeoutError
from app.drivers.profile import SessionSpec
from app.transport.session import CliSession, clean


class SlowConn:
    """Her parçayı belirtilen gecikmeyle veren sahte bağlantı."""

    RETURN = "\n"
    ansi_escape_codes = True

    def __init__(self, parts):
        self.parts, self.sent, self.due = list(parts), [], None

    def write_channel(self, t):
        self.sent.append(t)
        self.due = time.monotonic()

    def read_channel(self):
        if self.due is None or not self.parts or time.monotonic() - self.due < self.parts[0][0]:
            return ""
        self.due = time.monotonic()
        return self.parts.pop(0)[1]


SPEC = SessionSpec(prompt=r"^\S+#$")


@pytest.mark.real_settle
def test_prompt_lookalike_inside_slow_output():
    # "ayar#" satırı isteme benziyor ama çıktı 80 ms sonra devam ediyor
    c = SlowConn([(0.01, "show x\r\n"), (0.08, "ayar#"), (0.08, "\r\nson satir\r\n"), (0.08, "SW1#")])
    assert CliSession(c, SPEC, "t").run("show x") == "ayar#\nson satir"


def test_timeout_names_last_output_without_secret():
    c = SlowConn([(0, "show x\r\nPIN Sim12345 bekleniyor")])
    with pytest.raises(ReadTimeoutError) as e:
        CliSession(c, SPEC, "t", ["Sim12345"]).run("show x", timeout=0.3)
    assert "bekleniyor" in e.value.detail and "Sim12345" not in e.value.detail


def test_newline_in_command_is_refused():
    with pytest.raises(ValueError):
        CliSession(SlowConn([]), SPEC, "t").run("a\nb")


HOME = "\x1b[24;1H"


@pytest.mark.parametrize("line_end", ["\x1b[24;45H\x1bE" + HOME + "\x1b[24;45H", "\x1b[24;45H", "\r\n"])
def test_procurve_cursor_codes(line_end):
    """HP 2910al: yankı ile istem arasında satır sonu yerine imleç kodu var (sahadan gelen hata)."""
    raw = f"configure terminal{line_end}{HOME}\x1b[2K{HOME}\x1b[?25h{HOME}\x1b[1;24r{HOME}KAT1-SW1(config)# {HOME}\x1b[24;20H\x1b[?25h"
    assert clean(raw).split("\n")[-1] == "KAT1-SW1(config)#"
    bad = f"vlan x{line_end}{HOME}\x1b[2KInvalid input: x\r\n{HOME}\x1b[2KSW(config)# "
    assert clean(bad).split("\n")[-2:] == ["Invalid input: x", "SW(config)#"]


def test_clean():
    assert clean("abc\b\bX\r\n\x1b[32mok\x1b[0m\r\n--More--\r        \rdevam") == "aX\nok\ndevam"
    assert clean("\x1b[42D" + " " * 42 + "\x1b[42Dmetin") == "metin"
