"""Konsol (COM) bağlantısı."""
from __future__ import annotations

import time
from typing import Any

import serial
from netmiko.channel import Channel

from ..core.errors import ConsoleGarbled, ConsoleSilent, SerialPortError

VIRTUAL: dict[str, str] = {}
"""Simülasyondaki sahte COM adları -> pyserial adresi (socket://...)."""

BAUDS = (9600, 115200, 38400, 19200, 57600)


def open_port(name: str, baud: int) -> serial.SerialBase:
    try:
        return serial.serial_for_url(VIRTUAL.get(name, name), baudrate=baud, timeout=0.2, write_timeout=5)
    except (serial.SerialException, OSError, ValueError) as e:
        raise _port_error(name, e) from e


def _port_error(name: str, e: Exception) -> SerialPortError:
    text = str(e)
    if "PermissionError" in text or "Access is denied" in text or "denied" in text.lower() or "Erişim engellendi" in text:
        return SerialPortError(f"{name} başka bir program tarafından kullanılıyor.", hint="PuTTY, Tera Term gibi açık bir terminal programı varsa kapatıp tekrar deneyin.")
    if "FileNotFoundError" in text or "could not open port" in text:
        return SerialPortError(f"{name} bulunamadı.", hint="USB-konsol kablosunu çıkarıp takın, sonra COM listesini yenileyin. Aygıt Yöneticisi'nde sürücü uyarısı var mı bakın.")
    return SerialPortError(f"{name} açılamadı.")


class ConsoleChannel(Channel):
    """Bozuk baytları atmak yerine sayar: yanlış hız ancak böyle anlaşılır."""

    def __init__(self, conn: serial.SerialBase) -> None:
        self.remote_conn = conn
        self.good = self.bad = 0

    def write_channel(self, out_data: str) -> None:
        self.remote_conn.write(out_data.encode("utf-8"))
        self.remote_conn.flush()

    def read_buffer(self) -> str:
        n = self.remote_conn.in_waiting
        raw = self.remote_conn.read(n) if n else b""
        bad = sum(1 for b in raw if b > 126 or (b < 32 and b not in (7, 8, 9, 10, 13, 27, 0)))
        self.bad += bad
        self.good += len(raw) - bad
        return raw.replace(b"\x00", b"").decode("utf-8", "replace")

    def read_channel(self) -> str:
        out = ""
        while self.remote_conn.in_waiting > 0:
            out += self.read_buffer()
        return out

    @property
    def garbled(self) -> bool:
        return self.bad >= 4 and self.bad > self.good * 0.25


class SerialLogin:
    """TelnetLogin ile birlikte kullanılır: aynı giriş döngüsü, COM üzerinden."""

    login_seconds = 25

    def establish_connection(self: Any, *args: Any, **kwargs: Any) -> None:
        self.protocol = "serial"
        name, _, baud = self.host.partition("@")
        self.remote_conn = open_port(name, int(baud))
        self.channel = ConsoleChannel(self.remote_conn)
        try:
            # Yarım kalmış satırı sil (Ctrl+U yerine Enter: her markada güvenli)
            self.write_channel("\r")
            self.telnet_login()
            self.write_channel("\r")  # giriş döngüsü istemi okudu; markaya özel hazırlık onu yeniden bekler
        except (serial.SerialException, OSError) as e:
            self.remote_conn.close()
            raise SerialPortError(f"{name} bağlantısı koptu.", hint="USB-konsol kablosunu kontrol edin.") from e
        except Exception:
            garbled = self.channel.garbled
            self.remote_conn.close()
            if garbled:
                raise ConsoleGarbled(f"{baud} baud ile okunamayan karakterler geldi.") from None
            raise

    def disconnect(self: Any) -> None:
        try:
            self.cleanup()
        except Exception:  # kablo çekilmiş olabilir
            pass
        self.remote_conn.close()


def detect_baud(name: str, opener: Any = open_port, wait: float = 1.5) -> int:
    """Enter gönderip hangi hızda okunabilir metin geldiğine bakar."""
    heard = False
    for baud in BAUDS:
        ch = ConsoleChannel(opener(name, baud))
        try:
            ch.write_channel("\r")
            end = time.monotonic() + wait
            text = ""
            while time.monotonic() < end:
                text += ch.read_channel()
                if ch.good >= 3 and not ch.garbled and text.strip():
                    return baud
                time.sleep(0.03)
            heard = heard or bool(ch.good + ch.bad)
        except (serial.SerialException, OSError) as e:
            raise _port_error(name, e) from e
        finally:
            ch.remote_conn.close()
    if heard:
        raise ConsoleGarbled("Denenen hızların hiçbirinde okunabilir metin gelmedi.")
    raise ConsoleSilent()
