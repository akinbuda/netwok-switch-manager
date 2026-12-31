"""Cihaza bağlanma ve kütüphane hatalarını anlaşılır hatalara çevirme."""
from __future__ import annotations

import socket
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException, ReadException, ReadTimeout
from paramiko import SSHException

from ..core.errors import (
    AppError, AuthError, ConnectTimeout, ConsoleSilent, SerialPortError, HostKeyChanged, PrivilegeError, ReadTimeoutError, SshNegotiationError,
)
from ..core.logging_setup import log
from ..core.models import Device, Protocol
from ..drivers.profile import Profile
from .netmiko_ext import resolve_class
from .session import CliSession

_WEAK = ("sha1", "ssh-rsa", "ssh-dss", "3des", "md5", "-cbc")


def _host_key_name(host: str, port: int) -> str:
    return host if port == 22 else f"[{host}]:{port}"


def forget_host_key(known_hosts: Path, host: str, port: int) -> None:
    if not known_hosts.exists():
        return
    name = _host_key_name(host, port)
    kept = [ln for ln in known_hosts.read_text(encoding="utf-8").splitlines() if ln.split(" ", 1)[0] != name]
    known_hosts.write_text("".join(f"{ln}\n" for ln in kept), encoding="utf-8")


def copy_host_key(known_hosts: Path, old_host: str, new_host: str, port: int) -> None:
    """IP değişince cihazın SSH kimliğini yeni adrese taşır.

    Böylece yeni adreste BAŞKA bir cihaz yanıt verirse HostKeyChanged oluşur ve
    şifre gönderilmez. Yeni adrese ait eski kayıt varsa geçersizdir, silinir.
    """
    if not known_hosts.exists() or old_host == new_host:
        return
    old, new = _host_key_name(old_host, port), _host_key_name(new_host, port)
    keys = [ln.split(" ", 1)[1] for ln in known_hosts.read_text(encoding="utf-8").splitlines() if ln.split(" ", 1)[0] == old]
    if keys:
        forget_host_key(known_hosts, new_host, port)
        with known_hosts.open("a", encoding="utf-8") as f:
            f.writelines(f"{new} {k}\n" for k in keys)


@contextmanager
def open_session(
    device: Device, profile: Profile, password: str, enable_password: str, known_hosts: Path, timeout: float = 8
) -> Iterator[CliSession]:
    if device.protocol is Protocol.SNMP:
        with _open_snmp(device, password, timeout) as link:
            yield link
        return
    cls = resolve_class(profile.netmiko_type, device.protocol.value)
    known_hosts.touch(exist_ok=True)
    params: dict[str, object] = dict(
        # "serial" adı Netmiko'nun kendi COM denetimini tetikler; sahte COM'larda çalışmaz.
        device_type=f"{profile.netmiko_type}_{'console' if device.serial else device.protocol.value}",
        host=f"{device.host}@{device.baud}" if device.serial else device.host, port=device.port, username=device.username,
        password=password, secret=enable_password or password, conn_timeout=timeout,
    )
    if device.protocol is Protocol.SSH:
        # Anahtar ilk bağlantıda kaydedilir; sonradan değişirse şifre GÖNDERİLMEDEN durulur.
        params |= dict(alt_host_keys=True, alt_key_file=str(known_hosts), banner_timeout=timeout + 7, auth_timeout=15)
    label = f"{device.name} {device.address}"
    log.info("[%s] %s bağlantısı açılıyor (%s)", label, device.protocol.value.upper(), profile.id)
    try:
        conn = cls(**params)
    except Exception as e:
        err = _translate(e)
        if device.serial and isinstance(err, ConnectTimeout):
            err = ConsoleSilent()
        log.warning("[%s] bağlantı başarısız: %s", label, err.title)
        raise err from e
    session = CliSession(conn, profile.session, label, (password, enable_password))
    session.console = device.serial
    try:
        if device.protocol is Protocol.SSH:
            session.weak_ssh = _weak_algorithms(conn)
        if profile.session.enable and not conn.check_enable_mode():
            try:
                conn.enable()
            except (ValueError, ReadTimeout) as e:
                raise PrivilegeError("Enable moduna geçilemedi.") from e
        session.sync()
        session.leave_config()  # konsol, önceki kullanıcının bıraktığı kipte kalmış olabilir
        for cmd in profile.session.setup:
            session.run(cmd, timeout=10)
        yield session
    except AppError as e:
        log.warning("[%s] %s: %s", label, e.title, e.detail)
        raise
    except (ReadException, ReadTimeout) as e:
        raise ReadTimeoutError(str(e).strip().split("\n")[0]) from e
    except (OSError, EOFError, SSHException) as e:
        if device.serial:
            raise SerialPortError("Konsol bağlantısı işlem sırasında koptu.") from e
        raise ConnectTimeout("Bağlantı işlem sırasında koptu.") from e
    finally:
        session.close()
        log.info("[%s] bağlantı kapatıldı", label)


@contextmanager
def _open_snmp(device: Device, community: str, timeout: float) -> Iterator[CliSession]:
    from .snmp_link import SnmpSession

    label = f"{device.name} {device.address}"
    log.info("[%s] SNMP bağlantısı açılıyor", label)
    session: SnmpSession | None = None
    try:
        session = SnmpSession(device.host, device.port, community, label, timeout)
        yield session  # type: ignore[misc]  # CliSession ile aynı yüzü sunar
    except AppError as e:
        log.warning("[%s] %s: %s", label, e.title, e.detail)
        raise
    except OSError as e:
        raise ConnectTimeout("Bağlantı işlem sırasında koptu.") from e
    finally:
        if session:
            session.close()


def reachable(device: Device, password: str, timeout: float = 3.0) -> bool:
    """Oturum açmadan yalnızca kapıyı çalar."""
    if device.protocol is Protocol.SNMP:
        from .snmp_link import knock

        return knock(device.host, device.port, password, timeout)
    try:
        socket.create_connection((device.host, device.port), timeout=timeout).close()
        return True
    except OSError:
        return False


def _translate(e: Exception) -> AppError:
    if isinstance(e, AppError):
        return e
    text = str(e)
    if isinstance(e, NetmikoAuthenticationException):
        return AuthError()
    if "does not match" in text and "ost key" in text:
        return HostKeyChanged()
    if isinstance(e, (NetmikoTimeoutException, socket.timeout, OSError)) and not isinstance(e, ReadTimeout):
        if "SSHException" in text:
            return SshNegotiationError(text.strip().split("\n")[-1])
        return ConnectTimeout()
    if isinstance(e, SSHException):
        return SshNegotiationError(text)
    if isinstance(e, ValueError) and "enable" in text.lower():
        return PrivilegeError("Enable moduna geçilemedi.")
    if isinstance(e, (ReadException, ReadTimeout, ValueError, EOFError)):
        return ReadTimeoutError("Oturum açıldı ama cihazın komut istemi tanınamadı.")
    log.exception("Beklenmeyen bağlantı hatası", exc_info=e)
    return AppError(type(e).__name__)


def _weak_algorithms(conn: object) -> list[str]:
    client = getattr(conn, "remote_conn_pre", None)
    t = client.get_transport() if client else None
    if t is None:
        return []
    names = {getattr(t.kex_engine, "name", ""), t.host_key_type, t.remote_cipher, t.remote_mac}
    return sorted(n for n in names if n and any(w in n for w in _WEAK))
