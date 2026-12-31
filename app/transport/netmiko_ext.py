"""Netmiko'da olmayan veya eksik kalan oturum açma davranışları."""
from __future__ import annotations

import re
import time
from typing import Any

import paramiko
from netmiko.base_connection import BaseConnection
from netmiko.cisco.cisco_ios import CiscoIosBase
from netmiko.dlink.dlink_ds import DlinkDSBase, DlinkDSTelnet
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException
from netmiko.ssh_dispatcher import CLASS_MAPPER

from ..core.errors import AuthError, PrivilegeError, ProfileError
from .serial_link import SerialLogin


class _SecurityOptions(paramiko.SecurityOptions):
    __slots__ = ()

    @property
    def key_types(self) -> Any:
        return paramiko.SecurityOptions.key_types.fget(self)  # type: ignore[attr-defined]

    @key_types.setter
    def key_types(self, x: Any) -> None:
        order = list(x)
        if order and order[0] == "ssh-rsa":
            strong = [k for k in ("rsa-sha2-512", "rsa-sha2-256") if k in order]
            order = [*strong, *(k for k in order if k not in strong)]
        paramiko.SecurityOptions.key_types.fset(self, tuple(order))  # type: ignore[attr-defined]


class _Transport(paramiko.Transport):
    """Paramiko, bilinen anahtarın türünü ("ssh-rsa") algoritma sanıp öne alır ve
    ikinci bağlantıdan itibaren modern cihazda bile SHA-1 imzaya düşer. RSA
    anahtarlarında önce SHA-2 imzaları denenir; eski cihaz yine ssh-rsa kullanır."""

    def get_security_options(self) -> paramiko.SecurityOptions:
        return _SecurityOptions(self)


class SshStrongFirst:
    def _connect_params_dict(self: Any) -> dict[str, Any]:
        return {**super()._connect_params_dict(), "transport_factory": _Transport}  # type: ignore[misc]


class TelnetLogin:
    """Tüm markalar için olaya dayalı telnet girişi.

    Netmiko sabit süre bekler ve bazı markalarda yanlış şifreyi zaman aşımı
    olarak bildirir. Burada cihazın yazdığına göre ilerlenir; ikinci kez
    kullanıcı/şifre sorulması veya ret metni kimlik hatasıdır.
    """

    login_seconds = 25
    _USER = re.compile(r"(?:user\s?name|login(?: name)?|user)\s*:\s*$", re.I)
    _PASS = re.compile(r"pass\s?word\s*:\s*$", re.I)
    _ANY_KEY = re.compile(r"(?:any key to continue|press (?:enter|return)[^\n]*)\W*$", re.I)
    _REFUSED = re.compile(r"fail|incorrect|invalid|denied|bad (?:password|login)", re.I)
    _PROMPT = re.compile(r"[>#\]]\s*$")
    _FIRST_PASS = re.compile(r"(?:configure|set|create)[^\n]*(?:login |account |admin )?password", re.I)
    """Fabrika ayarındaki cihaz ilk girişte yeni şifre belirletir (Huawei konsol, AOS-CX)."""
    _STEPS = (  # (soru, yanıt)
        (_ANY_KEY, "\r"),
        (re.compile(r"(?:change now|please choose)[^\n]*$", re.I), "N\r"),
        (re.compile(r"initial configuration dialog[^\n]*$", re.I), "no\r"),
        (re.compile(r"(?:terminate|abort) autoinstall[^\n]*$", re.I), "yes\r"),
        (re.compile(r"press ctrl[_+]d to break[^\n]*$", re.I), "\x04"),
    )

    def telnet_login(self: Any, *args: Any, **kwargs: Any) -> str:
        self.ansi_escape_codes = True
        seen, buf = "", ""
        user_sent = pass_sent = creating = False
        start = quiet_since = time.monotonic()
        nudges = 0
        try:
            while time.monotonic() - start < self.login_seconds:
                new = self.read_channel()
                if new:
                    buf += new
                    seen += new
                    quiet_since = time.monotonic()
                    continue
                quiet = time.monotonic() - quiet_since
                if buf.strip() and quiet > 0.15:
                    creating = creating or bool(self._FIRST_PASS.search(buf))
                    step = next((a for q, a in self._STEPS if q.search(buf)), None)
                    if step is not None:
                        self.write_channel(step)
                        buf = ""
                    elif self._PASS.search(buf):
                        if creating:  # yeni şifre + tekrar
                            if not self.password:
                                self.remote_conn.close()
                                raise AuthError("Cihaz ilk açılışta yeni bir konsol şifresi belirlemenizi istiyor.",
                                                hint="Şifre alanına 8-16 karakterlik yeni bir şifre yazıp tekrar bağlanın ve bu şifreyi not alın.")
                            self.write_channel((self.password or "") + "\r")
                            pass_sent, buf = True, ""
                            continue
                        if pass_sent:
                            break
                        self.write_channel((self.password or "") + "\r")
                        pass_sent, buf = True, ""
                    elif self._USER.search(buf):
                        if user_sent:
                            break
                        # Konsol önceden yarım kalmış bir şifre sorusunda bekliyor olabilir.
                        self.write_channel(self.username + "\r")
                        user_sent, pass_sent, creating, buf = True, False, False, ""
                    elif self._PROMPT.search(buf):
                        return seen
                    elif pass_sent and self._REFUSED.search(buf) and quiet > 1.5:
                        break
                if quiet > 3 and nudges < 3 and not pass_sent:
                    self.write_channel("\r")  # bazı cihazlar ilk Enter'ı bekler
                    nudges += 1
                    quiet_since = time.monotonic()
                time.sleep(0.02)
            else:
                raise NetmikoTimeoutException("Oturum açma istemi gelmedi")
        except EOFError as e:
            if not pass_sent:
                raise NetmikoTimeoutException("Cihaz telnet bağlantısını kapattı") from e
        self.remote_conn.close()
        raise NetmikoAuthenticationException(f"Login failed: {self.host}")


class BdcomBase(CiscoIosBase):
    """BDCOM S/P: Cisco benzeri, ama kip göstergesi `Switch_config_g0/1#` biçiminde."""

    def session_preparation(self) -> None:
        self.ansi_escape_codes = True
        self._test_channel_read(pattern=r"[>#]")
        self.set_base_prompt()

    def check_config_mode(self, check_string: str = "_config", pattern: str = r"[>#]", force_regex: bool = False) -> bool:
        self.write_channel(self.RETURN)
        return check_string in self.read_until_pattern(pattern=pattern)

    def exit_config_mode(self, exit_config: str = "exit", pattern: str = r"[>#]") -> str:
        out = ""
        for _ in range(5):
            if not self.check_config_mode():
                break
            self.write_channel(exit_config + self.RETURN)
            out += self.read_until_pattern(pattern=pattern)
        return out


class DlinkBase(DlinkDSBase):
    """Netmiko yalnızca '#' bekler; düşük yetkili '>' isteminde zaman aşımına düşer."""

    def session_preparation(self) -> None:
        self.ansi_escape_codes = True
        seen = self._test_channel_read(pattern=r"[#>]\s*$")
        if re.search(r">\s*$", seen):
            raise PrivilegeError("D-Link oturumu salt okunur kullanıcı seviyesinde açıldı ('>' istemi).")
        self.set_base_prompt()
        self.disable_paging(command="disable clipaging")


class DlinkTelnet(DlinkBase, DlinkDSTelnet):
    pass


CUSTOM: dict[tuple[str, str], type[BaseConnection]] = {
    ("bdcom", "ssh"): BdcomBase,
    ("bdcom", "telnet"): BdcomBase,
    ("dlink_ds", "ssh"): DlinkBase,
    ("dlink_ds", "telnet"): DlinkTelnet,
}


def resolve_class(netmiko_type: str, protocol: str) -> type[BaseConnection]:
    if protocol == "serial":
        # Netmiko'da seri sürücü yalnızca Cisco için var; SSH sınıfının markaya özel
        # oturum hazırlığı kullanılır, taşıma katmanı değiştirilir.
        base: Any = CUSTOM.get((netmiko_type, "ssh")) or CLASS_MAPPER.get(netmiko_type)
        if base is None:
            raise ProfileError(f"Netmiko '{netmiko_type}' türünü tanımıyor.")
        return type(f"{base.__name__}Console", (SerialLogin, TelnetLogin, base), {})
    key = f"{netmiko_type}_telnet" if protocol == "telnet" else netmiko_type
    cls: Any = CUSTOM.get((netmiko_type, protocol)) or CLASS_MAPPER.get(key)
    if cls is None:
        raise ProfileError(f"Netmiko '{key}' türünü tanımıyor.")
    mixin = TelnetLogin if protocol == "telnet" else SshStrongFirst
    return type(f"{cls.__name__}App", (mixin, cls), {})
