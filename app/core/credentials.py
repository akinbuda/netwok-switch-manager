"""Şifre saklama: Windows Credential Manager (keyring) veya yalnızca bellek."""
from __future__ import annotations

from typing import Optional, Protocol as TProtocol

import keyring
from keyring.errors import KeyringError, PasswordDeleteError

from .logging_setup import log

SERVICE = "SwitchAraci"


class CredentialStore(TProtocol):
    persistent: bool

    def get(self, key: str) -> Optional[str]: ...
    def set(self, key: str, value: str) -> None: ...
    def delete(self, key: str) -> None: ...


class MemoryCredentials:
    """Simülasyonda ve kasa kullanılamadığında: uygulama kapanınca silinir."""

    persistent = False

    def __init__(self) -> None:
        self._data: dict[str, str] = {}

    def get(self, key: str) -> Optional[str]:
        return self._data.get(key)

    def set(self, key: str, value: str) -> None:
        self._data[key] = value

    def delete(self, key: str) -> None:
        self._data.pop(key, None)


class KeyringCredentials:
    persistent = True

    def get(self, key: str) -> Optional[str]:
        return keyring.get_password(SERVICE, key)

    def set(self, key: str, value: str) -> None:
        keyring.set_password(SERVICE, key, value)

    def delete(self, key: str) -> None:
        try:
            keyring.delete_password(SERVICE, key)
        except PasswordDeleteError:
            pass


def open_credentials() -> CredentialStore:
    """Kasa çalışmıyorsa düz metne yazmak yerine belleğe düşer."""
    try:
        keyring.get_password(SERVICE, "_deneme")
        return KeyringCredentials()
    except (KeyringError, RuntimeError, OSError) as e:
        log.warning("Şifre kasası kullanılamıyor (%s); şifreler yalnızca bellekte tutulacak", type(e).__name__)
        return MemoryCredentials()
