"""Arayüz ile sürücüler arasındaki iş mantığı."""
from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

from ..core.credentials import CredentialStore
from ..core.errors import AppError, AuthError, ConnectTimeout, SerialPortError, Unsupported
from ..core.logging_setup import log
from ..core.models import PROTOCOL_LABELS, Device, DeviceState, Facts, Protocol, Status
from ..core.paths import DataPaths
from ..core.store import DeviceStore
from ..drivers.profile import ResolvedOption, resolve_options
from ..drivers.registry import Registry
from ..transport.serial_link import VIRTUAL
from ..transport.connect import forget_host_key, open_session

_ENABLE = ":enable"
_SNMP = ":snmp"
_BLANK = "\u2400"
"""Bilerek boş şifre (fabrika ayarı). Kasalar boş metni saklamayabiliyor."""


class DeviceLock:
    """Cihaz başına tek iş. Kilidi alan, varsa canlı izleme oturumunu kapattırır (quiet: izlemenin kendisi)."""

    def __init__(self, on_take: Callable[[], None]) -> None:
        self._lock, self._on_take = threading.Lock(), on_take

    def acquire(self, timeout: float = -1, quiet: bool = False) -> bool:
        if not self._lock.acquire(timeout=timeout):
            return False
        if not quiet:
            self._on_take()
        return True

    def release(self) -> None:
        self._lock.release()


@dataclass
class Live:
    """Son başarılı okumanın bellekteki kopyası (diske yazılmaz)."""

    state: Optional[DeviceState] = None
    weak_ssh: list[str] = field(default_factory=list)
    error: Optional[AppError] = None


class DeviceService:
    def __init__(self, paths: DataPaths, store: DeviceStore, creds: CredentialStore, registry: Registry,
                 user_profiles: Path | None = None) -> None:
        self.user_profiles = user_profiles or paths.profiles
        self.paths, self.store, self.creds, self.registry = paths, store, creds, registry
        self._live: dict[str, Live] = {}
        self._locks: dict[str, DeviceLock] = {}
        self.on_take: Callable[[str], None] = lambda device_id: None
        self._guard = threading.Lock()

    def live(self, device_id: str) -> Live:
        with self._guard:
            return self._live.setdefault(device_id, Live())

    def lock(self, device_id: str) -> DeviceLock:
        with self._guard:
            return self._locks.setdefault(device_id, DeviceLock(lambda: self.on_take(device_id)))

    loopback_only = False
    """Simülasyonda True: gerçek ağdaki bir adrese asla bağlanılmaz."""

    def ensure_allowed(self, device: Device) -> None:
        if device.serial:
            if self.loopback_only and device.host not in VIRTUAL:
                raise SerialPortError("Simülasyon modunda gerçek COM port açılmaz.", hint="Listeden SIM ile başlayan bir port seçin.")
            return
        if self.loopback_only and not device.host.startswith("127."):
            raise ConnectTimeout("Simülasyon modunda gerçek ağa bağlanılmaz.", hint="127.x.x.x ile başlayan bir adres kullanın veya uygulamayı --sim olmadan açın.")

    # --- kayıt ------------------------------------------------------------
    def save(self, device: Device, password: str = "", enable_password: str = "", clear_enable: bool = False, blank_password: bool = False) -> Device:
        """Boş şifre = mevcut şifreyi koru; blank_password ise şifre gerçekten boştur."""
        old = self.store.get(device.id) if device.id else None
        if not device.id:
            device = device.model_copy(update={"id": uuid.uuid4().hex})
        profile = self.registry.get(device.profile_id)
        if not device.serial and device.protocol.value not in profile.protocols:
            raise Unsupported(f"{profile.label} için {PROTOCOL_LABELS[device.protocol]} desteklenmiyor. Bağlantı türünü {' veya '.join(PROTOCOL_LABELS[Protocol(x)] for x in profile.protocols)} yapın.")
        if old and old.profile_id != device.profile_id:
            device = device.model_copy(update={"options": {}})
        if old and old.host != device.host:
            device = device.model_copy(update={"pending": None})  # adresi kullanıcı elle belirledi
        self.store.save(device)
        if password or blank_password:
            self.set_password(device.id, password)
        if enable_password:
            self.creds.set(device.id + _ENABLE, enable_password)
        elif clear_enable:
            self.creds.delete(device.id + _ENABLE)
        with self._guard:
            self._live.pop(device.id, None)
        log.info("Cihaz kaydedildi: %s (%s)", device.name, device.host)
        return device

    def delete(self, device: Device) -> None:
        self.store.delete(device.id)
        self.creds.delete(device.id)
        self.creds.delete(device.id + _SNMP)
        self.creds.delete(device.id + _ENABLE)
        with self._guard:
            self._live.pop(device.id, None)
        log.info("Cihaz listeden silindi: %s (%s)", device.name, device.host)

    def has_enable(self, device: Device) -> bool:
        return bool(self.creds.get(device.id + _ENABLE))

    def secrets(self, device: Device) -> tuple[str, str]:
        password = self.creds.get(device.id)
        if password is None:
            raise AuthError("Bu cihaz için kayıtlı şifre yok.", hint="Cihazı düzenleyip şifreyi girin.")
        return "" if password == _BLANK else password, self.creds.get(device.id + _ENABLE) or ""

    def community(self, device: Device) -> str:
        return self.creds.get(device.id + _SNMP) or ""

    def set_community(self, device_id: str, value: str) -> None:
        if value:
            self.creds.set(device_id + _SNMP, value)
        else:
            self.creds.delete(device_id + _SNMP)

    def set_password(self, device_id: str, password: str) -> None:
        self.creds.set(device_id, password or _BLANK)

    def set_live(self, device_id: str, live: Live) -> None:
        with self._guard:
            self._live[device_id] = live

    def mark(self, device_id: str, error: Optional[AppError], state: Optional[DeviceState]) -> None:
        """Listedeki durum rozetini günceller (kayıt bu arada silinmiş olabilir)."""
        current = self.store.get(device_id)
        if current is None:
            return
        upd: dict[str, object]
        if error:
            kinds = {AuthError: Status.AUTH, ConnectTimeout: Status.UNREACHABLE}
            upd = {"status": kinds.get(type(error), Status.ERROR), "status_detail": error.title}
        else:
            upd = {"status": Status.CONNECTED, "status_detail": "", "last_seen": datetime.now()}
            if state:
                f = state.facts
                upd |= {"model": f.model, "hostname": f.hostname, "version": f.version, "serial_no": f.serial, "mac": f.mac, "port_names": list(state.ports), "vlan_names": {v.id: v.name for v in state.vlans.values()}}
        self.store.save(current.model_copy(update=upd))

    # --- cihazla konuşma ----------------------------------------------------
    def refresh(self, device: Device) -> Live:
        """Bağlanır ve durumu okur. Hata fırlatmaz; sonucu Live.error'a yazar."""
        lock = self.lock(device.id)
        if not lock.acquire(timeout=60):
            return Live(error=AppError("Bu cihazda başka bir işlem sürüyor.", hint="Birkaç saniye sonra tekrar deneyin."))
        try:
            live = Live()
            try:
                self.ensure_allowed(device)
                password, enable = self.secrets(device)
                driver = self.registry.driver(device.profile_id, device.options)
                with open_session(device, driver.profile, password, enable, self.paths.known_hosts) as s:
                    live.state = driver.read_state(s)
                    live.weak_ssh = s.weak_ssh
            except AppError as e:
                live.error = e
            except Exception as e:  # tek cihazdaki beklenmeyen hata listeyi bozmasın
                log.exception("Beklenmeyen hata: %s", device.name)
                live.error = AppError(type(e).__name__)
            if live.error:
                self.mark(device.id, live.error, None)
            else:
                self.mark(device.id, None, live.state)
            self.set_live(device.id, live)
            return live
        finally:
            lock.release()

    def accept_new_host_key(self, device: Device) -> None:
        forget_host_key(self.paths.known_hosts, device.host, device.port)
        log.warning("Yeni SSH kimliği kullanıcı tarafından kabul edildi: %s (%s)", device.name, device.host)

    # --- lehçe ----------------------------------------------------
    def options(self, device: Device) -> dict[str, ResolvedOption]:
        st = self.live(device.id).state
        profile = self.registry.get(device.profile_id)
        return resolve_options(profile, st.facts if st else Facts(model=device.model), st.config if st else "", device.options)

    def set_options(self, device: Device, values: dict[str, str]) -> Device:
        known = self.registry.get(device.profile_id).options
        clean = {k: v for k, v in values.items() if k in known and v in known[k].choices}
        device = device.model_copy(update={"options": clean})
        self.store.save(device)
        log.info("Komut lehçesi değişti: %s %s", device.name, clean or "otomatik")
        return device
