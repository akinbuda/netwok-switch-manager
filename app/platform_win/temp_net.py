"""Geçici ağ değişiklikleri ve izlerinin temizlenmesi.

Her değişiklik YAPILMADAN ÖNCE günlük dosyasına yazılır. Program çökse bile
sonraki açılışta ne eklendiği bilinir ve kullanıcıya temizleme önerilir.
"""
from __future__ import annotations

import json
import sys
import threading
import time
from ipaddress import IPv4Interface
from pathlib import Path
from typing import Any

import psutil

from ..core.errors import AppError, NeedsAdmin, NetworkToolError
from ..core.logging_setup import log
from .adapters import Adapter, list_adapters
from .checks import is_admin
from .shell import netsh

RULE = "Switch Araci DHCP (gecici)"
TFTP_RULE = "Switch Araci TFTP (gecici)"


class TempNet:
    def __init__(self, journal: Path) -> None:
        self._file = journal
        self._lock = threading.RLock()

    # --- günlük ---
    def _load(self) -> list[dict[str, Any]]:
        try:
            data = json.loads(self._file.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _store(self, items: list[dict[str, Any]]) -> None:
        if not items:
            self._file.unlink(missing_ok=True)
            return
        tmp = self._file.with_suffix(".tmp")
        tmp.write_text(json.dumps(items, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self._file)

    def leftovers(self) -> list[str]:
        """Hâlâ geçerli olan geçici değişikliklerin okunur listesi."""
        with self._lock:
            items = self._load()
            live = {a.address for addrs in psutil.net_if_addrs().values() for a in addrs}
            keep = [i for i in items if i["kind"] != "ip" or i["ip"].split("/")[0] in live]
            if keep != items:
                self._store(keep)  # yeniden başlatma geçici IP'leri zaten silmiştir
            return [f"{i['name']}: {i['ip']}" if i["kind"] == "ip" else "Firmware (TFTP) güvenlik duvarı izni" if i["kind"] == "tftp" else "DHCP güvenlik duvarı izni" for i in keep]

    def own_ips(self) -> set[str]:
        with self._lock:
            return {i["ip"].split("/")[0] for i in self._load() if i["kind"] == "ip"}

    # --- IP ---
    def add_ip(self, adapter: Adapter, ip: IPv4Interface) -> None:
        self._require_admin()
        if not adapter.id.isdigit():
            raise NetworkToolError("Ağ kartı bilgisi eksik okunduğu için geçici adres eklenemedi.")
        with self._lock:
            items = self._load()
            self._store([*items, {"kind": "ip", "id": adapter.id, "name": adapter.name, "ip": str(ip), "dhcp": adapter.dhcp}])
            try:
                if adapter.dhcp:
                    # Bu ayar olmadan Windows, elle adres eklenince karttaki DHCP'yi kapatır.
                    netsh("interface", "ipv4", "set", "interface", f"interface={adapter.id}", "dhcpstaticipcoexistence=enabled", "store=active")
                netsh("interface", "ipv4", "add", "address", f"name={adapter.id}", f"address={ip.ip}", f"mask={ip.netmask}",
                      "store=active")
            except AppError:
                self._store(items)
                raise
        self._wait_ready(str(ip.ip))

    @staticmethod
    def _wait_ready(ip: str) -> None:
        """Windows yeni adresi birkaç saniye çakışma için dener; o sırada kullanılamaz."""
        import socket

        for _ in range(40):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.bind((ip, 0))
                return
            except OSError:
                time.sleep(0.25)
        raise NetworkToolError(f"{ip} adresi etkinleşmedi.", hint="Kablo takılı ve switch açık mı? Bağlantısı olmayan karta adres verilemez.")

    def drop_ip(self, ip: str) -> None:
        with self._lock:
            items = self._load()
            for i in [x for x in items if x["kind"] == "ip" and x["ip"] == ip]:
                self._undo(i)
                items.remove(i)
                if i["dhcp"] and not any(x.get("id") == i["id"] for x in items):
                    self._restore_dhcp(i)
            self._store(items)

    # --- güvenlik duvarı ---
    def allow_dhcp(self) -> None:
        self._require_admin()
        with self._lock:
            self._store([*self._load(), {"kind": "firewall"}])
            netsh("advfirewall", "firewall", "add", "rule", f"name={RULE}", "dir=in", "action=allow", "protocol=UDP", "localport=67",
                  f"program={sys.executable}", "enable=yes")

    def allow_tftp(self, device_ip: str) -> None:
        """Yalnızca güncellenen switch'in adresine açılır; işlem bitince silinir."""
        self._require_admin()
        with self._lock:
            self._store([*self._load(), {"kind": "tftp"}])
            netsh("advfirewall", "firewall", "add", "rule", f"name={TFTP_RULE}", "dir=in", "action=allow", "protocol=UDP", f"remoteip={device_ip}",
                  f"program={sys.executable}", "enable=yes")

    # --- temizlik ---
    def clean(self, only: str = "") -> list[str]:
        """Eklenenleri geri alır; `only` verilirse yalnızca o türü. Silinemeyenleri döndürür."""
        with self._lock:
            items = self._load()
            todo = [i for i in items if not only or i["kind"] == only]
            if not todo:
                return []
            self._require_admin()
            failed = []
            for i in todo:
                try:
                    self._undo(i)
                except AppError as e:
                    log.warning("Temizlenemedi %s: %s", i, e.detail)
                    failed.append(i)
            for i in [x for x in todo if x["kind"] == "ip" and x["dhcp"]]:
                self._restore_dhcp(i)
            self._store([*(i for i in items if i not in todo), *failed])
            self.leftovers()
            return [i.get("ip", RULE) for i in failed if i in self._load()]

    @staticmethod
    def _undo(i: dict[str, Any]) -> None:
        if i["kind"] == "ip":
            netsh("interface", "ipv4", "delete", "address", f"name={i['id']}", f"address={i['ip'].split('/')[0]}", "store=active")
        else:
            netsh("advfirewall", "firewall", "delete", "rule", f"name={TFTP_RULE if i['kind'] == 'tftp' else RULE}")

    @staticmethod
    def _restore_dhcp(i: dict[str, Any]) -> None:
        """Kart önceden DHCP kullanıyorduysa öyle kaldığından emin ol."""
        try:
            now = next((a for a in list_adapters() if a.id == i["id"]), None)
            if now and not now.dhcp:
                netsh("interface", "ipv4", "set", "address", f"name={i['id']}", "source=dhcp")
            netsh("interface", "ipv4", "set", "interface", f"interface={i['id']}", "dhcpstaticipcoexistence=disabled", "store=active")
        except AppError as e:
            log.warning("DHCP ayarı geri yüklenemedi (%s): %s", i["name"], e.detail)

    @staticmethod
    def _require_admin() -> None:
        if sys.platform != "win32":
            raise NetworkToolError("Bu özellik yalnızca Windows'ta çalışır.", hint="Diğer yöntemleri veya simülasyonu kullanabilirsiniz.")
        if not is_admin():
            raise NeedsAdmin()
