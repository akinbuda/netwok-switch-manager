"""Tek dosyalık, tek cihazlık TFTP sunucusu (RFC 1350, 2347-2349). Yalnızca okuma isteği yanıtlanır."""
from __future__ import annotations

import socket
import struct
import threading
import time
from pathlib import Path
from typing import Any

from ..core.errors import AppError
from ..core.logging_setup import log

RRQ, WRQ, DATA, ACK, ERROR, OACK = 1, 2, 3, 4, 5, 6


class TftpServer:
    """`with` ile kullanılır; çıkınca kapanır. Dosya adı ve istemci adresi birebir uymazsa reddeder."""

    def __init__(self, file: Path, name: str, client: str, bind: str, port: int = 69) -> None:
        self.file, self.name, self.client = file, name, client
        self.size = file.stat().st_size
        self.sent = 0
        self.complete = False
        self.refused = ""
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._sock.bind((bind, port))
        except OSError as e:
            self._sock.close()
            raise AppError("TFTP sunucusu başlatılamadı.", hint="69 numaralı port kullanımda. Tftpd64 gibi başka bir TFTP programı açıksa kapatın.") from e
        self._sock.settimeout(0.3)
        self.bind = bind
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._listen, daemon=True, name="tftp")

    def __enter__(self) -> "TftpServer":
        self._thread.start()
        log.info("TFTP açıldı: %s:%d, yalnızca %s için %s", self.bind, self.port, self.client, self.name)
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(3)
        log.info("TFTP kapandı (%d / %d bayt)", self.sent, self.size)

    def _listen(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self._sock.recvfrom(2048)
            except TimeoutError:
                continue
            except OSError:
                return
            if len(data) < 4:
                continue
            try:
                self._request(data, peer)
            except OSError as e:
                log.info("TFTP aktarımı kesildi: %s", e)

    def _request(self, data: bytes, peer: tuple[str, int]) -> None:
        op = struct.unpack("!H", data[:2])[0]
        parts = [p.decode("latin-1") for p in data[2:].split(b"\0")[:-1]]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind((self.bind, 0))
            if peer[0] != self.client:
                self.refused = f"{peer[0]} adresinden gelen istek reddedildi"
                log.warning("TFTP: %s", self.refused)
                return
            if op != RRQ or len(parts) < 2 or parts[0].replace("\\", "/").rsplit("/", 1)[-1] != self.name:
                s.sendto(struct.pack("!HH", ERROR, 2) + b"Access violation\0", peer)
                return
            opts = {k.lower(): v for k, v in zip(parts[2::2], parts[3::2])}
            self._send(s, peer, opts)

    def _send(self, s: socket.socket, peer: tuple[str, int], opts: dict[str, str]) -> None:
        block, timeout, reply = 512, 2.0, {}
        if opts.get("blksize", "").isdigit():
            block = max(8, min(int(opts["blksize"]), 1428))
            reply["blksize"] = str(block)
        if opts.get("timeout", "").isdigit():
            timeout = float(max(1, min(int(opts["timeout"]), 10)))
            reply["timeout"] = opts["timeout"] if int(opts["timeout"]) == int(timeout) else str(int(timeout))
        if "tsize" in opts:
            reply["tsize"] = str(self.size)
        self.sent, self.complete = 0, False
        if reply and not self._exchange(s, peer, struct.pack("!H", OACK) + b"".join(k.encode() + b"\0" + v.encode() + b"\0" for k, v in reply.items()), 0, timeout):
            return
        n = 0
        with self.file.open("rb") as f:
            while not self._stop.is_set():
                chunk = f.read(block)
                n += 1
                if not self._exchange(s, peer, struct.pack("!HH", DATA, n & 0xFFFF) + chunk, n & 0xFFFF, timeout):  # 65535'ten sonra 0'a döner
                    return
                self.sent += len(chunk)
                if len(chunk) < block:
                    self.complete = self.sent == self.size
                    return

    def _exchange(self, s: socket.socket, peer: tuple[str, int], packet: bytes, want: int, timeout: float) -> bool:
        for _ in range(6):
            s.sendto(packet, peer)
            end = time.monotonic() + timeout
            while (left := end - time.monotonic()) > 0 and not self._stop.is_set():
                s.settimeout(left)
                try:
                    data, who = s.recvfrom(1024)
                except TimeoutError:
                    break
                if who != peer or len(data) < 4:
                    continue
                op, num = struct.unpack("!HH", data[:4])
                if op == ERROR:
                    log.warning("TFTP: cihaz aktarımı kesti: %s", data[4:].rstrip(b"\0").decode("latin-1", "replace"))
                    return False
                if op == ACK and num == want:
                    return True
            if self._stop.is_set():
                return False
        log.warning("TFTP: cihaz yanıt vermiyor")
        return False


def local_ip_towards(host: str) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((host, 9))
        return str(s.getsockname()[0])


class TftpHost:
    """Gerçek kullanım: 69. port ve geçici Windows güvenlik duvarı izni."""

    def __init__(self, allow: Any = None) -> None:
        self._net = allow

    def open(self, file: Path, name: str, device_ip: str) -> TftpServer:
        return TftpServer(file, name, device_ip, local_ip_towards(device_ip))

    def permit(self, device_ip: str) -> None:
        if self._net is not None:
            self._net.allow_tftp(device_ip)

    def revoke(self) -> None:
        if self._net is not None:
            self._net.clean("tftp")
