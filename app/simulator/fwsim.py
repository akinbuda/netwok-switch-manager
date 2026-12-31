"""Sahte switch'lerin firmware komutları ve TFTP istemcisi."""
from __future__ import annotations

import hashlib
import re
import socket
import struct
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from ..services.tftp import TftpHost, TftpServer

if TYPE_CHECKING:
    from .devices import Shell, SimDevice

MAGIC = b"SIMFW\0"
PORT = [69]
"""Simülasyonda TFTP sunucusunun gerçek port numarası."""


class SimTftpHost(TftpHost):
    """127.0.0.1 üzerinde rastgele port: gerçek ağa ve güvenlik duvarına dokunmaz."""

    def open(self, file: Path, name: str, device_ip: str) -> TftpServer:
        srv = TftpServer(file, name, "127.0.0.1", "127.0.0.1", 0)
        PORT[0] = srv.port
        return srv


def make_image(kind: str, version: str, size: int = 300_000) -> bytes:
    head = MAGIC + kind.encode() + b"\0" + version.encode() + b"\0"
    return head + bytes(i * 31 % 251 for i in range(size - len(head)))


def fetch(host: str, name: str, block: int = 0) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(struct.pack("!H", 1) + name.encode() + b"\0octet\0" + (b"blksize\0%d\0tsize\0000\0" % block if block else b""), (host, PORT[0]))
        out, want, size = b"", 1, 512
        while True:
            data, peer = s.recvfrom(2048)
            op, num = struct.unpack("!HH", data[:4])
            if op == 6:
                size = block
                s.sendto(struct.pack("!HH", 4, 0), peer)
            elif op == 3:
                s.sendto(struct.pack("!HH", 4, num), peer)
                if num == want & 0xFFFF:
                    out += data[4:]
                    want += 1
                    if len(data) - 4 < size:
                        return out
            else:
                raise OSError(data[4:-1].decode())


def install(sh: "Shell") -> None:
    d, k = sh.dev, sh.dev.kind
    F = r"([\w.\-]+)"
    H = r"(\d+\.\d+\.\d+\.\d+)"

    def get(host: str, name: str, done: Callable[[str, bytes], str], block: int = 0) -> str:
        try:
            data = fetch(host, name, block)
        except OSError as e:
            return f"Error: TFTP transfer failed ({e or 'timed out'})"
        if "fw_cut" in d.traits:
            return "Error: transfer timed out"
        parts = data.split(b"\0")
        if parts[0] != b"SIMFW" or parts[1].decode() != k:
            return "Error: invalid image file for this product"
        return done(parts[2].decode(), data)

    def keep(name: str, ok: str) -> Callable[[str, bytes], str]:
        def fn(version: str, data: bytes) -> str:
            d.files[name] = (version, data)
            return ok
        return fn

    def slot(n: str, ok: str = "") -> Callable[[str, bytes], str]:
        def fn(version: str, data: bytes) -> str:
            if n == d.boot:
                return "Error: cannot overwrite running image (simulasyon denetimi)"
            d.slots[n] = version
            return ok
        return fn

    def choose(version: str, where: str = "") -> str:
        d.next_version = version
        d.next_boot = where or d.boot
        return ""

    def pick(name: str, ok: str = "") -> str:
        return choose(d.files[name][0]) + ok if name in d.files else "Error: file not found"

    def yes(q: str, then: Callable[[], str]) -> str:
        return sh.ask(q, lambda a: then() if a.lower() in ("y", "yes", "") else "")

    def go() -> str:
        d.reboot()
        return ""

    listing = lambda fmt: "\n".join(fmt(n, len(b)) for n, (_, b) in d.files.items())  # noqa: E731
    free = 1_000 if "flash_full" in d.traits else 240_000
    if k == "hp_procurve":
        sh.on("exec", rf"copy tftp flash {H} {F} (primary|secondary)", lambda m: yes(f"The {m[3].title()} OS Image will be deleted, continue [y/n]?", lambda: get(m[1], m[2], slot(m[3], "00293K \n\nValidating and Writing System Software to the Filesystem ... done"))))
        sh.on("exec", "show flash", lambda m: "\n".join(["Image           Size (bytes) Date     Version", "--------------- ------------ -------- --------------",
              *(f"{n.title() + ' Image':<16}: {11_537_788 + i:<12} 03/02/15 {d.slots[n]}" for i, n in enumerate(("primary", "secondary"))), "", "Boot ROM Version : W.14.06", f"Default Boot     : {d.next_boot.title()}"]))
        sh.on("exec", "boot set-default flash (primary|secondary)", lambda m: choose(d.slots[m[1]], m[1]) or "This command changes the location of the default boot.")
        sh.on("exec", "boot system flash (primary|secondary)", lambda m: choose(d.slots[m[1]], m[1]) or yes(f"System will be rebooted from {m[1]} image. Do you want to continue [y/n]?", go))
    elif k.startswith("huawei") or k == "hp_comware":
        sh.on("exec", rf"tftp {H} get {F}", lambda m: get(m[1], m[2], keep(m[2], "Info: Transfer file in binary mode.\nDownloading the file from the remote TFTP server. Please wait...\nTFTP: Downloading the file successfully."), 1024))
        sh.on("exec", "dir flash:", lambda m: "Directory of flash:/\n\n  Idx  Attr     Size(Byte)  Date        Time       FileName\n" + listing(lambda n, z: f"    1  -rw-     {z:>10,}  Dec 30 2026 10:21:07   {n}") + f"\n\n507,904 KB total ({free:,} KB free)")
        sh.on("exec", rf"startup system-software {F}", lambda m: pick(m[1], "Info: Succeeded in setting the software for booting system."))
        sh.on("exec", rf"boot-loader file flash:/{F} all main", lambda m: yes("This command will set the main startup software images. Continue? [Y/N]:", lambda: pick(m[1], "The images that have passed all examinations will be used as the main startup software images at the next reboot on slot 1.")))
    elif k == "cisco_ios":
        sh.on("exec", rf"copy tftp://{H}/{F} flash:{F}", lambda m: sh.ask(f"Destination filename [{m[3]}]? ", lambda a: get(m[1], m[2], keep(m[3], f"Accessing tftp://{m[1]}/{m[2]}...\nLoading {m[2]} from {m[1]} (via Vlan1): !!!!!!!!\n[OK - 300000 bytes]\n\n300000 bytes copied in 2.114 secs"))))
        sh.on("exec", "dir flash:", lambda m: "Directory of flash:/\n\n" + listing(lambda n, z: f"    2  -rwx  {z:>9}  Dec 30 2026 10:21:07 +00:00  {n}") + f"\n\n122185728 bytes total ({free * 1000} bytes free)")
        sh.on("exec", rf"verify /md5 flash:{F}", lambda m: f"......Done!\nverify /md5 (flash:{m[1]}) = {hashlib.md5(d.files[m[1]][1]).hexdigest()}" if m[1] in d.files else "%Error verifying flash (No such file)")
        sh.on("config", "no boot system", lambda m: "")
        sh.on("config", rf"boot system flash:{F}", lambda m: pick(m[1]))
    elif k == "aruba_aoscx":
        sh.on("exec", rf"copy tftp://{H}/{F} (primary|secondary) vrf default", lambda m: yes(f"The {m[3]} image will be deleted.\nContinue (y/n)? ", lambda: get(m[1], m[2], slot(m[3], "Success"), 1400)))
        sh.on("exec", "show images", lambda m: "\n".join(ln for n in ("primary", "secondary") for ln in ("-" * 75, f"ArubaOS-CX {n.title()} Image", "-" * 75, f"Version : {d.slots[n]}", "Size    : 722 MB", "Date    : 2023-04-18 11:42:10 PDT", "")) + f"\nDefault Image : {d.boot}")
        sh.on("exec", "boot system (primary|secondary)", lambda m: choose(d.slots[m[1]], m[1]) or yes("This will reboot the entire switch and render it unavailable until the process is complete.\nContinue (y/n)? ", go))
    elif k == "dlink":
        echo = lambda t: sh.echo(t if t.startswith("Error") else t + "\nSuccess.\n")  # type: ignore[attr-defined]  # noqa: E731
        if "v4" in d.traits:
            sh.on("exec", rf"download firmware_fromTFTP {H} src_file {F} dest_file {F}", lambda m: echo(get(m[1], m[2], keep(m[3], "Connecting to server................... Done.\nDownload firmware...................... Done."))))
            sh.on("exec", "dir", lambda m: echo("Directory of /c:\n\n" + listing(lambda n, z: f"  1   RUN  -rw-  {z}  Dec 30 2026 10:21:07  {n}")))
            sh.on("exec", rf"config firmware image {F} boot_up", lambda m: echo(pick(m[1])))
        else:
            sh.on("exec", "show firmware information", lambda m: echo("\n".join(["Image ID   : ID  Version        Size(B)  Update Time", *(f"{'*' if n == d.boot else ' '}{n}  {v:<14} 4124672  0 days 00:00:00   Serial Port(Prom)" for n, v in d.slots.items()), "'*' means boot up section"])))
            sh.on("exec", rf"download firmware_fromTFTP {H} {F} image_id ([12])", lambda m: echo(get(m[1], m[2], slot(m[3], "Connecting to server................... Done.\nDownload firmware...................... Done."))))
            sh.on("exec", "config firmware image_id ([12]) boot_up", lambda m: echo(choose(d.slots[m[1]], m[1])))
        sh.on("exec", "reboot", lambda m: yes("Command: reboot\n\nAre you sure you want to proceed with the system reboot?(y/n)", go))
    elif k == "dlink_ios":
        sh.on("exec", rf"copy tftp: //{H}/{F} flash: {F}", lambda m: yes(f"Address of remote host [{m[1]}]? \nDestination filename {m[3]}? [y/n]: ", lambda: get(m[1], m[2], keep(m[3], " Accessing tftp...\n Transmission finished, file length 300000 bytes."))))
        sh.on("exec", "dir", lambda m: "Directory of /c:\n\n" + listing(lambda n, z: f"  1  -rw  {z}  Dec 30 2026 10:21:07  {n}"))
        sh.on("config", rf"boot image {F}", lambda m: pick(m[1]))
        sh.on("exec", "reboot", lambda m: yes("Are you sure you want to proceed with the system reboot?(y/n)", go))


def booted(d: "SimDevice") -> None:
    """Yeniden başlatmada seçilmiş sürüme geçer."""
    if d.next_version and "fw_bad_boot" not in d.traits:
        d.version, d.boot = d.next_version, d.next_boot
    d.next_version = ""
