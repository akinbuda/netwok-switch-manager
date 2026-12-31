"""127.0.0.1 üzerinde gerçek SSH/Telnet dinleyen sahte cihaz sunucusu."""
from __future__ import annotations

import socket
import threading
from typing import TYPE_CHECKING, Optional, Protocol

import paramiko

if TYPE_CHECKING:
    from .devices import Shell, SimDevice


class _Io(Protocol):
    def recv(self, n: int) -> bytes: ...
    def sendall(self, data: bytes) -> None: ...


class _Telnet:
    """En yalın telnet: IAC pazarlıklarını yutar."""

    def __init__(self, sock: socket.socket) -> None:
        self._s = sock
        self._skip = 0
        # Sunucu yankılar (WILL ECHO), tek karakter kipi (WILL SGA)
        sock.sendall(bytes([255, 251, 1, 255, 251, 3]))

    def recv(self, n: int) -> bytes:
        while True:
            data = self._s.recv(n)
            if not data:
                return b""
            out = bytearray()
            for b in data:
                if self._skip == 1 and b >= 251 and b != 255:
                    self._skip = 2
                elif self._skip:
                    self._skip = 0
                elif b == 255:
                    self._skip = 1
                else:
                    out.append(b)
            if out:
                return bytes(out)

    def sendall(self, data: bytes) -> None:
        self._s.sendall(data)


class _SshAuth(paramiko.ServerInterface):
    def __init__(self, dev: "SimDevice") -> None:
        self._dev = dev
        self.shell = threading.Event()

    def check_auth_password(self, username: str, password: str) -> int:
        ok = self._dev.login_ok(username, password)
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username: str) -> str:
        return "password"

    def check_channel_request(self, kind: str, chanid: int) -> int:
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *a: object) -> bool:
        return True

    def check_channel_shell_request(self, channel: paramiko.Channel) -> bool:
        self.shell.set()
        return True


class _Session:
    """Yankı, satır düzenleme ve sayfalama: gerçek bir terminal sunucusu gibi."""

    def __init__(self, dev: "SimDevice", io: _Io, server: "SimServer", local_ip: str) -> None:
        self.dev, self.io = dev, io
        self.server, self.local_ip, self.boots = server, local_ip, dev.boots
        self._buf = bytearray()
        self._last_cr = False
        self._cursor = False

    @property
    def cut(self) -> bool:
        """Cihaz bu adresi bıraktı: gerçekte olduğu gibi tek bayt bile dönmez."""
        if self.server.protocol == "console":
            return False
        return self.local_ip not in self.dev.running.addresses or self.boots != self.dev.boots

    def send(self, text: str) -> None:
        if self.cut:
            return
        self.io.sendall(text.replace("\r\n", "\n").replace("\n", "\r\n").encode())

    def key(self) -> Optional[str]:
        while True:
            if not self._buf:
                data = self.io.recv(1024)
                if not data:
                    return None
                self._buf += data
            c = chr(self._buf.pop(0))
            if c in "\n\x00" and self._last_cr:
                self._last_cr = False
                continue
            self._last_cr = c == "\r"
            return "\n" if c == "\r" else c

    def line(self, echo: bool = True) -> Optional[str]:
        out = ""
        while True:
            c = self.key()
            if c is None:
                return None
            if c == "\n":
                self.send("\x1b[24;45H\x1bE\x1b[24;1H\x1b[24;45H" if self._cursor else "\n")
                return out
            if c in "\x08\x7f":
                if out:
                    out = out[:-1]
                    self.send("\b \b")
            elif c >= " ":
                out += c
                if echo:
                    self.send(c)

    def telnet_login(self) -> bool:
        self.send(self.dev.telnet_banner)
        for _ in range(3):
            self.send(self.dev.login_prompts[0])
            user = self.line()
            self.send(self.dev.login_prompts[1])
            pwd = self.line(echo=False)
            if user is None or pwd is None:
                return False
            if self.dev.login_ok(user, pwd):
                return True
            self.send(self.dev.login_failed)
        return False

    def console(self) -> None:
        """Konsol hiç kapanmaz: çıkış yapılınca yeniden Enter bekler."""
        while True:
            if self.key() is None:
                return
            if not self.console_login():
                continue
            self.run()
            self.send("\n\nPress ENTER to get started.\n")

    def console_login(self) -> bool:
        d = self.dev
        if "console_password" in d.traits:
            if not d.console_password:
                self.send("\nPlease configure the login password (8-16)\n")
                for text in ("Enter Password:", "Confirm Password:"):
                    self.send(text)
                    pw = self.line(echo=False)
                    if not pw or len(pw) < 8:
                        self.send("Error: The password is invalid.\n")
                        return False
                d.console_password = pw
                return True
            self.send("\nLogin authentication\n\nPassword:")
            ok = self.line(echo=False) == d.console_password
            if not ok:
                self.send("Error: Authentication failed.\n")
            return ok
        if "" in d.running.users and "console_open" in d.traits:
            return True
        return self.telnet_login()

    def run(self) -> None:
        sh = self.dev.new_shell()
        self.send(sh.banner())
        if sh.press_any_key:
            self.send("Press any key to continue")
            if self.key() is None:
                return
            self.send("\n")
        self._cursor = sh.cursor_codes
        self._prompt(sh)
        while True:
            line = self.line()
            if line is None:
                return
            with self.dev.lock:
                out = "" if self.cut else sh.feed(line.strip())
            for srv in (self.server, *self.server.peers):
                srv.sync()
            if not self._page(sh, out):
                return
            if sh.closed:
                return
            if not sh.waiting:
                self._prompt(sh)

    def _prompt(self, sh: "Shell") -> None:
        p = sh.prompt()
        if sh.cursor_codes:
            home = "\x1b[24;1H"
            p = f"{home}\x1b[2K{home}\x1b[?25h{home}\x1b[1;24r{home}{p}{home}\x1b[24;{len(p) + 1}H\x1b[?25h"
        self.send(p)

    def _page(self, sh: "Shell", out: str) -> bool:
        if out and not sh.waiting and not out.endswith("\n"):
            out += "\n"
        lines = out.split("\n")
        if not sh.paging or len(lines) <= 24:
            self.send(out)
            return True
        i = 0
        while i < len(lines):
            chunk = lines[i : i + 23]
            i += 23
            self.send("\n".join(chunk) + ("\n" if i < len(lines) else ""))
            if i < len(lines):
                self.send(sh.more)
                c = self.key()
                if c is None:
                    return False
                self.send("\x1b[42D" + " " * 42 + "\x1b[42D" if sh.more_ansi else "\r" + " " * len(sh.more) + "\r")
                if c in "qQ":
                    self.send("\n")
                    break
        return True


def _shut(s: socket.socket) -> None:
    try:
        s.shutdown(socket.SHUT_RDWR)  # accept() içinde bekleyen iş parçacığını uyandırır
    except OSError:
        pass
    s.close()


class SimServer:
    def __init__(self, dev: "SimDevice", protocol: str) -> None:
        self.dev, self.protocol = dev, protocol
        self.port = 0
        self._socks: dict[str, socket.socket] = {}
        self._guard = threading.Lock()
        self._closed = False
        self.peers: list["SimServer"] = []
        """Aynı cihazın diğer bağlantı noktaları (konsol + SSH + Telnet)."""
        self._key = paramiko.RSAKey.generate(2048) if protocol == "ssh" else None
        self.sync()

    @property
    def host(self) -> str:
        return next(iter(self._socks), "")

    def sync(self) -> None:
        """Dinlenen adresleri cihazın yürürlükteki yönetim adreslerine eşitler.

        Yalnızca 127.x.x.x adresleri gerçekten açılır; başka bir adres verilirse
        cihaz, bilgisayarın ulaşamadığı bir ağa taşınmış gibi davranır.
        """
        with self._guard:
            if self._closed:
                return
            if self.protocol == "console":
                want = {"127.0.0.1"}
            else:
                want = {a for a in self.dev.running.addresses if a.startswith("127.") and self.dev.listens(self.protocol)}
            for ip in set(self._socks) - want:
                _shut(self._socks.pop(ip))
            for ip in want - set(self._socks):
                try:
                    sock = socket.create_server((ip, self.port))
                except OSError:
                    continue
                self.port = self.port or sock.getsockname()[1]
                self._socks[ip] = sock
                threading.Thread(target=self._accept, args=(sock,), daemon=True, name=f"sim-{self.dev.kind}").start()

    def reboot(self) -> None:
        self.dev.reboot()
        for srv in (self, *self.peers):
            srv.sync()

    def close(self) -> None:
        with self._guard:
            self._closed = True
            for s in self._socks.values():
                _shut(s)
            self._socks.clear()

    def _accept(self, sock: socket.socket) -> None:
        while True:
            try:
                c, _ = sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c: socket.socket) -> None:
        t: Optional[paramiko.Transport] = None
        try:
            c.settimeout(600)
            local = c.getsockname()[0]
            if self.protocol == "console":
                _Session(self.dev, c, self, local).console()
                return
            if self.protocol == "telnet":
                s = _Session(self.dev, _Telnet(c), self, local)
                if s.telnet_login():
                    s.run()
                return
            assert self._key
            t = paramiko.Transport(c)
            t.add_server_key(self._key)
            if self.dev.legacy_ssh:
                # Eski cihaz gibi davran: yalnızca SHA-1 dönemi algoritmaları sun.
                o = t.get_security_options()
                o.kex = ("diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1")
                o.key_types = ("ssh-rsa",)
                o.ciphers = ("aes128-cbc", "3des-cbc")
                o.digests = ("hmac-sha1",)
            auth = _SshAuth(self.dev)
            t.start_server(server=auth)
            chan = t.accept(20)
            if chan is None or not auth.shell.wait(10):
                return
            chan.settimeout(600)
            _Session(self.dev, chan, self, local).run()
            chan.close()
        except (OSError, EOFError, paramiko.SSHException):
            pass
        finally:
            if t:
                t.close()
            c.close()
