"""Açık bir CLI oturumunda güvenilir komut çalıştırma.

Netmiko oturumu açar; komut/yanıt döngüsü burada yürür. Sebep: Netmiko'nun
markaya özel save_config'leri yalnızca belirli soru metinlerini tanır ve
`[Y/N]` içindeki `]` karakterini istem sanabilir. Burada önce sorular, sonra
istem aranır; tanınmayan bir soru ASLA kendiliğinden onaylanmaz.
"""
from __future__ import annotations

import re
import time
from typing import Iterable, Sequence

from netmiko.base_connection import BaseConnection

from ..core.errors import ReadTimeoutError
from ..core.logging_setup import log
from ..core.redact import redact
from ..drivers.profile import Answer, SessionSpec

_ANSI = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|[@-Z\\-_])")
_CURSOR_POS = re.compile(r"\x1b\[(?:(\d*)(?:;(\d*))?)?[Hf]")
_CURSOR_LEFT = re.compile(r"\x1b\[(\d*)D")
_QUESTION = re.compile(r"[\[(<]\s*y(?:es|\(yes\))?\s*/\s*n(?:o|\(no\))?[^\])>\n]*[\])>]\s*[:?]?\s*$", re.I)
_SETTLE = 0.12
_MAX_ANSWERS = 8
_MAX_PAGES = 2000


def _cursor_moves(text: str) -> str:
    """İmleç kodlarını satır başı / yeni satıra çevirir.

    HP ProCurve komuttan sonra "\\r\\n" yerine ESC E ve ESC[24;1H gönderir. Kodlar düz silinirse
    komut yankısı ile sonraki istem birbirine yapışır ("configure terminalSW(config)#").
    """
    row = ""

    def move(m: re.Match[str]) -> str:
        nonlocal row
        new, column = m[1] or "1", m[2] or "1"
        changed, row = bool(row) and new != row, new
        return "\n" if changed else "\r" if column == "1" else ""

    return _CURSOR_POS.sub(move, text.replace("\x1bE", "\n"))


def clean(text: str) -> str:
    """ANSI kodlarını, backspace ve satır üstüne yazmayı (\\r) düzler."""
    text = _cursor_moves(text)
    text = _CURSOR_LEFT.sub(lambda m: "\b" * min(int(m[1] or 1), 512), text)
    text = _ANSI.sub("", text).replace("\r\n", "\n")
    while "\b" in text:
        new = re.sub(r"[^\b\n]\x08", "", text)
        text = new if new != text else text.replace("\b", "")
    out = []
    for line in text.split("\n"):
        parts = [p for p in line.split("\r") if p.strip()]
        out.append((parts[-1] if parts else "").rstrip())
    return "\n".join(out)


class CliSession:
    def __init__(self, conn: BaseConnection, spec: SessionSpec, label: str, secrets: Iterable[str] = ()) -> None:
        self._conn = conn
        # ANSI temizliği burada yapılır: Netmiko "imleci sola al" kodunu silince
        # sayfalama artıkları satır başında boşluk olarak kalıyor.
        conn.ansi_escape_codes = False
        self._spec = spec
        self._label = label
        self._secrets = tuple(s for s in secrets if s)
        self._prompt_re = re.compile(spec.prompt)
        self._more_re = re.compile(rf"(?:{spec.more})\s*$", re.I)
        self.prompt = ""
        self.weak_ssh: list[str] = []
        self._lost = False
        self.console = False
        self._nudged = False

    def add_secret(self, value: str) -> None:
        """Bundan sonra log ve hata metinlerinde gizlenecek değer."""
        self._secrets = (*self._secrets, value)

    def mask(self, text: str) -> str:
        return redact(text, self._secrets)

    def sync(self) -> None:
        """İlk istemi yakalar ve artık veriyi temizler."""
        time.sleep(_SETTLE)
        self._conn.read_channel()
        self.run("", timeout=10)

    def run(self, command: str, answers: Sequence[Answer] = (), timeout: float = 30, reboots: bool = False, enough: float = 0) -> str:
        """reboots: komut cihazı yeniden başlatır; son soru yanıtlandıktan sonra istem beklenmez.
        enough: sayfa sayfa gelen çıktı bu kadar saniyeden sonra yarıda kesilir."""
        if "\n" in command or "\r" in command:
            raise ValueError("Komut satır sonu içeremez")
        if command:
            log.info("[%s] > %s", self._label, redact(command, self._secrets))
        if self._nudged:
            self._drain()
        self._conn.write_channel(command + self._conn.RETURN)
        done, tail = "", ""
        began = time.monotonic()
        deadline = began + timeout
        hard_stop = deadline + 900
        last_data = time.monotonic()
        replies = pages = 0
        answered = 0.0
        while True:
            new = self._conn.read_channel()
            now = time.monotonic()
            if reboots and answered and now - answered > 8:
                return clean(done + tail)
            if new:
                tail += new
                last_data = now
                # 9600 baud konsolda uzun yapılandırma dakikalar sürer: veri aktıkça bekle.
                if self.console:
                    deadline = min(max(deadline, now + 15), hard_stop)
                continue
            if tail and now - last_data >= _SETTLE:
                view = clean(tail)
                last_line = view.rstrip().rsplit("\n", 1)[-1].strip()
                if self._more_re.search(last_line):
                    pages += 1
                    if pages > _MAX_PAGES:
                        raise ReadTimeoutError(f"'{command}' çıktısı bitmiyor (sayfalama).")
                    kept = view.rstrip()
                    done += kept[: kept.rfind("\n") + 1]
                    tail = ""
                    self._conn.write_channel("q" if enough and now - began > enough else " ")
                    deadline = max(deadline, now + 10)
                    continue
                answer = next((a for a in answers if re.search(rf"(?:{a.expect})\s*$", view.rstrip(), re.I)), None)
                if answer is not None:
                    replies += 1
                    if replies > _MAX_ANSWERS:
                        raise ReadTimeoutError(f"Cihaz aynı soruyu tekrarlıyor: {last_line}")
                    log.info("[%s] ? %s -> %s", self._label, last_line, self.mask(answer.send) or "<Enter>")
                    done += view + answer.send + "\n"
                    tail = ""
                    self._conn.write_channel(answer.send + self._conn.RETURN)
                    deadline = max(deadline, now + timeout)
                    answered = now
                    continue
                if _QUESTION.search(last_line):
                    self._conn.write_channel("n" + self._conn.RETURN)
                    raise ReadTimeoutError(f"Cihaz tanınmayan bir onay istedi, 'n' yanıtı verildi: {last_line}")
                if self._prompt_re.search(last_line):
                    self.prompt = last_line
                    return self._strip(done + view, command)
            if self.console and tail and not self._nudged and now - last_data > 2 and self._overrun(clean(tail)):
                self._conn.write_channel(self._conn.RETURN)
                self._nudged = True
            if now > deadline:
                seen = redact(clean(tail).strip()[-200:], self._secrets)
                raise ReadTimeoutError(f"'{redact(command, self._secrets)}' sonrası istem gelmedi. Son görülen: {seen!r}")
            time.sleep(0.02)

    def _overrun(self, view: str) -> bool:
        """İstem basıldıktan sonra araya konsol log satırı mı girdi?"""
        return any(self._prompt_re.search(ln.strip()) for ln in view.split("\n")[:-1])

    @staticmethod
    def _strip(text: str, command: str) -> str:
        lines = text.rstrip().split("\n")[:-1]  # son satır istem
        if command and lines and command in lines[0]:
            lines = lines[1:]
        return "\n".join(lines).strip("\n")

    def leave_config(self) -> bool:
        """Yapılandırma kipindeyse çıkar; çıkılamazsa False."""
        sp = self._spec
        for _ in range(6):
            if not sp.config_prompt or not re.search(sp.config_prompt, self.prompt):
                return True
            self.run(sp.config_exit, [Answer(expect=r"\[Y\(yes\)/N\(no\)/C\(cancel\)\]\s*:?", send="N")])
        return False

    def _drain(self) -> None:
        """Fazladan basılmış istemi temizler; yoksa sonraki komutun yanıtı sanılır."""
        last = time.monotonic()
        while time.monotonic() - last < 0.3:
            if self._conn.read_channel():
                last = time.monotonic()
            time.sleep(0.02)
        self._nudged = False

    def abandon(self) -> None:
        """Karşı taraf artık bu adreste değil: vedalaşmayı bekleme."""
        self._lost = True

    def _logout(self) -> None:
        """Oturumu cihazda da kapatır. Konsolda şarttır: kablo çekilse bile açık kalır.
        Netmiko'nun kendi vedalaşması her bağlantıda 2 saniyeden uzun sürüyor."""
        self.leave_config()
        for cmd in self._spec.teardown:
            self.run(cmd, timeout=5)
        self._conn.write_channel(self._spec.logout + self._conn.RETURN)
        tail, start = "", time.monotonic()
        last = start
        while time.monotonic() - start < 3:
            new = self._conn.read_channel()  # karşı taraf kapatınca hata fırlatır
            if new:
                tail, last = tail + new, time.monotonic()
            elif time.monotonic() - last > (0.25 if tail else 1):
                view = clean(tail).rstrip()
                line = view.rsplit("\n", 1)[-1]
                if re.search(r"log ?out", line, re.I) and re.search(r"y.?/.?n", line, re.I):
                    reply = "y"
                elif re.search(r"save|commit", line, re.I) and re.search(r"y.*/.?n", line, re.I):
                    reply = "n"  # kaydetmeye yalnızca kullanıcı karar verir
                elif self._prompt_re.search(line):
                    reply = self._spec.logout  # yetkili kipten bir alt düzeye düştü
                else:
                    return
                tail = ""
                last = time.monotonic()
                self._conn.write_channel(reply + self._conn.RETURN)
            time.sleep(0.02)

    def close(self) -> None:
        if not self._lost:
            try:
                self._logout()
            except Exception:  # bağlantı zaten kopmuş olabilir; kapanış hiçbir zaman hata üretmez
                pass
        for name in ("remote_conn", "remote_conn_pre"):
            c = getattr(self._conn, name, None)
            if c is not None:
                try:
                    c.close()
                except (OSError, EOFError):
                    pass
