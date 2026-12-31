"""Şifrelerin log ve ekranda görünmesini engeller."""
from __future__ import annotations

import re
from typing import Iterable

MASK = "********"
_LINE = re.compile(
    r"""(?imx)^(?P<head>.*?\b(?:
        password | secret | community | cipher | irreversible-cipher | simple | hash |
        ciphertext | plaintext | md5 | key-string | pre-shared-key | (?:tacacs|radius)[\w\-. ]*\bkey(?:[ ]0)?
    )\b\s+)(?P<tail>\S.*)$"""
)


def redact(text: str, secrets: Iterable[str] = ()) -> str:
    for s in sorted({s for s in secrets if s}, key=len, reverse=True):
        text = text.replace(s, MASK)
    text = re.sub(r"(?m)^(\s*key (?:0 |7 )?)(?!authentication|accounting|chain)\S+$", lambda m: m[1] + MASK, text)
    return _LINE.sub(lambda m: m["head"] + MASK, text)
