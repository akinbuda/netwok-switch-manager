"""Sayfaların beklemeden açılması için bağlantı ayarı."""
from __future__ import annotations

import asyncio
import socket

from uvicorn.protocols.http.auto import AutoHTTPProtocol


class QuickHttp(AutoHTTPProtocol):  # type: ignore[misc,valid-type]
    """Yanıtın son parçası bekletilmesin (TCP_NODELAY).

    Sayfa iki parça halinde gider. Bu ayar yoksa işletim sistemi ikinci parçayı, birincinin alındı onayı gelene
    kadar tutar: Linux'ta 40 ms, Windows'ta 200 ms'ye kadar. asyncio ayarı bizim sokette kendiliğinden açmaz.
    """

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        sock = transport.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass  # bağlantı o anda kapanmış
        super().connection_made(transport)
