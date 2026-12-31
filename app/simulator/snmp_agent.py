"""Sahte cihazlar için salt okunur SNMP v2c ajanı (127.x.x.x, ortak sahte port)."""
from __future__ import annotations

import socket
import threading
from bisect import bisect_right

from ..services import snmp as s
from ..services.loopports import IF_TYPE, RX_BROADCAST
from .devices import SimDevice
from .fieldsim import octets
from .netview import base_mac, errors, fdb, peers, rx

COMMUNITY = "public"
_DESCR = {"cisco_ios": "Cisco IOS Software, C2960X", "juniper": "Juniper Networks, Inc. ex3400 Junos", "huawei": "Huawei Versatile Routing Platform", "huawei_ce": "Huawei CE6851 Versatile Routing Platform",
          "bdcom": "BDCOM(tm) Software", "hp_comware": "HPE Comware Platform Software", "aruba_aoscx": "Aruba ArubaOS-CX"}


def _s(v: str) -> bytes:
    return s._tlv(4, v.encode())


def view(d: SimDevice) -> dict[s.Oid, bytes]:
    extra = getattr(d, "mib", None)
    return common(d) | (extra() if extra else {})


def common(d: SimDevice) -> dict[s.Oid, bytes]:
    names = list(d.running.ports)
    idx = {n: i + 1 for i, n in enumerate(names)}
    num = next((k for k, v in s.ENTERPRISES.items() if v == d.kind.removesuffix("_ios") or v == d.kind), 99999)
    out = {s.SYS_DESCR: _s(f"{_DESCR.get(d.kind, '')} {d.model} {d.version}".strip()), s.SYS_OBJECT: s.enc_oid((1, 3, 6, 1, 4, 1, num, 1)), s.SYS_NAME: _s(d.running.hostname)}
    out[s.BRIDGE_MAC], out[s.BRIDGE_PORTS] = s._tlv(4, bytes.fromhex(base_mac(d).replace(":", ""))), s.enc_int(len(names))
    err, got = errors(d), rx(d)
    for n, i in idx.items():
        out[(*s.IF_NAME, i)] = _s(n)
        out[(*s.LLDP_LOC, i)] = _s(n)
        out[(*s.BASE_PORT_IF, i)] = s.enc_int(i)
        out[(*IF_TYPE, i)] = s.enc_int(6)
        out[(*RX_BROADCAST[0], i)] = s.enc_int(got[n][0], 0x46)
        for k, v in zip(("rx", "tx"), octets(d)[n]):
            out[(*s.IF_OCTETS[k][0], i)] = s.enc_int(v, 0x46)
        for k, v in zip(("rx", "crc", "tx", "drops"), err[n]):
            out[(*s.IF_ERR[k], i)] = s.enc_int(v, 0x41)
    for vlan, mac, port in fdb(d):
        out[(*s.QFDB, vlan, *bytes.fromhex(mac.replace(":", "")), )] = s.enc_int(idx[port])
    for n, p in enumerate(peers(d)):
        key = (0, idx[p.port], n + 1)
        out[(*s.LLDP, 5, *key)] = s._tlv(4, bytes.fromhex(base_mac(p.dev).replace(":", "")))
        out[(*s.LLDP, 7, *key)] = _s(p.remote_port)
        out[(*s.LLDP, 9, *key)] = _s(p.dev.running.hostname)
        out[(*s.LLDP, 10, *key)] = _s(p.dev.title)
        out[(*s.LLDP_MAN, *key, 1, 4, *socket.inet_aton(p.ip or "0.0.0.0"))] = s.enc_int(2)
    return out


def answer(d: SimDevice, data: bytes) -> bytes | None:
    try:
        m = s.decode(data)
    except ValueError:
        return None
    if m.community != COMMUNITY:
        return None  # gerçek cihaz da yanlış topluluk adına sessiz kalır
    data_, items = view(d), []
    order = sorted(data_)
    for o, _ in m.items:
        if m.kind == s.GET:
            items.append((o, data_.get(o, b"\x80\x00")))
            continue
        at = bisect_right(order, o)
        got = order[at : at + (m.b if m.kind == s.GETBULK else 1)]
        items += [(x, data_[x]) for x in got] or [(o, b"\x82\x00")]
    return s.encode(m.community, s.RESPONSE, m.rid, items)


class SimSnmp:
    def __init__(self, devices: list[SimDevice]) -> None:
        self._socks: list[socket.socket] = []
        self.port = 0
        for attempt in range(20):
            try:
                self._bind(devices)
                break
            except OSError:  # port, adreslerden birinde başka bir programda: yenisini dene
                self.close()
                if attempt == 19:
                    raise
        for sock, d in zip(self._socks, devices):
            threading.Thread(target=self._serve, args=(sock, d), daemon=True).start()

    def _bind(self, devices: list[SimDevice]) -> None:
        self.port, self._socks = 0, []
        for d in devices:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._socks.append(sock)
            sock.bind((min(d.running.addresses), self.port))
            self.port = sock.getsockname()[1]

    @staticmethod
    def _serve(sock: socket.socket, d: SimDevice) -> None:
        while True:
            try:
                data, addr = sock.recvfrom(4096)
                if reply := answer(d, data):
                    sock.sendto(reply, addr)
            except ConnectionResetError:
                continue
            except OSError:
                return

    def close(self) -> None:
        for x in self._socks:
            x.close()


