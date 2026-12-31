"""Teşhis tablolarını (MAC, komşu, hata sayacı) profildeki kurallarla okur."""
from __future__ import annotations

import re
from typing import Iterator, Optional, Sequence

from ..core.models import DeviceState, Diag, MacEntry, Neighbor, Poe, PortErrors
from ..core.names import MAC, PortNames, mac_hex, mac_norm
from ..transport.session import CliSession
from .base import SwitchDriver, render_lines
from .profile import TableSpec

SECTIONS = ("macs", "neighbors", "errors")


def records(spec: TableSpec, text: str) -> Iterator[dict[str, str]]:
    if spec.split:
        starts = list(re.finditer(spec.split, text, re.M))
        for n, m in enumerate(starts):
            chunk = text[m.start() : starts[n + 1].start() if n + 1 < len(starts) else len(text)]
            rec = {k: v for k, v in m.groupdict().items() if v}
            for name, pattern in spec.fields.items():
                if f := re.search(pattern, chunk, re.M | re.I):
                    rec[name] = next((g for g in f.groups() if g), "").strip()
            yield rec
        return
    rows = [spec.row] if isinstance(spec.row, str) else spec.row
    for line in text.splitlines():
        for pattern in rows:
            if m := re.search(pattern, line, re.I):
                yield {k: v.strip() for k, v in m.groupdict().items() if v}
                break


def _number(text: Optional[str]) -> Optional[int]:
    digits = re.sub(r"\D", "", text or "")
    return int(digits) if digits else None


class DiagReader:
    def __init__(self, driver: SwitchDriver, state: DeviceState) -> None:
        self.driver, self.state = driver, state
        parse = driver.profile.parse
        self.names = PortNames(state.ports, parse.port_alias if parse else None)

    def _run(self, s: CliSession, spec: TableSpec) -> str:
        commands = [spec.command] if isinstance(spec.command, str) else spec.command
        ports = list(self.state.ports)
        text = err = ""
        for c in commands:
            cmd = render_lines(c, {"ports": f"{ports[0]}-{ports[-1]}" if ports else "1",
                                   "up": ",".join(n for n, p in self.state.ports.items() if p.link) or (ports[0] if ports else "1")})[0]
            text = s.run(cmd, timeout=120)
            err = self.driver.find_error(text[:600])
            if not err:
                return text
        raise LookupError(err)

    def port(self, text: str) -> str:
        return self.names.find(text) or re.sub(r"\s+", "", text)

    def macs(self, text: str) -> list[MacEntry]:
        spec = self.driver.profile.diag.macs
        assert spec
        vlans = {v.name.lower(): v.id for v in self.state.vlans.values() if v.name}
        out: list[MacEntry] = []
        for r in records(spec, text):
            mac = mac_norm(r.get("mac", ""))
            v = r.get("vlan", "")
            if mac and r.get("port") and r["port"].lower() not in ("cpu", "self", "system", "router", "sup-eth1"):
                out.append(MacEntry(mac=mac, vlan=int(v) if v.isdigit() else vlans.get(v.lower()), port=self.port(r["port"])))
        return out

    def neighbors(self, protocol: str, text: str) -> list[Neighbor]:
        spec = getattr(self.driver.profile.diag, protocol)
        out, last = [], ""
        for r in records(spec, text):
            last = r.get("port") or (last if spec.same_port else "")
            if not (r.get("name") or r.get("chassis") or r.get("remote_port")):
                continue
            name, chassis, remote = (_clean(r.get(k)) for k in ("name", "chassis", "remote_port"))
            pc = _is_endpoint(name, chassis, remote)
            out.append(Neighbor(port=self.port(last) if last else "", name=name.strip(". ") and name or chassis, remote_port="" if pc else remote, endpoint=pc,
                                chassis=_clean(r.get("chassis")), model=_clean(r.get("model"))[:90], ip=r.get("ip", ""), protocol=protocol.upper()))
        return out

    def errors(self, text: str) -> list[PortErrors]:
        spec = self.driver.profile.diag.errors
        assert spec
        out = []
        for r in records(spec, text):
            name = self.names.find(r.get("port", ""))
            if name and len(r) > 1:
                out.append(PortErrors(port=name, **{k: _number(r.get(k)) for k in ("rx", "crc", "tx", "drops")}))
        return out

    def traffic(self, s: CliSession) -> dict[str, tuple[int, int]]:
        """Port -> (gelen, giden) toplam bayt."""
        spec, out = self.driver.profile.diag.traffic, {}
        assert spec
        for r in records(spec, self._run(s, spec)):
            rx, tx = _number(r.get("rx")), _number(r.get("tx"))
            if (name := self.names.find(r.get("port", ""))) and rx is not None and tx is not None:
                out[name] = (rx, tx)
        return out

    def poe(self, s: CliSession) -> None:
        """Durumu state.poe içine yazar. PoE'siz model komutu reddeder; bu hata sayılmaz."""
        spec = self.driver.profile.poe
        rows: dict[str, dict[str, str]] = {}
        for n, table in enumerate(spec.tables if spec else []):
            try:
                text = self._run(s, table)
            except LookupError:
                continue
            for r in records(table, text):
                if name := self.names.find(r.get("port", "")):
                    rows.setdefault(name, {}).update(r)
            if n == 0 and spec:
                got = [re.search(p, text, re.M | re.I) if p else None for p in (spec.total, spec.used)]
                self.state.poe_budget = (_watts(got[0][1]) if got[0] else None, _watts(got[1][1]) if got[1] else None)
        self.state.poe = {k: make_poe(v) for k, v in rows.items()}

    def read(self, s: CliSession, sections: Sequence[str] = SECTIONS) -> Diag:
        d, spec = Diag(source="CLI"), self.driver.profile.diag

        def attempt(label: str, table: Optional[TableSpec], fn):  # type: ignore[no-untyped-def]
            if table is None:
                d.notes.append(f"{label}: bu profilde tanımlı değil.")
                return None
            try:
                return fn(self._run(s, table))
            except LookupError as e:
                d.notes.append(f"{label}: cihaz komutu kabul etmedi ({e}).")
                return None

        if "macs" in sections:
            d.macs = attempt("MAC tablosu", spec.macs, self.macs)
        if "neighbors" in sections:
            got = [attempt(p.upper(), t, lambda text, p=p: self.neighbors(p, text)) for p, t in (("lldp", spec.lldp), ("cdp", spec.cdp)) if t or p == "lldp"]
            if any(g is not None for g in got):
                d.neighbors = _merge([n for g in got for n in g or []])
        if "errors" in sections:
            d.errors = attempt("Hata sayaçları", spec.errors, self.errors)
        if "arp" in sections and spec.arp:
            d.arp = parse_arp(s.run(spec.arp, timeout=120))  # komut reddedilirse eşleşen satır olmaz
        return d


def parse_arp(text: str) -> dict[str, str]:
    """Her satırdaki ilk IP ile ilk MAC; markalar sütunları farklı sırayla yazar."""
    out = {}
    for ln in text.splitlines():
        ip, mac = re.search(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", ln), re.search(rf"(?<![\w:.\-])(?:{MAC})(?![\w:\-])", ln)
        if ip and mac and all(int(x) < 256 for x in ip[0].split(".")) and (m := mac_norm(mac[0])) and m not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            out[ip[0]] = m
    return out


def _is_endpoint(name: str, chassis: str, remote: str) -> bool:
    """Bilgisayarlar LLDP'de port adı yerine kendi MAC adresini yollar. ProCurve bunu "3c ..." diye kısaltır."""
    mac, sent = mac_hex(chassis), re.sub(r"[^0-9a-f]", "", remote.lower())
    if not mac_norm(chassis) or not sent or re.search(r"[g-z/]", remote, re.I):
        return False
    return mac.startswith(sent) and (len(sent) >= 6 or not name.strip(". ") or mac_norm(name) == mac_norm(chassis))


def _watts(text: Optional[str], milli: bool = False) -> Optional[float]:
    m = re.search(r"\d+(?:\.\d+)?", text or "")
    return round(float(m[0]) / (1000 if milli else 1), 1) if m else None


def make_poe(r: dict[str, str]) -> Poe:
    raw, admin = r.get("status", ""), None
    if a := r.get("admin", "").lower():
        admin = a not in ("no", "disable", "disabled", "never", "off", "false")
    if admin is False or re.search(r"disab|never", raw, re.I):
        status = "off"
    elif re.search(r"fault|error|overload|denied|deny|short|invalid", raw, re.I):
        status = "fault"
    elif re.search(r"deliver|^on\b|powered", raw, re.I):
        status = "delivering"
    else:
        status = "searching" if raw else "unknown"
    watts = _watts(r["watt"]) if "watt" in r else _watts(r.get("mw"), True)
    limit = _watts(r["limit"]) if "limit" in r else _watts(r.get("limit_mw"), True)
    return Poe(admin=admin, status=status, raw=raw, watts=watts, limit=limit, cls=r.get("cls", ""), priority=r.get("priority", "").lower())


def _clean(text: Optional[str]) -> str:
    t = " ".join((text or "").split()).strip('"')
    return "" if t.lower() in ("-", "--", "null", "not received", "not advertised", "- not advertised", "not-advertised", "none") else t


def _merge(items: list[Neighbor]) -> list[Neighbor]:
    """Aynı komşu hem LLDP hem CDP ile görülüyorsa tek satır."""
    out: list[Neighbor] = []
    for n in items:
        short = n.name.split(".")[0].lower()
        twin = next((o for o in out if o.port == n.port and o.protocol != n.protocol and o.name.split(".")[0].lower() == short), None)
        if twin:
            twin.protocol, twin.ip, twin.model, twin.chassis = f"{twin.protocol}, {n.protocol}", twin.ip or n.ip, twin.model or n.model, twin.chassis or n.chassis
        else:
            out.append(n)
    return out
