"""CSV / Excel: envanter ve port listesi dışa aktarma, port listesi içe aktarma."""
from __future__ import annotations

import csv
import io
import re
import zipfile
from dataclasses import dataclass, field
from typing import Iterable, Optional, Sequence

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from pydantic import ValidationError

from ..core.errors import Unsupported
from ..core.intents import Intent, PortAccess, PortDescription, PortTrunk
from ..core.models import PROTOCOL_LABELS, STATUS_LABELS, Device, DeviceState, PortMode
from ..core.names import PortNames
from ..drivers.base import parse_vlan_ids, ranges
from ..drivers.registry import Registry

INVENTORY = ["Ad", "Müşteri / şube", "Cihaz adı", "IP adresi", "Marka", "Model", "Seri no", "Yazılım sürümü", "MAC adresi", "Bağlantı", "Durum", "Son bağlantı"]
PORTS = ["Cihaz", "Port", "Açıklama", "VLAN", "Etiketli VLAN"]
MAX_ROWS, MAX_BYTES = 10000, 5_000_000


def inventory(devices: Iterable[Device], registry: Registry) -> list[list[str]]:
    out = []
    for d in devices:
        p = registry.profiles.get(d.profile_id)
        out.append([d.name, d.site, d.hostname, d.host, p.vendor if p else "", d.model, d.serial_no, d.version, d.mac,
                    PROTOCOL_LABELS[d.protocol], STATUS_LABELS[d.status],
                    d.last_seen.strftime("%d.%m.%Y %H:%M") if d.last_seen else ""])
    return out


def port_rows(items: Iterable[tuple[Device, DeviceState]]) -> list[list[str]]:
    out = []
    for d, st in items:
        for p in st.ports.values():
            basic = not p.special and p.mode is not PortMode.HYBRID
            out.append([d.name, p.name, p.description, str(p.pvid or "") if basic else "", ranges(p.tagged, ",", "-") if basic else ""])
    return out


def _plain(cell: str) -> str:
    """Excel'in formül sanacağı metni etkisizleştirir (cihaz adı dışarıdan gelebilir)."""
    return "'" + cell if cell[:1] in ("=", "+", "@", "\t") or re.match(r"^-[^\d]", cell) else cell


def to_csv(header: Sequence[str], rows: Iterable[Sequence[str]]) -> bytes:
    """Türkçe Excel'in çift tıklamayla doğru açması için ';' ve BOM."""
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow(header)
    w.writerows([_plain(c) for c in r] for r in rows)
    return b"\xef\xbb\xbf" + buf.getvalue().encode()


def to_xlsx(title: str, header: Sequence[str], rows: Sequence[Sequence[str]]) -> bytes:
    return workbook([(title, header, rows)])


def workbook(pages: Sequence[tuple[str, Sequence[str], Sequence[Sequence[str]]]]) -> bytes:
    """Bütün hücreler metindir: Excel 1/0/5 portunu tarihe, 10,20'yi ondalığa çevirmesin."""
    wb = Workbook()
    wb.remove(wb.active)
    for title, header, rows in pages:
        ws = wb.create_sheet(title)
        ws.append(list(header))
        for r in rows:
            ws.append([re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", c) for c in r])
        for row in ws.iter_rows():
            for c in row:
                c.number_format, c.data_type = "@", "s"
                c.alignment = Alignment(vertical="top")
        for c in ws[1]:
            c.font, c.fill = Font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="0B5C6B")
        for n, name in enumerate(header):
            width = max([len(name), *(len(r[n]) for r in rows[:500])])
            ws.column_dimensions[get_column_letter(n + 1)].width = min(max(width + 3, 10), 50)
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


# --- içe aktarma ------------------------------------------------------------------
_TR = str.maketrans("çğıöşüÇĞİÖŞÜâîûÂÎÛ", "cgiosuCGIOSUaiuAIU")
_COLUMNS = {"cihaz": "device", "ad": "device", "device": "device", "ip": "device", "ipadresi": "device", "switch": "device", "port": "port", "arayuz": "port",
            "interface": "port", "aciklama": "text", "description": "text", "portaciklamasi": "text", "vlan": "vlan", "etiketsizvlan": "vlan", "accessvlan": "vlan",
            "etiketlivlan": "tagged", "etiketli": "tagged", "etiketlivlanlar": "tagged", "taggedvlan": "tagged", "tagged": "tagged", "trunkvlan": "tagged"}


@dataclass
class PortRow:
    line: int
    port: str
    text: Optional[str]
    """None: dokunma, '': açıklamayı sil."""
    vlan: Optional[int]
    tagged: Optional[list[int]]


@dataclass
class Sheet:
    rows: dict[str, list[PortRow]] = field(default_factory=dict)  # cihaz id -> satırlar
    errors: list[str] = field(default_factory=list)


def read_table(name: str, data: bytes) -> list[list[str]]:
    if len(data) > MAX_BYTES:
        raise Unsupported("Dosya çok büyük (en çok 5 MB).")
    try:
        if data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                if sum(i.file_size for i in z.infolist()) > MAX_BYTES * 20:
                    raise Unsupported("Dosya açılamayacak kadar büyük.")
            ws = load_workbook(io.BytesIO(data), read_only=True, data_only=True).worksheets[0]
            rows = []
            for r in ws.iter_rows(values_only=True, max_col=30, max_row=MAX_ROWS + 1):
                rows.append([_cell(c) for c in r])
            return rows
        if data[:4] == b"\xd0\xcf\x11\xe0":
            raise Unsupported("Eski Excel biçimi (.xls) okunamıyor.", hint="Dosyayı .xlsx veya CSV olarak kaydedin.")
        for enc in ("utf-8-sig", "cp1254"):
            try:
                text = data.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        else:
            raise Unsupported("Dosyanın karakter kodlaması tanınmadı.", hint="UTF-8 CSV veya Excel (.xlsx) kullanın.")
        first = text.lstrip().split("\n", 1)[0]
        delimiter = max(";,\t", key=first.count)
        return [[c.strip() for c in r] for r in csv.reader(io.StringIO(text), delimiter=delimiter)][: MAX_ROWS + 1]
    except (zipfile.BadZipFile, KeyError, ValueError, csv.Error, IndexError) as e:
        raise Unsupported(f"{name} okunamadı.", hint="Dışa aktarılan Excel şablonunu doldurup yükleyin.") from e


def _cell(v: object) -> str:
    if v is None:
        return ""
    if hasattr(v, "strftime"):
        return f"tarih:{v}"  # Excel port adını tarihe çevirmiş
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v).strip()


def parse_ports(table: list[list[str]], devices: Sequence[Device]) -> Sheet:
    """Tek bir hatalı satır bile varsa çağıran taraf hiçbir şey uygulamamalıdır."""
    sheet = Sheet()
    table = [r for r in ([n + 1, *r] for n, r in enumerate(table)) if any(r[1:])]  # type: ignore[misc]
    if not table:
        sheet.errors.append("Dosya boş.")
        return sheet
    keys = [_COLUMNS.get(re.sub(r"[^a-z]", "", str(c).translate(_TR).lower()), "") for c in table[0][1:]]
    if "device" not in keys or "port" not in keys:
        sheet.errors.append("İlk satırda en az 'Cihaz' ve 'Port' sütun başlıkları olmalı.")
        return sheet
    known: dict[str, list[Device]] = {}
    for d in devices:
        for k in {d.name.lower(), d.host.lower()}:
            known.setdefault(k, []).append(d)
    seen: dict[tuple[str, str], int] = {}
    for line, *cells in table[1:]:
        v = {k: str(cells[n]) for n, k in enumerate(keys) if k and n < len(cells) and cells[n]}
        if set(v) <= {"device", "port"}:
            continue  # bu satırda değişiklik istenmemiş
        who = known.get(v.get("device", "").lower(), [])
        if len(who) != 1:
            sheet.errors.append(f"Satır {line}: '{v.get('device', '')}' " + ("birden çok cihazla eşleşiyor, IP adresini yazın." if who else "adında veya IP'sinde kayıtlı cihaz yok."))
            continue
        port = v.get("port", "")
        if not port or port.startswith("tarih:") or re.fullmatch(r"\d{1,2}\.\d{1,2}\.\d{2,4}|\d{1,2}\.(?:Oca|Şub|Mar|Nis|May|Haz|Tem|Ağu|Eyl|Eki|Kas|Ara)", port):
            sheet.errors.append(f"Satır {line}: port adı {'boş' if not port else 'Excel tarafından tarihe çevrilmiş'}. Port sütununu Metin biçiminde yazın.")
            continue
        if (at := seen.setdefault((who[0].id, port.lower()), line)) != line:  # type: ignore[arg-type]
            sheet.errors.append(f"Satır {line}: {port} portu {at}. satırda da var.")
            continue
        text = v.get("text")
        if text is not None:
            text = "" if text == "-" else text.lstrip("'").translate(_TR)
        vlan, tagged = None, None
        if raw := v.get("vlan"):
            if not re.fullmatch(r"\d{1,4}", raw) or not 1 <= int(raw) <= 4094:
                sheet.errors.append(f"Satır {line}: VLAN '{raw}' 1-4094 arasında tek bir sayı olmalı.")
                continue
            vlan = int(raw)
        if raw := v.get("tagged"):
            if not re.fullmatch(r"\s*\d{1,4}(?:\s*-\s*\d{1,4})?(?:[\s,;]+\d{1,4}(?:\s*-\s*\d{1,4})?)*\s*", raw):
                sheet.errors.append(f"Satır {line}: etiketli VLAN '{raw}' okunamadı. Örnek: 10,20,30-35")
                continue
            tagged = sorted(parse_vlan_ids(raw.replace(";", ",")))
        sheet.rows.setdefault(who[0].id, []).append(PortRow(line, port, text, vlan, tagged))  # type: ignore[arg-type]
    if not sheet.rows and not sheet.errors:
        sheet.errors.append("Dosyada değişiklik yok: açıklama ve VLAN sütunları boş.")
    return sheet


def intents_for(rows: Sequence[PortRow], state: DeviceState) -> list[Intent]:
    names = PortNames(state.ports)
    out: list[Intent] = []
    for r in rows:
        port = names.find(r.port)
        if port is None:
            raise Unsupported(f"Satır {r.line}: cihazda '{r.port}' portu yok.")
        try:
            if r.tagged:
                out.append(PortTrunk(port=port, native=r.vlan or state.ports[port].pvid or 1, tagged=r.tagged))
            elif r.vlan:
                out.append(PortAccess(port=port, vlan=r.vlan))
            if r.text is not None:
                out.append(PortDescription(port=port, text=r.text))
        except ValidationError as e:
            raise Unsupported(f"Satır {r.line}: {e.errors()[0]['msg'].removeprefix('Value error, ')}") from None
    return out
