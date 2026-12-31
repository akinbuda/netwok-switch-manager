"""Müşteriye verilecek ağ raporu (PDF ve Excel). Şifre, topluluk adı ve ham yapılandırma içermez."""
from __future__ import annotations

import io
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Optional, Sequence

from ..core.errors import Unsupported
from ..core.logging_setup import log
from ..core.models import STATUS_LABELS, Device, DeviceState, Neighbor, Port, PortMode, Status
from ..core.paths import RESOURCE_ROOT
from ..drivers.base import ranges
from ..drivers.features import ABOUT
from ..drivers.registry import Registry
from . import sheets
from .topology import Item, Map, TopologyService, build

LOGO = "logo.png"
FONTS = RESOURCE_ROOT / "app" / "web" / "static" / "fonts"
POE = {"delivering": "Güç veriyor", "searching": "Açık", "off": "Kapalı", "fault": "Sorunlu"}
KIND = {PortMode.ACCESS: "Access", PortMode.TRUNK: "Trunk", PortMode.HYBRID: "Varsayılan"}
DEVICES = ["Switch", "Yer", "IP adresi", "Marka", "Model", "Seri no", "Yazılım", "Durum"]
PORTS = ["Switch", "Port", "Bağlantı", "Hız", "Tür", "VLAN", "Etiketli VLAN", "PoE", "Açıklama", "Karşı uç"]
VLANS = ["Switch", "VLAN", "Ad", "Etiketsiz portlar", "Etiketli portlar"]
LINKS = ["Switch", "Portlar", "Karşı switch", "Karşı IP"]


@dataclass
class Report:
    title: str
    company: str
    items: list[Item]
    map: Map
    logo: Optional[Path] = None
    at: datetime = field(default_factory=datetime.now)


# --- satırlar -----------------------------------------------------------------------
def _link(p: Port) -> str:
    return "Kapatılmış" if not p.enabled else "Bağlı" if p.link else "Boş" if p.link is False else "Bilinmiyor"


def _far(p: Port, near: Sequence[Neighbor]) -> str:
    return ", ".join(dict.fromkeys(n.name or n.ip for n in near if n.port == p.name and not n.endpoint and (n.name or n.ip)))


def device_rows(r: Report, reg: Registry) -> list[list[str]]:
    out = []
    for d, _, _, err in r.items:
        p = reg.profiles.get(d.profile_id)
        out.append([d.name, d.site, d.host, p.vendor if p else "", d.model, d.serial_no, d.version, "Okundu" if d.status is Status.CONNECTED else STATUS_LABELS[d.status]])
    return out


def port_rows(d: Device, st: DeviceState, near: Sequence[Neighbor]) -> list[list[str]]:
    out = []
    for p in st.ports.values():
        poe = st.poe.get(p.name)
        watt = f" {poe.watts:.1f} W".replace(".", ",") if poe and poe.watts and poe.status == "delivering" else ""
        out.append([d.name, p.name, _link(p), p.speed if p.link else "", KIND[p.mode], str(p.pvid or ""), ranges(p.tagged, ", ", "-"),
                    POE.get(poe.status, "") + watt if poe else "", p.description, _far(p, near)])
    return out


def vlan_rows(d: Device, st: DeviceState) -> list[list[str]]:
    from ..web.manage import span

    return [[d.name, str(v.id), v.name, span(p.name for p in st.links() if p.pvid == v.id), span(p.name for p in st.links() if v.id in p.tagged)]
            for v in sorted(st.vlans.values(), key=lambda v: v.id)]


def link_rows(m: Map) -> list[list[str]]:
    return [[m.node(k.a).name, k.text, m.node(k.b).name, m.node(k.b).ip] for k in m.links]


def to_xlsx(r: Report, reg: Registry) -> bytes:
    ports, vlans = [], []
    for d, st, near, _ in r.items:
        if st:
            ports += port_rows(d, st, near)
            vlans += vlan_rows(d, st)
    return sheets.workbook([("Switch'ler", DEVICES, device_rows(r, reg)), ("Portlar", PORTS, ports), ("VLAN'lar", VLANS, vlans), ("Bağlantılar", LINKS, link_rows(r.map))])


# --- logo --------------------------------------------------------------------------------
def save_logo(folder: Path, data: bytes) -> None:
    """Resmi açıp yeniden yazar: bozuk dosya raporu durdurmasın, içindeki ek bilgiler (konum gibi) taşınmasın."""
    from PIL import Image, UnidentifiedImageError

    if len(data) > 5_000_000:
        raise Unsupported("Logo dosyası çok büyük (en çok 5 MB).")
    try:
        with Image.open(io.BytesIO(data), formats=("PNG", "JPEG", "WEBP", "BMP", "GIF")) as im:
            if im.width * im.height > 40_000_000:
                raise Unsupported("Logo çok büyük.", hint="En çok 40 megapiksel olabilir.")
            clear = im.mode in ("RGBA", "LA") or "transparency" in im.info
            out = im.convert("RGBA" if clear else "RGB")
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError, Image.DecompressionBombError) as e:
        raise Unsupported("Dosya resim olarak açılamadı.", hint="PNG veya JPG dosyası seçin.") from e
    out.thumbnail((1000, 420))
    tmp = folder / "logo.tmp"
    out.save(tmp, "PNG")
    tmp.replace(folder / LOGO)


# --- PDF -------------------------------------------------------------------------------
INK, SOFT, LINE, BLUE = (12, 18, 32), (86, 96, 119), (221, 226, 235), (31, 85, 240)


def to_pdf(r: Report, reg: Registry) -> bytes:
    from fpdf import FPDF
    from fpdf.enums import TableBordersLayout, TableCellFillMode
    from fpdf.fonts import FontFace

    class Doc(FPDF):
        def footer(self) -> None:
            self.set_y(-13)
            self.set_font("Rapor", size=8)
            self.set_text_color(*SOFT)
            self.cell(0, 5, r.title, align="L")
            self.set_y(-13)
            self.cell(0, 5, f"{self.page_no()} / {{nb}}", align="R")

    pdf = Doc(format="A4")
    pdf.set_margins(14, 14)
    pdf.set_auto_page_break(True, 18)
    pdf.add_font("Rapor", "", str(FONTS / "rapor-Regular.ttf"))
    pdf.add_font("Rapor", "B", str(FONTS / "rapor-Bold.ttf"))
    pdf.set_title(r.title)
    pdf.set_creator("Switch Aracı")
    pdf.set_creation_date(r.at.astimezone())
    known = {chr(c) for c in pdf.fonts["rapor"].cmap} if hasattr(pdf.fonts["rapor"], "cmap") else None

    def t(text: Any) -> str:
        """Cihazdan gelen metinde yazı tipinde olmayan karakter raporu bozmasın."""
        s = "".join(c if c >= " " else " " for c in str(text))
        return "".join(c if c in known or c == " " else "?" for c in s) if known else s

    def text(value: str, size: float, bold: bool = False, color: tuple[int, int, int] = INK, gap: float = 1) -> None:
        pdf.set_font("Rapor", "B" if bold else "", size)
        pdf.set_text_color(*color)
        pdf.multi_cell(0, size * 0.48, t(value), align="L", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(gap)

    def table(head: Sequence[str], rows: Sequence[Sequence[str]], widths: Sequence[int]) -> None:
        pdf.set_font("Rapor", size=8)
        pdf.set_text_color(*INK)
        pdf.set_draw_color(*LINE)
        with pdf.table(col_widths=tuple(widths), text_align="LEFT", line_height=4.4, padding=(1.1, 1.4), borders_layout=TableBordersLayout.HORIZONTAL_LINES,
                       cell_fill_mode=TableCellFillMode.NONE, headings_style=FontFace(emphasis="BOLD", color=SOFT)) as tb:
            for row in (head, *rows):
                line = tb.row()
                for c in row:
                    line.cell(t(c))
        pdf.ln(5)

    pdf.add_page()
    pdf.set_fill_color(*BLUE)
    if r.logo and r.logo.is_file():
        pdf.image(str(r.logo), x=196 - 48, y=12, w=48, h=20, keep_aspect_ratio=True)
    pdf.rect(14, 14, 18, 1.6, style="F")
    pdf.set_fill_color(255, 255, 255)
    pdf.ln(7)
    if r.logo and r.logo.is_file():
        pdf.set_right_margin(66)  # uzun başlık logonun üstüne binmesin
    text(r.title, 24, True, gap=2)
    pdf.set_right_margin(14)
    if r.logo and r.logo.is_file():
        pdf.set_y(max(pdf.get_y(), 35))
    text(" · ".join(x for x in (r.company, r.at.strftime("%d.%m.%Y %H:%M")) if x), 10.5, color=SOFT, gap=7)
    read = [(d, st) for d, st, _, _ in r.items if st]
    ports = [p for _, st in read for p in st.ports.values()]
    pdf.set_draw_color(*LINE)
    y = pdf.get_y()
    for i, (num, name) in enumerate([(len(r.items), "switch"), (len(ports), "port"), (sum(bool(p.link) for p in ports), "bağlı port"), (len({v for _, st in read for v in st.vlans}), "VLAN")]):
        pdf.set_xy(14 + i * 45.5, y)
        pdf.set_font("Rapor", "B", 20)
        pdf.set_text_color(*INK)
        pdf.cell(44, 9, str(num), new_x="LEFT", new_y="NEXT")
        pdf.set_font("Rapor", "", 9)
        pdf.set_text_color(*SOFT)
        pdf.cell(44, 5, name)
    pdf.set_xy(14, y + 22)
    text("Switch'ler", 14, True, gap=2)
    table(DEVICES[:6] + ["Durum"], [[*x[:6], x[7]] for x in device_rows(r, reg)], (30, 24, 26, 20, 34, 28, 22))
    if r.map.links:
        text("Switch'ler arası bağlantılar", 14, True, gap=2)
        table(LINKS, link_rows(r.map), (40, 62, 46, 30))
    for d, st, near, _ in r.items:
        if st is None:
            continue  # ilk sayfadaki tabloda nedeniyle birlikte yazar
        pdf.add_page()
        text(d.name, 18, True, gap=1.5)
        prof = reg.profiles.get(d.profile_id)
        text(" · ".join(x for x in (d.site, prof.label if prof else "", d.model, d.host) if x), 9.5, color=SOFT, gap=3)
        facts = [("Cihaz adı", st.facts.hostname), ("Yazılım", st.facts.version), ("Seri no", st.facts.serial), ("MAC adresi", st.facts.mac), ("Ağ geçidi", st.gateway or ""),
                 ("Açık korumalar", ", ".join(ABOUT[k].title for k, v in st.features.items() if v == "on" and k in ABOUT)),
                 ("Sahte DHCP koruması", {"on": "Açık", "off": "Kapalı"}.get(st.dhcp_guard, ""))]
        for k, v in facts:
            if v:
                pdf.set_font("Rapor", "", 9)
                pdf.set_text_color(*SOFT)
                pdf.cell(42, 5, k)
                pdf.set_text_color(*INK)
                pdf.multi_cell(0, 5, t(v), align="L", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(4)
        if vl := vlan_rows(d, st):
            text("VLAN'lar", 12, True, gap=1.5)
            table(VLANS[1:], [x[1:] for x in vl], (16, 34, 70, 62))
        text("Portlar", 12, True, gap=1.5)
        table(PORTS[1:], [x[1:] for x in port_rows(d, st, near)], (22, 20, 16, 17, 12, 22, 22, 27, 24))
    return bytes(pdf.output())


# --- hazırlama işi ------------------------------------------------------------------------
@dataclass
class Job:
    total: int
    done: int = 0
    stage: str = "running"  # running | done | failed
    pdf: bytes = b""
    xlsx: bytes = b""
    title: str = ""
    missing: list[str] = field(default_factory=list)
    at: datetime = field(default_factory=datetime.now)


class ReportService:
    def __init__(self, topology: TopologyService) -> None:
        self.topology, self.devices = topology, topology.devices
        self.job: Optional[Job] = None
        self._lock = threading.Lock()

    def start(self, devices: list[Device], title: str, company: str, logo: Optional[Path] = None) -> Optional[Job]:
        with self._lock:
            if self.job and self.job.stage == "running":
                return None
            job = self.job = Job(len(devices), title=title)
        threading.Thread(target=self._run, args=(devices, company, job, logo), daemon=True, name="report").start()
        return job

    def _run(self, devices: list[Device], company: str, job: Job, logo: Optional[Path] = None) -> None:
        from concurrent.futures import ThreadPoolExecutor

        def one(d: Device) -> Item:
            live = self.devices.refresh(d) if not d.pending else self.devices.live(d.id)
            now = self.devices.store.get(d.id) or d
            near, err = self.topology.neighbors(now) if live.state and not live.error else ([], "Okunamadı")
            job.done += 1
            return now, None if live.error else live.state, near, err

        try:
            with ThreadPoolExecutor(4) as ex:
                items = list(ex.map(one, devices))
            r = Report(job.title, company, items, build(items), logo)
            job.missing = [d.name for d, st, _, _ in items if st is None]
            job.xlsx, job.pdf = to_xlsx(r, self.devices.registry), to_pdf(r, self.devices.registry)
            job.stage = "done"
            log.info("Rapor hazır: %d switch, %d okunamadı", len(items), len(job.missing))
        except Exception:
            log.exception("Rapor")
            job.stage = "failed"
