"""Tüm sürücülerin ortak davranışı: oku, komut üret, uygula, kaydet."""
from __future__ import annotations

import re
from abc import ABC, abstractmethod
from ipaddress import IPv4Network
from typing import Any, Callable, Iterable, Mapping, Sequence

from jinja2 import StrictUndefined
from jinja2.sandbox import SandboxedEnvironment

from netmiko.exceptions import ReadException

from ..core.errors import CommandRejected, ProfileError, ReadTimeoutError, SaveError, Unsupported, VendorMismatch
from ..core.extras import EXTRAS
from ..core.intents import Intent
from ..core.logging_setup import log
from ..core.names import PortNames, mac_norm
from ..core.models import ApplyResult, Community, DeviceState, Facts, Group, Port, PortMode, Vlan
from ..transport.session import CliSession
from .extras import context as extra_context_of, project as project_extra, read_extras, verify as verify_extra
from .features import ABOUT, members, read_features
from .profile import Profile, resolve_options


def ranges(ids: Iterable[int], sep: str, to: str) -> str:
    """[1,2,3,7] -> '1-3,7' (sep=',' to='-') veya '1 to 3 7' (sep=' ' to=' to ')."""
    out: list[str] = []
    seq = sorted(set(ids))
    i = 0
    while i < len(seq):
        j = i
        while j + 1 < len(seq) and seq[j + 1] == seq[j] + 1:
            j += 1
        out.append(str(seq[i]) if i == j else f"{seq[i]}{to}{seq[j]}")
        i = j + 1
    return sep.join(out)


def parse_vlan_ids(text: str) -> set[int]:
    """'10 20 to 22', '10,20-22' -> {10,20,21,22}; sayı olmayan parçalar atlanır."""
    out: set[int] = set()
    for part in re.split(r"[,\s]+", re.sub(r"\s*(?:\bto\b|-)\s*", "-", text.strip())):
        if m := re.fullmatch(r"(\d+)(?:-(\d+))?", part):
            lo, hi = int(m[1]), int(m[2] or m[1])
            out.update(range(max(lo, 1), min(hi, 4094) + 1))
    return out


def prefix_len(mask: str) -> int:
    """'255.255.255.0' veya '24' -> 24"""
    return int(mask) if mask.isdigit() else IPv4Network(f"0.0.0.0/{mask}").prefixlen


_env = SandboxedEnvironment(undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
_env.filters["dash"] = lambda ids: ranges(ids, ",", "-")
_env.filters["spaced"] = lambda port: re.sub(r"(?<=[A-Za-z])(?=\d)", " ", port, count=1)
_env.filters["to"] = lambda ids: ranges(ids, " ", " to ")


def render_lines(template: str, ctx: Mapping[str, Any]) -> list[str]:
    try:
        text = _env.from_string(template).render(**ctx)
    except Unsupported:
        raise
    except Exception as e:  # şablon yazarı hatası (jinja2'nin birçok hata türü var)
        raise ProfileError(f"Komut şablonu işlenemedi: {e}") from e
    return [ln.strip() for ln in text.splitlines() if ln.strip()]


class SwitchDriver(ABC):
    def __init__(self, profile: Profile, overrides: Mapping[str, str] | None = None) -> None:
        self.profile = profile
        self.overrides = dict(overrides or {})

    # --- okuma -----------------------------------------------------------
    def read_state(self, s: CliSession) -> DeviceState:
        self.check_vendor(s)
        text = "\n".join(s.run(c) for c in self.profile.facts.commands)
        state = self._read(s, text)
        f = self.profile.facts
        for name in ("hostname", "model", "version", "serial", "mac"):
            pattern = getattr(f, name)
            m = pattern and (re.search(pattern, text, re.M) or re.search(pattern, state.config, re.M))
            if m:
                setattr(state.facts, name, m[1].strip().strip('"'))
        state.facts.mac = mac_norm(state.facts.mac)
        for c in self.profile.combo:
            if re.search(c.model, state.facts.model, re.I):
                lo, _, hi = c.ports.partition("-")
                for n in range(int(lo), int(hi or lo) + 1):
                    if p := state.ports.get(str(n)):
                        p.combo = True
        for p in state.ports.values():
            if not p.combo:
                p.media = ""
        state.features = read_features(self.profile, state)
        self._accounts(state)
        self._guards(state)
        state.extras = read_extras(self.profile, state)
        if self.profile.poe and state.ports:
            from .diag import DiagReader  # diag bu modülü kullanır
            DiagReader(self, state).poe(s)
        if not state.ports:
            state.warnings.append("Port listesi okunamadı; bu model/sürümün çıktısı profille uyuşmuyor olabilir.")
        return state

    def check_vendor(self, s: CliSession) -> None:
        d = self.profile.detect
        if d and not re.search(d.regex, s.run(d.command), re.I | re.M):
            raise VendorMismatch(f"'{d.command}' çıktısında {self.profile.vendor} izine rastlanmadı.")

    def read_links(self, s: CliSession, state: DeviceState) -> DeviceState:
        """Yalnızca bağlantı, hız ve PoE'yi tazeler; yapılandırma yeniden okunmaz."""
        new = state.model_copy(deep=True)
        self._links(s, new)
        if self.profile.poe and new.poe:
            from .diag import DiagReader
            DiagReader(self, new).poe(s)
        return new

    def _links(self, s: CliSession, state: DeviceState) -> None:
        raise Unsupported(f"{self.profile.label} için canlı izleme tanımlı değil.")

    def parse_backup(self, text: str, now: DeviceState) -> DeviceState:
        """Yedek metninden durum çıkarır. Port adları şu anki cihazdan alınır."""
        st = self._parse_backup(text, now)
        st.config = text
        if m := re.search(r'^\s*(?:hostname|sysname|config snmp system_name|set system host-name)\s+"?([^"\s]+)', text, re.M):
            st.facts.hostname = m[1]
        st.features = read_features(self.profile, st)
        self._accounts(st)
        self._guards(st)
        st.extras = read_extras(self.profile, st)
        return st

    def _guards(self, st: DeviceState) -> None:
        """Port güvenliği ve DHCP koruması."""
        from .block import split_blocks
        from .vlan_centric import expand_ports
        g, names = self.profile.guard, PortNames(st.ports, self.profile.parse.port_alias if self.profile.parse else None)
        order, trusted = [*st.ports, *st.groups], set()
        lag = {re.sub(r"\s", "", n).lower(): n for n in st.groups}

        def listed(text: str) -> list[str]:
            return [x for part in text.split(",") if (x := names.find(part) or lag.get(part.lower()))] or expand_ports(text, order)

        for head, body in split_blocks(st.config):
            for ln in (head, *body):
                if g.port_line and (m := re.search(g.port_line, ln, re.I)):
                    for n in listed(m["ports"]):
                        if n in st.ports:
                            st.ports[n].secure = int(m["max"])
                if g.trust_line and (m := re.search(g.trust_line, ln, re.I)):
                    trusted |= set(listed(m["ports"]))
            if not (h := re.match(r"interface (.+)", head, re.I)):
                continue
            name = lag.get(re.sub(r"\s", "", h[1]).lower()) or names.find(h[1])
            if name is None:
                continue
            if g.trust and any(re.search(g.trust, ln, re.I) for ln in body):
                trusted.add(name)
            if name in st.ports and g.port_on and any(re.search(g.port_on, ln, re.I) for ln in body):
                st.ports[name].secure = next((int(m[1]) for ln in body if g.port_max and (m := re.search(g.port_max, ln, re.I))), 1)
        if g.dhcp_on and st.config.strip():
            st.dhcp_guard = "on" if re.search(g.dhcp_on, st.config, re.M | re.I) else "off"
            if g.blocked and st.dhcp_guard == "on":
                trusted = set(st.ports) - trusted
            st.dhcp_trusted = [n for n in order if n in trusted]

    def _accounts(self, st: DeviceState) -> None:
        a = self.profile.accounts
        if a.users:
            st.users = list(dict.fromkeys(m[1].strip('"') for m in re.finditer(a.users, st.config, re.M)))
        if a.snmp:
            st.snmp = [Community(name="" if m.groupdict().get("cipher") else m["name"].strip('"'), write=bool(re.search(a.snmp_write, m[0].replace(m["name"], " "), re.I)))
                       for m in re.finditer(a.snmp, st.config, re.M | re.I)]

    def _parse_backup(self, text: str, now: DeviceState) -> DeviceState:
        raise Unsupported(f"{self.profile.label} için geri yükleme desteklenmiyor.")

    @abstractmethod
    def _read(self, s: CliSession, facts_text: str) -> DeviceState: ...

    # --- komut üretme (cihaza dokunmaz) ------------------------------------
    def options(self, state: DeviceState) -> dict[str, str]:
        return {k: r.value for k, r in resolve_options(self.profile, state.facts, state.config, self.overrides).items()}

    def render(self, intent: Intent, state: DeviceState) -> list[str]:
        """Yalnızca ayar komutları. Kip giriş/çıkışı için plan() kullanın."""
        if self.profile.read_only:
            raise Unsupported(f"{self.profile.label} salt okunur desteklenir.", hint="Bu markada okuma, yedek ve teşhis yapılır; ayar değiştirilmez.")
        if intent.kind in ("raw", "unrestrict", "restore"):
            return list(intent.lines)
        if intent.kind == "feature":
            spec = next((f for f in self.profile.features if f.id == intent.feature), None)
            if spec is None:
                raise Unsupported(f"{self.profile.label} için {ABOUT[intent.feature].title} komutu tanımlı değil.")
            names = members(state)
            nums = [int(n) for n in names if n.isdigit()]
            return render_lines(spec.enable if intent.enabled else spec.disable, {
                "opt": self.options(state), "ports": names, "vlans": sorted(state.vlans),
                "port_range": ranges(nums, ",", "-") if len(nums) == len(names) else ",".join(names)})
        if intent.kind == "extra":
            extra = self.profile.extras.get(intent.what)
            if extra is None:
                raise Unsupported(f"{self.profile.label} için {EXTRAS[intent.what].title} desteklenmiyor.")
            verify_extra(self.profile, state, intent.what, intent.values, intent.remove)
            ctx = extra_context_of(state, intent.what, intent.values, intent.remove) | {"opt": self.options(state), "state": state, "secret": intent.secret.get_secret_value()} | self.extra_context(state)
            return render_lines(extra.remove if intent.remove else extra.add, ctx)
        template = self.profile.commands.get(intent.kind)
        if template is None:
            raise Unsupported(f"{self.profile.label} profili bu işlemi desteklemiyor.")
        return self._render_text(template, intent, state)

    def _render_text(self, template: str, intent: Intent, state: DeviceState) -> list[str]:
        ctx: dict[str, Any] = {**intent.model_dump(), "opt": self.options(state), "state": state}
        if intent.kind == "user":
            ctx["password"] = intent.password.get_secret_value()
        if intent.kind == "mgmt_ip":
            a = intent.address
            old = state.svis.get(intent.vlan, [])
            same = str(a) in old
            ctx |= {"ip": str(a.ip), "mask": str(a.netmask), "prefix": a.network.prefixlen, "gateway": str(intent.gateway or ""),
                    "old_gateway": state.gateway, "same_ip": same,
                    # Birden çok adres varsa hangisinin eski olduğu belirsizdir; hiçbiri silinmez.
                    "old_ips": old if len(old) == 1 and not same else []}
        port_name = getattr(intent, "port", None)
        if port_name is not None:
            cur = state.find(port_name)
            if cur is None:
                raise Unsupported(f"Cihazda '{port_name}' portu yok.")
            if cur.special and intent.kind in ("port_access", "port_trunk"):
                raise Unsupported(f"{port_name} özel yapılandırmaya sahip ({cur.special}); VLAN ayarı otomatik değiştirilmez.")
            ctx["cur"] = cur
        if intent.kind == "dhcp_guard":
            for n in intent.trusted:
                if state.find(n) is None:
                    raise Unsupported(f"Cihazda '{n}' portu yok.")
            members = {m for g in state.groups.values() for m in g.members}
            rest = [n for n in state.ports if n not in intent.trusted and not (n in members and any(n in g.members and g.name in intent.trusted for g in state.groups.values()))]
            ctx |= {"vlans": sorted(v for v in state.vlans if not 1002 <= v <= 1005), "trust_add": [n for n in intent.trusted if n not in state.dhcp_trusted],
                    "trust_del": [n for n in state.dhcp_trusted if n not in intent.trusted], "untrusted": rest}
        if intent.kind in ("lag_create", "lag_delete"):
            ctx |= self._lag_context(intent, state)
        self._check_vlans(intent, state)
        if intent.kind == "port_trunk":
            ctx |= self._trunk_delta(intent, ctx["cur"])
        ctx |= self.extra_context(state)
        return render_lines(template, ctx)

    @staticmethod
    def _lag_context(intent: Any, state: DeviceState) -> dict[str, Any]:
        if intent.kind == "lag_delete":
            g = state.groups.get(intent.name)
            if g is None:
                raise Unsupported(f"Cihazda {intent.name} grubu yok.")
            names, num = g.members, g.num
        else:
            names, num = intent.ports, intent.group
            if any(g.num == num for g in state.groups.values()):
                raise Unsupported(f"Port grubu {num} zaten var.")
            for n in names:
                p = state.ports.get(n)
                if p is None:
                    raise Unsupported(f"Cihazda '{n}' portu yok.")
                if p.special:
                    raise Unsupported(f"{n} zaten bir grupta veya özel ayarlı ({p.special}).")
        return {"group": num, "ports": [state.ports[n] for n in names if n in state.ports], "port_list": ",".join(names)}

    @staticmethod
    def _check_vlans(intent: Intent, state: DeviceState) -> None:
        if intent.kind == "vlan_create":
            clash = next((v for v in state.vlans.values() if v.name.lower() == intent.name.lower() and v.id != intent.vlan), None)
            if clash:
                raise Unsupported(f"'{intent.name}' adı zaten VLAN {clash.id} için kullanılıyor.")
            return
        needed: set[int] = set()
        if intent.kind in ("port_access", "vlan_delete", "mgmt_ip"):
            needed = {intent.vlan}
        elif intent.kind == "port_trunk":
            needed = {intent.native, *intent.tagged}
        missing = sorted(needed - set(state.vlans))
        if missing:
            raise Unsupported(f"Cihazda bu VLAN yok: {ranges(missing, ', ', '-')}", hint="Önce VLAN'ı ekleyin.")
        if intent.kind == "vlan_delete":
            if state.svis.get(intent.vlan):
                raise Unsupported(f"VLAN {intent.vlan} üzerinde yönetim IP adresi var; silinirse cihaza erişim kesilebilir.", hint="")
            used = [p.name for p in state.links() if p.pvid == intent.vlan or intent.vlan in p.tagged]
            if used:
                raise Unsupported(f"VLAN {intent.vlan} şu portlarda kullanılıyor: {', '.join(used[:8])}", hint="Önce portları başka VLAN'a alın.")

    def _trunk_delta(self, intent: Any, cur: Port) -> dict[str, Any]:
        """Tek satırlık 'izinli VLAN' listesi kullanan markalar için eklenecek/çıkarılacaklar."""
        target = {intent.native, *intent.tagged}
        default = {"none": set(), "one": {1}, "all": set()}[self.profile.parse.trunk_default if self.profile.parse else "one"]
        now = {*cur.tagged, *([cur.pvid] if cur.pvid else [])} if cur.mode is PortMode.TRUNK else default
        return {"allowed": sorted(target), "add": sorted(target - now), "remove": sorted(now - target)}

    def extra_context(self, state: DeviceState) -> dict[str, Any]:
        return {}

    def commit_lines(self, state: DeviceState) -> list[str]:
        return render_lines(self.profile.commit, {"opt": self.options(state)})

    def plan(self, intents: Sequence[Intent], state: DeviceState) -> list[str]:
        """Önizlemede gösterilen tam akış; apply() aynı listeyi gönderir."""
        body: list[str] = []
        for i in intents:
            body += self.render(i, state)
            state = self.project(i, state)
        if not body:
            return []
        sp = self.profile.session
        return [*sp.config_enter, *body, *self.commit_lines(state), *([sp.config_exit] if sp.config_exit else [])]

    def finish_plan(self, intent: Intent, state: DeviceState) -> list[str]:
        """Yönetim IP'si değiştikten SONRA, yeni adresten çalıştırılacak komutlar."""
        if intent.kind != "mgmt_ip" or not self.profile.mgmt_finish:
            return []
        body = self._render_text(self.profile.mgmt_finish, intent, state)
        sp = self.profile.session
        return [*sp.config_enter, *body, *self.commit_lines(state), *([sp.config_exit] if sp.config_exit else [])] if body else []

    @staticmethod
    def project(intent: Intent, state: DeviceState) -> DeviceState:
        """Niyet uygulanınca beklenen durum. Sıradaki niyetin komutları buna göre
        üretilir, uygulama sonrası doğrulama da bununla yapılır."""
        st = state.model_copy(deep=True)
        port = st.find(getattr(intent, "port", ""))
        k = intent.kind
        if k == "hostname":
            st.facts.hostname = intent.name
        elif k == "vlan_create":
            st.vlans[intent.vlan] = Vlan(id=intent.vlan, name=intent.name)
        elif k == "vlan_delete":
            st.vlans.pop(intent.vlan, None)
        elif k == "mgmt_ip":
            st.svis[intent.vlan] = [str(intent.address)]
            st.gateway = str(intent.gateway) if intent.gateway else st.gateway
        elif k in ("mgmt_remove", "mgmt_dhcp"):
            st.svis.pop(intent.vlan, None)
        elif k == "user_delete":
            st.users = [u for u in st.users if u != intent.username]
        elif k == "snmp_add":
            st.snmp = [*(c for c in st.snmp if c.name != intent.community), Community(name=intent.community)]
        elif k == "snmp_delete":
            left = [c for c in st.snmp if c.name != intent.community]
            if len(left) == len(st.snmp) and (hidden := next((c for c in left if not c.name), None)):
                left.remove(hidden)  # şifreli gösterilenlerden biri silinecek
            st.snmp = left
        elif k == "lag_create":
            first = st.ports[intent.ports[0]]
            alone = intent.name.startswith("Grup")  # grup arayüzü olmayan marka
            st.groups[intent.name] = Group(name=intent.name, num=intent.group, members=list(intent.ports), mode=first.mode if alone else PortMode(intent.mode),
                                           pvid=first.pvid if alone else 1, tagged=list(first.tagged) if alone else [], special="port grubu" if alone else "")
            for n in intent.ports:
                st.ports[n].special = f"port grubu {intent.group}"
        elif k == "lag_delete":
            g = st.groups.pop(intent.name, None)
            for n in g.members if g else []:
                if n in st.ports:
                    st.ports[n].special = ""
        elif k == "dhcp_guard":
            st.dhcp_guard, st.dhcp_trusted = "on" if intent.enabled else "off", list(intent.trusted) if intent.enabled else []
        elif k == "extra":
            project_extra(st, intent.what, intent.values, intent.remove)
        elif k == "feature":
            st.features[intent.feature] = "on" if intent.enabled else "off"
        elif port is None:
            pass
        elif k == "port_access":
            port.mode, port.pvid, port.tagged = PortMode.ACCESS, intent.vlan, []
        elif k == "port_trunk":
            port.mode, port.pvid, port.tagged = PortMode.TRUNK, intent.native, list(intent.tagged)
        elif k == "port_description":
            port.description = intent.text
        elif k == "port_admin":
            port.enabled = intent.enabled
        elif k == "port_security":
            port.secure = intent.max if intent.enabled else None
        return st

    def save_command(self, state: DeviceState) -> str:
        return render_lines(self.profile.save.command, {"opt": self.options(state)})[0]

    # --- cihaza yazma ----------------------------------------------------
    def apply(self, s: CliSession, intents: Sequence[Intent], state: DeviceState, lines: Sequence[str] | None = None,
              moves_ip: bool | None = None) -> ApplyResult:
        """plan() çıktısını (veya onaylanmış `lines` listesini) aynen gönderir.
        Kalıcı kayıt YAPMAZ; save() ayrıca çağrılır."""
        if lines is None:
            lines = self.plan(intents, state)
        if moves_ip is None:
            moves_ip = any(i.kind == "mgmt_ip" for i in intents)
        secret = next((i.password.get_secret_value() for i in intents if i.kind == "user"), "")
        for i in intents:
            if i.kind == "extra" and i.secret.get_secret_value():
                s.add_secret(i.secret.get_secret_value())
        slow = any(i.kind == "ssh" for i in intents)  # eski cihazda anahtar üretimi dakikalar sürebilir
        return self.send(s, lines, secret=secret, moves_ip=moves_ip, timeout=240 if slow or self.profile.commit else 45)

    def send(self, s: CliSession, lines: Sequence[str], *, secret: str = "", moves_ip: bool = False, timeout: float = 45) -> ApplyResult:
        sp = self.profile.session
        if secret:
            s.add_secret(secret)
        answers = [a.model_copy(update={"send": render_lines(a.send, {"password": secret})[0]}) if "{{" in a.send else a
                   for a in self.profile.answers if secret or "{{" not in a.send]
        done: list[str] = []
        out: list[str] = []
        fragile = False
        try:
            for cmd in lines:
                fragile = fragile or (moves_ip and bool(re.search(r"\bip ?address\b|\bipif\b|^ip dhcp$", cmd)))
                if sp.config_exit and cmd == sp.config_exit and sp.config_prompt and not re.search(sp.config_prompt, s.prompt):
                    continue
                try:
                    text = s.run(cmd, answers, timeout=5 if fragile else timeout)
                except (ReadTimeoutError, OSError, EOFError, ReadException):
                    if not fragile:
                        raise
                    s.abandon()
                    log.info("Yönetim adresi değişti, eski oturum sona erdi")
                    return ApplyResult(commands=[*done, cmd], output="\n".join(out), lost=True)
                out.append(f"{cmd}\n{text}".strip())
                if err := self.find_error(text):
                    applied = "; ".join(c for c in done if c not in sp.config_enter) or "yok"
                    raise CommandRejected(s.mask(f"'{cmd}' -> {err}. Bundan önce kabul edilen satırlar: {applied}"))
                done.append(cmd)
        except CommandRejected:
            for cmd in sp.abort:
                s.run(cmd, answers)
            self._leave_config(s)
            raise
        self._leave_config(s)
        return ApplyResult(commands=done, output="\n".join(out))

    def _leave_config(self, s: CliSession) -> None:
        if not s.leave_config():
            raise CommandRejected("Yapılandırma kipinden çıkılamadı.")

    def save(self, s: CliSession, state: DeviceState) -> str:
        """Kalıcı kaydeder ve cihazın BAŞARI mesajını doğrular; yoksa SaveError."""
        sv = self.profile.save
        cmd = self.save_command(state)
        for c in sv.enter:
            s.run(c)
        try:
            text = s.run(cmd, sv.answers, timeout=sv.timeout)
        finally:
            for c in sv.exit:
                s.run(c)
        if err := self.find_error(text):
            raise SaveError(f"'{cmd}' -> {err}")
        if sv.success and not re.search(sv.success, text, re.I):
            raise SaveError(f"'{cmd}' komutundan sonra başarı mesajı görülmedi: {text.strip()[-160:]!r}")
        log.info("Kalıcı kayıt doğrulandı (%s)", cmd)
        return text

    def find_error(self, text: str) -> str:
        for line in text.splitlines():
            if any(re.search(p, line, re.I) for p in self.profile.errors):
                return line.strip()
        return ""


DriverFactory = Callable[[Profile, Mapping[str, str]], SwitchDriver]
