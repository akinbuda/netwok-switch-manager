"use strict";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];

function showTab(tab) {
  $$('[role=tab]').forEach(t => t.setAttribute('aria-selected', String(t === tab)));
  $$('[role=tabpanel]').forEach(p => { p.hidden = p.id !== tab.getAttribute('aria-controls'); });
}

function syncPortForm() {  // access / trunk alanları
  $$('[data-mode-pick]').forEach(mode => $$('[data-port-mode]', mode.form).forEach(b => {
    b.hidden = b.dataset.portMode !== mode.value;
    $$('input,select', b).forEach(i => { i.disabled = b.hidden; });
  }));
}
function countPorts() {
  const items = $$('#port-rows [name=sec]'), n = items.filter(i => i.checked).length, all = $('#all-ports'), text = $('#picked-count');
  if (!text) return;
  all.checked = n > 0 && n === items.length;
  all.indeterminate = n > 0 && n < items.length;
  text.textContent = n ? `${n} port seçili` : 'Tablodan port işaretleyin';
  $('#edit-ports').disabled = !n;
}
function cycleMember(b) {  // üye değil -> etiketsiz -> etiketli
  const order = 'keep' in b.dataset ? ['u', 't'] : ['', 'u', 't'], i = $('input', b), at = i.value.lastIndexOf('|'), port = i.value.slice(0, at);
  const next = order[(order.indexOf(i.value.slice(at + 1)) + 1) % order.length];
  i.value = `${port}|${next}`;
  b.className = `mem ${next}`;
  b.setAttribute('aria-label', `${port}: ${{ u: 'etiketsiz', t: 'etiketli' }[next] || 'üye değil'}`);
}

function pickPort(name) {
  $$('[data-port]').forEach(e => e.classList.toggle('picked', e.dataset.port === name));
  const box = $('#port-info');
  if (box && window.htmx) htmx.ajax('GET', `${box.dataset.url}?ad=${encodeURIComponent(name)}`, { target: box, source: box, swap: 'innerHTML' });
}

function syncDeviceForm(changedProtocol) {
  const profile = $('#profile'), proto = $('#protocol'), port = $('#port');
  if (!profile) return;
  const opt = profile.selectedOptions[0];
  $('#profile-note').textContent = opt.dataset.note || '';
  const login = $('#login-note');
  if (login) { login.dataset.def = login.dataset.def || login.textContent; login.textContent = opt.dataset.login || login.dataset.def; }
  if (!proto) return;  // konsol: protokol sabit
  const allowed = (opt.dataset.protocols || 'ssh telnet snmp').split(' ');
  $$('option', proto).forEach(o => { o.disabled = !allowed.includes(o.value); });
  if (!allowed.includes(proto.value)) { proto.value = allowed[0]; changedProtocol = true; }
  const usual = { ssh: '22', telnet: '23', snmp: '161' };
  if (changedProtocol && ['', ...Object.values(usual)].includes(port.value)) port.value = usual[proto.value];
  const snmp = proto.value === 'snmp', secret = $('#secret-label');
  $$('[data-cli]').forEach(x => { x.hidden = snmp; });
  if (secret) secret.textContent = snmp ? 'Yazma yetkili topluluk adı (Read Write community)' : 'Şifre';
  if ($('#snmp-note')) $('#snmp-note').hidden = !snmp;
  const warn = $('#telnet-note');
  if (warn) warn.hidden = proto.value !== 'telnet';
}

// --- port profili: çoklu port seçimi ---
let lastJack = null;
function chosenPorts() { return $('#chosen').value.split(/[,;\s]+/).filter(Boolean); }
function markChosen() {
  const box = $('#chosen');
  if (!box) return;
  const on = new Set(chosenPorts());
  $$('.jack').forEach(j => j.classList.toggle('chosen', on.has(j.dataset.port)));
}
function choosePort(jack, range) {
  const all = $$('.jack').map(j => j.dataset.port), set = new Set(chosenPorts()), name = jack.dataset.port;
  if (range && lastJack && all.includes(lastJack)) {
    const [a, b] = [all.indexOf(lastJack), all.indexOf(name)].sort((x, y) => x - y);
    all.slice(a, b + 1).forEach(n => set.add(n));
  } else if (!set.delete(name)) set.add(name);
  lastJack = name;
  $('#chosen').value = [...set].join(', ');
  markChosen();
}
function syncProfile() {
  const pick = $('#profile-pick'), opt = pick && pick.selectedOptions[0];
  if (!opt) return;
  $$('#pane-profile [data-mode]:not(option)').forEach(e => { e.hidden = !e.dataset.mode.split(' ').includes(opt.dataset.mode); });
  for (const k of ['vlan', 'tagged']) { const i = $(`#pane-profile [name=${k}]`); i.value = opt.dataset[k]; i.disabled = i.closest('label').hidden; }
}
function syncMode() {  // kurulum: IP verilsin mi
  const m = $('[name=mode]:checked');
  if (!m) return;
  const ip = m.value === 'ip', flat = m.value === 'flat';
  $$('[data-setup]').forEach(b => { b.hidden = flat; });
  $$('[data-flat]').forEach(b => { b.hidden = !flat; });
  $$('[data-ip]').forEach(b => { b.hidden = !ip; $$('input', b).forEach(i => { i.disabled = !ip; }); });
  $$('[data-noip]').forEach(b => { b.hidden = ip; });
  $$('[data-ip-required]').forEach(i => { i.required = ip; });
}
function recount() {  // cihaz listesinde "Bağlan" sonrası sayılar
  const rows = $$('.unit');
  if (!$('#stats')) return;
  const n = { all: rows.length, connected: 0, problem: 0, unsaved: rows.filter(r => 'unsaved' in r.dataset).length };
  rows.forEach(r => { if (r.dataset.status === 'connected') n.connected++; else if (r.dataset.status !== 'unknown') n.problem++; });
  $$('[data-count]').forEach(e => { e.textContent = n[e.dataset.count]; const c = e.closest('[data-filter]'); if (c) c.classList.toggle('zero', !n[e.dataset.count]); });
}
function filterUnits() {
  const find = $('#find');
  if (!find) return;
  const q = find.value.toLocaleLowerCase('tr').trim(), f = $('[data-filter][aria-pressed=true]').dataset.filter;
  let shown = 0;
  $$('.unit').forEach(u => {
    const s = u.dataset.status, ok = f === 'all' || f === 'connected' && s === 'connected' || f === 'unsaved' && 'unsaved' in u.dataset
      || f === 'problem' && s !== 'connected' && s !== 'unknown';
    u.hidden = !(ok && `${u.textContent} ${u.closest('.site') ? u.closest('.site').dataset.site : ''}`.toLocaleLowerCase('tr').includes(q));
    if (!u.hidden) shown++;
  });
  $$('.site').forEach(s => { s.hidden = !$$('.unit', s).some(u => !u.hidden); });
  $('#no-match').hidden = shown > 0;
}
function toggleTheme() {
  const root = document.documentElement, now = root.dataset.theme;
  const dark = now === 'dark' || now === 'auto' && matchMedia('(prefers-color-scheme: dark)').matches;
  root.dataset.theme = dark ? 'light' : 'dark';
  fetch('/tema', { method: 'POST', keepalive: true, body: new URLSearchParams({ theme: root.dataset.theme }) });
}
function syncAll(box) {
  const items = $$('[name=device]', box), all = $('[data-all]', box);
  if (all) { all.checked = items.length > 0 && items.every(i => i.checked); all.indeterminate = !all.checked && items.some(i => i.checked); }
  if (all) $$('.pick-site', box).forEach(s => { const own = $$('[name=device]', s), a = $('[data-site-all]', s); a.checked = own.every(i => i.checked); a.indeterminate = !a.checked && own.some(i => i.checked); });
}
function syncSettings() {  // kapalı seçeneğin ayrıntıları gizli
  const n = $('#notify'), b = $('#backup-mode');
  if (n) $('[data-notify]').hidden = !n.checked;
  if (b) $$('[data-backup]').forEach(e => { e.hidden = !e.dataset.backup.split(' ').includes(b.value); });
}
function fromHash() {
  const m = location.hash.match(/^#port=(.+)$/);
  if (m && $('.jack')) pickPort(decodeURIComponent(m[1]));
}

document.addEventListener('click', e => {
  if (e.target.closest('#theme')) return toggleTheme();
  const tab = e.target.closest('[role=tab]');
  if (tab) { showTab(tab); if (tab.id === 'tab-traffic') traffic(true); return; }
  const row = e.target.closest('#traffic-list tr[data-name]');
  if (row) { $('#traffic-port').value = row.dataset.name; traffic(true); return $('#traffic').scrollIntoView({ block: 'start', behavior: 'smooth' }); }
  const f = e.target.closest('[data-filter]');
  if (f) { $$('[data-filter]').forEach(b => b.setAttribute('aria-pressed', String(b === f))); return filterUnits(); }
  const to = e.target.closest('[data-tab]');
  if (to) { showTab($('#' + to.dataset.tab)); return $('#pane-diag').scrollIntoView({ block: 'start', behavior: 'smooth' }); }
  const chip = e.target.closest('[data-goto]');
  if (chip) return pickPort(chip.dataset.goto);
  if (e.target.closest('#port-close')) { $$('.picked').forEach(x => x.classList.remove('picked')); return $('#port-info').replaceChildren(); }
  const member = e.target.closest('[data-member]');
  if (member) return cycleMember(member);
  const close = e.target.closest('[data-close]');
  if (close) return $('#' + close.dataset.close).replaceChildren();
  if (e.target.closest('#port-rows td:first-child') && $('#port-rows [name=sec]')) {  // kutunun yanına basmak da işaretler
    if (!e.target.matches('input')) $('input', e.target.closest('td')).click();
    return;
  }
  const line = e.target.closest('#pane-ports tr[data-port]');
  if (line) { pickPort(line.dataset.port); return $('#plate').scrollIntoView({ block: 'start', behavior: 'smooth' }); }
  const jack = e.target.closest('.jack');
  if (jack && $('#pane-profile') && !$('#pane-profile').hidden) return choosePort(jack, e.shiftKey);
  if (jack) return pickPort(jack.dataset.port);
  if (e.target.closest('#try-all')) $$('.try').forEach(b => { if (!b.disabled) b.click(); });
});
document.addEventListener('keydown', e => {
  const tab = e.target.closest && e.target.closest('[role=tab]');
  if (!tab || !['ArrowLeft', 'ArrowRight'].includes(e.key)) return;
  const all = $$('[role=tab]');
  const next = all[(all.indexOf(tab) + (e.key === 'ArrowRight' ? 1 : all.length - 1)) % all.length];
  next.focus();
  showTab(next);
});
document.addEventListener('change', e => {
  if (e.target.matches('[data-mode-pick]')) syncPortForm();
  if (e.target.id === 'all-ports') $$('#port-rows [name=sec]').forEach(i => { i.checked = e.target.checked; });
  if (e.target.id === 'all-ports' || e.target.name === 'sec') countPorts();
  if (e.target.closest('.pickable')) e.target.closest('.pickable').classList.toggle('u', e.target.checked);
  if (e.target.name === 'yonetim' || e.target.name === 'ac') { const p = $('#flat-plan') || $('#setup-plan'); if (p) p.replaceChildren(); }
  if (e.target.name === 'mode') { syncMode(); const p = $('#setup-plan'); if (p) p.replaceChildren(); }
  if (e.target.id === 'profile-pick') syncProfile();
  if (e.target.id === 'chosen') markChosen();
  const pick = e.target.closest('.pick');
  if (pick) { if (e.target.matches('[data-all]')) $$('[name=device]', pick).forEach(i => { i.checked = e.target.checked; }); if (e.target.matches('[data-site-all]')) $$('[name=device]', e.target.closest('.pick-site')).forEach(i => { i.checked = e.target.checked; }); syncAll(pick); }
  if (e.target.id === 'notify' || e.target.id === 'backup-mode') syncSettings();
  if (e.target.id === 'traffic-port') traffic(true);
  if (e.target.id === 'profile') syncDeviceForm(false);
  if (e.target.id === 'protocol') syncDeviceForm(true);
});
document.addEventListener('input', e => { if (e.target.id === 'find') filterUnits(); if (e.target.id === 'find-row') filterRows(e.target); });
function filterRows(input) {
  const q = input.value.toLocaleLowerCase('tr').trim(), rows = $$('#find-table tbody tr');
  rows.forEach(r => { r.hidden = !r.textContent.toLocaleLowerCase('tr').includes(q); });
  $('#row-count').textContent = `${rows.filter(r => !r.hidden).length} cihaz`;
}
document.addEventListener('submit', e => {
  const msg = e.target.dataset.confirm;
  if (msg && !window.confirm(msg)) e.preventDefault();
});
let openTab = '';  // uygulama sonrası aynı sekmede kalınsın
document.addEventListener('htmx:beforeSwap', e => {
  if (e.target.id === 'device-body') { const t = $('[role=tab][aria-selected=true]'); openTab = t ? t.id : ''; }
});
document.addEventListener('htmx:afterSwap', e => {
  if (e.target.id === 'changes') {
    if (!$('.notice.bad', e.target)) ['#vlan-form', '#port-form', '#lag-form', '#extra-form'].forEach(f => { if ($(f)) $(f).replaceChildren(); });
    e.target.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }
  if (e.target.id === 'port-form') showTab($('#tab-ports'));
  syncPortForm();
  if (e.target.id === 'port-job' && $('#port-job form')) e.target.scrollIntoView({ block: 'center', behavior: 'smooth' });
  if (['port-form', 'vlan-form', 'lag-form', 'extra-form'].includes(e.target.id)) e.target.scrollIntoView({ block: 'center', behavior: 'smooth' });
  if (e.target.id === 'device-body' && openTab && $('#' + openTab)) showTab($('#' + openTab));
  if (e.target.id === 'device-body') scrollTo(0, 0);
  if (e.target.id === 'connect') { syncDeviceForm(false); scrollTo(0, 0); }
  if (e.target.id === 'setup-plan') e.target.scrollIntoView({ block: 'start', behavior: 'smooth' });
  if (e.target.id === 'wizard') scrollTo(0, 0);
  countPorts();
  recount();
  filterUnits();
  if (e.target.id === 'pane-diag') showTab($('#tab-diag'));
  if (e.target.id === 'device-body') syncProfile();
});
for (const ev of ['htmx:sendError', 'htmx:responseError'])
  document.addEventListener(ev, () => { $('#failed').hidden = false; });
document.addEventListener('DOMContentLoaded', () => { countPorts(); syncDeviceForm(false); syncProfile(); syncMode(); syncSettings(); $$('.pick').forEach(syncAll); fromHash(); });

// --- canlı port bilgisi: yalnızca değişen yerler güncellenir, böylece seçim ve odak bozulmaz ---
let liveBusy = false;
function patch(now, next) {
  for (const a of ['class', 'title']) {
    let v = next.getAttribute(a) || '';
    if (a === 'class') for (const keep of ['picked', 'chosen']) if (now.classList.contains(keep)) v += ' ' + keep;
    if ((now.getAttribute(a) || '') !== v) now.setAttribute(a, v);
  }
}
async function live() {
  const el = $('#live');
  if (!el || document.hidden || liveBusy) return;
  liveBusy = true;
  try {
    const card = $('.port-card'), name = card ? card.dataset.card : '';
    const r = await fetch(`${el.dataset.url}?ad=${encodeURIComponent(name)}`);
    if (!r.ok || $('#live') !== el) return;
    const doc = new DOMParser().parseFromString(await r.text(), 'text/html'), text = $('#live-text', doc);
    if (!text) return;
    el.innerHTML = text.innerHTML;
    const jacks = $$('#plate .jack');
    $$('.jack', doc).forEach((n, i) => { if (jacks[i] && jacks[i].dataset.port === n.dataset.port) patch(jacks[i], n); });
    const rows = new Map($$('#port-rows tr').map(t => [t.dataset.port, t]));
    $$('#live-rows tr', doc).forEach(n => { const t = rows.get(n.dataset.port); if (!t || t.innerHTML === n.innerHTML) return; const on = $('[name=sec]', t); const was = on && on.checked; t.innerHTML = n.innerHTML; if (was) $('[name=sec]', t).checked = true; });
    const next = $('#live-card .port-card', doc), cur = $('.port-card');
    if (next && cur && cur.dataset.card === next.dataset.card && !cur.hasAttribute('hx-post')) {
      for (const part of ['.badge', '.port-facts']) { const a = $(part, cur), b = $(part, next); if (a && b && a.outerHTML !== b.outerHTML) a.replaceWith(document.adoptNode(b)); }
      const w = $('#port-who', cur), x = $('#port-who', next);
      if (w && x && w.dataset.macs !== x.dataset.macs) { w.replaceWith(document.adoptNode(x)); htmx.process($('#port-who')); }  // takılan cihaz değişti
      const a = $(':scope > .actions', cur), b = $(':scope > .actions', next);  // düğmeye basılırken altından çekilmesin
      if (a && b && a.innerText !== b.innerText && !a.contains(document.activeElement)) { a.replaceWith(document.adoptNode(b)); htmx.process($('.port-card > .actions')); }
    }
  } catch { /* uygulama kapanıyor olabilir; diğer istekler zaten uyarır */ } finally { liveBusy = false; }
}
setInterval(live, 2500);

// --- trafik grafiği ---
const SVG = 'http://www.w3.org/2000/svg';
const draw = (name, attrs, parent, text) => {
  const e = document.createElementNS(SVG, name);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (text !== undefined) e.textContent = text;
  if (parent) parent.append(e);
  return e;
};
const bits = v => { const [n, u] = v >= 1e9 ? [v / 1e9, 'Gbit/s'] : v >= 1e6 ? [v / 1e6, 'Mbit/s'] : v >= 1e3 ? [v / 1e3, 'kbit/s'] : [v, 'bit/s']; return `${n.toLocaleString('tr', { maximumFractionDigits: n < 10 && v >= 1e3 ? 1 : 0 })} ${u}`; };
const clock = t => new Date(t * 1000).toLocaleTimeString('tr');
let points = [], hoverAt = null, trafficAsk = 0;
function niceTop(max) {
  const p = 10 ** Math.floor(Math.log10(Math.max(max, 1000)));
  return [1, 2, 4, 5, 10].map(n => n * p).find(n => n >= max);
}
function chart() {
  const box = $('#chart');
  if (!box || !points.length || !box.clientWidth) return;
  const w = box.clientWidth, h = 260, left = 74, right = 12, top = 12, bottom = 26;
  const t1 = points[points.length - 1][0], t0 = Math.min(points[0][0], t1 - 60), max = niceTop(Math.max(...points.map(p => Math.max(p[1], p[2]))));
  const x = t => left + (t - t0) / (t1 - t0) * (w - left - right), y = v => h - bottom - v / max * (h - top - bottom);
  const svg = draw('svg', { width: w, height: h, viewBox: `0 0 ${w} ${h}`, role: 'img', 'aria-label': 'Seçili portun gelen ve giden trafiği. Değerler aşağıdaki tabloda.' });
  for (let i = 0; i <= 4; i++) {
    const v = max * i / 4;
    draw('line', { class: i ? 'grid' : 'grid base', x1: left, x2: w - right, y1: y(v), y2: y(v) }, svg);
    draw('text', { class: 'tick', x: left - 10, y: y(v) + 4, 'text-anchor': 'end' }, svg, bits(v));
  }
  const n = Math.max(2, Math.min(5, Math.floor((w - left) / 130)));
  for (let i = 0; i < n; i++) { const t = t0 + (t1 - t0) * i / (n - 1); draw('text', { class: 'tick', x: x(t), y: h - 6, 'text-anchor': i === 0 ? 'start' : i === n - 1 ? 'end' : 'middle' }, svg, clock(t)); }
  [['tx', 2], ['rx', 1]].forEach(([c, k]) => {
    let d = '';
    points.forEach((p, i) => { d += `${i && p[0] - points[i - 1][0] < 30 ? 'L' : 'M'}${x(p[0]).toFixed(1)} ${y(p[k]).toFixed(1)}`; });
    draw('path', { class: `series ${c}`, d }, svg);
    const last = points[points.length - 1];
    draw('circle', { class: `dotmark ${c}`, cx: x(last[0]), cy: y(last[k]), r: 4 }, svg);
  });
  const tipBox = Object.assign(document.createElement('div'), { className: 'chart-tip', hidden: true });
  const cross = draw('g', { class: 'cross', visibility: 'hidden' }, svg), line = draw('line', { y1: top, y2: h - bottom }, cross);
  const marks = ['rx', 'tx'].map(c => draw('circle', { class: `dotmark ${c}`, r: 5 }, cross));
  const show = px => {
    if (px === null) { cross.setAttribute('visibility', 'hidden'); tipBox.hidden = true; return; }
    const p = points.reduce((a, b) => Math.abs(x(b[0]) - px) < Math.abs(x(a[0]) - px) ? b : a), at = x(p[0]);
    cross.setAttribute('visibility', 'visible');
    line.setAttribute('x1', at); line.setAttribute('x2', at);
    marks.forEach((m, i) => { m.setAttribute('cx', at); m.setAttribute('cy', y(p[i + 1])); });
    tipBox.replaceChildren(Object.assign(document.createElement('b'), { textContent: clock(p[0]) }), ...['Gelen', 'Giden'].map((t, i) => { const s = document.createElement('span'), k = document.createElement('i'); k.className = i ? 'tx' : 'rx'; s.append(k, `${t} ${bits(p[i + 1])}`); return s; }));
    tipBox.hidden = false;
    tipBox.style.left = `${Math.min(Math.max(at + 12, 0), w - tipBox.offsetWidth - 4)}px`;
    if (at + 12 + tipBox.offsetWidth > w) tipBox.style.left = `${at - 12 - tipBox.offsetWidth}px`;
  };
  svg.addEventListener('pointermove', e => { hoverAt = e.clientX - svg.getBoundingClientRect().left; show(hoverAt); });
  svg.addEventListener('pointerleave', () => { hoverAt = null; show(null); });
  box.replaceChildren(svg, tipBox);
  show(hoverAt);
}
const cells = (tr, list) => { list.forEach(t => { const td = document.createElement('td'); td.textContent = t; tr.append(td); }); return tr; };
async function traffic(now) {
  const el = $('#traffic');
  if (!el || document.hidden || $('#pane-traffic').hidden || (!now && Date.now() - trafficAsk < 3500)) return;
  const mine = trafficAsk = Date.now(), pick = $('#traffic-port');
  try {
    const r = await fetch(`${el.dataset.url}?ad=${encodeURIComponent(pick.value)}`);
    if (!r.ok || mine !== trafficAsk || $('#traffic') !== el) return;
    const data = await r.json();
    points = data.points;
    if (document.activeElement !== pick) {
      if ([...pick.options].map(o => o.value).join() !== data.ports.map(p => p.name).join()) pick.replaceChildren(...data.ports.map(p => new Option(p.text ? `${p.name} (${p.text})` : p.name, p.name)));
      pick.value = data.port;
    }
    const last = points[points.length - 1];
    $('#traffic-note').textContent = data.error || (last ? '' : 'Sayaçlar okunuyor, ilk değer birkaç saniye içinde gelir…');
    $('#now-rx').textContent = last ? bits(last[1]) : '';
    $('#now-tx').textContent = last ? bits(last[2]) : '';
    for (const id of ['#chart', '#traffic-values']) $(id).hidden = !last;
    $('#traffic-list').hidden = !data.ports.length;
    $('#traffic-values tbody').replaceChildren(...points.slice(-20).reverse().map(p => cells(document.createElement('tr'), [clock(p[0]), bits(p[1]), bits(p[2])])));
    $('#traffic-list tbody').replaceChildren(...data.ports.sort((a, b) => b.rx + b.tx - a.rx - a.tx).map(p => { const tr = document.createElement('tr'); tr.dataset.name = p.name; if (p.name === data.port) tr.className = 'picked'; return cells(tr, [p.name, bits(p.rx), bits(p.tx), p.text]); }));
    chart();
  } catch { /* uygulama kapanıyor olabilir */ }
}
setInterval(() => traffic(false), 4000);
addEventListener('resize', chart);

const stick = () => { const b = $('.bar'); if (b) b.classList.toggle('stuck', scrollY > 12); };
document.addEventListener('scroll', stick, { passive: true });

// Yardım balonu: tablo gibi taşan kutularda kesilmemesi için sayfanın en üstüne çizilir.
const box = Object.assign(document.createElement('div'), { className: 'tipbox', hidden: true });
function tipOn(e) {
  const t = e.target.closest && e.target.closest('.tip');
  if (!t) return;
  box.textContent = t.dataset.tip;
  document.body.append(box);
  box.hidden = false;
  const r = t.getBoundingClientRect(), b = box.getBoundingClientRect();
  box.style.left = Math.max(8, Math.min(r.left - 12, innerWidth - b.width - 8)) + 'px';
  box.style.top = (r.bottom + b.height + 14 > innerHeight ? r.top - b.height - 6 : r.bottom + 6) + 'px';
}
function tipOff() { box.hidden = true; }
document.addEventListener('mouseover', tipOn);
document.addEventListener('focusin', tipOn);
document.addEventListener('mouseout', e => { if (e.target.closest('.tip')) tipOff(); });
document.addEventListener('focusout', tipOff);
document.addEventListener('scroll', tipOff, true);
document.addEventListener('keydown', e => { if (e.key === 'Escape') tipOff(); });

document.addEventListener('change', e => {
  if (e.target.id !== 'ip-how') return;
  const dhcp = e.target.value === 'dhcp';
  $('#ip-fixed').hidden = $('#ip-fixed').disabled = dhcp;
  $('#ip-dhcp').hidden = !dhcp;
});
// Paket izleme: süzgeç düğmeleri, dondurma, açık bölümün korunması.
document.addEventListener('click', e => {
  const b = e.target.closest('[data-packet-filter]');
  if (!b) return;
  const box = $('#packet-filter [name=q]');
  box.value = b.dataset.packetFilter;
  $('#freeze').checked = false;
  htmx.trigger('#packet-filter', 'submit');
  box.scrollIntoView({ block: 'center' });
});
let paused = false;
document.addEventListener('htmx:confirm', e => {
  if (e.target.id !== 'packet-live' || !$('#freeze')?.checked) return;
  e.preventDefault();
  if (!paused) { paused = true; $('#freeze').addEventListener('change', () => { paused = false; e.detail.issueRequest(true); }, { once: true }); }
});
let kept = false, listAt = 0;
document.addEventListener('htmx:beforeSwap', e => { if (e.target.id === 'packets') { kept = !!$('.talks')?.open; listAt = $('.packet-list')?.scrollTop || 0; } });
document.addEventListener('htmx:afterSwap', e => {
  if (e.target.id === 'packets') { if ($('.talks')) $('.talks').open = kept; if ($('.packet-list')) $('.packet-list').scrollTop = listAt; }
  if (e.target.id === 'packet' || e.target.id === 'modem-plan') e.target.scrollIntoView({ block: 'start', behavior: 'smooth' });
});
// Canlı harita yenilenince kaydırma yeri korunur.
let mapAt = [0, 0];
document.addEventListener('htmx:beforeSwap', e => { const m = e.target.id === 'map' && $('.map'); if (m) mapAt = [m.scrollLeft, m.scrollTop]; });
document.addEventListener('htmx:afterSwap', e => { const m = e.target.id === 'map' && $('.map'); if (m) [m.scrollLeft, m.scrollTop] = mapAt; });
// Kablo yardımcısı: yazılan port kabul edilince kutu bir sonraki için boşalır.
document.addEventListener('htmx:afterSwap', e => {
  if (e.target.id === 'cable-error' && !e.target.firstElementChild) { $('#cable-form').reset(); $('#cable-form input').focus(); }
});
// Şifresiz loop kontrolü: ekrana bakılmadan anlaşılsın diye sonuç değişince ses çıkar.
let loopVerdict = '', tone = null;
document.addEventListener('submit', e => {
  if (e.target.getAttribute('hx-post') !== '/loop/basla') return;
  loopVerdict = '';
  try { tone = tone || new AudioContext(); tone.resume(); } catch { tone = null; }
});
document.addEventListener('htmx:afterSwap', e => {
  const run = e.target.id === 'quick' && $('#quick-run');
  if (!run) return;
  const v = run.dataset.verdict;
  if (!['loop', 'suspect', 'clean'].includes(v) || v === loopVerdict) return;
  loopVerdict = v;
  if (!tone || !$('#loop-sound')?.checked) return;
  const notes = v === 'clean' ? [660, 880] : [330, 330, 330];  // tiz iki ses: temiz, kalın üç ses: loop
  notes.forEach((hz, n) => {
    const o = tone.createOscillator(), g = tone.createGain(), t = tone.currentTime + n * 0.22;
    o.frequency.value = hz; g.gain.setValueAtTime(0.25, t); g.gain.exponentialRampToValueAtTime(0.001, t + 0.2);
    o.connect(g).connect(tone.destination); o.start(t); o.stop(t + 0.2);
  });
});
