'use strict';
const NS = 'http://www.w3.org/2000/svg';
const ICON = {
  grid: 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z',
  globe: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
  server: 'M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01',
  list: 'M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01',
  lock: 'M6 11h12v9H6zM9 11V8a3 3 0 0 1 6 0v3',
  pulse: 'M3 12h4l3-8 4 16 3-8h4', up: 'M4 16l6-6 4 4 6-7M15 7h5v5', bolt: 'M13 3 5 14h6l-1 7 8-11h-6z',
  plus: 'M12 5v14M5 12h14', ok: 'M5 12l5 5 9-10', warn: 'M12 4 2.5 20h19zM12 10v4M12 17h.01', x: 'M6 6l12 12M18 6 6 18',
  gauge: 'M4 18a9 9 0 1 1 16 0M12 14l4-5', shield: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM9 12l2 2 4-4', sync: 'M20 11a8 8 0 0 0-14.5-4L4 9M4 4v5h5M4 13a8 8 0 0 0 14.5 4L20 15M20 20v-5h-5', find: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14M16 16l5 5', user: 'M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8M5 20c1-4 4-5 7-5s6 1 7 5',
  book: 'M12 6c-2-1.5-5-2-8-2v14c3 0 6 .5 8 2 2-1.5 5-2 8-2V4c-3 0-6 .5-8 2v14',
  more: 'M5 12h.01M12 12h.01M19 12h.01', sun: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.4 1.4M17.6 17.6 19 19M19 5l-1.4 1.4M6.4 17.6 5 19', moon: 'M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5', half: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 3v18M12 7h7M12 12h9M12 17h7',
  cert: 'M5 4h14v11H5zM8.5 8h7M8.5 11h4M10 15v6l2-1.5 2 1.5v-6', down: 'M12 5v14M6 13l6 6 6-6', next: 'M5 12h14M13 6l6 6-6 6',
  wait: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 7v5l3 2', back: 'M15 6l-6 6 6 6', out: 'M10 4H5v16h5M15 8l4 4-4 4M19 12H9',
};
const PROFILE = { wordpress: 'WordPress（主题、插件、图片）', app: '网页应用（/assets/ 下的文件）', static: '所有静态文件', off: '不缓存' };

// ---------- helpers ----------
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (tag === 'input' && k === 'value') el.defaultValue = v;
    else if (tag === 'input' && k === 'checked') el.defaultChecked = v;
    else if (k in el) el[k] = v;
    else el.setAttribute(k, v);
  }
  el.append(...kids.flat(Infinity).filter(x => x != null && x !== false));
  return el;
}
function s(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  el.append(...kids);
  return el;
}
const icon = n => s('svg', { class: 'i', viewBox: '0 0 24 24', 'aria-hidden': 'true' }, s('path', { d: ICON[n] }));
const tag = (kind, ic, text) => h('span', { class: 'tag ' + kind }, icon(ic), text);
const num = n => n >= 1e8 ? (n / 1e8).toFixed(2) + ' 亿' : n >= 1e5 ? (n / 1e4).toFixed(1) + ' 万' : Math.round(n).toLocaleString('en-US');
function bytes(n) {
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0;
  while (n >= 1024 && i < 4) { n /= 1024; i++; }
  return (i ? n.toFixed(n >= 100 ? 0 : n >= 10 ? 1 : 2) : Math.round(n)) + ' ' + u[i];
}
const mbps = n => n >= 1e6 ? (n / 1e6).toFixed(1) + ' Mbps' : (n / 1e3).toFixed(n < 1e4 ? 1 : 0) + ' Kbps';
const wait = ms => ms == null ? '—' : ms < 1000 ? `${Math.round(ms)} 毫秒` : `${(ms / 1000).toFixed(ms < 9950 ? 1 : 0)} 秒`;
const pct = (a, b) => b ? (a / b * 100).toFixed(1) + '%' : '暂无数据';
const cn = (ts, o) => new Date(ts * 1000).toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false, ...o });
const hm = { hour: '2-digit', minute: '2-digit' }, md = { month: 'numeric', day: 'numeric' };
const ymd = { year: 'numeric', month: 'numeric', day: 'numeric' };
function ago(ts, t) {
  if (!ts) return '从未';
  const d = Math.max(0, t - ts);
  return d < 60 ? '刚刚' : d < 3600 ? Math.floor(d / 60) + ' 分钟前' : d < 86400 ? Math.floor(d / 3600) + ' 小时前' : Math.floor(d / 86400) + ' 天前';
}
let toastTimer;
function toast(text, bad) {
  const t = document.getElementById('toast');
  t.replaceChildren(icon(bad ? 'warn' : 'ok'), text); t.className = bad ? 'on bad' : 'on';
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove('on'), bad ? 4500 : 2800);
}
// ---------- motion ----------
// The page is rebuilt every 20 seconds, so each moving part remembers its last value and moves on from there. Nothing replays when nothing changed.
const calm = matchMedia('(prefers-reduced-motion: reduce)'), last = new Map();
function was(key, value, start) {
  if (last.size > 3000) last.clear();
  const v = last.has(key) ? last.get(key) : start;
  last.set(key, value);
  return calm.matches || document.hidden ? value : v;
}
function count(key, value, fmt) {
  const el = h('span', { class: 'num' }), from = was('n|' + location.hash + key, value, 0);
  el.textContent = fmt(from);
  if (from !== value) {
    const t0 = performance.now(), end = setTimeout(() => { el.textContent = fmt(value); }, 900);
    const step = t => {
      const p = Math.max(0, Math.min(1, (t - t0) / 750));
      if (p === 1) { clearTimeout(end); el.textContent = fmt(value); return; }
      el.textContent = fmt(from + (value - from) * (1 - (1 - p) ** 4)); requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }
  return el;
}
function grow(el, key, value, set) {
  const from = was('g|' + location.hash + key, value, 0);
  set(from);
  if (from !== value) setTimeout(() => { el.getBoundingClientRect(); set(value); }, 30);
  return el;
}
const fill = (key, p) => { const b = h('i'); return grow(b, key, p, v => { b.style.width = v + '%'; }); };
async function api(path, method = 'GET', body) {
  const opt = { method, headers: {} };
  if (method !== 'GET') { opt.headers = { 'Content-Type': 'application/json', 'X-CDN-Panel': '1' }; opt.body = JSON.stringify(body || {}); }
  let r;
  try { r = await fetch('/api/' + path, opt); } catch { throw new Error('连不上面板，请检查网络'); }
  const data = await r.json().catch(() => ({ error: '面板没有正常返回' }));
  if (method !== 'GET') { kept.clear(); asking.clear(); epoch++; }  // whatever was changed, nothing seen before it counts any more
  if (r.status === 401 && path !== 'login') { login(); throw new Error('请重新登录'); }
  if (!r.ok) throw new Error(data.error || '操作失败');
  return data;
}
// ---------- answers seen before are shown at once and looked at again behind the scenes ----------
const kept = new Map(), asking = new Map(), used = new Set(), SHELF = 'seen-overview', FIRST = 'overview?range=24h', HALF_DAY = 43200000;
let epoch = 0;
const plain = text => text.replace(/"now": ?\d+/, '');
/** Asks the panel. -> [answer, whether it differs from the one kept] */
function pull(path) {
  if (asking.has(path)) return asking.get(path);
  const mine = epoch, job = api(path).then(data => {
    const text = JSON.stringify(data), old = kept.get(path);
    if (mine === epoch) {
      kept.set(path, { text, at: Date.now() });
      if (path === FIRST) try { localStorage.setItem(SHELF, JSON.stringify({ at: Date.now(), text })); } catch { /* private window */ }
    }
    return [data, !old || plain(old.text) !== plain(text)];
  }).finally(() => { if (asking.get(path) === job) asking.delete(path); });
  asking.set(path, job);
  return job;
}
/** What the panel said last, if that is known; a newer answer that differs is drawn when it arrives. */
async function have(path) {
  used.add(path);
  const old = kept.get(path), age = old && Date.now() - old.at;
  if (!old || age > 600000 && !path.startsWith('overview')) return (await pull(path))[0];
  if (age > 4000) pull(path).then(r => r[1] && redraw(), () => {});
  return JSON.parse(old.text);
}
const reading = () => document.hidden || document.querySelector('dialog,.login,.main :is(input,textarea,select):focus,.main form.dirty');
const redraw = () => { state.owed = Boolean(reading()); if (!state.owed) render(false, true); };
/** The pages people go to next, fetched while nothing else is going on. */
function warm() {
  clearTimeout(warm.t);
  warm.t = setTimeout(() => { if (!document.hidden && !document.querySelector('.login')) for (const p of ['events', 'certs', 'lists', 'guard', 'rules', FIRST]) if (!kept.has(p)) pull(p).catch(() => {}); }, 900);
}
function forget() {
  kept.clear(); asking.clear(); epoch++; clearTimeout(warm.t);
  try { localStorage.removeItem(SHELF); } catch { /* private window */ }
}
try {
  const s = JSON.parse(localStorage.getItem(SHELF));
  if (s && Date.now() - s.at < HALF_DAY && JSON.parse(s.text).sites) kept.set(FIRST, s);
} catch { /* nothing usable was kept */ }
/** A page opened before the panel was updated goes on with the new program, unless someone is in the middle of something. */
async function renew(build) {
  const mine = document.documentElement.dataset.build;
  if (!build || !mine || build === mine || reading()) return;
  try { if (sessionStorage.getItem('renewed') === build) return; sessionStorage.setItem('renewed', build); } catch { return; }
  const sw = navigator.serviceWorker?.controller;
  if (sw) await new Promise(done => { const c = new MessageChannel(); c.port1.onmessage = done; sw.postMessage('renew', [c.port2]); setTimeout(done, 8000); });
  if (!reading()) location.reload();
}
function dialog(title, ...body) {
  const d = h('dialog', { 'aria-label': title }, h('div', { class: 'dh' }, h('h2', {}, title), h('button', { class: 'x', type: 'button', 'aria-label': '关闭', onclick: () => d.close() }, icon('x'))), h('div', { class: 'db' }, ...body));
  const shut = d.close.bind(d);
  d.close = () => { if (calm.matches) return shut(); d.classList.add('out'); setTimeout(shut, 150); };
  d.addEventListener('cancel', e => { e.preventDefault(); d.close(); });
  d.addEventListener('close', () => d.remove());
  document.body.append(d); d.showModal(); (d.querySelector('[autofocus]') || d.querySelector('.db :is(input,select,textarea,button)'))?.focus();
  return d;
}
function confirmBox(title, text, action, fn, danger = true) {
  const err = h('p', { class: 'err' });
  const go = h('button', { class: 'btn ' + (danger ? 'danger fill' : 'pri'), onclick: async () => {
    go.disabled = true; go.classList.add('busy');
    try { await fn(); d.close(); render(true); } catch (e) { err.textContent = e.message; go.disabled = false; }
    go.classList.remove('busy');
  } }, action);
  const d = dialog(title, h('p', { class: 'muted' }, text), err,
    h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => d.close() }, '取消'), go));
}
function form(fields, action, fn, extra) {
  const err = h('p', { class: 'err', role: 'alert' });
  const go = h('button', { class: 'btn pri', type: 'submit' }, action);
  const f = h('form', { class: 'f', onsubmit: async e => {
    e.preventDefault(); err.textContent = ''; go.disabled = true; go.classList.add('busy');
    const data = {};
    for (const i of f.elements) if (i.name) data[i.name] = i.type === 'checkbox' ? i.checked : i.value;
    for (const b of f.querySelectorAll('[data-rows]')) data[b.dataset.rows] = b.read();
    try { await fn(data); } catch (x) { err.textContent = x.message; }
    go.disabled = false; go.classList.remove('busy');
  } }, ...fields, err, h('div', { class: 'actions' }, extra, go));
  return f;
}
// a page of settings: a bar with "save" follows along as soon as something was changed
function long(f) {
  const bar = f.lastElementChild, err = f.querySelector(':scope > .err'), text = h('span', { class: 'lead' }, '有未保存的修改');
  bar.className = 'actions savebar'; bar.prepend(h('div', { class: 'lead' }, text, err), h('button', { class: 'btn', type: 'button', onclick: () => { f.classList.remove('dirty'); render(true).then(() => toast('已放弃修改')); } }, '放弃'));
  f.classList.add('stackf'); for (const ev of ['input', 'change']) f.addEventListener(ev, () => f.classList.add('dirty'));
  return f;
}
const changed = () => document.querySelector('.main form.dirty');
const field = (label, input, hint) => h('label', { class: 'fd' }, label, input, hint && h('span', { class: 'h' }, hint));
const select = (name, value, options) => h('select', { name }, Object.entries(options).map(([k, v]) => h('option', { value: k, defaultSelected: k === value }, v)));
const toggle = (name, checked, title, hint) => h('label', { class: 'sw' }, h('span', {}, h('b', {}, title), h('span', { class: 'small muted' }, h('br'), hint)), h('input', { type: 'checkbox', name, checked }));

// ---------- chart ----------
function niceMax(v, unit) {
  if (v <= 0) return unit === 'bytes' ? 1024 : 4;
  let base = 1;
  if (unit === 'bytes') while (v / base >= 1024) base *= 1024;
  const x = v / base, p = 10 ** Math.floor(Math.log10(x));
  const m = [1, 2, 4, 5, 8, 10].find(k => k * p >= x) * p * base;
  return unit === 'bytes' ? m : Math.max(4, m);
}
function chart(rows, step, unit, names = ['缓存命中', '回源']) {
  const fmt = unit === 'bytes' ? bytes : unit === 'ms' ? wait : num, all = unit === 'ms';  // all: the second number is the full height, not the part on top
  const label = t => step === 3600 ? (rows.length > 24 ? cn(t, { ...md, ...hm }) : cn(t, hm)) : cn(t, md);
  const box = h('div', { class: 'chart' }), H = 250, L = innerWidth < 760 ? 56 : 66, B = 26, T = 10;
  const mark = [unit, step, rows.length].join(), again = was('c|' + location.hash + names, mark) !== mark;
  if (again && !calm.matches) box.classList.add('draw');
  const max = niceMax(Math.max(...rows.map(r => r.a + r.b)), unit), y = v => T + (H - T - B) * (1 - v / max);
  const tip = h('div', { class: 'tip', hidden: true });
  const draw = W => {
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, height: H, role: 'group', 'aria-label': '趋势图，下方可切换为表格' });
  for (let i = 0; i <= 4; i++) {
    const v = max * i / 4;
    svg.append(s('line', { x1: L, x2: W, y1: y(v), y2: y(v), class: i ? 'gl' : 'ax' }), s('text', { x: L - 8, y: y(v) + 4, 'text-anchor': 'end' }, fmt(v)));
  }
  const slot = (W - L) / rows.length, w = Math.max(2, Math.min(24, slot * .62)), every = Math.ceil(rows.length / (W < 500 ? 4 : 8));
  const top = (x, y0, y1) => { const r = Math.min(4, w / 2, y1 - y0); return `M${x} ${y1}V${y0 + r}q0 ${-r} ${r} ${-r}h${w - 2 * r}q${r} 0 ${r} ${r}V${y1}z`; };
  rows.forEach((r, i) => {
    const x = L + slot * i + (slot - w) / 2, cx = x + w / 2;
    const g = s('g', { class: 'b', tabindex: 0, role: 'img', 'aria-label': `${label(r.t)}：${names[0]} ${fmt(r.a)}，${names[1]} ${fmt(all ? r.a + r.b : r.b)}` },
      s('rect', { class: 'hit', x: L + slot * i, y: T, width: slot, height: H - T - B }));
    const ya = y(r.a), yb = y(r.a + r.b);
    if (r.a > 0) g.append(s('path', { class: 'f1', d: r.b > 0 ? `M${x} ${y(0)}V${ya}h${w}V${y(0)}z` : top(x, ya, y(0)) }));
    if (r.b > 0) g.append(s('path', { class: 'f2', d: top(x, yb, r.a > 0 ? Math.max(yb + .5, ya - 2) : y(0)) }));
    const show = () => {
      tip.replaceChildren(h('div', { class: 'muted' }, label(r.t)),
        h('div', {}, h('i', { class: 'k1' }), h('b', {}, fmt(r.a)), names[0]), h('div', {}, h('i', { class: 'k2' }), h('b', {}, fmt(all ? r.a + r.b : r.b)), names[1]));
      tip.hidden = false;
      const px = cx / W * box.clientWidth, tw = tip.offsetWidth;
      tip.style.left = Math.max(0, Math.min(box.clientWidth - tw, px > box.clientWidth / 2 ? px - tw - 14 : px + 14)) + 'px'; tip.style.top = '8px';
    };
    for (const p of g.querySelectorAll('path')) p.style.animationDelay = Math.round(i / rows.length * 350) + 'ms';
    for (const ev of ['pointerenter', 'focus']) g.addEventListener(ev, show);
    for (const ev of ['pointerleave', 'blur']) g.addEventListener(ev, () => { tip.hidden = true; });
    svg.append(g);
    if (i % every === 0) svg.append(s('text', { x: cx, y: H - 6, 'text-anchor': 'middle' }, label(r.t)));
  });
  box.replaceChildren(svg, tip);
  };
  let drawn = 0;
  const fit = new ResizeObserver(() => { const W = Math.round(box.clientWidth); if (!box.isConnected) return fit.disconnect(); if (W < 80 || Math.abs(W - drawn) < 4) return; if (drawn) box.classList.remove('draw'); drawn = W; draw(W); });
  draw(innerWidth < 760 ? 330 : 620); fit.observe(box);
  return box;
}
function trend(d) {
  if (d.part) return h('section', { class: 'card' }, h('h2', {}, '访问趋势'), h('div', { class: 'sk tall' }));
  const unit = state.metric;
  const rows = d.series.map(r => unit === 'bytes' ? { t: r.t, a: r.hit_bytes, b: r.bytes - r.hit_bytes } : { t: r.t, a: r.hits, b: r.req - r.hits });
  const fmt = unit === 'bytes' ? bytes : num, sum = k => rows.reduce((n, r) => n + r[k], 0);
  const seg = seg2(state.metric, { bytes: '流量', req: '请求量' }, v => { state.metric = v; render(); }, '图表指标');
  const view = seg2(state.table ? 't' : 'c', { c: '图表', t: '表格' }, v => { state.table = v === 't'; render(); }, '显示方式');
  return h('section', { class: 'card' },
    h('div', { class: 'row trendh' }, h('div', {}, h('h2', {}, '访问趋势'), h('p', { class: 'small muted' }, `${d.step === 3600 ? '按小时' : '按天'}统计 · 北京时间 · 最忙时段平均带宽 ${mbps(Math.max(0, ...d.series.map(r => r.bytes)) * 8 / d.step)}`)), h('div', { class: 'actions' }, seg, view)),
    h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'k1' }), '缓存命中 ', h('b', {}, fmt(sum('a')))), h('span', {}, h('i', { class: 'k2' }), '回源 ', h('b', {}, fmt(sum('b'))))),
    state.table ? h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, '时间'), h('th', { class: 'n' }, '缓存命中'), h('th', { class: 'n' }, '回源'), h('th', { class: 'n' }, '合计'))),
      h('tbody', {}, [...rows].reverse().map(r => h('tr', {}, h('td', {}, cn(r.t, d.step === 3600 ? { ...md, ...hm } : md)), h('td', { class: 'n' }, fmt(r.a)), h('td', { class: 'n' }, fmt(r.b)), h('td', { class: 'n' }, fmt(r.a + r.b)))))))
      : sum('a') + sum('b') ? chart(rows, d.step, unit) : h('div', { class: 'empty' }, h('b', {}, '这段时间还没有访问记录'), '有人访问后，数据约半分钟内出现'));
}
function seg2(value, options, fn, label) {
  const thumb = h('i', { class: 'thumb' }), box = h('div', { class: 'seg', role: 'group', 'aria-label': label }, thumb, Object.entries(options).map(([k, v]) => h('button', { type: 'button', 'aria-pressed': String(k === value), onclick: () => fn(k) }, v)));
  const place = p => { thumb.style.transform = `translateX(${p[0]}px)`; thumb.style.width = p[1] + 'px'; };
  requestAnimationFrame(() => { const b = box.querySelector('[aria-pressed=true]'); if (!b || !box.isConnected) return;
    const now = [b.offsetLeft, b.offsetWidth], from = was('s|' + label, now, now); place(from); thumb.getBoundingClientRect(); box.classList.add('ready'); place(now); });
  return box;
}
// a small picture of the same period under a headline figure
function spark(values) {
  const max = Math.max(...values, 1), n = Math.max(1, values.length - 1), at = values.map((v, i) => `${(i / n * 100).toFixed(2)} ${(27 - v / max * 24).toFixed(2)}`);
  return s('svg', { class: 'spark', viewBox: '0 0 100 28', preserveAspectRatio: 'none', 'aria-hidden': 'true' }, s('path', { class: 'a', d: `M0 28L${at.join('L')}L100 28z` }), s('path', { class: 'l', d: 'M' + at.join('L') }));
}
const rangeSeg = () => seg2(state.range, { '24h': '24 小时', '7d': '7 天', '30d': '30 天' }, v => { state.range = v; render(true); }, '时间范围');

// ---------- status ----------
const total = d => d.sum || d.series.reduce((a, r) => { for (const k in a) a[k] += r[k]; return a; }, { req: 0, bytes: 0, hits: 0, hit_bytes: 0, e4: 0, e5: 0 });
const nodeTag = n => !n.joined ? tag('warn', 'wait', '等待接入') : !n.online ? tag('bad', 'x', '离线') : n.error ? tag('bad', 'warn', '配置未生效') : n.synced ? h('span', { class: 'tag good' }, h('i', { class: 'live' }), '在线') : tag('warn', 'wait', '同步中');
const DNS = { ok: ['good', 'ok', 'DNS 已接入'], partial: ['warn', 'warn', 'DNS 部分接入'], other: ['warn', 'warn', 'DNS 未指向节点'], none: ['bad', 'x', 'DNS 没有记录'], unknown: ['', 'wait', 'DNS 检查中'] };
function originTag(x) {
  if (!x.enabled) return null;
  if (!x.health.length) return tag('', 'wait', '源站检查中');
  const down = i => !i.code || i.code >= 500, bad = x.health.filter(i => down(i) || i.list?.some(down));
  if (bad.length && !x.health.every(down)) return tag('warn', 'warn', '源站部分异常');
  return bad.length === 0 ? tag('good', 'ok', '源站正常') : bad.length < x.health.length ? tag('warn', 'warn', '源站部分异常') : tag('bad', 'x', '源站异常');
}
function certTag(x, t) {
  if (!x.enabled) return null;
  if (!x.cert_expires) return tag(x.cert_error ? 'bad' : 'warn', x.cert_error ? 'x' : 'wait', x.cert_error ? '证书申请失败' : '等待证书');
  const days = Math.floor((x.cert_expires - t) / 86400);
  if (days < 0) return tag('bad', 'warn', '证书已过期');
  return certLate(x.cert_own, x.cert_start, x.cert_expires, t) ? tag(x.cert_own && days > 7 ? 'warn' : 'bad', 'warn', `证书剩 ${days} 天`) : tag('good', 'lock', 'HTTPS 正常');
}
// only what is out of the ordinary gets a label; a domain without any is simply fine
const oddTags = (x, t) => !x.enabled ? [] : [x.options.maint && tag('warn', 'wait', '维护中'), x.dns_wait ? tag('info', 'sync', '解析生效中') : x.dns !== 'ok' && tag(...DNS[x.dns]), ...[originTag(x), certTag(x, t)].filter(i => i && !i.classList.contains('good'))].filter(Boolean);
const siteTags = (x, d) => { const odd = oddTags(x, d.now); return h('div', { class: 'tags' }, !x.enabled ? tag('', 'x', '已停用') : odd.length ? odd : tag('good', 'ok', '正常'), x.enabled && x.plan?.status === 'change' && tag('', 'server', byItself(x, d) ? '将自动换节点' : '有换节点建议')); };
// one thing to look at: how bad it is, what it is, why, and what can be done about it
const go = (text, href) => h('a', { class: 'btn sm', href }, text);
const issue = (level, title, why, act, about) => ({ level, title, why, act, about });
function problems(d) {
  const out = [], add = (...a) => out.push(issue(...a)), nodes = go('看节点', '#/nodes');
  for (const n of d.nodes) {
    const q = quota(n), g = n.stats.guard, name = `节点 ${n.name}`, look = () => nodes.cloneNode(true);
    if (n.joined && !n.online) add('bad', `${name} 离线`, `最后一次连接是 ${ago(n.last_seen, d.now)}。` + (n.primary && d.nodes.length > 1 ? '它负责申请证书，如果短时间修不好，请把另一台设为主节点。' : ''), look());
    else if (n.error) add('bad', `${name} 的配置没有生效`, n.error, look());
    if (n.online && g?.stop) add('bad', `${name} 已暂停服务`, g.stop === 'day' ? `今天的流量用到了上限（${bytes(n.cap)}），北京时间 0 点恢复。可以在“防护规则”页面让它今天继续服务。` : '本月流量快用完了。请把 DNS 换到其他节点，或在“防护规则”页面关闭这项限制。', go('去处理', '#/guard'), 'guard');
    if (n.online && g?.fault) add('bad', `${name} 不能自动封禁 IP`, g.fault, look(), 'guard');
    if (n.joined && n.spent) add('warn', `${name} 的流量用到了设定的 ${cutText(n)}`, `${q.limit ? `只剩 ${bytes(q.left)}，` : ''}${q.p?.reset ? `${day(q.p.reset)} 重置，` : ''}有其他节点可用时，不再给它分配访问。`, look());
    if (q.p?.expires && q.p.expires_in <= 7) add(q.p.expires_in < 2 ? 'bad' : 'warn', `${name} ${q.p.expires_in < 0 ? '已经到期' : `还有 ${q.p.expires_in} 天到期`}`, `到期日是 ${q.p.expires}，请记得续费。`, look());
  }
  if (d.probe?.on && !d.probe.at && d.probe.error) add('warn', '读不到探针', `${d.probe.error}。剩余流量暂时按节点自己的统计计算。`, nodes);
  if (d.probe?.on && d.probe.at && d.now - d.probe.at > 900) add('warn', `探针 ${ago(d.probe.at, d.now).replace('前', '')}没有更新`, `剩余流量可能不准。${d.probe.error || ''}`, nodes);
  return [...out, ...d.sites.flatMap(x => siteProblems(x))];
}
function siteProblems(x, here) {
  if (!x.enabled) return [];
  const look = () => here ? go('看源站设置', `#/site/${x.domain}/origin`) : go('看检查结果', '#/site/' + x.domain);
  const out = [], down = i => !i.code || i.code >= 500, certs = text => go(text, '#/certs/' + x.domain);
  if (x.health.length && x.health.every(down)) out.push(issue('bad', `${x.domain} 的源站打不开`, `节点访问源站时${x.health[0].error ? `出错：${x.health[0].error}` : `收到 ${x.health[0].code}`}。请检查源站服务器和端口。`, look()));
  else for (const i of x.health) if (i.list?.length > 1 && down(i.list[0])) { out.push(issue('warn', `${x.domain} 的主源站异常`, `${i.list[0].addr} 没有正常返回，访客正在使用其他源站。`, look())); break; }
  if (x.cert_error) out.push(issue('bad', `${x.domain} 的证书没有申请成功`, `${x.cert_error}。`, certs('去处理')));
  else if (x.cert_own && x.cert_expires && x.cert_expires < Date.now() / 1000 + 30 * 86400) out.push(issue('warn', `${x.domain} 的证书 ${cn(x.cert_expires, ymd)} 到期`, '这张证书是自己上传的，不会自动续期。', certs('去更换')));
  return out;
}
// domains being flooded right now -> why
const flooded = d => { const out = {}; for (const n of d.nodes) if (n.online) for (const [k, v] of Object.entries(n.stats.guard?.attack || {})) out[k] ||= { ...v, node: n.name }; return out; };
const warnings = d => {
  const old = d.nodes.filter(n => n.old && !updating(n));
  return [...Object.entries(flooded(d)).map(([k, v]) => issue('warn', `${k} 正在被大量访问`, `${v.why}，已自动收紧防护。`, go('看是谁在访问', `#/site/${k}/stats`))),
    ...Object.entries(d.moved || {}).map(([k, m]) => issue('warn', `${k} 已自动换到 ${m.to.map(ip => nodeName(d, ip)).join('、')}`, `原因：${m.why}。`, go('查看', '#/guard/switch'))),
    old.length > 0 && issue('warn', `${old.length} 台节点的程序不是最新版`, `${old.map(n => n.name).join('、')}。更新后新功能和新规则才会在这些节点上生效。`, go('去更新', '#/nodes'))].filter(Boolean);
};
// updating the program on the nodes: the panel lets one machine at a time do it
const updating = n => ['wait', 'go'].includes(n.update?.state);
const manual = () => `bash <(curl -fsSL ${location.origin}/cdn-panel.sh) node-update`;
const copy = text => navigator.clipboard.writeText(text).then(() => toast('已复制'), () => toast('复制失败，请手动选中', true));
function updateAll(d) {
  const joined = d.nodes.filter(n => n.joined), busyOnes = joined.filter(updating), ready = joined.filter(n => n.can_update && !updating(n)), stuck = joined.filter(n => n.old && !n.can_update);
  if (!joined.length) return null;
  if (busyOnes.length) return h('button', { class: 'btn', disabled: true }, icon('sync'), `正在更新（剩 ${busyOnes.length} 台）`);
  if (ready.length) return h('button', { class: 'btn', onclick: () => confirmBox('更新全部节点？', `${ready.length} 台节点会逐台更新到 ${d.version}，网站访问不受影响。某一台更新失败会自动恢复旧版，后面的不再继续。`, '全部更新', () => api('nodes/update', 'POST').then(() => toast('已开始更新')), false) }, icon('sync'), `全部更新（${ready.length}）`);
  return h('button', { class: 'btn', disabled: true, title: stuck.length ? '旧版节点要先手动更新一次，见下面卡片里的“看怎么更新”' : '' }, icon(stuck.length ? 'warn' : 'ok'), stuck.length ? `${stuck.length} 台需手动更新` : '全部已最新');
}
// what the CDN takes of the machine's memory; the rest belongs to other programs there
function ownUse(o) {
  if (!o?.agent) return '';
  const all = o.agent + (o.nginx || 0);
  return [h('div', { class: 'row small' }, h('span', { class: 'muted' }, 'CDN 占用内存'), h('b', {}, bytes(all))),
    h('p', { class: 'small muted' }, `节点程序 ${bytes(o.agent)}，Nginx ${bytes(o.nginx || 0)}（含交换区）。其余内存是这台机器上别的程序在用。` + (o.old ? `有 ${o.old} 个旧的 Nginx 进程在等已打开的连接结束。` : ''))];
}
function versionBox(n, d) {
  if (!n.online && !updating(n)) return null;
  const u = n.update || {}, v = n.stats.version;
  const line = h('div', { class: 'row small' }, h('span', { class: 'muted' }, '节点程序'), h('b', {}, v ? 'v' + v : '旧版', !n.old && h('span', { class: 'goodt' }, ' 最新')));
  if (updating(n)) return [line, h('div', { class: 'upd' }, h('span', { class: 'spin' }), u.state === 'wait' ? '排队等待更新' : `正在更新到 v${d.version}，约半分钟`)];
  if (!n.old) return line;
  if (!n.can_update) return [line, h('div', { class: 'upd old' }, h('span', { class: 'wrap' }, '需要手动更新一次'), h('button', { class: 'btn', type: 'button', onclick: () => { const box = dialog(`更新 ${n.name}`, h('p', { class: 'muted' }, '这台的程序太旧，还不支持在面板更新。请登录这台机器，用 root 运行下面这条命令。以后就可以在面板里点一下更新。'), h('div', { class: 'code mono' }, manual()), h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onclick: () => box.close() }, '关闭'), h('button', { class: 'btn pri', type: 'button', onclick: () => copy(manual()) }, '复制命令'))); } }, '看怎么更新'))];
  const failed = u.state === 'failed';
  return [line, h('div', { class: 'upd' + (failed ? ' bad' : '') }, h('span', { class: 'wrap' }, failed ? `上次没有更新：${u.message}` : `可以更新到 v${d.version}`), h('button', { class: 'btn', onclick: e => { e.currentTarget.disabled = true; api(`nodes/${n.id}/update`, 'POST').then(() => { toast('已开始更新'); render(true); }, x => { toast(x.message, true); render(true); }); } }, failed ? '重试' : '更新'))];
}
// which nodes each domain should use
const ISP = { telecom: '电信', unicom: '联通', mobile: '移动' };
const ROLE = { active: ['good', 'ok', '主力'], backup: ['', 'server', '备用'], new: ['warn', 'wait', '观察期'], off: ['bad', 'x', '暂不使用'] };
const advised = d => d.sites.filter(x => x.plan?.status === 'change' && x.dns !== 'none' && x.dns !== 'other');
// the panel changes the records itself, so there is nothing to do for the user
const byItself = (x, d) => d.auto.sites.includes(x.domain) && !d.auto.failed[x.domain] && x.way.mode !== 'pick' && x.dns === 'ok' && !x.plan.rows.some(r => r.role === 'off' && x.dns_ips.includes(r.ip));
const changes = d => advised(d).filter(x => !byItself(x, d)).map(x => { const off = x.plan.rows.some(r => r.role === 'off' && x.dns_ips.includes(r.ip)), names = l => l.map(ip => nodeName(d, ip)).join('、');
  return issue(off ? 'warn' : 'tip', `${x.domain} 建议换到 ${names(x.plan.want)}`, `现在用的是 ${names(x.dns_ips)}。${d.auto.failed[x.domain] ? d.auto.failed[x.domain] + '，一小时后再试。' : off ? '' : '不处理也不影响使用。'}`, h('button', { class: 'btn sm', type: 'button', onclick: () => moveBox(x, d) }, '看原因并处理')); });
// moving domains to faster nodes without asking each time
function autoBox(d) {
  if (!d.failover) return void (location.hash = '#/guard/switch');
  confirmBox('让面板自动换节点？', `有明显更快的节点，并且持续 6 小时没变，面板就自己修改 Cloudflare 解析。改之前先确认新节点能打开网站，每个域名一天最多改一次，改了会写进操作记录。自己指定了节点的域名不动。`, '开启', async () => {
    const g = await api('cf'); await api('cf', 'PUT', { follow: true, sites: [...new Set([...g.conf.sites, ...advised(d).filter(x => x.way.mode !== 'pick').map(x => x.domain)])] }); toast('已开启，以后不用手动换'); }, false);
}
function autoLine(d) {
  const all = advised(d), wait = all.filter(x => byItself(x, d));
  if (wait.length) return h('div', { class: 'autol' }, icon('sync'), h('span', { class: 'wrap' }, h('b', {}, '自动换节点'), wait.map(x => h('span', { class: 'small muted' }, `${x.domain} 换到 ${x.plan.want.map(ip => nodeName(d, ip)).join('、')}，${dueText(x, d) || '正在观察'}`))));
  if (!d.auto.on && all.some(x => x.way.mode !== 'pick')) return h('div', { class: 'autol' }, icon('sync'), h('span', { class: 'wrap' }, h('b', {}, '不想每次手动换？'), h('span', { class: 'small muted' }, '可以让面板自己换到更快的节点')), h('button', { class: 'btn sm pri', type: 'button', onclick: () => autoBox(d) }, d.failover ? '自动换' : '去设置'));
  return null;
}
const WAY = { auto: ['综合最快', '到大陆的速度和回源速度一起算，有更快的节点时会建议换'], near: ['离大陆最近', '只看大陆三网到节点的速度，不管回源多远。适合图片、下载这类大多能从缓存直接返回的网站'], pick: ['自己指定', '固定用你勾选的节点。它们都出问题时，才临时用别的'] };
const nodeName = (d, ip) => d.nodes.find(n => n.ip === ip)?.name || ip;
const LEVEL = { bad: ['x', '要尽快处理'], warn: ['warn', '建议处理'], tip: ['book', '可以更好'] };
const issueRow = (r, more) => h('li', { class: 'lv-' + r.level }, h('span', { class: 'lvi', title: LEVEL[r.level][1], role: 'img', 'aria-label': LEVEL[r.level][1] }, icon(LEVEL[r.level][0])), h('div', { class: 'what' }, h('b', { class: 'wrap' }, r.title), r.why && h('p', { class: 'small muted wrap' }, r.why)), h('div', { class: 'actions' }, r.act, more));
const issues = list => list.length > 0 && h('section', { class: 'card todo gapb' }, h('ul', { class: 'found' }, list.map(r => issueRow(r))));
const openLogs = (domain, q) => { state.log = { minutes: '1440', who: '', ...q }; location.hash = `#/site/${domain}/logs`; };
// everything worth a look in one list, worst first: what is wrong now, and what the regular self-check found
function todoCard(d) {
  const box = h('section', { class: 'card todo gapb' }), few = innerWidth < 760 ? 2 : 4;
  const set = r => { d.health = r; paint(); };
  const run = (path, body, done) => async e => { const b = e.currentTarget; b.disabled = true; try { set(await api('health/' + path, 'POST', body)); toast(done); } catch (err) { b.disabled = false; toast(err.message, true); } };
  const act = i => i.to ? go(i.t, i.to) : h('button', { class: 'btn sm', type: 'button', onclick: () => { if (i.log) return openLogs(i.log, i.q); const x = d.sites.find(s => s.domain === i.ban); x ? banIp(x, i.ip, 'ip_deny') : toast('这个域名已经不在了', true); } }, i.t);
  const hide = r => {
    const f = form([h('p', { class: 'muted' }, r.title), field('多久不再提醒', select('days', '7', { 7: '7 天', 30: '30 天', 0: '一直不提醒' }), '只是不显示，问题本身还在。之后可以在这张卡片里恢复')], '忽略', async v => { set(await api('health/ignore', 'POST', { keys: r.keys, days: +v.days })); dl.close(); }, h('button', { class: 'btn', type: 'button', onclick: () => dl.close() }, '取消'));
    const dl = dialog('忽略这条提醒', f);
  };
  const now = [...problems(d), ...warnings(d), ...changes(d)], rank = { bad: 0, warn: 1, tip: 2 };
  const paint = () => {
    const r = d.health, all = [...now, ...r.at ? r.found : []].map((x, i) => [rank[x.level], i, x]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(x => x[2]), n = all.length, bad = all.some(x => x.level === 'bad');
    const more = n > few && h('button', { class: 'link', type: 'button', 'aria-expanded': String(!!state.open), onclick: () => { state.open = !state.open; paint(); } }, state.open ? '收起' : `展开全部 ${n} 项`);
    box.replaceChildren(h('div', { class: 'row todoh' }, h('h2', {}, '待处理', n > 0 && h('span', { class: 'badge' + (bad ? '' : ' calm') }, String(n))), h('span', { class: 'actions' }, r.at > 0 && h('span', { class: 'small muted' }, cn(r.at, hm) + ' 检查'), h('button', { class: 'link', type: 'button', onclick: run('check', {}, '已重新检查') }, '重新检查'))),
      n ? h('ul', { class: 'found' }, all.slice(0, state.open ? n : few).map(x => issueRow(x.do ? { ...x, act: x.do.map(act) } : x, x.do && h('button', { class: 'link', type: 'button', onclick: () => hide(x) }, '忽略')))) : h('p', { class: 'allok' }, icon('ok'), r.at ? '没有需要处理的问题。改了设置会马上重新判断，访问日志每 15 分钟检查一次。' : '没有发现问题。面板刚启动，稍后会有完整的检查结果。'), autoLine(d) || '',
      h('div', { class: 'row foot0' }, more || h('span', { class: 'small muted' }, r.good.length ? `正常：${r.good.join('、')}` : ''), r.hidden > 0 && h('button', { class: 'link', type: 'button', onclick: run('restore', {}, '已恢复全部提醒') }, `已忽略 ${r.hidden} 项，恢复`)));
  };
  paint();
  return box;
}
// people and programs, told apart
const MIX = [['people', '访客', 'k1'], ['programs', '程序', 'k2'], ['blocked', '被拦截', 'k3']];
function visitsCard(d) {
  const rows = d.sites.filter(x => d.visits[x.domain]).map(x => ({ domain: x.domain, ...d.visits[x.domain] })).map(r => ({ ...r, all: r.people + r.programs + r.blocked })).sort((a, b) => b.all - a.all);
  if (!rows.length) return null;
  const sum = k => rows.reduce((n, r) => n + r[k], 0), all = sum('all');
  return h('section', { class: 'card mix' }, h('h2', {}, '谁在访问'), h('p', { class: 'small muted' }, '近 24 小时。程序包括爬虫、监控和定时上报，点域名看明细'),
    h('div', { class: 'legend' }, MIX.map(([k, name, c]) => h('span', {}, h('i', { class: c }), name + ' ', h('b', {}, num(sum(k))), h('span', { class: 'muted' }, ` ${pct(sum(k), all)}`)))),
    h('ul', {}, rows.map(r => h('li', {}, h('div', { class: 'row' }, h('a', { href: `#/site/${r.domain}/stats`, class: 'strong cut' }, r.domain), h('span', { class: 'small muted' }, `${num(r.uv)} 位访客 · ${num(r.all)} 次`)),
      h('div', { class: 'parts', role: 'img', 'aria-label': MIX.map(([k, name]) => `${name} ${pct(r[k], r.all)}`).join('，') }, MIX.map(([k, name, c]) => { if (!r[k]) return null; const i = h('i', { class: c, title: `${name} ${num(r[k])} 次，${pct(r[k], r.all)}` }); i.style.flexGrow = r[k]; return i; }))))));
}
// the administrator can overrule how a request is sorted
async function whoRules() {
  const r = await api('visits'), area = (k, label, hint) => field(label, h('textarea', { name: k, rows: 5, spellcheck: false }, r[k].join('\n')), hint), split = v => v.split('\n').map(i => i.trim()).filter(Boolean);
  const f = form([h('p', { class: 'small muted' }, '面板按浏览器标识和访问规律自动区分：带有程序名字的、一直请求同一个地址的、几乎全部失败的算程序。认错时在这里改，对全部域名生效，只影响统计和日志，不影响能不能访问。'),
    area('bot', '算作程序', '一行一个：IP、网段，或浏览器标识里的一段文字'), area('human', '算作访客', '写法相同，优先于自动判断')], '保存', async v => { await api('visits', 'PUT', { bot: split(v.bot), human: split(v.human) }); dl.close(); toast('已保存，正在重新整理已有的日志'); setTimeout(() => render(true), 2500); }, h('button', { class: 'btn', type: 'button', onclick: () => dl.close() }, '取消'));
  const dl = dialog('怎么区分访客和程序', f);
}
const countAs = async (ip, kind) => {
  const r = await api('visits');
  for (const k of ['bot', 'human']) r[k] = r[k].filter(i => i !== ip);
  r[kind].push(ip); await api('visits', 'PUT', { bot: r.bot, human: r.human });
};
// average delay from the three mainland networks
const toChina = n => { const v = Object.values(n.quality?.isp || {}).map(i => i.ms).filter(i => i != null); return v.length ? `大陆 ${Math.round(v.reduce((a, b) => a + b, 0) / v.length)} 毫秒` : ''; };
// visitors -> machines in use -> origins, at a glance
function hero(d) {
  const using = d.nodes.filter(n => d.sites.some(x => x.enabled && x.dns_ips.includes(n.ip))), live = using.filter(n => n.online), sites = d.sites.filter(x => x.enabled), online = d.nodes.filter(n => n.online).length;
  const served = sites.filter(x => x.dns === 'ok' || x.dns === 'partial').length, fine = served > 0 && live.length === using.length && !sites.some(x => x.health.length && x.health.every(i => !i.code || i.code >= 500));
  const title = !d.nodes.length ? '先添加第一台节点' : !served ? '还没有域名指向节点' : fine ? `${served} 个域名正在加速` : '有服务需要检查';
  const box = (ic, name, sub, ok = true) => h('div', { class: 'hop' + (ok ? '' : ' down') }, h('span', { class: 'tile' }, icon(ic)), h('span', { class: 'cut' }, h('b', { class: 'cut' }, name), h('span', { class: 'small muted cut' }, sub)));
  const link = ok => h('i', { class: 'flow' + (ok ? '' : ' off'), 'aria-hidden': 'true' });
  const origins = new Set(sites.map(x => x.origin_host)).size;
  return h('section', { class: 'hero' + (fine || !served ? '' : ' alert') }, h('div', { class: 'say' }, h('span', { class: 'tile big' }, icon(fine ? 'shield' : d.nodes.length ? 'warn' : 'server')), h('div', {}, h('h2', {}, title), h('p', { class: 'small' }, `${online} / ${d.nodes.length} 台节点在线 · ${sites.length} 个域名启用`))),
    d.nodes.length > 0 && h('div', { class: 'path' }, box('user', '访客', '打开网站'), link(live.length), h('div', { class: 'hops' }, using.length ? using.slice(0, 3).map(n => box('server', n.name, toChina(n) || n.region || n.ip, n.online)) : box('server', '节点', '还没有在用的', false)), link(live.length), box('globe', '源站', `${origins} 个`, origins > 0)));
}
// long lists: search and filter in place, remembered while moving between pages
function finder(key, list, text, filters, view) {
  const st = state.find[key] ||= { q: '', f: 'all' }, grid = h('div', { class: 'grid g3' });
  const all = { all: ['全部', () => true], ...filters }, hit = k => list.filter(all[k][1]);
  if (!all[st.f] || !hit(st.f).length) st.f = 'all';
  const paint = move => {
    const q = st.q.trim().toLowerCase(), rows = hit(st.f).filter(x => text(x).toLowerCase().includes(q));
    grid.replaceChildren(...(rows.length ? rows.map(view) : [h('section', { class: 'card empty' }, h('b', {}, '没有找到'), '换个关键词，或选“全部”')]));
    if (move && !calm.matches) [...grid.children].forEach((c, i) => c.animate([{ opacity: 0, transform: 'translateY(8px)' }, { opacity: 1, transform: 'none' }], { duration: 240, delay: Math.min(i, 8) * 25, easing: 'ease-out', fill: 'backwards' }));
    for (const b of pills.children) b.setAttribute('aria-pressed', String(b.dataset.f === st.f));
  };
  const pills = h('div', { class: 'pills', role: 'group', 'aria-label': '筛选' }, Object.entries(all).filter(([k]) => k === 'all' || hit(k).length).map(([k, [name]]) => h('button', { type: 'button', 'data-f': k, onclick: () => { st.f = k; paint(true); } }, name, h('span', {}, String(hit(k).length)))));
  const box = h('label', { class: 'search' }, icon('find'), h('input', { type: 'search', value: st.q, placeholder: '搜索', 'aria-label': '搜索', autocomplete: 'off', spellcheck: false, oninput: e => { st.q = e.target.value; paint(); } }));
  paint();
  return [list.length > 2 && h('div', { class: 'finder' }, pills, box), grid];
}
// says what happened to the DNS records after a change of nodes
const dnsSaid = (r, x) => toast(r.error ? `方案已保存。${r.error}` : r.changed ? '已修改 Cloudflare 解析，几分钟内生效' : x || '已保存', !!r.error);
// why another node is suggested, in words and as a sum
function moveWhy(x) {
  const rows = x.plan.rows, now = rows.filter(r => x.dns_ips.includes(r.ip)), want = rows.filter(r => x.plan.want.includes(r.ip));
  const names = l => l.map(r => r.name).join('、'), leave = now.filter(r => !want.includes(r)), join = want.filter(r => !now.includes(r)), off = leave.filter(r => r.role === 'off');
  const a = leave[0], b = join[0] || want[0], known = a && b && a.cost != null && b.cost != null, hit = x.traffic.req >= 100 && x.traffic.hits / x.traffic.req;
  const text = x.way.mode === 'pick' && !x.plan.lost ? `你给这个域名指定了 ${names(want)}，但解析还没有改过去。`
    : off.length ? `${off.map(r => `${r.name}现在${r.why}`).join('；')}，所以要换到 ${names(want)}。`
    : !leave.length ? `${names(join)} 和现在的节点差别不大。两台一起用，一台出问题时另一台还能服务。`
    : !join.length ? `${names(leave)} 比 ${names(want)} 慢不少，建议只留快的。`
    : !known ? `${names(want)} 的测量结果更好。`
    : a.near < b.near && x.way.mode !== 'near' ? `${a.name} 离大陆更近，但到你的源站要 ${a.far} 毫秒，${b.name} 只要 ${b.far} 毫秒。` + (hit !== false && hit < .5 ? `这个网站近期只有 ${Math.round(hit * 100)}% 的请求能从缓存直接返回，其余都要去源站取，` : '没有缓存的内容都要去源站取，') + `合起来 ${b.name} 更快。`
    : `${b.name} 到大陆的速度比 ${a.name} 更好` + (a.far > b.far && x.way.mode !== 'near' ? '，到源站也更快。' : '。');
  const list = [...now, ...join], ms = v => v == null ? '—' : `${v} 毫秒`, near = x.way.mode === 'near';
  return [h('p', {}, text), list.length > 0 && h('div', { class: 'scroll' }, h('table', { class: 'sum' }, h('thead', {}, h('tr', {}, h('th', {}, ''), list.map(r => h('th', { class: 'n' }, r.name, h('br'), h('span', { class: 'small muted' }, [now.includes(r) && '现在', want.includes(r) && '建议'].filter(Boolean).join(' · ')))))),
    h('tbody', {}, h('tr', {}, h('td', {}, '大陆访客到节点', h('span', { class: 'small muted' }, h('br'), '一个来回，已算上丢包')), list.map(r => h('td', { class: 'n' }, ms(r.near)))),
      !near && h('tr', {}, h('td', {}, '节点到源站', h('span', { class: 'small muted' }, h('br'), '没有缓存时去取一次')), list.map(r => h('td', { class: 'n' }, ms(r.far)))),
      h('tr', { class: 'total' }, h('td', {}, near ? '用来比较的延迟' : '预计首次打开', !near && h('span', { class: 'small muted' }, h('br'), '约 5 个来回，加一次回源')), list.map(r => h('td', { class: 'n' }, r.role === 'off' ? r.why : (near ? r.cost : r.open) == null ? '还没有结果' : ms(near ? r.cost : r.open)))))))];
}
const canPoint = (x, d) => d.can_dns && !x.plan.lost && ['ok', 'partial'].includes(x.dns);
const dueText = (x, d) => d.due[x.domain] ? (d.due[x.domain] <= d.now + 60 ? '很快会自动改' : `没有变化的话，${cn(d.due[x.domain], { ...md, ...hm })} 自动改`) : '';
function moveBox(x, d) {
  const now = d.nodes.filter(n => x.dns_ips.includes(n.ip)), err = h('p', { class: 'err', role: 'alert' });
  const act = (text, cls, fn) => h('button', { class: 'btn ' + cls, type: 'button', onclick: async e => {
    const all = dl.querySelectorAll('.db button'); all.forEach(b => { b.disabled = true; }); e.currentTarget.classList.add('busy'); err.textContent = '';
    try { await fn(); dl.close(); render(true); } catch (y) { err.textContent = y.message; }
    all.forEach(b => { b.disabled = false; b.classList.remove('busy'); });
  } }, text);
  const go = canPoint(x, d) && act('改到建议的节点', 'pri', async () => { const r = await api(`sites/${x.domain}/dns`, 'POST'); if (r.error) throw new Error(r.error); dnsSaid(r, '解析已经是这样，不用修改'); });
  // a node that is down is nothing to hold on to
  const stay = x.way.mode !== 'pick' && x.dns === 'ok' && now.length > 0 && !x.plan.rows.some(r => r.role === 'off' && x.dns_ips.includes(r.ip)) && act('不换，保持现在的', 'lead', async () => { await api(`sites/${x.domain}/way`, 'PUT', { mode: 'pick', nodes: now.map(n => n.id) }); toast('已固定用现在的节点，不再提醒'); });
  const dl = dialog(x.way.mode === 'pick' && !x.plan.lost ? '解析还没有改' : '为什么建议换节点', h('p', { class: 'small muted' }, x.domain), h('div', { class: 'why' }, moveWhy(x),
    h('p', { class: 'small muted' }, go ? `点“改到建议的节点”，面板会把 Cloudflare 的 A 记录改为 ${x.plan.want.join('、')}。改之前先确认新节点能打开网站，打不开就不改。` : `请到 DNS 服务商把 A 记录改为 ${x.plan.want.join('、')}。` + (d.can_dns ? '' : '在“防护规则 → 故障切换”填好 Cloudflare 令牌后，可以在这里一键修改。'),
      d.due[x.domain] ? `你开启了自动换到更快的节点，${dueText(x, d)}。` : stay && '不处理也不影响使用，网站照常能打开。')), err, h('div', { class: 'actions' }, stay, go || h('button', { class: 'btn', type: 'button', onclick: () => dl.close() }, '知道了')));
}
async function wayBox(x, d) {
  const w = await have(`sites/${x.domain}/way`), name = ips => ips.map(ip => nodeName(d, ip)).join('、') || '没有可用的节点';
  const list = h('div', { class: 'picks one sub' }, w.nodes_all.map(n => h('label', {}, h('input', { type: 'checkbox', 'data-pick': 'node', value: n.id, checked: w.nodes.includes(n.id) }), h('span', { class: 'wrap' }, n.name),
    h('span', { class: 'small ' + (n.why ? 'badt' : 'muted') }, n.why || (n.auto == null ? '还没有测速结果' : `${n.open == null ? '' : `首次打开约 ${n.open} 毫秒 · `}到大陆 ${n.near} 毫秒`) + (n.new ? ' · 观察期' : '')))));
  const ways = h('div', { class: 'picks one', role: 'radiogroup', 'aria-label': '方案' }, Object.entries(WAY).map(([k, [title, text]]) => h('label', {}, h('input', { type: 'radio', name: 'mode', value: k, checked: w.mode === k, autofocus: w.mode === k }), h('span', { class: 'wrap' }, h('b', {}, title + (k === 'auto' ? '（推荐）' : '')), h('br'), h('span', { class: 'small muted' }, text)), w.want[k] && h('span', { class: 'tag' }, name(w.want[k])))));
  const mode = () => ways.querySelector(':checked').value, tip = h('p', { class: 'small muted' }, `时间是按实测估算的，越短越快。勾选多台时，访客会随机分到其中一台。新节点测满 ${d.rule.mature} 小时前是观察期，前两种方案先不用它。`);
  const paint = () => { list.hidden = tip.hidden = mode() !== 'pick'; };
  ways.addEventListener('change', paint); paint();
  const f = form([ways, list, tip, w.dns ? toggle('dns', true, '同时修改 Cloudflare 解析', '先确认新节点能打开网站再改，几分钟内生效') : h('p', { class: 'small muted' }, '保存后，按页面上的提示到 DNS 服务商修改 A 记录。在“防护规则 → 故障切换”填好 Cloudflare 令牌后，可以在这里直接修改。')], '保存', async v => {
    const r = await api(`sites/${x.domain}/way`, 'PUT', { mode: mode(), nodes: mode() === 'pick' ? picked(list, 'node').map(Number) : [], dns: !!v.dns });
    dl.close(); dnsSaid(r); render(true);
  }, h('button', { class: 'btn', type: 'button', onclick: () => dl.close() }, '取消'));
  const dl = dialog('选择节点', h('p', { class: 'small muted' }, x.domain), f);
}
function planCard(x, d) {
  const p = x.plan;
  if (!p) return null;
  const say = { ok: x.way.mode === 'pick' ? '现在的 DNS 和你指定的一样。' : '现在的 DNS 符合分配规则，不用调整。', watch: `正在使用的节点还没测满 ${state.data.rule.mature} 小时，先保持不变。`, none: '现在没有可用的节点。', change: `请把 A 记录设为：${p.want.join('、')}` }[p.status];
  return h('section', { class: 'card plan' }, h('div', { class: 'row' }, h('h2', {}, '节点分配'), h('button', { class: 'btn', onclick: () => wayBox(x, d).catch(e => toast(e.message, true)) }, '选择节点')),
    h('div', { class: 'row' }, h('span', { class: 'muted' }, '方案'), h('b', {}, WAY[x.way.mode][0])),
    p.lost && h('p', { class: 'small badt' }, '你指定的节点现在都不能用，先用别的顶上。'), h('p', { class: 'small muted' }, say),
    p.status === 'change' && ['ok', 'partial'].includes(x.dns) && h('p', {}, h('button', { class: 'btn pri', onclick: () => moveBox(x, d) }, '看原因并处理')),
    p.rows.map(r => h('div', { class: 'row' }, h('span', {}, h('b', {}, r.name), r.why && h('span', { class: 'small muted' }, h('br'), r.why)),
      h('span', { class: 'actions' }, r.cost != null && h('span', { class: 'small muted' }, x.way.mode !== 'near' && r.open != null ? `首次打开约 ${r.open} 毫秒` : `到大陆 ${r.near} 毫秒`), tag(...ROLE[r.role])))));
}
function lines(n) {
  const q = n.quality;
  if (!q || !Object.keys(q.isp).length) return h('p', { class: 'small muted' }, '三网线路测量中，约 5 分钟后有结果');
  return [h('div', { class: 'mini' }, Object.entries(ISP).map(([k, name]) => { const i = q.isp[k]; return h('div', {}, h('span', {}, name), h('b', {}, i ? (i.ms == null ? '不通' : i.ms + ' ms') : '—'), h('span', {}, i ? `丢包 ${i.loss}%` : '')); })),
    h('div', { class: 'row small' }, h('span', { class: 'muted' }, '折算延迟（含丢包）'), h('b', {}, q.hours < state.data.rule.mature ? `${q.score == null ? '—' : q.score + ' 毫秒'} · 已测 ${q.hours} / ${state.data.rule.mature} 小时` : q.score == null ? '—' : q.score + ' 毫秒'))];
}
const rulesCard = r => h('section', { class: 'card' }, h('div', { class: 'row' }, h('h2', {}, '分配规则'), route().page !== 'guard' && h('a', { href: '#/guard/plan', class: 'strong small' }, '修改')), h('ol', { class: 'rules' }, [
  ['看实测，不看地区', '每台节点每 5 分钟测一次到电信、联通、移动的延迟和丢包。'],
  ['比较折算延迟', `取最近 ${r.window} 小时里较差的时段（第 ${r.worse}% 位置），避免白天快、晚上卡。每 1% 丢包加 ${r.loss} 毫秒，越低越好。`],
  ['也看离源站多远', '访客打开网页要和节点来回约 5 次，节点只去源站取一次。所以离访客近更重要，回源时间按这个比例折算。'],
  ['最好的当主力', r.active > 1 ? `其他节点只有差距在 ${r.join} 毫秒以内才一起用，最多同时 ${r.active} 台，其余做备用。慢的节点不进 DNS，否则一部分访客会变慢。` : '每个域名只用最好的一台，其余做备用。'],
  [`新机器先观察 ${r.mature} 小时`, r.mature < 24 ? '观察期短于一天，可能没测到晚高峰，建议至少 24 小时。' : '测过一次晚高峰再决定是否启用。'],
  ['出问题就换', '离线、连不上源站，或流量用到你设定的值，会提示换成备用节点。如果每台的流量都用到了，就先用剩得最多的那台，不让网站打不开。'],
  ['不频繁切换', `已在用的节点，差距在 ${r.stay} 毫秒以内就保留。新节点要好 ${r.edge}% 再加 ${r.edge_ms} 毫秒以上才建议更换。`],
  ['增减机器自动重算', '添加、删除、修改机器或更换 IP 后，按同一套规则重新计算，台数和地区不限。换了 IP 的机器重新测量。'],
].map(([a, b]) => h('li', {}, h('b', {}, a), h('span', { class: 'muted' }, '：' + b)))));
const notes = list => list.map(t => h('div', { class: 'note bad' }, icon('warn'), h('span', {}, t)));

// ---------- pages ----------
const stat = (name, ic, val, sub, color = '', line) => h('section', { class: 'card stat ' + color }, h('div', { class: 'top' }, h('span', {}, name), h('span', { class: 'tile' }, icon(ic))), h('div', { class: 'val' }, val), h('div', { class: 'small muted' }, sub), line && line.some(v => v > 0) && spark(line));
const head = (title, sub, ...act) => h('div', { class: 'head' }, h('div', {}, h('h1', {}, title), h('p', {}, sub)), h('div', { class: 'actions' }, ...act));
const RNAME = { '24h': '近 24 小时', '7d': '近 7 天', '30d': '近 30 天' };
function statRow(d) {
  const t = total(d);
  return [stat('加速流量', 'pulse', count('bytes', t.bytes, bytes), `缓存直接返回 ${bytes(t.hit_bytes)}`, '', d.series.map(r => r.bytes)), stat('请求量', 'up', count('req', t.req, num), RNAME[state.range], 'green', d.series.map(r => r.req)),
    stat('缓存命中率', 'gauge', t.req ? count('hit', t.hits / t.req * 100, v => v.toFixed(1) + '%') : '暂无数据', `命中 ${num(t.hits)} 次`, 'violet', d.series.map(r => r.req ? r.hits / r.req : 0)), t];
}
function usageCard(d) {
  return h('section', { class: 'card flush' }, h('div', { class: 'cap row' }, h('h2', {}, '域名用量'), h('a', { href: '#/sites', class: 'strong small' }, '管理域名')),
    d.sites.length ? h('div', { class: 'scroll' }, cards(h('table', { class: 'usage' }, h('thead', {}, h('tr', {}, h('th', {}, '域名'), ['请求量', '流量', '命中率', '服务器错误'].map(x => h('th', { class: 'n' }, x)))),
      h('tbody', {}, [...d.sites].sort((a, b) => b.traffic.req - a.traffic.req).map(x => { const odd = !x.enabled ? 'off' : oddTags(x, d.now).length ? 'log' : 'on', say = { off: '已停用', log: '需要留意', on: '正常' }[odd]; return h('tr', {}, h('td', {}, h('a', { href: '#/site/' + x.domain, class: 'strong fdot ' + odd, title: say, 'aria-label': `${x.domain}，${say}` }, x.domain)),
        h('td', { class: 'n' }, num(x.traffic.req)), h('td', { class: 'n' }, bytes(x.traffic.bytes)), h('td', { class: 'n' }, x.traffic.req ? pct(x.traffic.hits, x.traffic.req) : '—'), h('td', { class: 'n' + (x.traffic.e5 ? ' strong' : '') }, num(x.traffic.e5))); }))))) : h('div', { class: 'empty' }, '还没有域名'));
}
function pageHome(d) {
  const [a, b, c, t] = statRow(d), on = d.nodes.filter(n => n.online).length;
  return [head('总览', '所有节点和域名的运行情况', rangeSeg()), hero(d), !d.nodes.length && h('div', { class: 'note info' }, icon('sync'), h('span', {}, '换了新服务器，以前开过异地备份？', h('a', { href: '#/account', class: 'strong' }, '从节点取回备份'), '，不用重新设置。')),
    d.nodes.length > 0 && todoCard(d),
    h('div', { class: 'grid g4' }, a, b, c, stat('节点与域名', 'server', `${on} / ${d.nodes.length} 在线`, `${d.sites.filter(x => x.enabled).length} 个域名启用 · 服务器错误 ${num(t.e5)} 次`, 'orange', d.series.map(r => r.e5))),
    h('div', { class: 'split' }, h('div', { class: 'stack' }, trend(d), usageCard(d)), h('div', { class: 'stack' }, quotaCard(d), visitsCard(d)))];
}
function siteFields(x = {}) {
  return [!x.domain && field('域名', h('input', { name: 'domain', required: true, placeholder: 'www.example.com', autocomplete: 'off', spellcheck: false })),
    h('div', { class: 'two' }, field('源站地址', h('input', { name: 'origin_host', required: true, value: x.origin_host || '', placeholder: '服务器 IP', autocomplete: 'off', spellcheck: false })),
      field('源站端口', h('input', { name: 'origin_port', type: 'number', min: 1, max: 65535, required: true, value: x.origin_port || 80 }))),
    h('div', { class: 'two' }, field('回源协议', select('origin_scheme', x.origin_scheme || 'http', { http: 'HTTP', https: 'HTTPS' }), '节点访问源站的方式，访客始终使用 HTTPS'),
      field('缓存规则', select('cache_profile', x.cache_profile || 'static', PROFILE), '网页本身不缓存，登录和后台不受影响')),
    h('div', { class: 'two' }, field('缓存天数', h('input', { name: 'cache_days', type: 'number', min: 1, max: 365, required: true, value: x.cache_days || 7 })),
      field('单次上传上限（MB）', h('input', { name: 'max_upload_mb', type: 'number', min: 1, max: 4096, required: true, value: x.max_upload_mb || 512 }))),
    toggle('buffering', x.buffering ?? true, '响应缓冲', '普通网站开启；需要实时推送的应用关闭')];
}
function addSite(d, domain) {
  const ask = d.failover && toggle('failover', true, '加入故障切换', '节点出问题时，自动把这个域名换到正常的节点。只对 Cloudflare 里的域名有用');
  const f = form([...siteFields(), ask], '添加域名', async v => { const r = v.domain.trim().toLowerCase(), got = await api('sites', 'POST', v); dl.close(); toast(got?.failover ? `已添加，但故障切换暂时管不了它：${got.failover}` : '已添加，正在同步到节点', !!got?.failover); location.hash = '#/site/' + r; },
    h('button', { class: 'btn', type: 'button', onclick: () => dl.close() }, '取消'));
  const dl = dialog('添加域名', h('p', { class: 'small muted' }, '添加后把域名的 DNS 记录指向节点 IP，HTTPS 证书会自动申请，通常需要几分钟。不需要 TXT 记录。', h('a', { href: '#/help', class: 'strong', onclick: () => dl.close() }, '看图文教程')), h('br'), f);
  if (domain) f.elements.domain.value = domain;
}
// the same change for several sites at once
const picks = (name, rows, on) => h('div', { class: 'picks' }, rows.map(([v, more]) => h('label', {}, h('input', { type: 'checkbox', 'data-pick': name, value: v, checked: on(v) }), h('span', { class: 'wrap' }, v), more)));
const picked = (box, name) => [...box.querySelectorAll(`[data-pick=${name}]:checked`)].map(i => i.value);
// "select all" for a list of picks, with a count beside it
function pickAll(list) {
  const every = [...list.querySelectorAll('input')], sum = h('span', { class: 'small muted' });
  const all = h('input', { type: 'checkbox', onchange: () => { for (const i of every) i.checked = all.checked; paint(); } });
  const paint = () => { const n = every.filter(i => i.checked).length; all.checked = n > 0 && n === every.length; all.indeterminate = n > 0 && !all.checked; sum.textContent = `已选 ${n} 个`; };
  list.addEventListener('change', paint); paint();
  return [h('label', { class: 'pickall' }, all, '全选'), sum];
}
function batchBox(d) {
  const same = { '': '不改' }, yes = { ...same, true: '开启', false: '关闭' }, list = picks('site', d.sites.map(x => [x.domain]), () => false);
  const run = async (body, done) => {
    const domains = picked(list, 'site');
    if (!domains.length) throw new Error('请先勾选域名');
    const r = await api('batch', 'POST', { domains, ...body }); dl.close(); toast(done(r.count)); render(true);
  };
  const f = form([h('div', { class: 'row' }, pickAll(list)), list,
    h('h2', {}, '修改设置'), h('div', { class: 'two' }, field('防刷', select('guard', '', { ...same, ...GMODE })), field('WAF 防火墙', select('waf', '', { ...same, ...WMODE })),
      field('关闭 xmlrpc.php', select('xmlrpc_off', '', yes)), field('每分钟最多登录几次', select('login_limit', '', { ...same, n0: LOGIN[0], n3: LOGIN[3], n5: LOGIN[5], n10: LOGIN[10], n20: LOGIN[20] })),
      field('访客浏览器里保存多久', select('browser_ttl', '', { ...same, ...Object.fromEntries(Object.entries(TTL).map(([k, v]) => ['n' + k, v])) })), field('添加安全响应头', select('sec_headers', '', yes)), field('隐藏源站程序信息', select('hide_origin', '', yes)), field('使用恶意 IP 名单', select('lists', '', yes)), field('每个下载最快', select('rate_kb', '', { ...same, ...Object.fromEntries(Object.entries(RATE).map(([k, v]) => ['n' + k, v])) })), field('错误页', select('err_page', '', { ...same, ...EPAGE })), field('维护模式', select('maint', '', yes)))], '保存修改', async v => {
    const set = {};
    for (const [k, x] of Object.entries(v)) if (x) set[k] = x === 'true' ? true : x === 'false' ? false : /^n\d+$/.test(x) ? +x.slice(1) : x;
    if (!Object.keys(set).length) throw new Error('还没有选择要修改的内容');
    await run({ action: 'set', set }, n => n ? `已修改 ${n} 个域名，约半分钟内生效` : '这些域名已经是这样设置的');
  }, h('button', { class: 'btn lead', type: 'button', onclick: e => { const b = e.currentTarget, err = f.querySelector('.err'); b.disabled = true; err.textContent = ''; run({ action: 'purge' }, n => `正在清除 ${n} 个域名的缓存`).catch(x => { err.textContent = x.message; }).finally(() => { b.disabled = false; }); } }, icon('sync'), '清除缓存'));
  const dl = dialog('批量操作', f); dl.classList.add('wide');
}
function siteCard(x, d) {
  const at = x.dns_ips.map(ip => d.nodes.find(n => n.ip === ip)?.name).filter(Boolean), to = '#/site/' + x.domain;
  return h('section', { class: 'card lift scard' }, h('div', { class: 'row top' }, h('h2', { class: 'wrap' }, h('a', { href: to }, x.domain)), siteTags(x, d)),
    h('p', { class: 'way small' }, icon('server'), h('span', { class: at.length ? 'cut strong' : 'cut muted' }, at.join('、') || '没有指向节点'), h('span', { class: 'arrow', 'aria-label': '到源站' }, '→'), h('span', { class: 'mono muted cut', title: `${x.origin_host}:${x.origin_port}` }, `${x.origin_host}:${x.origin_port}`)),
    h('div', { class: 'mini' }, h('div', {}, h('span', {}, '请求量'), h('b', {}, num(x.traffic.req))), h('div', {}, h('span', {}, '流量'), h('b', {}, bytes(x.traffic.bytes))), h('div', {}, h('span', {}, '命中率'), h('b', {}, x.traffic.req ? pct(x.traffic.hits, x.traffic.req) : '—'))),
    h('div', { class: 'cardfoot' }, h('span', { class: 'quick' }, [['stats', '访问分析'], ['logs', '日志'], ['cache', '缓存'], ['security', '安全']].map(([k, t]) => h('a', { href: `${to}/${k}`, 'aria-label': `${x.domain} ${t}` }, t))), h('a', { class: 'strong go', href: to, 'aria-label': `管理 ${x.domain}` }, '管理')));
}
function pageSites(d) {
  const todo = x => x.enabled && (oddTags(x, d.now).length > 0 || siteProblems(x).length > 0 || x.plan?.status === 'change');
  return [head('我的域名', '管理域名、源站和缓存规则', h('a', { class: 'btn', href: '#/help' }, icon('book'), '使用教程'), d.sites.length > 1 && h('button', { class: 'btn', onclick: () => batchBox(d) }, icon('list'), '批量操作'), h('button', { class: 'btn pri', onclick: () => addSite(d) }, icon('plus'), '添加域名')),
    d.sites.length ? finder('sites', d.sites, x => x.domain + ' ' + x.origin_host, { ok: ['正常', x => x.enabled && !todo(x)], todo: ['需要留意', todo], off: ['已停用', x => !x.enabled] }, x => siteCard(x, d))
      : h('section', { class: 'card empty' }, h('span', { class: 'tile big' }, icon('globe')), h('b', {}, '还没有域名'), '添加后，节点会自动取走配置')];
}
const TABS = { '': '概览', stats: '访问分析', speed: '速度', logs: '访问日志', cache: '缓存', security: '安全', rules: '规则', pages: '错误页与维护', origin: '源站与网络' };
const ACT = { country: '国家和地区', badip: '恶意 IP 名单', ip: 'IP 黑名单', ua: '标识黑名单', hotlink: '防盗链', rate: '限速', rule: '页面规则', 'waf-file': '探测敏感文件', 'waf-path': '目录穿越', 'waf-sqli': 'SQL 注入', 'waf-xss': '脚本注入', 'waf-rce': '远程执行', 'waf-lfi': '文件包含', 'waf-ssrf': '内网探测', 'waf-crlf': '换行注入', 'waf-upload': '执行上传的文件', 'waf-xxe': 'XML 注入', 'waf-scan': '扫描工具', 'waf-own': '自定义规则', 'waf-mine': '自定义规则', check: '浏览器验证', xmlrpc: '登录保护', stop: '流量到上限' };
const TTL = { 0: '由源站决定', 3600: '1 小时', 14400: '4 小时', 86400: '1 天', 604800: '7 天', 2592000: '30 天' };
const LOGIN = { 0: '不限制', 3: '3 次', 5: '5 次（推荐）', 10: '10 次', 20: '20 次' };
const area = (name, list, holder) => h('textarea', { name, rows: Math.min(8, Math.max(3, list.length + 1)), defaultValue: list.join('\n'), placeholder: holder, spellcheck: false });
const card = (title, sub, ...kids) => h('section', { class: 'card' }, h('h2', {}, title), sub && h('p', { class: 'small muted' }, sub), h('div', { class: 'body' }, ...kids));
const RATE = { 0: '不限', 512: '512 KB/秒', 1024: '1 MB/秒', 2048: '2 MB/秒', 5120: '5 MB/秒', 10240: '10 MB/秒', 20480: '20 MB/秒', 51200: '50 MB/秒' };
const EPAGE = { down: '连不上源站时显示（推荐）', all: '源站自己报 502、503、504 时也显示', off: '不显示' };
const regions = new Intl.DisplayNames(['zh-CN'], { type: 'region' });
const cname = cc => { if (!cc || cc === 'ZZ') return '未知'; if (cc === 'HK') return '香港'; if (cc === 'MO') return '澳门'; if (cc === 'TW') return '台湾'; try { return regions.of(cc) || cc; } catch { return cc; } };
const byName = codes => codes.filter(c => c !== 'ZZ').map(c => [c, cname(c)]).sort((a, b) => a[1].localeCompare(b[1], 'zh-CN'));
// chosen countries as removable tags, with a box that finds one by its Chinese name or code
function countryPick(name, chosen, codes) {
  const all = byName([...new Set([...codes, ...chosen])]), on = new Set(chosen), tags = h('div', { class: 'pickds' }), id = 'cc-' + name;
  const input = h('input', { 'aria-label': '添加国家或地区', placeholder: '输入名称，如 俄罗斯', autocomplete: 'off', spellcheck: false });
  input.setAttribute('list', id);  // read-only as a property
  const paint = () => tags.replaceChildren(...[...on].map(c => h('button', { type: 'button', class: 'pickd', 'aria-label': '移除' + cname(c), onclick: () => { on.delete(c); paint(); box.dispatchEvent(new Event('input', { bubbles: true })); } }, cname(c), icon('x'))));
  const take = strict => { const t = input.value.trim(), hit = all.find(([c, n]) => n === t || c === t.toUpperCase()); if (hit) { on.add(hit[0]); input.value = ''; paint(); } else if (strict && t) toast('没有找到这个国家或地区', true); };
  input.addEventListener('input', () => all.some(([, n]) => n === input.value.trim()) && !all.some(([, n]) => n !== input.value.trim() && n.startsWith(input.value.trim())) && take());
  input.addEventListener('change', () => take(true));
  input.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); take(true); } });
  const box = h('div', { 'data-rows': name }, tags, input, h('datalist', { id }, all.map(([c, n]) => h('option', { value: n }, c))));
  box.read = () => [...on]; paint();
  return box;
}
// a list of rows that can be added and removed inside a form
function rowsEdit(name, rows, max, addText, cells) {
  const touched = () => box.dispatchEvent(new Event('input', { bubbles: true })), list = h('div', { class: 'rows' }), empty = h('p', { class: 'small muted' }, '还没有设置');
  const sync = () => { empty.hidden = list.childElementCount > 0; add.disabled = list.childElementCount >= max; };
  const push = (r = {}) => { const line = h('div', { class: 'line' }, cells(r), h('button', { class: 'link danger', type: 'button', onclick: () => { line.remove(); sync(); touched(); } }, '移除')); list.append(line); sync(); return line; };
  const add = h('button', { class: 'btn', type: 'button', onclick: () => { push().querySelector('input,select').focus(); touched(); } }, icon('plus'), addText);
  const box = h('div', { 'data-rows': name }, empty, list, add);
  box.read = () => [...list.children].map(l => Object.fromEntries([...l.querySelectorAll('[data-k]')].map(i => [i.dataset.k, i.value])));
  rows.forEach(push); sync();
  return box;
}
const cell = (k, label, props) => h('input', { 'data-k': k, 'aria-label': label, placeholder: label, autocomplete: 'off', spellcheck: false, ...props });
const pick = (k, label, value, options, on) => h('select', { 'data-k': k, 'aria-label': label, onchange: on }, Object.entries(options).map(([v, name]) => h('option', { value: v, defaultSelected: v === String(value) }, name)));
const siteForm = (x, ...cards) => { const f = form(cards, '保存设置', async v => {
  const body = { options: {} };
  for (const k in v) (k in x.options ? body.options : body)[k] = v[k];
  await api('sites/' + x.domain, 'PUT', body); f.classList.remove('dirty'); toast('已保存，约半分钟内对所有节点生效'); render(true);
}); return long(f); };
const banIp = (x, ip, key) => confirmBox(key === 'ip_deny' ? '拉黑这个 IP？' : '把这个 IP 加入白名单？', key === 'ip_deny' ? `${ip} 将不能访问 ${x.domain}。请先确认它不是你自己的网络。` : `${ip} 访问 ${x.domain} 时不再受黑名单、WAF 防火墙和限速影响。`, key === 'ip_deny' ? '拉黑' : '加入白名单',
  async () => { const now = (await api('overview?range=24h&domain=' + x.domain)).sites.find(i => i.domain === x.domain).options[key]; await api('sites/' + x.domain, 'PUT', { options: { [key]: [...now, ip] } }); toast('已保存，约半分钟内生效'); }, key === 'ip_deny');

async function pageSite(d, x, tab) {
  const top = [h('p', { class: 'backl' }, h('a', { href: '#/sites', class: 'small strong' }, '‹ 我的域名')), h('div', { class: 'head site' }, h('div', { class: 'who1' }, h('h1', { class: 'wrap' }, x.domain), siteTags(x, d)), h('div', { class: 'actions' }, h('a', { class: 'btn', href: 'https://' + x.domain, target: '_blank', rel: 'noopener noreferrer' }, icon('out'), '打开网站'), !tab && rangeSeg())),
    h('nav', { class: 'tabs', 'aria-label': '域名设置' }, Object.entries(TABS).map(([k, name]) => h('a', { href: `#/site/${x.domain}${k && '/' + k}`, 'aria-current': k === tab ? 'page' : null }, name)))];
  const body = { stats: siteStats, speed: siteSpeed, logs: siteLogs, cache: siteCache, security: siteSecurity, rules: siteRules, pages: sitePages, origin: siteOrigin }[tab] || siteHome;
  return [...top, ...await body(x, d)];
}
function siteHome(x, d) {
  if (d.part) d.sum = x.traffic;
  const [a, b, c] = statRow(d), ips = x.plan?.want || [];
  const pointed = x.dns === 'ok' || x.dns === 'partial';
  const warn = pointed ? '域名的 DNS 现在还指向节点，操作后网站会立即打不开。请先把 DNS 改到别处。' : '';
  const setOn = on => api('sites/' + x.domain, 'PUT', { enabled: on });
  const checks = i => (i.list?.length > 1 ? i.list : [i]).map(o => h('div', { class: 'row' }, h('span', { class: 'muted' }, `从 ${i.node}` + (o.addr ? ` 到 ${o.addr}` : '')), h('span', { class: 'right ans' }, o.code ? `${o.code} · ${o.ms} 毫秒` : o.error || '连不上')));
  return [issues(siteProblems(x, true)),
    x.options.dev_until > d.now && h('div', { class: 'note info' }, icon('wait'), h('span', {}, `开发模式已开启，${cn(x.options.dev_until, hm)} 自动结束。期间不使用缓存。`)),
    x.enabled && !pointed && x.dns !== 'unknown' && h('div', { class: 'note' }, icon('warn'), h('span', {}, ips.length ? `这个域名还没有指向你的节点。请在 DNS 服务商添加 A 记录：${ips.join('、')}（Cloudflare 请选“仅 DNS”）。切换后证书签发前会有几分钟打不开。` : '现在没有在线的节点。', h('a', { href: '#/help', class: 'strong' }, '看图文教程'))),
    h('div', { class: 'split' }, h('div', { class: 'stack' }, h('div', { class: 'grid g3s' }, a, b, c), trend(d), h('div', { class: 'grid g2 top' }, card('DNS 与证书', '',
        h('div', { class: 'row' }, h('span', { class: 'muted' }, x.dns_wait ? '已改为' : '当前解析到'), h('span', { class: 'mono right' }, x.dns_ips.join('、') || '—')), x.dns_wait && h('p', { class: 'small muted' }, '刚修改过，正在各地生效，通常几分钟，最多约 15 分钟。'),
        h('div', { class: 'row' }, h('span', { class: 'muted' }, '应指向'), h('span', { class: 'mono right' }, ips.join('、') || '—')),
        h('div', { class: 'row' }, h('span', { class: 'muted' }, '证书到期'), h('span', {}, x.cert_expires ? cn(x.cert_expires, ymd) + (x.cert_own ? '（自己上传）' : '（自动续期）') : '等待申请')),
        h('div', {}, h('a', { href: '#/certs/' + x.domain, class: 'small strong' }, '管理证书'))),
      card('源站检查', `${x.origin_scheme}://${x.origin_host}:${x.origin_port}`, x.health.length ? x.health.map(checks) : h('p', { class: 'muted' }, '还没有结果'), h('div', {}, h('a', { href: `#/site/${x.domain}/origin`, class: 'small strong' }, '修改源站')))), historyCard(x)),
      h('div', { class: 'stack' }, planCard(x, d), card('域名管理', '',
        h('div', { class: 'row' }, h('span', {}, h('b', {}, '维护模式'), h('br'), h('span', { class: 'small muted' }, x.options.maint ? '访客现在看到的是维护页' : '让访客看到维护页，你自己照常访问')), h('button', { class: 'btn', onclick: () => { const go = on => api('sites/' + x.domain, 'PUT', { options: { maint: on } }).then(() => toast('约半分钟内生效')); x.options.maint ? go(false).then(() => render(true), e => toast(e.message, true)) : confirmBox('开启维护模式？', `除了你和白名单里的 IP，其他人打开 ${x.domain} 都会看到维护页，接口和 App 也会停用。`, '开启', () => go(true)); } }, x.options.maint ? '结束维护' : '开启')),
        h('div', { class: 'row' }, h('span', {}, h('b', {}, x.enabled ? '停用加速' : '启用加速'), h('br'), h('span', { class: 'small muted' }, x.enabled ? '节点停止服务这个域名' : '重新下发到所有节点')), h('button', { class: 'btn', onclick: () => x.enabled ? confirmBox('停用这个域名？', warn || '节点会停止服务这个域名，设置会保留。', '停用', () => setOn(false)) : setOn(true).then(() => render(true), e => toast(e.message, true)) }, x.enabled ? '停用' : '启用')),
        h('div', { class: 'row' }, h('span', {}, h('b', {}, '删除域名'), h('br'), h('span', { class: 'small muted' }, '设置、日志和证书不会保留')), h('button', { class: 'btn danger', onclick: () => confirmBox('删除这个域名？', warn || '节点会停止服务这个域名，设置无法恢复。', '删除', async () => { await api('sites/' + x.domain, 'DELETE'); location.hash = '#/sites'; }) }, '删除')))))];
}
function rank(title, sub, rows, name = r => r.k, act) {
  const max = Math.max(1, ...rows.map(r => r.n)), few = 8;
  const list = h('ol', { class: 'rank' }, rows.map((r, i) => { const b = fill(title + r.k, r.n / max * 100); return h('li', { hidden: i >= few }, h('div', { class: 'row' }, h('span', { class: 'cut', title: String(r.k) }, name(r)), h('span', { class: 'actions' }, act && act(r), h('b', {}, num(r.n)))), h('div', { class: 'bar' }, b)); }));
  const more = rows.length > few && h('button', { class: 'link', type: 'button', 'aria-expanded': 'false', onclick: () => { const open = list.children[few].hidden; [...list.children].forEach((l, i) => { l.hidden = i >= few && !open; }); more.textContent = open ? '收起' : `展开全部 ${rows.length} 项`; more.setAttribute('aria-expanded', String(open)); } }, `展开全部 ${rows.length} 项`);
  return card(title, sub, rows.length ? list : h('p', { class: 'small muted' }, '这段时间没有记录'), more && h('div', {}, more));
}
async function siteSpeed(x) {
  const r = await have(`sites/${x.domain}/speed?range=${state.sr}&kind=${state.sk}`), page = state.sk === 'page', names = ['一半的访问快于', '九成的访问快于'];
  const cells = i => [h('td', { class: 'n' }, num(i.n)), h('td', { class: 'n strong' }, wait(i.mid)), h('td', { class: 'n' }, wait(i.slow)), h('td', { class: 'n' }, pct(i.hits, i.n))];
  const table = (first, rows, name, more) => h('div', { class: 'scroll' }, h('table', { class: 'log' }, h('thead', {}, h('tr', {}, h('th', {}, first), ['次数', '一半快于', '九成快于', '命中率', more && '平均大小'].map(t => t && h('th', { class: 'n' }, t)))), h('tbody', {}, rows.map(i => h('tr', {}, name(i), cells(i), more && h('td', { class: 'n' }, bytes(i.bytes)))))));
  const tip = page && r.n >= 20 && r.miss >= 500 && r.hits < r.n * .3 && !x.options.wp_page;
  return [h('div', { class: 'row bar0' }, h('p', { class: 'small muted' }, `从节点收到请求，到内容全部传给访客的时间。日志保留 ${r.keep_days} 天`), h('div', { class: 'actions' }, seg2(state.sr, { '24h': '24 小时', '7d': '7 天' }, v => { state.sr = v; render(); }, '时间范围'), h('button', { class: 'btn', onclick: () => render() }, '刷新'))),
    h('div', { class: 'row bar0' }, seg2(state.sk, { page: '网页', file: '图片、文件和接口' }, v => { state.sk = v; render(); }, '统计哪些请求'), h('p', { class: 'small muted' }, page ? '只算访客，不含程序' : '不含出错、被拦截的请求和长连接')),
    tip && h('div', { class: 'note info' }, icon('bolt'), h('span', {}, `网页多数要等源站生成，一般要 ${wait(r.miss)}。如果是 WordPress 网站，可以让节点直接返回网页。`, h('a', { href: `#/site/${x.domain}/cache`, class: 'strong' }, '去看 WordPress 加速'))),
    h('div', { class: 'grid g4' }, stat('一半的访问快于', 'pulse', r.mid == null ? '—' : count('mid', r.mid, wait), `共 ${num(r.n)} 次`), stat('九成的访问快于', 'wait', r.slow == null ? '—' : count('slow', r.slow, wait), '最慢的一成比它还慢', 'orange'), stat('节点直接返回', 'bolt', r.hit == null ? '—' : count('hit', r.hit, wait), `占 ${pct(r.hits, r.n)}`, 'green'), stat('要问源站', 'server', r.miss == null ? '—' : count('miss', r.miss, wait), '一半的情况快于这个时间', 'violet')),
    h('div', { class: 'stack' }, h('section', { class: 'card' }, h('h2', {}, r.step === 3600 ? '每小时快慢' : '每天快慢'), h('p', { class: 'small muted' }, '柱子越矮越快。北京时间'), h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'k1' }), names[0]), h('span', {}, h('i', { class: 'k2' }), names[1])),
      r.n ? chart(r.series, r.step, 'ms', names) : h('div', { class: 'empty' }, h('b', {}, '这段时间还没有访问记录'))),
    r.nodes.length > 0 && h('section', { class: 'card flush' }, h('div', { class: 'cap' }, h('h2', {}, '每个节点'), h('p', { class: 'small muted' }, '各节点的访客不同，离访客远的节点数字会大一些')), table('节点', r.nodes, i => h('td', {}, i.node))),
    h('section', { class: 'card flush' }, h('div', { class: 'cap' }, h('h2', {}, '最慢的网址'), h('p', { class: 'small muted' }, `至少有 ${r.least} 次访问的才列出${page ? '' : '。大文件传得久是正常的，请对照大小看'}`)), r.paths.length ? table('网址', r.paths, i => h('td', { class: 'mono req', title: i.path }, i.path), !page) : h('div', { class: 'empty' }, '没有符合条件的网址')))];
}
/** What was changed on this domain, with a way back. Filled in after the page is shown. */
function historyCard(x) {
  const box = h('div', {}), few = 5;
  const paint = list => box.replaceChildren(card('修改记录', '最近 30 次，每次都可以撤销', list.length ? list.map((r, i) => h('div', { class: 'row top', hidden: i >= few }, h('span', { class: 'wrap' }, h('b', {}, r.changes.slice(0, 3).map(c => c.name).join('、') + (r.changes.length > 3 ? ` 等 ${r.changes.length} 项` : '')), h('br'), h('span', { class: 'small muted' }, `${cn(r.ts, { ...md, ...hm })} `, r.changes.slice(0, 3).map(c => `${c.from} → ${c.to}`).join('；'))),
    h('button', { class: 'btn', onclick: () => back(r, i) }, i ? '退回到这之前' : '撤销'))) : h('p', { class: 'small muted' }, '还没有修改过。以后每次改设置都会记在这里。'),
  list.length > few && h('div', {}, h('button', { class: 'link', type: 'button', onclick: e => { box.querySelectorAll('.row[hidden]').forEach(r => { r.hidden = false; }); e.currentTarget.remove(); } }, `展开全部 ${list.length} 次`))));
  const back = (r, i) => confirmBox(i ? '退回到这次修改之前？' : '撤销这次修改？', (i ? `之后的 ${i} 次修改也会一起退回。` : '') + r.changes.slice(0, 6).map(c => `${c.name}：${c.to} → ${c.from}`).join('；') + (r.changes.length > 6 ? ' 等' : '') + '。退回后还可以再撤销。', i ? '退回' : '撤销', async () => { await api(`sites/${x.domain}/undo`, 'POST', { id: r.id }); toast('已退回，约半分钟内对所有节点生效'); }, false);
  have(`sites/${x.domain}/history`).then(paint, () => {});
  return box;
}
const WPT = { 60: '1 分钟', 300: '5 分钟', 600: '10 分钟（推荐）', 1800: '30 分钟', 3600: '1 小时' };
function wpCard(x, w) {
  const o = x.options, put = options => api('sites/' + x.domain, 'PUT', options);
  const old = w.old.length > 0 && (o.wp_page || w.wordpress) && h('p', { class: 'small badt' }, `${w.old.join('、')} 的节点程序要更新到 1.11.0 以上才有这个功能。`);
  const start = () => { const f = form([
      h('ul', { class: 'does small' }, ['文章、首页等网页放进节点缓存，访客不用等源站', '图片、样式和脚本一起缓存', '同一个 IP 每分钟最多尝试登录 5 次'].map(t => h('li', {}, t))),
      field('网页缓存多久', select('ttl', '600', WPT), '到时间后先给访客旧网页，同时在后台换新。在后台保存文章后，约一分钟内自动更新'),
      toggle('xml', o.xmlrpc_off, '同时关闭 xmlrpc.php', '常被用来猜密码。用 WordPress 手机 App 或 Jetpack 插件的不要关')], '开始加速', async v => {
      await put({ ...(['wordpress', 'static'].includes(x.cache_profile) ? {} : { cache_profile: 'wordpress' }), options: { wp_page: Number(v.ttl), ignore_query: false, login_limit: o.login_limit || 5, xmlrpc_off: v.xml } });
      dl.close(); toast('已开启，约半分钟内生效'); render(true); }), dl = dialog('WordPress 一键加速', f); };
  const time = h('select', { class: 'fit', 'aria-label': '网页缓存多久', onchange: async e => { try { await put({ options: { wp_page: Number(e.target.value) } }); toast('已保存，约半分钟内生效'); e.target.blur(); render(true); } catch (err) { toast(err.message, true); } } }, Object.entries(WPT).map(([k, v]) => h('option', { value: k, defaultSelected: k === String(o.wp_page) }, v)));
  const row = (name, text, act) => h('div', { class: 'row' }, h('span', {}, h('b', {}, name), h('br'), h('span', { class: 'small muted' }, text)), act);
  return card('WordPress 一键加速', '节点直接返回网页，不用每次等源站生成', ...o.wp_page ? [
    row('已开启', w.pages ? `近 24 小时 ${num(w.pages)} 次网页访问，${pct(w.hits, w.pages)} 由节点直接返回` : '还没有访问记录', h('button', { class: 'btn', onclick: () => confirmBox('关闭网页缓存？', '网页会改回每次读取源站，图片等静态文件不受影响。', '关闭', async () => { await put({ options: { wp_page: 0 } }); toast('已关闭，约半分钟内生效'); }, false) }, '关闭')),
    row('网页缓存多久', '到时间后先给访客旧网页，同时在后台换新', time),
    row('保存文章或清除全部缓存后', '自动清除旧网页，再提前打开首页和访问最多的网页，访客不用等')] : [
    row('未开启', w.wordpress ? `这是 WordPress 网站，近 24 小时有 ${num(w.pages)} 次网页访问` : '最近没有看到 WordPress 的请求，其他程序的网站不要开', h('button', { class: 'btn' + (w.wordpress ? ' pri' : ''), onclick: start }, '一键加速'))],
  old, h('p', { class: 'small muted' }, '登录的人、购物车、后台、搜索和带参数的网址始终读取源站。页面按地区或账号显示不同内容、又不用 Cookie 区分的网站不要开。'));
}
async function siteStats(x) {
  const r = await have(`sites/${x.domain}/stats?range=${state.sr}&who=${state.who}`), names = ['访客', '程序'], people = state.who === 'human', own = r.rules.bot.length + r.rules.human.length, sum = k => r.series.reduce((n, i) => n + i[k], 0);
  const act = k => { const [a, b] = k.split('|'); return actText(a, r.graphs) + (b === '1' ? '（已拦截）' : '（仅记录）'); };
  return [h('div', { class: 'row bar0' }, h('p', { class: 'small muted' }, r.since ? `根据访问日志统计，从 ${cn(r.since, { ...md, ...hm })} 开始有数据，日志保留 ${r.keep_days} 天` : '还没有访问日志'), h('div', { class: 'actions' }, seg2(state.sr, { '24h': '24 小时', '7d': '7 天' }, v => { state.sr = v; render(); }, '时间范围'), h('button', { class: 'btn', onclick: () => render() }, '刷新'))),
    h('div', { class: 'row bar0' }, seg2(state.who, { human: '只看访客', all: '全部请求' }, v => { state.who = v; render(); }, '统计哪些请求'), h('p', { class: 'small muted' }, `已认出 ${num(r.bots)} 次程序请求${r.habit ? `，其中 ${num(r.habit)} 次是按访问规律认出的` : ''}。`, h('button', { class: 'link', type: 'button', onclick: () => whoRules().catch(e => toast(e.message, true)) }, own ? `识别规则（${own}）` : '识别规则'))),
    h('div', { class: 'grid g4' }, stat('访客', 'user', count('uv', r.uv, num), '按 IP 和浏览器区分'), stat('网页浏览', 'pulse', count('pv', r.pv, num), '不含程序、图片和接口', 'violet'), stat('正在访问', 'up', count('online', r.online, num), '最近 5 分钟', 'green'), stat('拦截', 'shield', count('blocked', r.blocked, num), `另有 ${num(r.logged)} 次可疑请求仅记录`, 'orange')),
    h('div', { class: 'stack' }, h('section', { class: 'card' }, h('h2', {}, '每小时请求'), h('p', { class: 'small muted' }, '北京时间'), h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'k1' }), names[0] + ' ', h('b', {}, num(sum('a')))), h('span', {}, h('i', { class: 'k2' }), names[1] + ' ', h('b', {}, num(sum('b'))))),
      r.req ? chart(r.series, 3600, 'req', names) : h('div', { class: 'empty' }, h('b', {}, '这段时间还没有访问记录'))),
    h('div', { class: 'grid g2' }, rank('热门网页', '不含程序', r.pages), rank('国家和地区', (people ? '只算访客' : '全部请求') + '，点名称看日志', r.countries.slice(0, 15), i => [h('button', { class: 'link', onclick: () => openLogs(x.domain, { minutes: state.sr === '7d' ? '10080' : '1440', cc: i.k, who: people ? 'human' : '' }) }, cname(i.k)), h('span', { class: 'small muted' }, ` ${num(i.ips)} 个 IP${i.blocked ? `，拦截 ${num(i.blocked)}` : ''}`)]), rank('访客来源', '从哪个网站点进来', r.refs), rank('设备', '不含程序，按请求数', r.devices), rank('浏览器', '不含程序，按请求数', r.browsers),
      rank('请求最多的 IP', (people ? '只算访客' : '全部请求') + '，灰字是地区和出错次数', r.ips, i => [h('span', { class: 'mono' }, i.k), h('span', { class: 'small muted' }, ` ${cname(i.cc)}`), h('span', { class: 'small muted' }, `${i.bot ? ' 程序' : ''} 出错 ${num(i.bad)}`)], i => x.options.ip_deny.includes(i.k) ? h('span', { class: 'small muted' }, '已拉黑') : h('button', { class: 'link', onclick: () => banIp(x, i.k, 'ip_deny') }, '拉黑')),
      rank('拦截与可疑请求', '按原因', r.acts, i => act(i.k)), rank('出错的网址', (people ? '只算访客，' : '') + '不含被拦截的请求', r.errors), rank('程序', '按浏览器标识，灰字是它主要请求的地址', r.bot_uas, i => [i.k || '（空标识）', h('span', { class: 'small muted' }, i.paths > 1 ? ` ${num(i.paths)} 个地址` : ` ${i.path}`)]), rank('状态码', (people ? '只算访客。' : '') + '2 正常、3 跳转、4 访客侧错误、5 服务器错误', r.status, i => i.k + 'xx')))];
}
const LOGCOLS = ['时间', '来源 IP', '地区', '请求', '状态', '缓存', '耗时', '大小', '处理'];
async function siteLogs(x) {
  const codes = (await have('lists')).country.codes, q = state.log, out = h('section', { class: 'card flush' }), auto = h('input', { type: 'checkbox', checked: false }), more = h('div', { class: 'cardfoot pad' });
  if (q.who == null) q.who = 'human';
  const mark = (r, kind) => async e => { const b = e.currentTarget; b.disabled = true; try { await countAs(r.ip, kind); toast(kind === 'bot' ? '以后这个 IP 算作程序' : '以后这个 IP 算作访客'); b.closest('dialog').close(); setTimeout(() => out.isConnected && load(), 2500); } catch (err) { b.disabled = false; toast(err.message, true); } };
  const act = r => r.act ? tag(r.blocked ? 'bad' : 'warn', r.blocked ? 'x' : 'warn', actText(r.act, names) + (r.blocked ? '' : '（记录）')) : r.bot ? h('span', { class: 'small muted' }, '程序') : '';
  const detail = r => { const line = (k, v) => h('div', { class: 'row' }, h('span', { class: 'muted' }, k), h('span', { class: 'mono right wrap' }, v || '—'));
    const dl = dialog('请求详情', line('时间', cn(r.ts, { ...ymd, ...hm, second: '2-digit' })), line('IP', r.ip), line('国家和地区', cname(r.cc)), line('请求', `${r.method} ${r.path}${r.query ? '?' + r.query : ''}`), line('状态码', String(r.status)), line('来源网页', r.ref), line('浏览器标识', r.ua), line('协议', r.proto), line('节点', r.node_name), h('div', { class: 'row' }, h('span', { class: 'muted' }, '识别为'), h('span', { class: 'right' }, ['访客', '程序（按名字或你的规则）', '程序（按访问规律）'][r.bot] || '访客', ' ', h('button', { class: 'link', type: 'button', onclick: mark(r, r.bot ? 'human' : 'bot') }, r.bot ? '这个 IP 算作访客' : '这个 IP 算作程序'))), line('编号', String(r.id)),
      h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => { dl.close(); banIp(x, r.ip, 'ip_allow'); } }, '加入白名单'), h('button', { class: 'btn danger', onclick: () => { dl.close(); banIp(x, r.ip, 'ip_deny'); } }, '拉黑 IP'), h('button', { class: 'btn pri', autofocus: true, onclick: () => dl.close() }, '关闭'))); };
  const get = skip => api(`sites/${x.domain}/logs?` + new URLSearchParams({ ...Object.fromEntries(Object.entries(q).filter(([, v]) => v)), skip }));
  const row = r => h('tr', {}, h('td', {}, h('button', { class: 'link', onclick: () => detail(r) }, cn(r.ts, { ...md, ...hm, second: '2-digit' }))), h('td', { class: 'mono' }, r.ip), h('td', { class: 'small' }, cname(r.cc)), h('td', { class: 'mono req', title: r.path }, `${r.method} ${r.path}${r.query ? '?' + r.query : ''}`), h('td', { class: r.status >= 500 ? 'strong e5' : r.status >= 400 ? 'strong' : '' }, String(r.status)), h('td', { class: 'small' }, r.cache || '—'), h('td', { class: 'n' }, r.ms + ' ms'), h('td', { class: 'n' }, bytes(r.bytes)), h('td', {}, act(r)));
  let skip = 0, body, turn = 0, names = {};
  const load = async add => {
    const me = ++turn;
    try {
      const r = await get(skip = add ? skip + 100 : 0);
      if (me !== turn) return;
      names = r.graphs;
      const others = !add && r.other > 0 && h('div', { class: 'hiddenlog small' }, h('span', { class: 'muted' }, q.who === 'human' ? `另有 ${num(r.other)} 条程序的请求没有显示` : `另有 ${num(r.other)} 条访客的请求没有显示`), h('button', { class: 'link', type: 'button', onclick: () => { q.who = ''; bar.querySelector('[data-who]').value = ''; load(); } }, '显示全部'));
      if (!add) { body = h('tbody', {}); out.replaceChildren(r.rows.length ? h('div', { class: 'scroll' }, h('table', { class: 'log' }, h('thead', {}, h('tr', {}, LOGCOLS.map((c, i) => h('th', { class: i === 6 || i === 7 ? 'n' : '' }, c)))), body)) : h('div', { class: 'empty' }, h('b', {}, '没有符合条件的记录'), '可以放宽时间或筛选条件'), more); if (others) out.prepend(others); }
      body.append(...r.rows.map(row));
      more.replaceChildren(h('span', { class: 'small muted' }, `已显示 ${body.childElementCount} 条`), r.more ? h('button', { class: 'btn', onclick: () => load(true) }, '再显示 100 条') : '');
    } catch (e) { toast(e.message, true); }
  };
  const csv = async e => {
    const b = e.currentTarget, rows = []; b.disabled = true;
    try { for (let i = 0; i < 5000; i += 100) { const r = await get(i); rows.push(...r.rows); if (!r.more) break; }
      const safe = v => { v = String(v ?? ''); if (/^[=+\-@\t]/.test(v)) v = "'" + v; return '"' + v.replaceAll('"', '""') + '"'; };
      const text = '\ufeff' + [['时间', '节点', 'IP', '国家和地区', '方法', '路径', '参数', '状态码', '字节', '毫秒', '缓存', '来源网页', '浏览器标识', '处理', '是否拦截'], ...rows.map(r => [cn(r.ts, { ...ymd, ...hm, second: '2-digit' }), r.node_name, r.ip, cname(r.cc), r.method, r.path, r.query, r.status, r.bytes, r.ms, r.cache, r.ref, r.ua, actText(r.act, names), r.blocked ? '是' : ''])].map(l => l.map(safe).join(',')).join('\r\n');
      const url = URL.createObjectURL(new Blob([text], { type: 'text/csv' })); h('a', { href: url, download: `${x.domain}-访问日志.csv` }).click(); setTimeout(() => URL.revokeObjectURL(url), 5000); toast(`已导出 ${rows.length} 条`);
    } catch (err) { toast(err.message, true); }
    b.disabled = false;
  };
  const opt = (k, label, options) => field(label, h('select', { onchange: e => { q[k] = e.target.value; load(); } }, Object.entries(options).map(([v, n]) => h('option', { value: v, defaultSelected: v === (q[k] || '') }, n))));
  const text = (k, label, holder) => field(label, h('input', { value: q[k] || '', placeholder: holder, autocomplete: 'off', spellcheck: false, onchange: e => { q[k] = e.target.value.trim(); load(); } }));
  const bar = h('form', { class: 'card filters', onsubmit: e => { e.preventDefault(); document.activeElement.blur(); load(); } }, field('时间', h('select', { onchange: e => { q.minutes = e.target.value; load(); } }, Object.entries({ 15: '近 15 分钟', 60: '近 1 小时', 360: '近 6 小时', 1440: '近 24 小时', 10080: '近 7 天' }).map(([v, n]) => h('option', { value: v, defaultSelected: v === q.minutes }, n)))),
    opt('act', '处理', { '': '全部', blocked: '已拦截', logged: '可疑，仅记录' }), field('来源', h('select', { 'data-who': '', onchange: e => { q.who = e.target.value; load(); } }, Object.entries({ human: '只看访客', bot: '只看程序', '': '全部' }).map(([v, n]) => h('option', { value: v, defaultSelected: v === q.who }, n)))), opt('cache', '缓存', { '': '全部', HIT: '命中', MISS: '未命中', EXPIRED: '已过期', BYPASS: '绕过' }), opt('method', '方法', { '': '全部', GET: 'GET', POST: 'POST', HEAD: 'HEAD', PUT: 'PUT', DELETE: 'DELETE', OPTIONS: 'OPTIONS' }), text('status', '状态码', '404 或 5xx'), text('ip', 'IP', '完整 IP'), field('国家和地区', h('select', { onchange: e => { q.cc = e.target.value; load(); } }, [['', '全部'], ...byName(codes), ['ZZ', '未知']].map(([v, n]) => h('option', { value: v, defaultSelected: v === (q.cc || '') }, n)))), text('path', '网址包含', '/wp-login'),
    h('div', { class: 'actions wide' }, h('label', { class: 'sw' }, auto, h('span', { class: 'small' }, '每 15 秒刷新')), h('button', { class: 'btn', type: 'button', onclick: csv }, '导出表格'), h('button', { class: 'btn pri', type: 'submit' }, '查询')));
  clearInterval(state.timer); state.timer = setInterval(() => { if (!out.isConnected) return clearInterval(state.timer); if (auto.checked && !document.hidden && !skip && !document.querySelector('dialog')) load(); }, 15000);
  out.append(h('div', { class: 'empty' }, '正在读取')); load();
  return [bar, out, h('p', { class: 'small muted gap' }, '日志保留 7 天。网址里的密码、令牌一类参数在节点上就已打码。')];
}
async function siteCache(x, d) {
  const w = await have(`sites/${x.domain}/wp`), o = x.options, KIND = { all: '全部', url: '按网址', prefix: '按目录', warm: '预热', pages: '后台有修改，自动清除网页', fresh: '清除后自动预热' };
  const log = h('div', {});
  const jobs = async () => { try { const list = await api(`sites/${x.domain}/jobs`); log.replaceChildren(card('清除和预热记录', '最近 20 次', list.length ? list.map(j => h('div', { class: 'row top' }, h('span', { class: 'wrap' }, h('b', {}, KIND[j.kind]), h('span', { class: 'small muted' }, ` ${cn(j.ts, { ...md, ...hm })}`), j.paths.length > 0 && h('span', { class: 'small mono muted' }, h('br'), j.paths.slice(0, 3).join('  ') + (j.paths.length > 3 ? ` 等 ${j.paths.length} 条` : ''))),
      h('span', { class: 'small right' }, j.kind === 'all' ? '已生效' : [...j.done.map(r => h('div', {}, `${r.node}：${r.n} 个文件${r.error ? '，' + r.error : ''}`)), ...j.waiting.map(n => h('div', { class: 'muted' }, `${n}：等待执行`))]))) : h('p', { class: 'small muted' }, '还没有记录'))); } catch (e) { toast(e.message, true); } };
  const clear = form([field('方式', select('kind', 'url', { url: '清除这些网址', prefix: '清除这些目录', warm: '预热这些网址（提前放进缓存）' })), field('网址', h('textarea', { name: 'paths', rows: 4, required: true, placeholder: `https://${x.domain}/style.css\n/images/`, spellcheck: false }), '一行一个，最多 50 条')], '执行', async v => { await api(`sites/${x.domain}/jobs`, 'POST', v); clear.reset(); toast('已提交，约一分钟内完成'); jobs(); setTimeout(() => log.isConnected && jobs(), 25000); setTimeout(() => log.isConnected && jobs(), 50000); });
  const dev = h('section', { class: 'card' });
  const paint = () => { const on = o.dev_until > Date.now() / 1000; dev.replaceChildren(h('h2', {}, '快速操作'), h('div', { class: 'body' }, h('div', { class: 'row' }, h('span', {}, h('b', {}, '开发模式'), h('br'), h('span', { class: 'small muted' }, on ? `不使用缓存，${cn(o.dev_until, hm)} 自动结束` : '改网站时用，3 小时内不使用缓存')), h('button', { class: 'btn', onclick: async () => { try { await api(`sites/${x.domain}/dev`, 'POST', { on: !on }); o.dev_until = on ? 0 : Date.now() / 1000 + 10800; paint(); toast('约半分钟内生效'); } catch (e) { toast(e.message, true); } } }, on ? '关闭' : '开启')),
    h('div', { class: 'row' }, h('span', {}, h('b', {}, '清除全部缓存'), h('br'), h('span', { class: 'small muted' }, '之后首次访问会重新读取源站')), h('button', { class: 'btn', onclick: () => confirmBox('清除缓存？', `${x.domain} 的缓存会全部失效，之后的首次访问会重新从源站读取。`, '清除缓存', async () => { await api(`sites/${x.domain}/purge`, 'POST'); toast('已清除，约半分钟内对所有节点生效'); }, false) }, '清除')))); };
  paint(); jobs();
  return [h('div', { class: 'split' }, h('div', { class: 'stack' }, wpCard(x, w), siteForm(x, card('缓存规则', '用于图片、样式和脚本，网页本身不在这里',
    h('div', { class: 'two' }, field('缓存哪些文件', select('cache_profile', x.cache_profile, PROFILE)), field('在节点上保存几天', h('input', { name: 'cache_days', type: 'number', min: 1, max: 365, required: true, value: x.cache_days }))),
    field('访客浏览器里保存多久', select('browser_ttl', String(o.browser_ttl), TTL), '只用于已缓存的静态文件。设得越长，重复访问越快，但清除缓存管不到访客自己的浏览器'),
    toggle('ignore_query', o.ignore_query, '忽略网址参数', 'a.css?v=1 和 a.css?v=2 当成同一个文件。靠参数更新版本的网站（如 WordPress）不要开'))), card('清除或预热', '只处理指定内容，不影响其他缓存', clear)), h('div', { class: 'stack' }, dev, log))];
}
// ---------- the way of a request ----------
const FLOW = [ // key, name, which records count, the card with its settings, what one domain does -> [state, words]
  ['ban', '自动封禁', null, '', (o, f) => f.ban ? ['on', '开启'] : ['off', '关闭']],
  ['allow', '白名单', null, 'IP 名单', o => o.ip_allow.length ? ['on', `${o.ip_allow.length} 条，直接放行`] : ['off', '没有设置']],
  ['ip', 'IP 黑名单', ['ip'], 'IP 名单', o => o.ip_deny.length ? ['on', `${o.ip_deny.length} 条`] : ['off', '没有设置']],
  ['country', '国家和地区', ['country'], '国家和地区', o => o.geo_mode === 'off' ? ['off', '不限制'] : ['on', `${o.geo_mode === 'deny' ? '不让' : '只让'} ${o.geo_list.length} 个${o.geo_act === 'check' ? '，要求验证' : ''}`]],
  ['lists', '恶意 IP 名单', ['badip'], '恶意 IP 名单', (o, f) => { const m = Object.values(f.lists).filter(v => v !== 'off'); return o.lists && m.length ? ['on', m.includes('block') ? '开启' : '要求验证'] : ['off', '关闭']; }],
  ['ua', '浏览器标识', ['ua'], '浏览器标识黑名单', o => o.ua_deny.length ? ['on', `${o.ua_deny.length} 条`] : ['off', '没有设置']],
  ['hotlink', '防盗链', ['hotlink'], '防盗链', o => o.hotlink ? ['on', '开启'] : ['off', '关闭']],
  ['login', '登录保护', ['xmlrpc'], 'WordPress 登录保护', o => o.xmlrpc_off || o.login_limit ? ['on', '开启'] : ['off', '关闭']],
  ['graph', '规则画布', ['flow-'], '', (o, f) => { const on = f.graphs.filter(g => g.mode === 'block').length, log = f.graphs.length - on; return !f.graphs.length ? ['off', '没有使用'] : [on ? 'on' : 'log', [on && `${on} 个生效`, log && `${log} 个只记录`].filter(Boolean).join(' · ')]; }],
  ['waf', 'WAF 防火墙', ['waf-'], 'WAF 防火墙', o => ({ block: ['on', '拦截'], log: ['log', '只记录'], off: ['off', '关闭'] })[o.waf]],
  ['maint', '维护模式', null, '', o => o.maint ? ['log', '维护中'] : ['off', '关闭']],
  ['check', '浏览器验证', ['check'], '防刷', (o, f) => o.guard === 'strict' && f.guard ? ['on', '一直开启'] : o.geo_mode !== 'off' && o.geo_act === 'check' || o.lists && Object.values(f.lists).includes('check') ? ['on', '可疑访客'] : o.guard === 'auto' && f.guard ? ['on', '被刷时开启'] : ['off', '关闭']],
  ['rule', '页面规则', ['rule'], '', o => { const n = o.rules.filter(r => r.action === 'block').length; return n ? ['on', `${n} 条禁止访问`] : ['off', '没有禁止访问']; }],
  ['rate', '频率限制', ['rate'], '防刷', (o, f) => o.guard !== 'off' && f.guard || o.limits.length || o.rate_conn ? ['on', o.guard === 'strict' ? '严格' : '开启'] : ['off', '关闭']],
];
const flowLink = (k, x) => k === 'ban' ? '#/guard' : `#/site/${x.domain}/${k === 'maint' ? 'pages' : k === 'rule' ? 'rules' : 'security'}`;
function jump(title) {
  const at = [...document.querySelectorAll('.main .card h2')].find(i => i.textContent === title)?.closest('.card');
  if (!at) return;
  at.scrollIntoView({ behavior: calm.matches ? 'auto' : 'smooth', block: 'start' }); at.classList.remove('flash'); at.getBoundingClientRect(); at.classList.add('flash');
}
// a long page of settings gets a row of links to its cards that stays in view
function jumps(m) {
  const names = [...m.querySelectorAll('form.stackf .card h2')].map(i => i.textContent), tabs = m.querySelector('.tabs');
  if (names.length < 4 || !tabs) return;
  tabs.after(h('nav', { class: 'jumps', 'aria-label': '这一页的内容' }, names.map(t => h('button', { type: 'button', onclick: () => jump(t) }, t))));
}
// one: the domain this page belongs to; without it all domains, or one that is picked here
function flowCard(d, one) {
  const box = h('div', { class: 'gates' }), sub = h('p', { class: 'small muted' }, ' ');
  const pickOne = !one && h('select', { 'aria-label': '看哪个域名', onchange: e => { state.flow = e.target.value; load(); } }, h('option', { value: '' }, '全部域名'), d.sites.map(x => h('option', { value: x.domain, defaultSelected: x.domain === state.flow }, x.domain)));
  const load = async () => {
    const x = one || d.sites.find(i => i.domain === state.flow), sites = x ? [x] : d.sites;
    let f; try { f = await have('flow' + (x ? '?domain=' + encodeURIComponent(x.domain) : '')); } catch (e) { sub.textContent = e.message; return; }
    if (!one && (x?.domain || '') !== (state.flow || '')) return;
    sub.textContent = `从上到下、从左到右依次检查，拦下的请求不会到达源站。数字是${x ? '' : '全部域名'}近 24 小时的，点一步可以查看和修改。`;
    const cells = FLOW.map(([k, name, acts, title, look], i) => {
      const got = Object.entries(f.acts).filter(([a]) => acts?.some(p => p.endsWith('-') ? a.startsWith(p) : a === p)), n = got.reduce((s, [, v]) => s + v.n, 0), seen = got.reduce((s, [, v]) => s + v.seen, 0);
      const all = sites.map(s => [s, ...look(s.options, f)]), on = all.filter(a => a[1] !== 'off'), log = all.filter(a => a[1] === 'log').length;
      const [kind, text] = x || ['ban', 'graph'].includes(k) ? all[0]?.slice(1) || ['off', '—'] : !on.length ? ['off', '都没有开启'] : [on.length === log ? 'log' : 'on', k === 'waf' ? [on.length - log && `拦截 ${on.length - log}`, log && `只记录 ${log}`].filter(Boolean).join(' · ') : on.length === all.length ? '全部域名' : `${on.length} / ${all.length} 个域名`];
      const what = k === 'ban' ? f.bans && `封了 ${num(f.bans)} 个 IP` : k === 'check' ? n && `验证 ${num(n)} 次` : [n && `拦了 ${num(n)} 次`, seen && `记录 ${num(seen)} 次`].filter(Boolean).join('，');
      const go = () => {
        if (k === 'ban') location.hash = '#/guard';
        else if (k === 'graph') location.hash = '#/guard/graph';
        else if (one && !['maint', 'rule'].includes(k)) jump(title);
        else if (x) { state.jump = ['maint', 'rule'].includes(k) ? '' : title; location.hash = flowLink(k, x); }
        else { const box = dialog(name, h('p', { class: 'small muted' }, '每个域名分别设置，点域名去修改'), h('ul', { class: 'rank' }, all.map(([s, how, words]) => h('li', { class: 'row' }, h('a', { class: 'strong cut', href: flowLink(k, s), onclick: () => { state.jump = ['maint', 'rule'].includes(k) ? '' : title; box.close(); } }, s.domain), h('span', { class: 'small fdot ' + how }, words)))),
          k === 'waf' && h('p', { class: 'small muted' }, '要一次改多个域名，可以用上面的“各域名”。'), k === 'lists' && h('p', { class: 'small muted' }, '用哪些名单，在上面的“恶意 IP 名单”里设置。')); }
      };
      return h('button', { type: 'button', class: 'fs ' + kind, onclick: go }, h('span', { class: 'no', 'aria-hidden': 'true' }, i + 1), h('b', {}, name), h('span', { class: 'small fdot ' + kind }, text), h('span', { class: 'small hit' + (n || k === 'ban' && f.bans ? ' some' : '') }, what || (kind === 'off' ? '' : '没有命中')));
    });
    box.replaceChildren(h('div', { class: 'fs end' }, icon('user'), h('b', {}, '访客'), h('span', { class: 'small muted' }, `${num(f.total)} 次请求`)), ...cells, h('div', { class: 'fs end' }, icon('ok'), h('b', {}, '放行'), h('span', { class: 'small muted' }, '缓存或源站返回')));
  };
  load();
  return h('section', { class: 'card gatec' }, h('div', { class: 'row top gateh' }, h('div', {}, h('h2', {}, '请求要过哪些检查'), sub), pickOne), box);
}
async function siteSecurity(x) {
  const geo = (await have('lists')).country;
  const o = x.options, days = { 0: '关闭', 30: '30 天', 180: '180 天', 365: '1 年' };
  if (!(o.hsts_days in days)) days[o.hsts_days] = o.hsts_days + ' 天';
  return [flowCard(null, x), siteForm(x, card('防刷', '所有域名默认开启，不用设置。具体数字、总开关和流量上限在“防护规则”页面', field('模式', select('guard', o.guard, { auto: '自动（推荐）', strict: '一直严格', off: '关闭' }), '自动：平时只限制明显过快的 IP，被大量访问时自动变严格，平静一段时间后恢复。一直严格：限制更紧，访客第一次打开网页要先通过约 1 秒的浏览器验证，App 和接口调用可能受影响')), h('div', { class: 'grid g2' },
    card('WAF 防火墙', '识别常见的漏洞扫描、SQL 注入和脚本注入。攻击类型和自定义规则在“防护规则”页面', field('模式', select('waf', o.waf, { off: '关闭', log: '只记录，不拦截', block: '拦截' }), '建议先只记录几天，在访问日志里确认没有误判，再改成拦截'), field('不检查的路径', area('waf_skip', o.waf_skip, '/wp-admin/*'), '一行一个，可用 * 表示任意内容')),
    card('WordPress 登录保护', '防止程序反复猜后台密码。不是 WordPress 网站不用设置', toggle('xmlrpc_off', o.xmlrpc_off, '关闭 xmlrpc.php', '猜密码最常用的入口。用 WordPress 手机 App 或 Jetpack 插件的不要关'), field('每个 IP 每分钟最多登录', select('login_limit', String(o.login_limit), o.login_limit in LOGIN ? LOGIN : { ...LOGIN, [o.login_limit]: o.login_limit + ' 次' }), '只计算在 wp-login.php 提交密码的次数，超过返回 429。白名单里的 IP 不受限制')),
    card('国家和地区', '按 IP 判断访客在哪里', field('规则', select('geo_mode', o.geo_mode, { off: '不限制', deny: '不让这些国家和地区访问', only: '只让这些国家和地区访问' })), h('div', { class: 'fd' }, '国家和地区', countryPick('geo_list', o.geo_list, geo.codes)), field('怎么处理', select('geo_act', o.geo_act, { block: '直接拦截', check: '先通过浏览器验证' }), '验证对正常浏览器几乎没有影响，对程序有效。App 和接口不验证'),
      !geo.codes.length && h('p', { class: 'small badt' }, '国家数据还没有下载好，下载后规则才会生效。'), h('p', { class: 'small muted' }, '你自己的 IP 和白名单不受限制。IPv6 和查不到的 IP 会放行。搜索引擎多数从美国访问，限制美国会影响 Google 和 Bing 收录。用 VPN 可以绕过，云服务器的 IP 有时判断不准。')),
    card('恶意 IP 名单', '公开的攻击 IP 名单，每天自动更新', toggle('lists', o.lists, '在这个域名上使用', '误伤了访客可以在这里关闭，或把对方加入白名单'), h('p', { class: 'small muted' }, '用哪些名单、拦截还是验证，在“防护规则 → 恶意 IP 名单”里设置。')),
    card('IP 名单', '白名单优先，且不受 WAF 防火墙和限速影响', field('黑名单', area('ip_deny', o.ip_deny, '1.2.3.4\n1.2.3.0/24\n1.2.3.4-1.2.3.9'), '一行一个，支持单个 IP、网段和范围'), field('白名单', area('ip_allow', o.ip_allow, '你自己的固定 IP'))),
    card('防盗链', '不让其他网站直接引用你的图片和文件', toggle('hotlink', o.hotlink, '开启防盗链', '本站和下面的域名可以引用'), field('允许引用的域名', area('hotlink_allow', o.hotlink_allow, 'example.com'), '自动包含子域名'), toggle('hotlink_empty', o.hotlink_empty, '允许没有来源的请求', '直接打开图片、部分 App 不带来源，建议保持开启')),
    card('浏览器标识黑名单', '拦截指定的爬虫或工具', field('包含以下文字就拦截', area('ua_deny', o.ua_deny, 'SemrushBot\nAhrefsBot'), '一行一个，不分大小写，至少 3 个字符'))),
    card('限速', '同一个 IP 超过次数就返回 429。静态文件和白名单不计。网页应用一个页面会发很多请求，不要设得太低', rowsEdit('limits', o.limits, 5, '添加限速', r => [cell('path', '路径，如 /wp-login.php', { value: r.path || '', required: true }), cell('n', '次数', { value: r.n || '', type: 'number', min: 1, max: 10000, required: true }), pick('per', '单位', r.per || 'm', { m: '次 / 分钟', s: '次 / 秒' })])),
    card('下载限速', '防止少数人占满带宽。白名单里的 IP 不受限制', h('div', { class: 'two' }, field('每个下载最快', select('rate_kb', String(o.rate_kb), o.rate_kb in RATE ? RATE : { ...RATE, [o.rate_kb]: o.rate_kb + ' KB/秒' })), field('前多少 MB 不限速', h('input', { name: 'rate_after', type: 'number', min: 0, max: 1024, required: true, value: o.rate_after }), '让网页和图片保持最快')),
      field('每个 IP 最多同时下载几个', h('input', { name: 'rate_conn', type: 'number', min: 0, max: 100, required: true, value: o.rate_conn }), '0 表示不限。只计算视频、压缩包等大文件，超过返回 429。多线程下载工具会用掉多个'),
      h('p', { class: 'small muted' }, '一个 IP 的总速度 = 每个下载的速度 × 同时下载的数量，两项一起设才能真正限住。视频网站请设得比视频码率高。开启后会自动打开响应缓冲，需要实时推送的应用不要用。')),
    card('HTTPS 与响应头', '', h('div', { class: 'tags' }, ['始终跳转 HTTPS', 'TLS 1.2 和 1.3', 'HTTP/2', !x.cert_own && '证书自动续期'].filter(Boolean).map(t => tag('good', 'ok', t))),
      field('强制浏览器只用 HTTPS（HSTS）', select('hsts_days', String(o.hsts_days), days), '开启后浏览器会记住这么多天，期间无法退回 HTTP，请确认长期使用 HTTPS 再开'), toggle('upgrade_insecure', o.upgrade_insecure, '自动升级网页里的 HTTP 链接', '解决“部分内容不安全”的提示'), toggle('sec_headers', o.sec_headers, '添加安全响应头', '禁止别的网站用框架嵌入本站，并禁止浏览器猜测文件类型'), toggle('hide_origin', o.hide_origin, '隐藏源站程序信息', '去掉 X-Powered-By 等会暴露程序版本的响应头')))];
}
function siteRules(x) {
  const o = x.options, RULE = { redirect301: '永久跳转到', redirect302: '临时跳转到', cache: '强制缓存（小时）', bypass: '不缓存', block: '禁止访问' };
  const line = r => { const v = cell('value', '目标', { value: r.value || '' });
    const kind = pick('action', '动作', r.action || 'redirect301', RULE, () => set()); const set = () => { const a = kind.value, need = a === 'cache' || a.startsWith('redirect'); v.hidden = !need; v.required = need; v.placeholder = a === 'cache' ? '小时数' : '/new/$1 或 https://…'; };
    set(); return [cell('path', '路径，如 /old/*', { value: r.path || '', required: true }), kind, v]; };
  const heads = (k, name) => rowsEdit(k, o[k], 20, '添加' + name, r => [cell('name', '名称，如 X-Robots-Tag', { value: r.name || '', required: true }), cell('value', k === 'res_headers' ? '内容，留空表示去掉这个头' : '内容', { value: r.value || '' })]);
  return [siteForm(x, card('页面规则', '从上往下匹配，第一条符合的生效，最多 20 条。* 表示任意内容，跳转目标里用 $1 代表第一个 * 的内容', rowsEdit('rules', o.rules, 20, '添加规则', line), h('p', { class: 'small muted' }, '“强制缓存”会缓存网页本身，只用于对所有人都一样的页面。带登录信息的访客始终看到最新内容。')),
    card('响应头', '修改返回给访客的内容头', heads('res_headers', '响应头')), card('请求头', '修改发给源站的请求头', heads('req_headers', '请求头')))];
}
function sitePages(x) {
  const o = x.options, look = kind => h('a', { class: 'btn', href: `/api/sites/${x.domain}/page/${kind}`, target: '_blank', rel: 'noopener' }, '预览');
  const own = (k, title, text) => [field('标题', h('input', { name: k + '_title', value: o[k + '_title'], maxLength: 60, placeholder: title, autocomplete: 'off' })), field('说明', h('textarea', { name: k + '_text', rows: 3, maxLength: 500, defaultValue: o[k + '_text'], placeholder: text })),
    h('details', { class: 'fold', open: !!o[k + '_html'] }, h('summary', {}, '用自己的网页代码'), h('div', {}, field('HTML', h('textarea', { name: k + '_html', rows: 8, class: 'mono', maxLength: 20000, defaultValue: o[k + '_html'], placeholder: '<!doctype html>…', spellcheck: false }), '填写后代替上面的标题和说明。图片和样式请写在代码里，或放在别的网站上，最多 20000 字')))];
  return [siteForm(x, h('div', { class: 'grid g2' },
    card('错误页', '源站坏了时，访客看到这一页，而不是空白的报错', field('什么时候显示', select('err_page', o.err_page, EPAGE), '有缓存的内容会优先显示缓存。接口和图片只返回错误码'), own('err', '网站暂时打不开', '网站的服务器现在没有回应，通常几分钟内会恢复。'), h('div', { class: 'row' }, h('span', { class: 'small muted' }, '预览的是已保存的内容'), look('down'))),
    card('维护页', '改版或搬家时临时关闭网站', toggle('maint', o.maint, '开启维护模式', '所有人都看到维护页，你登录面板用的 IP 和白名单除外'), own('maint', '网站维护中', '我们正在维护网站，很快就回来。'), h('div', { class: 'row' }, h('span', { class: 'small muted' }, '预览的是已保存的内容'), look('maint')), h('p', { class: 'small muted' }, '维护时返回 503，搜索引擎知道是临时的，短时间维护不影响收录。'))))];
}
function siteOrigin(x) {
  const o = x.options;
  return [siteForm(x, card('主源站', '', h('div', { class: 'two' }, field('源站地址', h('input', { name: 'origin_host', required: true, value: x.origin_host, autocomplete: 'off', spellcheck: false })), field('源站端口', h('input', { name: 'origin_port', type: 'number', min: 1, max: 65535, required: true, value: x.origin_port }))),
    h('div', { class: 'two' }, field('回源协议', select('origin_scheme', x.origin_scheme, { http: 'HTTP', https: 'HTTPS' }), '节点访问源站的方式，访客始终使用 HTTPS'), field('回源域名', h('input', { name: 'host_header', value: o.host_header, placeholder: x.domain, autocomplete: 'off', spellcheck: false }), '源站要求用别的域名访问时才填')), toggle('origin_verify', o.origin_verify, '检查源站证书', '仅回源协议为 HTTPS 时有效。源站用自签证书时不要开')),
    card('其他源站', '主源站出错时自动改用备用；选“一起分担”则按权重分配访问。内容要和主源站一致，最多 5 个', rowsEdit('origins', o.origins, 5, '添加源站', r => [cell('host', 'IP 或域名', { value: r.host || '', required: true }), cell('port', '端口', { value: r.port || x.origin_port, type: 'number', min: 1, max: 65535, required: true }), pick('backup', '用途', r.backup === false ? 0 : 1, { 1: '备用', 0: '一起分担' }), cell('weight', '权重', { value: r.weight || 1, type: 'number', min: 1, max: 100, title: '权重', required: true })]), toggle('sticky', o.sticky, '同一访客固定源站', '登录状态存在单台源站上时开启，不能和“备用”一起用')),
    card('网络', '', h('div', { class: 'tags' }, ['WebSocket', 'Gzip 压缩', 'HTTP/2'].map(t => tag('good', 'ok', t))), field('单次上传上限（MB）', h('input', { name: 'max_upload_mb', type: 'number', min: 1, max: 4096, required: true, value: x.max_upload_mb })), toggle('buffering', x.buffering, '响应缓冲', '普通网站开启；需要实时推送的应用关闭')))];
}
function meter(name, used, all, text, key = '') {
  const p = all ? Math.min(100, used / all * 100) : 0;
  return [h('div', { class: 'row small' }, h('span', { class: 'muted' }, name), h('b', {}, text)), h('div', { class: 'bar' + (p > 90 ? ' bad' : p > 75 ? ' warn' : '') }, fill(key + name, p))];
}
function showCode(r) {
  const d = dialog('接入新机器', h('p', { class: 'muted' }, '在新机器上用 root 运行下面这条命令。1 小时内有效，只能用一次。支持 Debian 和 Ubuntu，80 和 443 端口需要空闲。'), h('div', { class: 'code mono' }, r.command),
    h('p', { class: 'small muted' }, '接入后先不用改 DNS。面板会测量这台机器的三网线路，测满后告诉你它适合当主力还是备用。'),
    h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => navigator.clipboard.writeText(r.command).then(() => toast('已复制'), () => toast('复制失败，请手动选中', true)) }, '复制命令'), h('button', { class: 'btn pri', onclick: () => { d.close(); render(true); } }, '完成')));
}
// monthly allowance of one machine: from the probe when linked, else our own count against the limit typed in
function quota(n) {
  const p = n.probe, own = n.month.rx + n.month.tx, limit = p?.limit || n.limit_gb * 2 ** 30, used = p?.used ?? own;
  return { p, used, limit, left: limit ? Math.max(0, limit - used) : null };
}
const cutText = n => n.cut.n + (n.cut.unit === 'GB' ? ' GB' : '%');
function ring(n, q) {
  const left = q.limit ? q.left / q.limit * 100 : 100, arc = s('circle', { cx: 36, cy: 36, r: 30, pathLength: 100, class: 'arc' });
  grow(arc, 'ring' + n.id, left, v => { arc.style.strokeDasharray = `${v} 100`; arc.style.opacity = v ? 1 : 0; });
  return h('div', { class: 'ring' + (!q.limit ? ' none' : n.spent || left < 10 ? ' bad' : left < 25 ? ' warn' : '') }, s('svg', { viewBox: '0 0 72 72', 'aria-hidden': 'true' }, s('circle', { cx: 36, cy: 36, r: 30 }), arc), h('b', {}, q.limit ? Math.round(left) + '%' : '∞'));
}
const day = s => s && s.split('-').slice(1).map(Number).join('/');
const due = p => p?.expires && h('span', { class: p.expires_in <= 7 ? 'danger' : '' }, p.expires_in < 0 ? '已到期' : p.expires_in > 3000 ? '长期' : `${p.expires.replaceAll('-', '/')}（剩 ${p.expires_in} 天）`);
function quotaBox(n) {
  const q = quota(n), row = (a, b) => b && h('div', { class: 'row small' }, h('span', { class: 'muted' }, a), h('b', {}, b));
  const top = h('div', { class: 'quota' }, ring(n, q), h('div', {}, h('span', { class: 'small muted' }, '剩余流量'), h('b', {}, q.limit ? count('left' + n.id, q.left, bytes) : '不限'), h('span', { class: 'small muted' }, q.limit ? `已用 ${bytes(q.used)} / ${bytes(q.limit)}` : `本期已用 ${bytes(q.used)}`)));
  return [top, [row('用到多少切走', h('span', { class: n.spent ? 'danger' : '' }, cutText(n) + (n.spent ? '，已用到' : !q.limit && n.cut.unit === '%' ? '（没有上限，不生效）' : ''))),
    q.p ? [q.p.used == null && h('p', { class: 'small muted' }, '探针没有给出这台机器的流量，先按节点自己的统计计算'),row('流量重置', q.p.reset && `${day(q.p.reset)} · ${q.p.mode}`), row('机器到期', due(q.p)), row('探针名称', q.p.name)]
      : h('p', { class: 'small muted' }, n.probe_id === '0' ? '没有关联探针，按节点自己的统计计算' : n.probe_id ? '探针里暂时读不到这台机器，先按节点自己的统计计算' : '还没有关联到探针，先按接入后的统计计算')]];
}
// on a phone every row of such a table is shown as a small card, so each cell carries its own heading
function cards(table) {
  const names = [...table.tHead.rows[0].cells].map(c => c.textContent);
  for (const r of table.tBodies[0].rows) [...r.cells].forEach((c, i) => { c.dataset.l = names[i]; });
  table.classList.add('cards');
  return table;
}
function quotaCard(d) {
  const list = d.nodes.filter(n => n.joined);
  return list.length > 0 && h('section', { class: 'card' }, h('div', { class: 'row' }, h('h2', {}, '节点剩余流量'), h('a', { href: '#/nodes', class: 'strong small' }, '管理节点')), h('p', { class: 'small muted' }, !d.probe.on ? '按节点自己的统计，每月 1 日重置' : d.probe.at ? `${d.probe.kind}数据，${ago(d.probe.at, d.now)}更新` : '正在读取探针'),
    h('ul', { class: 'lefts' }, list.map(n => { const q = quota(n), part = q.limit ? q.left / q.limit * 100 : 100;
      return h('li', {}, h('div', { class: 'row' }, h('b', { class: 'cut' }, n.name), h('b', { class: n.spent ? 'danger' : '' }, q.limit ? `剩 ${bytes(q.left)}` : '不限')), q.limit > 0 && h('div', { class: 'bar' + (n.spent || part < 10 ? ' bad' : part < 25 ? ' warn' : ''), role: 'img', 'aria-label': `剩余 ${Math.round(part)}%` }, fill('left' + n.id, part)),
        h('div', { class: 'row small muted' }, h('span', {}, `已用 ${bytes(q.used)}${q.limit ? ` / ${bytes(q.limit)}` : ''}`), h('span', {}, [q.p?.reset && `${day(q.p.reset)} 重置`, q.p?.expires && q.p.expires_in <= 30 && (q.p.expires_in < 0 ? '已到期' : `${q.p.expires_in} 天后到期`)].filter(Boolean).join(' · ')))); })));
}
const cutFields = (n, limit) => h('fieldset', { class: 'cutf' }, h('legend', {}, '流量用到多少切走'), h('div', {}, h('input', { name: 'cut_n', type: 'number', min: 1, max: 1000000, value: n?.cut.n ?? 90, 'aria-label': '用到多少切走' }), h('select', { name: 'cut_unit', 'aria-label': '单位' }, ['%', 'GB'].map(u => h('option', { value: u, defaultSelected: u === (n?.cut.unit || '%') }, u)))), h('span', { class: 'h' }, '到这个值后，不再给它分配访问。按 % 计算需要有流量上限'));
// the user's own server monitor: any address, several programs
function probeBox(d) {
  let got = null, stale = true;
  const url = h('input', { name: 'url', required: true, placeholder: 'https://status.example.com', autocomplete: 'off', spellcheck: false, inputMode: 'url', oninput: () => { stale = true; paint(); } });
  const token = h('input', { name: 'token', type: 'password', autocomplete: 'off', placeholder: '公开页面可以不填', oninput: () => { stale = true; paint(); } });
  const err = h('p', { class: 'err', role: 'alert' }), out = h('div', { class: 'probe' }), read = h('button', { class: 'btn', type: 'button', onclick: () => load() }, icon('sync'), '读取'), save = h('button', { class: 'btn pri', type: 'submit' }, '保存');
  const paint = () => { save.disabled = stale || !got; out.classList.toggle('stale', stale); };
  const links = {}, cuts = {};
  const line = n => {
    const g = got.guess[n.id], pickd = h('select', { 'aria-label': n.name + ' 对应的探针', onchange: () => show() }, h('option', { value: '' }, '自动识别'), got.nodes.map(p => h('option', { value: p.id }, p.name)), h('option', { value: '0' }, '不关联'));
    const amount = h('input', { type: 'number', min: 1, max: 1000000, value: n.cut.n, required: true, 'aria-label': n.name + ' 用到多少切走' }), unit = h('select', { 'aria-label': '单位', onchange: () => show() }, ['%', 'GB'].map(u => h('option', { value: u, defaultSelected: u === n.cut.unit }, u)));
    const use = h('div', { class: 'small use' }), hint = h('span', { class: 'small muted' });
    pickd.value = g ? g.id : '';
    const show = () => {
      const p = got.nodes.find(i => i.id === pickd.value), limit = p?.limit || n.limit_gb * 2 ** 30;
      hint.textContent = g && pickd.value === g.id ? { same: '开机时间和内存一致', name: '按名称猜的，请核对', saved: '' }[g.by] : '';
      use.replaceChildren(h('b', {}, p ? p.used == null ? '没有流量数据' : bytes(p.used) : '—'), h('span', { class: 'muted' }, p ? limit ? ` / ${bytes(limit)}` : ' / 不限' : pickd.value === '0' ? ' 按节点自己的统计' : ' 识别后显示'));
      if (p && !p.cycle && p.used != null) use.append(h('span', { class: 'warnt' }, '这是累计流量，请确认探针里设了每月清零'));
      if (p && !limit && unit.value === '%') use.append(h('span', { class: 'warnt' }, '没有上限，% 不生效，请改用 GB'));
      if (p && (p.expires || p.reset)) use.append(h('span', { class: 'muted' }, [p.reset && day(p.reset) + ' 重置', p.expires && p.expires.replaceAll('-', '/') + ' 到期'].filter(Boolean).join(' · ')));
    };
    links[n.id] = () => pickd.value; cuts[n.id] = () => ({ n: amount.value, unit: unit.value }); show();
    return h('li', {}, h('div', { class: 'who' }, h('b', {}, n.name), h('span', { class: 'mono muted small' }, n.ip)), h('div', {}, pickd, hint), use, h('div', { class: 'cutin' }, h('span', { class: 'small muted' }, '用到'), amount, unit, h('span', { class: 'small muted' }, '切走')));
  };
  const accept = r => {
    got = r; stale = false;
    out.replaceChildren(h('div', { class: 'note ' + (r.error ? '' : 'good') }, icon(r.error ? 'warn' : 'ok'), h('span', {}, r.error ? `现在读不到：${r.error}。下面是上次读到的数据。` : h('b', {}, `已识别为 ${r.kind}，${r.nodes.length} 台机器`))),
      d.nodes.length ? h('ul', {}, d.nodes.map(line)) : h('p', { class: 'small muted' }, '还没有节点。先保存，以后添加的机器会自动识别。'));
    if (r.token_set) token.placeholder = '已保存，留空表示不改';
    paint();
  };
  const load = async () => {
    if (!url.reportValidity()) return;
    err.textContent = ''; read.disabled = true; read.classList.add('busy');
    try { const r = await api('probe/read', 'POST', { url: url.value, token: token.value }); url.value = r.url; accept(r); } catch (e) { err.textContent = e.message; }
    read.disabled = false; read.classList.remove('busy');
  };
  const f = h('form', { class: 'f', onsubmit: async e => {
    e.preventDefault();
    if (stale) return load();
    err.textContent = ''; save.disabled = true; save.classList.add('busy');
    const all = o => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, v()]));
    try { await api('probe', 'PUT', { url: url.value, token: token.value, links: all(links), cuts: all(cuts) }); dl.close(); toast('已保存，剩余流量已更新'); render(true); } catch (x) { err.textContent = x.message; }
    save.classList.remove('busy'); paint();
  } }, h('p', { class: 'small muted' }, '填你自己的探针网址，剩余流量、重置日和到期日都从那里读取，每分钟更新。'),
    h('div', { class: 'tags' }, ['极简探针', 'Komari', '哪吒 V1', 'CF-Server-Monitor', 'cf-vps-monitor', 'ServerStatus'].map(t => h('span', { class: 'tag' }, t))),
    h('div', { class: 'ask' }, field('探针地址', url), field('API 密钥', token), read), err, out,
    h('div', { class: 'actions' }, d.probe.on && h('button', { class: 'btn danger lead', type: 'button', onclick: () => { dl.close(); confirmBox('停用探针？', '保存的地址、密钥和对应关系会清除，剩余流量改为按节点自己的统计计算。', '停用', () => api('probe', 'DELETE')); } }, '停用'), h('button', { class: 'btn', type: 'button', onclick: () => dl.close() }, '取消'), save));
  const dl = dialog('探针流量', f); dl.classList.add('wide'); paint();
  if (d.probe.on) { out.append(h('div', { class: 'sk line' }), h('div', { class: 'sk line' })); api('probe').then(r => { if (!got && !url.value) { url.value = r.url; if (r.nodes.length) accept(r); else { out.replaceChildren(); err.textContent = r.error || ''; } } }, e => { out.replaceChildren(); err.textContent = e.message; }); }
}
function editNode(n, d) {
  const f = form([field('名称', h('input', { name: 'name', required: true, maxLength: 40, value: n?.name || '', placeholder: '新加坡 1' })), field('地区', h('input', { name: 'region', maxLength: 40, value: n?.region || '', placeholder: '新加坡' })),
    n && d.probe.on && field('对应的探针', select('probe_id', n.probe_id == null ? '' : 'p' + n.probe_id, Object.fromEntries([['', '自动识别'], ...d.probe.list.map(p => ['p' + p.id, p.name]), ['p0', '不关联']])), '剩余流量、重置日和到期日都从这里读取'),
    field('公网 IP', h('input', { name: 'ip', required: true, value: n?.ip || '', placeholder: 'IPv4 地址', autocomplete: 'off' }), n && '机器换了 IP 时在这里改，不用重新接入。改完记得更新 DNS，线路会重新测量'),
    field('每月流量上限（GB）', h('input', { name: 'limit_gb', type: 'number', min: 0, max: 1000000, value: n?.limit_gb || 0 }), n?.probe?.limit ? '探针里已有上限，以探针为准，这里不生效' : '0 表示不限。探针里设了上限时以探针为准'), cutFields(n)], n ? '保存' : '下一步', async v => {
    if (v.probe_id) v.probe_id = v.probe_id.slice(1);
    if (n) await api('nodes/' + n.id, 'PUT', v); else { const r = await api('nodes', 'POST', v); setTimeout(() => showCode(r)); }
    dl.close(); render(true);
  }, h('button', { class: 'btn', type: 'button', onclick: () => dl.close() }, '取消'));
  const dl = dialog(n ? '修改节点' : '添加节点', h('br'), f);
}
// closed by default; stays open across the 20 second refresh
function fold(key, title, ...kids) {
  return h('details', { class: 'fold', open: state.folds.has(key), ontoggle: e => state.folds[e.currentTarget.open ? 'add' : 'delete'](key) }, h('summary', {}, title), h('div', {}, kids));
}
function pageNodes(d) {
  const code = n => api(`nodes/${n.id}/code`, 'POST').then(showCode, e => toast(e.message, true));
  return [head('自建节点', '所有节点都会同步配置，访客走哪台由下面的规则决定', h('button', { class: 'btn', onclick: () => probeBox(d) }, icon('gauge'), '探针流量', h('i', { class: 'dot' + (!d.probe.on ? '' : d.probe.error ? ' bad' : ' good') })), updateAll(d), h('button', { class: 'btn pri', onclick: () => editNode() }, icon('plus'), '添加节点')),
    ...notes(d.nodes.filter(n => n.error).map(n => `${n.name}：${n.error}`)),
    d.nodes.length ? finder('nodes', d.nodes, n => `${n.name} ${n.ip} ${n.region}`, { use: ['正在使用', n => d.sites.some(x => x.enabled && x.dns_ips.includes(n.ip))], on: ['在线', n => n.online], todo: ['需要留意', n => !n.online || !!n.error || n.spent] }, n => {
      const x = n.stats, uses = d.sites.filter(i => i.enabled && i.dns_ips.includes(n.ip)).length, [quotaTop, quotaMore] = quotaBox(n), [speed, score] = [lines(n)].flat(), [program, ...update] = [versionBox(n, d)].flat();
      const main = !n.primary && n.online && h('button', { class: 'btn sm', onclick: () => confirmBox('设为主节点？', `以后由 ${n.name} 负责申请和续期证书。`, '设为主节点', () => api(`nodes/${n.id}/primary`, 'POST'), false) }, '设为主节点');
      const drop = h('button', { class: 'btn sm danger', onclick: () => confirmBox('删除这个节点？', `面板会停止管理 ${n.name}。请先从各域名的 DNS 里去掉 ${n.ip}。机器上已有的配置会保留，不再更新。`, '删除节点', () => api('nodes/' + n.id, 'DELETE')) }, '删除节点');
      return h('section', { class: 'card lift' }, h('div', { class: 'row' }, h('h2', {}, n.name), nodeTag(n)), h('p', { class: 'mono muted' }, n.ip), h('div', { class: 'tags' }, uses > 0 && tag('good', 'bolt', `正在服务 ${uses} 个域名`), n.region && h('span', { class: 'tag' }, n.region), n.primary && h('span', { class: 'tag' }, '主节点 · 负责申请证书')),
        n.joined ? [quotaTop, speed, fold('node' + n.id, '更多信息和操作', quotaMore, score, h('br'), meter('CPU 负载', x.load || 0, x.cpus, `${(x.load ?? 0).toFixed(2)} / ${x.cpus ?? '—'} 核`, n.id), meter('内存', x.mem_used || 0, x.mem_total, `${bytes(x.mem_used || 0)} / ${bytes(x.mem_total || 0)}`, n.id), meter('硬盘', x.disk_used || 0, x.disk_total, `${bytes(x.disk_used || 0)} / ${bytes(x.disk_total || 0)}`, n.id),
          h('div', { class: 'row small' }, h('span', { class: 'muted' }, '最近连接'), h('b', {}, ago(n.last_seen, d.now))), h('div', { class: 'row small' }, h('span', { class: 'muted' }, 'Nginx'), h('b', {}, x.nginx ? '运行中' : '未运行')), ownUse(x.own), program, h('div', { class: 'actions gap' }, main, drop)), ...update]
          : h('p', { class: 'muted' }, '还没有接入。请在这台机器上运行接入命令。'),
        h('div', { class: 'cardfoot' }, h('span', { class: 'actions' }, h('button', { class: 'btn sm', onclick: () => editNode(n, d) }, '修改'), h('button', { class: 'btn sm', onclick: () => n.joined ? confirmBox('重新接入这台机器？', '用于重装系统或更新节点程序。运行新命令前，节点照常工作。', '生成命令', () => code(n), false) : code(n) }, '接入命令'), !n.joined && drop), h('span', { class: 'small muted' }, n.joined ? ago(n.last_seen, d.now) : '')));
    }) : h('section', { class: 'card empty' }, h('span', { class: 'tile big' }, icon('server')), h('b', {}, '还没有节点'), '添加后会得到一条接入命令，在机器上运行即可'), rulesCard(d.rule)];
}
// ---------- protection ----------
function banBox() {
  const f = form([field('IP 地址', h('input', { name: 'ip', required: true, placeholder: '1.2.3.4', autocomplete: 'off' })), field('多久', select('hours', '24', { 1: '1 小时', 24: '1 天', 168: '7 天', 720: '30 天' }), '这个 IP 会打不开所有节点上的网站')], '封禁', async v => { await api('guard/bans', 'POST', v); dl.close(); toast('已封禁，约半分钟内对所有节点生效'); render(true); },
    h('button', { class: 'btn', type: 'button', onclick: () => dl.close() }, '取消'));
  const dl = dialog('封禁一个 IP', h('br'), f);
}
// ---------- rules ----------
// Names, ranges and defaults come from the server (cdn_common.TUNE); nothing about a single number is written here.
const GTABS = { '': '概览', limits: '防刷与封禁', graph: '规则画布', waf: 'WAF 防火墙', lists: '恶意 IP 名单', sites: '各域名', plan: '节点分配', switch: '故障切换' };
const guardTabs = arg => h('nav', { class: 'tabs', 'aria-label': '防护规则' }, Object.entries(GTABS).map(([k, name]) => h('a', { href: '#/guard' + (k && '/' + k), 'aria-current': k === arg ? 'page' : null }, name)));
const ruleInput = (g, r, v) => r.unit === '开关' ? h('input', { type: 'checkbox', name: `${g}.${r.k}`, checked: !!v })
  : h('input', { name: `${g}.${r.k}`, type: 'number', min: r.low, max: r.high, step: 1, required: true, value: v, inputMode: 'numeric' });
function ruleCard(group, values) {
  const list = group.rows.map(r => {
    const input = ruleInput(group.id, r, values[r.k]), on = r.unit === '开关', word = on ? (r.default ? '开启' : '关闭') : r.default, tip = h('span', { class: 'def' });
    const mark = () => { const same = on ? input.checked === !!r.default : Number(input.value) === r.default; tip.textContent = `默认 ${word}`; tip.classList.toggle('changed', !same); };
    input.addEventListener('input', mark); mark(); input.mark = mark;
    return h('label', { class: 'rule' + (on ? ' sw' : '') }, h('span', {}, h('b', {}, r.name), h('span', { class: 'h' }, r.hint && r.hint + '。', on ? '' : `可填 ${r.floor ? '0 或 ' + r.floor : r.low}–${r.high}。`)), tip, h('span', { class: 'val' }, input, !on && h('i', {}, r.unit)));
  });
  const reset = h('button', { class: 'link', type: 'button', onclick: () => fillRules(box.closest('form'), { [group.id]: Object.fromEntries(group.rows.map(r => [r.k, r.default])) }) }, '恢复默认');
  const box = h('section', { class: 'card' }, h('div', { class: 'row top' }, h('div', {}, h('h2', {}, group.title), h('p', { class: 'small muted' }, group.hint)), reset), h('div', { class: 'rulelist' }, list));
  return box;
}
function fillRules(f, values) {
  for (const [g, rows] of Object.entries(values)) for (const [k, v] of Object.entries(rows)) { const i = f.elements[`${g}.${k}`]; if (!i) continue; i.type === 'checkbox' ? i.checked = !!v : i.value = v; i.mark(); }
  f.dispatchEvent(new Event('input')); toast('已填好，点“保存”后生效');
}
const readRules = (v, groups) => Object.fromEntries(groups.map(g => [g.id, Object.fromEntries(g.rows.map(r => [r.k, Number(v[`${g.id}.${r.k}`])]))]));
function ruleForm(r, ids, before = []) {
  const groups = ids.map(id => r.groups.find(g => g.id === id));
  const f = form([...before, groups.map(g => ruleCard(g, r.values[g.id]))], '保存', async v => { await api('rules', 'PUT', { values: readRules(v, groups) }); f.classList.remove('dirty'); toast('已保存，约半分钟内对所有节点生效'); render(true); });
  long(f);
  return f;
}
function presetCard(r, form) {
  const now = h('span', { class: 'tag' }), pills = h('div', { class: 'presets', role: 'group', 'aria-label': '整套方案' }, r.presets.map(p => h('button', { type: 'button', 'data-p': p.id, onclick: () => fillRules(form(), p.values) }, h('b', {}, p.name), h('span', {}, p.hint))));
  const box = card('整套方案', '选一套会填好下面的数字，看过后点“保存”才生效。也可以逐项改', pills, h('div', { class: 'row small' }, h('span', { class: 'muted' }, '下面填的数字'), now));
  box.sync = () => {
    const f = form(), same = r.presets.find(p => Object.entries(p.values).every(([g, rows]) => Object.entries(rows).every(([k, v]) => { const i = f.elements[`${g}.${k}`]; return !i || (i.type === 'checkbox' ? Number(i.checked) : Number(i.value)) === v; })));
    for (const b of pills.children) b.setAttribute('aria-pressed', String(b.dataset.p === same?.id));
    now.textContent = same ? `与“${same.name}”相同` : '自定义';
  };
  return box;
}
const oldNodes = d => { const old = d.nodes.filter(n => n.joined && n.old && !updating(n)); return old.length > 0 && h('div', { class: 'note' }, icon('warn'), h('span', {}, `${old.map(n => n.name).join('、')} 的节点程序不是最新版，更新后才会按这里的规则执行。`, h('a', { href: '#/nodes', class: 'strong' }, '去更新'))); };
function guardLimits(r) {
  let f; const top = presetCard(r, () => f);
  f = ruleForm(r, ['auto', 'strict', 'flood', 'ban', 'fw', 'cap'], [top]);
  f.addEventListener('input', top.sync); top.sync();
  return [f, card('不会被限制的地址', '为了避免把自己关在外面，这一条不能关闭', h('p', { class: 'muted' }, '你登录面板用的 IP、所有节点、源站、Cloudflare 和“概览”里的白名单，不限速也不封禁。'))];
}
// chinese in an address is kept percent-encoded; shown readable again
const readable = t => t.replace(/(%[89A-F][0-9A-F])+/gi, x => { try { return decodeURIComponent(x); } catch { return x; } });
function guardWaf(r, d) {
  const w = r.waf, scan = h('textarea', { name: 'scan', rows: 8, defaultValue: (w.scan || r.scanners).join('\n'), spellcheck: false });
  const f = form([card('攻击类型', '关掉的类型在所有域名上都不再检查。每个域名是拦截、只记录还是关闭，在“各域名”里设置', r.classes.map(k => toggle('c.' + k.id, !w.off.includes(k.id), k.name, k.hint))),
    card('自定义拦截规则', '网址或浏览器标识里包含这段文字就算命中，不分大小写，可用最多 3 个 * 表示任意内容。请不要写正常访客会用到的内容',
      rowsEdit('own', w.own.map(x => ({ ...x, text: readable(x.text) })), 50, '添加规则', x => [pick('where', '检查哪里', x.where || 'url', { url: '网址', ua: '浏览器标识' }), cell('text', '包含的文字，如 /xmlrpc.php', { value: x.text || '', required: true, maxLength: 200 }), pick('deny', '处理方式', x.deny ? 1 : 0, { 1: '直接拦截', 0: '跟随域名设置' })]),
      h('p', { class: 'small muted' }, '直接拦截：所有域名都拦，WAF 防火墙设为“关闭”的域名除外。反复命中的 IP 会按“扫描漏洞”自动封禁。')),
    card('扫描工具名单', '', field('浏览器标识包含以下文字就算扫描工具', scan, '一行一个，不分大小写，至少 3 个字符。清空表示不检查'), h('div', {}, h('button', { class: 'link', type: 'button', onclick: () => { scan.value = r.scanners.join('\n'); f.dispatchEvent(new Event('input')); toast('已填好，点“保存”后生效'); } }, '恢复默认名单')))], '保存', async v => {
    await api('rules', 'PUT', { waf: { off: r.classes.filter(k => !v['c.' + k.id]).map(k => k.id), own: v.own, scan: v.scan.split('\n').map(x => x.trim()).filter(Boolean) } }); f.classList.remove('dirty'); toast('已保存，约半分钟内对所有节点生效'); render(true); });
  long(f);
  return [flowCard(d), f];
}
const LMODE = { block: '拦截', check: '要求验证', off: '关闭' };
async function guardLists(_, d) {
  const g = await have('lists'), when = k => k.at ? `${num(k.count)} 条 · ${ago(k.at, g.now)}更新` : k.mode === 'off' ? '没有使用' : '还没有下载';
  const f = form([g.bad.map(k => card(k.name, k.hint, field('怎么处理', select(k.id, k.mode, LMODE)), h('div', { class: 'row small' }, h('span', { class: 'muted' }, '名单'), h('b', {}, when(k))), k.error && h('p', { class: 'small badt' }, `最近一次更新失败：${k.error}。继续用原来的名单`)))], '保存', async v => { await api('lists', 'PUT', v); f.classList.remove('dirty'); toast('已保存，约半分钟内对所有节点生效'); render(true); });
  long(f);
  const out = h('div', { 'aria-live': 'polite' }), ask = form([field('IP 地址', h('input', { name: 'ip', required: true, placeholder: '1.2.3.4', autocomplete: 'off', spellcheck: false }))], '查询', async v => { const r = await api('lists/find', 'POST', v); out.replaceChildren(h('div', { class: 'row' }, h('span', { class: 'muted' }, '国家和地区'), h('b', {}, cname(r.cc))), h('div', { class: 'row' }, h('span', { class: 'muted' }, '恶意名单'), h('b', { class: r.on.length ? 'badt' : '' }, r.on.join('、') || '不在名单里'))); });
  const off = d.sites.filter(x => !x.options.lists).map(x => x.domain);
  return [h('div', { class: 'split' }, f, h('div', { class: 'stack' }, card('查一个 IP', '看它来自哪里、在不在名单里', ask, out),
    card('数据更新', '名单每天更新，国家数据每周更新，由面板下载后发给节点', h('div', { class: 'row' }, h('span', { class: 'muted' }, '国家和地区'), h('b', { class: 'small' }, when(g.country))), g.country.error && h('p', { class: 'small badt' }, `最近一次更新失败：${g.country.error}`),
      h('div', {}, h('button', { class: 'btn', type: 'button', onclick: e => { const b = e.currentTarget; b.disabled = true; api('lists/refresh', 'POST').then(() => { toast('已开始更新，约一分钟内完成'); setTimeout(() => { if (b.isConnected && !document.querySelector('form.dirty')) render(true); b.disabled = false; }, 15000); }, x => { b.disabled = false; toast(x.message, true); }); } }, icon('sync'), '立即更新'))),
    card('说明', '', h('ol', { class: 'rules' }, [['要求验证', '浏览器约 1 秒自动通过，攻击程序过不去。App 和接口不验证。'], ['误伤了怎么办', '把对方的 IP 加入白名单，或在域名的“安全”页面关闭名单。'], ['在日志里查看', '访问日志的“处理”一栏：被拦截的显示“恶意 IP 名单”，要求验证的显示“浏览器验证”。']].map(([a, b]) => h('li', {}, h('b', {}, a), h('span', { class: 'muted' }, '：' + b)))), off.length > 0 && h('p', { class: 'small muted' }, `没有使用名单的域名：${off.join('、')}`))))];
}
const GMODE = { auto: '自动（推荐）', strict: '一直严格', off: '关闭' }, WMODE = { block: '拦截', log: '只记录', off: '关闭' };
function guardSites(d) {
  if (!d.sites.length) return [h('section', { class: 'card empty' }, h('b', {}, '还没有域名'), h('a', { href: '#/sites', class: 'strong' }, '去添加'))];
  const one = (x, k, options) => h('select', { name: x.domain + '|' + k, 'aria-label': `${x.domain} ${k === 'guard' ? '防刷' : 'WAF 防火墙'}` }, Object.entries(options).map(([v, name]) => h('option', { value: v, defaultSelected: v === x.options[k] }, name)));
  const f = form([h('section', { class: 'card flush' }, h('div', { class: 'scroll' }, cards(h('table', { class: 'modes' }, h('thead', {}, h('tr', {}, ['域名', '防刷', 'WAF 防火墙', '其他限制', ''].map(t => h('th', {}, t)))), h('tbody', {}, d.sites.map(x => { const o = x.options, more = [o.maint && '维护中', o.geo_mode !== 'off' && '国家和地区', !o.lists && '不用恶意名单', o.rate_kb > 0 && '下载限速', o.ip_deny.length && `黑名单 ${o.ip_deny.length}`, o.ip_allow.length && `白名单 ${o.ip_allow.length}`, o.limits.length && `限速 ${o.limits.length}`, o.ua_deny.length && `标识 ${o.ua_deny.length}`, o.hotlink && '防盗链'].filter(Boolean);
    return h('tr', {}, h('td', { class: 'strong' }, x.domain), h('td', {}, one(x, 'guard', GMODE)), h('td', {}, one(x, 'waf', WMODE)), h('td', { class: 'muted' }, more.join('、') || '无'), h('td', { class: 'n' }, h('a', { class: 'strong', href: `#/site/${x.domain}/security` }, '详细设置'))); })))))),
    card('怎么选', '', h('ol', { class: 'rules' }, [['防刷 · 自动', '平时用宽松的限制，被大量访问时自动变严格，平静后恢复。'], ['防刷 · 一直严格', '访客第一次打开网页要先通过浏览器验证，App 和接口调用可能受影响。'], ['WAF 防火墙 · 只记录', '不影响访客。先看几天访问日志，确认没有误判再改成拦截。']].map(([a, b]) => h('li', {}, h('b', {}, a), h('span', { class: 'muted' }, '：' + b)))))], '保存', async v => {
    const todo = d.sites.map(x => [x.domain, Object.fromEntries(['guard', 'waf'].filter(k => v[x.domain + '|' + k] !== x.options[k]).map(k => [k, v[x.domain + '|' + k]]))]).filter(([, o]) => Object.keys(o).length);
    for (const [name, options] of todo) await api('sites/' + name, 'PUT', { options });
    f.classList.remove('dirty'); toast(todo.length ? `已保存 ${todo.length} 个域名，约半分钟内生效` : '没有改动'); render(true); });
  long(f);
  return [f];
}
const guardPlan = (r, d) => [h('div', { class: 'split' }, ruleForm(r, ['plan']), rulesCard(d.rule))];
const GUARD_RULES = (v, conf) => { const a = v.auto, b = v.ban, f = v.flood, on = (n, t) => n ? t : null, span = m => m < 60 ? `${m} 分钟` : m % 60 ? `${(m / 60).toFixed(1)} 小时` : `${m / 60} 小时`; return [
  ['限制单个 IP', `同一个 IP 每秒最多 ${a.dyn} 次网页或接口请求、${a.all} 次全部请求，允许短时间超出 ${a.dyn_burst} 次和 ${a.all_burst} 次。`],
  ['自动封禁', conf.ban ? [on(b.fast, `太快被拒绝 ${b.fast} 次封 ${span(b.fast_min)}`), on(b.scans, `扫描漏洞 ${b.scans} 次封 ${span(b.scans_min)}`), on(b.missing, `试探不存在的网址 ${b.missing} 次封 ${span(b.missing_min)}`), on(b.checks, `不通过浏览器验证 ${b.checks} 次封 ${span(b.checks_min)}`), on(b.down_gb, `几分钟内下载 ${b.down_gb} GB 以上封 ${span(b.down_min)}`)].filter(Boolean).join('；') + `。${b.grow > 1 ? `一天内再犯，时间乘以 ${b.grow}，` : ''}最长 ${b.max_h} 小时。一台发现，全部节点生效。` : '现在已关闭。'],
  ['域名被刷时变严格', `某个域名每分钟超过 ${num(f.req)} 次请求，并且是平时的 ${f.times} 倍以上，会收紧限制${v.strict.check ? '，访客先通过约 1 秒的浏览器验证' : ''}。平静 ${f.calm} 分钟后恢复。其他域名不受影响。`],
  ['流量有上限', '每台机器每天的网站流量有上限，到了就只返回一个很小的提示页，北京时间 0 点恢复。一次攻击最多用掉一天的量。'],
  ['自己人不会被封', '你登录面板用的 IP、所有节点、源站和白名单不受限制。'],
]; };
// moving a domain's DNS record away from a machine that stopped working, through the user's own Cloudflare token
async function guardSwitch(_, d) {
  const g = await api('cf'), on = new Set(g.conf.sites), spots = Object.fromEntries(g.sites.map(x => [x, h('span', { class: 'small muted spot' })]));
  const list = g.sites.length ? picks('site', g.sites.map(x => [x, spots[x]]), x => on.has(x)) : null;
  const say = (x, kind, text) => { spots[x].className = 'small spot ' + kind; spots[x].textContent = text; };
  const look = async () => {
    for (const x of g.sites) say(x, 'muted', '正在读取…');
    try {
      for (const r of await api('cf/check', 'POST')) say(r.domain, r.ok ? 'goodt' : 'warnt', [r.records.map(i => `${i.node || i.ip}${i.proxied ? '（橙云）' : ''}`).join('、'), r.why].filter(Boolean).join(' · '));
    } catch (e) { for (const x of g.sites) say(x, 'muted', ''); toast(e.message, true); }
  };
  const token = h('input', { name: 'token', type: 'password', autocomplete: 'off', spellcheck: false, placeholder: g.token_set ? '已保存，留空表示不改' : '粘贴 Cloudflare 令牌' });
  const f = form([card('Cloudflare 令牌', '只保存在面板服务器上，不会再显示出来', field('API 令牌', token), g.token_set && h('div', {}, h('button', { class: 'link danger', type: 'button', onclick: () => confirmBox('删除令牌？', '故障切换会停用，现有的 DNS 记录保持不变。', '删除', () => api('cf', 'DELETE')) }, '删除令牌'))),
    card('自动切换', '', toggle('on', g.conf.on, '开启自动切换', g.token_set ? '只修改下面勾选的域名' : '先保存令牌，再开启'),
      h('div', {}, h('div', { class: 'row' }, h('b', {}, '哪些域名'), g.token_set && h('button', { class: 'link', type: 'button', onclick: look }, '重新读取')), list && h('div', { class: 'row lead' }, pickAll(list)), list || h('p', { class: 'small muted' }, '还没有域名')),
      field('节点出问题多久后切换（分钟）', h('input', { name: 'wait', type: 'number', min: 2, max: 60, required: true, value: g.conf.wait }), '太短会因为网络抖动误切换，建议 3 分钟以上'),
      toggle('back', g.conf.back, '恢复后自动切回', '原来的节点连续正常 15 分钟后，换回原来的解析'),
      toggle('spent', g.conf.spent, '流量用完也切换', '节点流量到上限或暂停服务时，换到其他节点'),
      toggle('follow', g.conf.follow, '自动换到更快的节点', '同一个换节点的建议持续 6 小时才改，每个域名一天最多改一次。自己指定了节点的域名不动'))], '保存', async v => {
    await api('cf', 'PUT', { ...v, sites: picked(f, 'site') }); f.classList.remove('dirty'); toast('已保存'); render(true); });
  long(f);
  if (g.token_set) look();
  const names = l => l.map(ip => nodeName(d, ip)).join('、'), moved = Object.entries(g.moved);
  return [...notes([g.error && `故障切换：${g.error}`, ...Object.entries(g.notes).map(([k, v]) => `${k}：${v}`)].filter(Boolean)), h('div', { class: 'split' }, f, h('div', { class: 'stack' },
    card('现在的状态', '', !g.conf.on ? tag('', 'x', '没有开启') : moved.length ? moved.map(([k, m]) => h('div', { class: 'moved' }, h('div', { class: 'row' }, h('b', { class: 'wrap' }, k), h('button', { class: 'link', type: 'button', onclick: () => confirmBox('现在切回？', `${k} 的解析换回 ${names(m.from)}。如果那台机器还打不开网站，不会切换。`, '切回', () => api('cf/back', 'POST', { domain: k }), false) }, '切回')),
      h('p', { class: 'small muted' }, `${names(m.from)} → ${names(m.to)}，${ago(m.at, d.now)}。原因：${m.why}`))) : g.conf.sites.length ? tag('good', 'ok', `正在看护 ${g.conf.sites.length} 个域名`) : tag('warn', 'warn', '还没有勾选域名')),
    card('怎么创建令牌', '', h('ol', { class: 'rules' }, [h('span', {}, '打开 ', h('a', { href: 'https://dash.cloudflare.com/profile/api-tokens', target: '_blank', rel: 'noopener noreferrer' }, 'Cloudflare 的 API 令牌页面'), '，点“创建令牌”。'), '选“编辑区域 DNS”模板。', '权限里再加一条：区域 · 区域 · 读取。', '“区域资源”只选要管理的域名。', '创建后复制令牌，粘贴到左边保存。'].map(t => h('li', {}, t)))),
    card('它会怎么做', '', h('ul', { class: 'tips' }, ['每 20 秒检查一次节点。面板自己也打不开网站时才切换，避免误判。', '只在你的节点之间切换。解析指向别处的域名不会动。', '灰云域名要等 DNS 缓存过期，访客才会换过去。TTL 设为自动或 1 分钟会快一些。', '节点出问题时，同一个域名一天最多切换 6 次。', '面板服务器要一直开着，它停了就不会切换。'].map(t => h('li', {}, t))))))];
}
async function pageGuard(d, arg = '') {
  if (!(arg in GTABS)) arg = '';
  const [g, r] = await Promise.all([arg ? null : have('guard'), ['sites', 'switch', 'graph'].includes(arg) ? null : have('rules')]);
  const top = act => [head('防护规则', '自动挡住刷流量和扫描。每一条规则都能在这里查看和修改', act), guardTabs(arg)];
  if (arg === 'graph' && route().tab) return guardGraph(r, d);
  if (arg) return [...top(), !['switch', 'graph'].includes(arg) && oldNodes(d), ...await { limits: guardLimits, waf: guardWaf, graph: guardGraph, plan: guardPlan, sites: guardSites, lists: guardLists, switch: guardSwitch }[arg](arg === 'sites' ? d : r, d)];
  const cap = r.values.cap, hot = flooded(d), live = d.nodes.filter(n => n.joined), left = b => { const m = Math.ceil((b.until - g.now) / 60); return m < 60 ? `${m} 分钟` : m < 2880 ? `${Math.round(m / 60)} 小时` : `${Math.round(m / 1440)} 天`; };
  const pass = (n, on) => api(`nodes/${n.id}/pass`, 'POST', { on }).then(() => { toast('已保存，约半分钟内生效'); render(true); }, e => toast(e.message, true));
  const f = form([toggle('on', g.conf.on, '开启防护', '关闭后不限制访问速度，不自动封禁，也没有流量上限'), toggle('ban', g.conf.ban, '自动封禁 IP', '关闭后只限制速度'),
    field('每台机器每天最多用多少流量（GB）', h('input', { name: 'day_gb', type: 'number', min: 0, max: 1000000, value: g.conf.day_gb ?? '', placeholder: '自动' }), `留空为自动：每月流量的 ${cap.share}%，最少 ${cap.least} GB。填 0 表示不限`),
    toggle('month', g.conf.month, `每月流量用到 ${cap.stop}% 就停止服务`, '避免超量扣费或被停机。需要这台机器有流量上限'),
    field('白名单', area('allow', g.conf.allow, '你家里或公司的固定 IP'), '一行一个，支持单个 IP、网段和范围。对所有域名生效')], '保存设置', async v => {
    await api('guard', 'PUT', { ...v, day_gb: v.day_gb === '' ? null : v.day_gb, allow: v.allow.split('\n') }); f.classList.remove('dirty'); toast('已保存，约半分钟内对所有节点生效'); render(true); });
  f.addEventListener('input', () => f.classList.add('dirty'));
  return [...top(h('button', { class: 'btn', onclick: banBox }, icon('lock'), '封禁 IP')),
    issues([!g.conf.on && issue('bad', '防护已关闭', '网站没有访问限制，也没有流量上限。可以在下面的“设置”里打开。'), ...problems(d).filter(r => r.about === 'guard'), ...warnings(d)].filter(Boolean)),
    h('div', { class: 'grid g3s gapb' }, stat('当前状态', 'shield', !g.conf.on ? '已关闭' : Object.keys(hot).length ? '正在防护' : '正常', Object.keys(hot).length ? `${Object.keys(hot).length} 个域名正在被刷` : '没有域名被刷', Object.keys(hot).length ? 'orange' : 'green'),
      stat('正在封禁', 'lock', count('bans', g.active, num), '到时间自动解封', 'violet'), stat('近 24 小时封禁', 'pulse', count('bansday', g.day.n, num), `${num(g.day.ips)} 个不同的 IP`)),
    h('div', { class: 'split' }, h('div', { class: 'stack' },
      card('今天的网站流量', '北京时间 0 点重新计算', live.length ? live.map(n => { const x = n.stats.guard, used = x?.today || 0;
        return h('div', {}, meter(n.name, used, n.cap, !x ? '节点程序需要更新' : `${bytes(used)} / ${!n.cap ? '不限' : bytes(n.cap)}`, 'day' + n.id), x && n.cap > 0 && h('div', { class: 'row small' }, n.passed ? tag('warn', 'warn', '今天不限流量') : x.stop ? tag('bad', 'x', '已暂停服务') : h('span', { class: 'muted' }, '到上限后暂停服务'),
          h('button', { class: 'link', type: 'button', onclick: () => n.passed ? pass(n, false) : confirmBox('今天不限制这台机器的流量？', `${n.name} 今天会一直服务，明天恢复上限。请先确认流量是正常访客用的。`, '今天不限', () => pass(n, true), false) }, n.passed ? '恢复上限' : '今天不限'))); }) : h('p', { class: 'muted' }, '还没有节点')),
      h('section', { class: 'card flush' }, h('div', { class: 'cap row' }, h('h2', {}, '封禁中的 IP'), g.bans.length > 1 && h('button', { class: 'link danger', onclick: () => confirmBox('解封全部 IP？', '正在攻击的 IP 如果没有停下，很快会再次被封。', '全部解封', () => api('guard/bans/all', 'DELETE')) }, '全部解封')),
        g.bans.length ? h('div', { class: 'scroll' }, cards(h('table', { class: 'bans' }, h('thead', {}, h('tr', {}, ['IP', '原因', '域名', '发现的节点', '剩余', ''].map(t => h('th', {}, t)))), h('tbody', {}, g.bans.map(b => h('tr', {}, h('td', {}, h('span', { class: 'mono' }, b.ip), h('span', { class: 'small muted' }, ' ' + cname(b.cc))), h('td', {}, b.why), h('td', {}, b.domain || '全部'), h('td', {}, b.node), h('td', {}, left(b)),
          h('td', { class: 'n' }, h('button', { class: 'link', onclick: () => api('guard/bans/' + b.ip, 'DELETE').then(() => { toast('已解封，约半分钟内生效'); render(true); }, e => toast(e.message, true)) }, '解封')))))))) : h('p', { class: 'pad muted' }, '现在没有被封禁的 IP')),
      h('section', { class: 'card' }, h('div', { class: 'row' }, h('h2', {}, '现在的规则'), h('a', { href: '#/guard/limits', class: 'strong small' }, '修改')), h('ol', { class: 'rules' }, GUARD_RULES(r.values, g.conf).map(([a, b]) => h('li', {}, h('b', {}, a), h('span', { class: 'muted' }, '：' + b)))),
        h('p', { class: 'small muted gap' }, '挡不住的情况：对方用远超机器带宽的流量直接冲击 IP，网线会先被占满。这时请把域名换到 Cloudflare 代理（橙色云），规则仍按真实访客计算。'))),
      h('div', { class: 'stack' }, card('设置', '', f)))];
}
// ---------- how to add a domain ----------
// Two-part endings under which people register names; anything else counts as "name.ending".
const ENDINGS = /\.(com|net|org|gov|edu|ac|co|or|ne|go|gob|idv)\.[a-z]{2}$|\.(eu|us)\.(org|kg)$/;
function splitDomain(text) {
  const d = text.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/:?#].*$/, '').replace(/\.$/, '');
  if (!/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/.test(d)) return null;
  const p = d.split('.'), n = ENDINGS.test('.' + p.slice(-2).join('.')) ? 3 : 2;
  return p.length < n ? null : { d, root: p.slice(-n).join('.'), name: p.slice(0, -n).join('.') || '@' };
}
const shotOf = (file, w, hh, alt, note) => h('figure', { class: 'shot' }, h('a', { href: `/guide-${file}.webp`, target: '_blank', rel: 'noopener' }, h('img', { src: `/guide-${file}.webp`, width: w, height: hh, alt, loading: 'lazy' })), h('figcaption', {}, note));
// drawn, not a screenshot: the form at Cloudflare, with what belongs in each box
const cfForm = (name, ip, title) => h('figure', { class: 'cf' }, h('div', { class: 'cfh' }, h('b', {}, title), h('span', { class: 'tag' }, '示意图')), h('div', { class: 'cfb' }, [['类型', 'A'], ['名称（必需）', name], ['IPv4 地址（必需）', ip]].map(([a, b]) => h('div', { class: 'cfi' }, h('span', {}, a), h('b', { class: 'mono' }, b))),
  h('div', { class: 'cfi' }, h('span', {}, '代理状态'), h('b', { class: 'cloud' }, h('i', {}), '仅 DNS（灰色云）')), h('div', { class: 'cfi' }, h('span', {}, 'TTL'), h('b', {}, '自动'))));
function dnsHelper(d) {
  const out = h('div', { 'aria-live': 'polite' }), known = Object.fromEntries(d.sites.map(x => [x.domain, x]));
  const input = h('input', { value: d.sites[0]?.domain || '', placeholder: 'www.example.com', 'aria-label': '域名', autocomplete: 'off', autocapitalize: 'none', spellcheck: false, oninput: () => paint() });
  input.setAttribute('list', 'mine');  // read-only as a property
  const copy = t => h('button', { class: 'link', type: 'button', onclick: () => navigator.clipboard.writeText(t).then(() => toast('已复制'), () => toast('复制失败，请手动选择', true)) }, '复制');
  const paint = () => {
    const s = splitDomain(input.value), x = s && known[s.d], ips = x?.plan?.want || [];
    if (!input.value.trim()) return out.replaceChildren(h('p', { class: 'small muted' }, '填上域名，这里会告诉你每一栏填什么'));
    if (!s) return out.replaceChildren(h('p', { class: 'small badt' }, '域名格式不对，例如 example.com 或 blog.example.com'));
    const row = (a, b, c) => h('tr', {}, h('td', { class: 'muted' }, a), h('td', { class: 'mono wrap' }, b), h('td', { class: 'n' }, c));
    out.replaceChildren(h('p', { class: 'small muted' }, `在 DNS 服务商打开 ${s.root}，添加${ips.length > 1 ? ` ${ips.length} 条` : '一条'}记录：`), h('div', { class: 'scroll' }, h('table', { class: 'rec' }, h('tbody', {}, row('类型', 'A'), row('名称', s.name, copy(s.name)),
      ips.length ? ips.map((ip, i) => row(ips.length > 1 ? `IPv4 地址（第 ${i + 1} 条）` : 'IPv4 地址', ip, copy(ip))) : row('IPv4 地址', x ? '现在没有可用的节点' : '先在面板添加这个域名，再看该用哪台节点'), row('代理状态', '仅 DNS（灰色云）')))),
      x ? h('p', { class: 'small' }, h('span', { class: 'muted' }, '现在：'), x.dns === 'ok' ? h('span', { class: 'goodt' }, 'DNS 已指向节点') : h('span', {}, x.dns_ips.length ? '解析到 ' + x.dns_ips.join('、') : '还没有记录'), '　', h('a', { href: '#/site/' + s.d, class: 'strong' }, '查看域名')) : h('button', { class: 'btn pri', type: 'button', onclick: () => addSite(d, s.d) }, icon('plus'), '在面板添加 ' + s.d));
  };
  paint();
  return card('我的域名该怎么填', '主域名和子域名都可以', input, h('datalist', { id: 'mine' }, d.sites.map(x => h('option', { value: x.domain }))), out);
}
function pageHelp(d) {
  const ips = d.nodes.filter(n => n.joined).map(n => n.ip), step = (n, title, ...kids) => h('section', { class: 'card step' }, h('div', { class: 'stepn' }, String(n)), h('div', { class: 'body' }, h('h2', {}, title), ...kids)), p = (...t) => h('p', {}, ...t);
  const names = [['example.com', '@', '主域名，也叫根域名'], ['www.example.com', 'www', '常见的网站地址'], ['blog.example.com', 'blog', '子域名'], ['a.b.example.com', 'a.b', '多级子域名，点也要写上']];
  return [head('使用教程', '怎样把一个主域名或子域名接入自建 CDN'),
    h('div', { class: 'split' }, h('div', { class: 'stack' },
      h('section', { class: 'card' }, h('h2', {}, '不需要添加 TXT 记录'), h('div', { class: 'body' }, p('商业 CDN 让你加 TXT，是为了确认域名是你的。这里的面板和节点都是你自己的，不用验证。'),
        h('ul', { class: 'need' }, h('li', {}, icon('ok'), h('span', {}, h('b', {}, '要做：'), '在面板添加域名，再把一条 A 记录指向节点')), h('li', {}, icon('ok'), h('span', {}, h('b', {}, '自动完成：'), 'HTTPS 证书的申请、续期和同步')), h('li', { class: 'no' }, icon('x'), h('span', {}, h('b', {}, '不需要：'), 'TXT、CNAME，也不用在 Cloudflare 上传证书'))))),
      step(1, '在面板添加域名', p('打开“我的域名”，点“添加域名”。主域名填 ', h('code', {}, 'example.com'), '，子域名填 ', h('code', {}, 'blog.example.com'), '。每个要加速的域名分别添加一次，', h('code', {}, 'example.com'), ' 和 ', h('code', {}, 'www.example.com'), ' 算两个。'),
        shotOf('add', 1118, 1234, '添加域名的窗口，已填好域名、源站地址和端口', '源站地址填网站所在服务器的 IP，端口填网站程序的端口。不确定缓存规则时先用默认值')),
      step(2, '看该指向哪台节点', p('添加后会进入域名页面。“应指向”后面的 IP 就是等一下要填的地址，按三网线路实测选出，不用自己挑。'), shotOf('target', 1447, 1147, '域名页面，显示节点分配和应指向的 IP', '点图片可以放大。截图是演示数据，你的 IP 以自己页面上显示的为准')),
      step(3, '在 Cloudflare 添加 A 记录', p('登录 Cloudflare，选择主域名，打开“DNS → 记录 → 添加记录”。主域名和子域名只有“名称”这一栏不同：'),
        h('div', { class: 'two' }, cfForm('@', '节点 IP', '主域名 example.com'), cfForm('blog', '节点 IP', '子域名 blog.example.com')),
        h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, ['要加速的域名', '名称填', '说明'].map(t => h('th', {}, t)))), h('tbody', {}, names.map(([a, b, c]) => h('tr', {}, h('td', { class: 'mono' }, a), h('td', { class: 'mono strong' }, b), h('td', { class: 'muted' }, c)))))),
        h('ul', { class: 'tips' }, h('li', {}, '已经有同名的 A、AAAA 或 CNAME 记录时，先把原来的内容记下来，再修改它，不要重复添加。同名的 AAAA 要删掉，否则部分访客会绕过节点。'), h('li', {}, '代理状态选“仅 DNS”，云朵是灰色。橙色云会先经过 Cloudflare，证书也不会自动申请。'), h('li', {}, '“应指向”有两个 IP 时，添加两条名称相同的 A 记录。'), h('li', {}, 'MX、TXT 等其他记录不要动，邮箱靠它们工作。'))),
      step(4, '等证书，再打开网站', p('面板每 2 分钟检查一次 DNS。指向节点后会自动申请证书，一般几分钟内完成，这段时间网站可能打不开，请选访客少的时候切换。看到“DNS 已接入”和证书到期日期，就完成了。'), shotOf('done', 1447, 1058, '域名页面显示 DNS 已接入和证书到期时间', '然后用 https:// 打开网站，试一下登录、上传等常用功能')),
      step(5, '想退回原来的样子', p('在 Cloudflare 把这条记录改回之前记下的内容，几分钟后就不再经过节点。确认网站正常后，再到面板停用或删除域名。顺序反过来会让网站打不开。')),
      h('section', { class: 'card' }, h('h2', {}, '常见问题'), h('div', { class: 'faq' }, [
        ['一直显示“DNS 未指向节点”', '检查名称有没有填错、代理状态是不是灰色云。改完最多要等 5 分钟，DNS 服务商的缓存过期后面板才能看到。'],
        ['证书一直没有签发', '确认域名没有 AAAA 记录，并且所有 A 记录都指向节点。如果设置过 CAA 记录，需要允许 letsencrypt.org。失败原因写在“证书”页面，改好后可以在那里点“立即申请”。'],
        ['打开网站显示 502 或 504', '节点连不上源站。检查源站地址和端口，并在源站的防火墙放行右边的节点 IP。'],
        ['源站看到的访客 IP 都是节点', '让源站信任右边的节点 IP，再读取 X-Forwarded-For 或 X-Real-IP。登录保护、限速和统计才会准确。'],
        ['能不能一次添加所有子域名', '不能。泛域名（*.example.com）需要用 TXT 验证才能签发证书，面板没有做这个功能。请把要加速的子域名逐个添加。如果你已经有泛域名证书，可以在“证书”页面给每个子域名上传。'],
        ['以后增加了机器', '在“自建节点”添加后，回到域名页面看“应指向”有没有变化。源站防火墙和信任名单里也要加上新 IP。'],
      ].map(([a, b]) => h('details', {}, h('summary', {}, a), h('p', {}, b)))))),
    h('div', { class: 'stack side2' }, dnsHelper(d), card('源站要放行的节点 IP', '源站的防火墙和信任名单里填这些', ips.length ? h('div', { class: 'mono wrap' }, ips.map(ip => h('div', {}, ip))) : h('p', { class: 'muted' }, '还没有接入的节点'),
      ips.length > 0 && h('div', {}, h('button', { class: 'btn', type: 'button', onclick: () => navigator.clipboard.writeText(ips.join('\n')).then(() => toast('已复制'), () => toast('复制失败，请手动选择', true)) }, '复制全部')))))];
}
async function pageEvents() {
  const list = await have('events');
  return [head('操作记录', '最近 200 条，保留一年'), h('section', { class: 'card flush' }, h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, ['时间', '来源', '内容'].map(x => h('th', {}, x)))), h('tbody', {}, list.map(e => h('tr', {}, h('td', { class: 'muted' }, cn(e.ts, { ...md, ...hm })), h('td', {}, e.actor), h('td', {}, e.text)))))))];
}
function pageAccount() {
  const pw = (name, auto) => h('input', { name, type: 'password', required: true, autocomplete: auto, minLength: name === 'old' ? 0 : 10 });
  const f = form([field('当前密码', pw('old', 'current-password')), field('新密码', pw('new', 'new-password'), '至少 10 位'), field('再输入一次', pw('again', 'new-password'))], '修改密码', async v => {
    if (v.new !== v.again) throw new Error('两次输入的新密码不一样');
    await api('password', 'POST', { old: v.old, new: v.new }); f.reset(); toast('密码已修改，其他设备需要重新登录');
  });
  return [head('账户与安全', '登录 7 天内有效，连续输错 5 次会锁定 15 分钟'), h('div', { class: 'grid g2 top' }, h('div', { class: 'stack' }, updateCard(), backupCard(), offsiteCard()), h('div', { class: 'stack' }, twoStepCard(), h('section', { class: 'card' }, h('h2', {}, '修改登录密码'), h('br'), f)))];
}
const passInput = () => h('input', { name: 'password', type: 'password', required: true, autocomplete: 'current-password' });
const codeInput = required => h('input', { name: 'code', required, inputMode: 'numeric', autocomplete: 'one-time-code', maxLength: 12, spellcheck: false, placeholder: '6 位数字' });
function askPass(title, text, action, fn, danger, ...more) {
  const f = form([h('p', { class: 'muted' }, text), ...more, field('登录密码', passInput())], action, async v => { await fn(v); dl.close(); }, h('button', { class: 'btn', type: 'button', onclick: () => dl.close() }, '取消'));
  if (danger) f.querySelector('[type=submit]').className = 'btn danger fill';
  const dl = dialog(title, f);
  return dl;
}
// a second step at login: a code from an authenticator app
function qrCode(rows) {
  const n = rows.length + 8, d = rows.map((r, y) => [...r].map((c, x) => c === '1' ? `M${x + 4} ${y + 4}h1v1h-1z` : '').join('')).join('');
  return s('svg', { class: 'qr', viewBox: `0 0 ${n} ${n}`, role: 'img', 'aria-label': '二维码', 'shape-rendering': 'crispEdges' }, s('path', { d: `M0 0h${n}v${n}h-${n}z`, fill: '#fff' }), s('path', { d, fill: '#000' }));
}
function twoStepCard() {
  const box = h('section', { class: 'card' }), paint = (state, ...kids) => box.replaceChildren(h('div', { class: 'row' }, h('h2', {}, '登录两步验证'), state), h('div', { class: 'body' }, ...kids)), p = t => h('p', { class: 'small muted' }, t);
  const cancel = () => h('button', { class: 'btn', type: 'button', onclick: load }, '取消');
  const load = async () => {
    let r;
    try { r = await have('totp'); } catch (e) { return paint('', p(e.message)); }
    if (r.on) return paint(tag('good', 'ok', '已开启'), p(`登录时除了密码，还要输入手机验证器里的 6 位数字。还剩 ${r.left} 个恢复码。`), p('手机丢了可以用恢复码登录，或在面板服务器上运行 cdnctl totp-off 关闭。'),
      h('div', { class: 'actions' }, h('button', { class: 'btn danger', type: 'button', onclick: () => askPass('关闭两步验证？', '关闭后只用密码就能登录。', '关闭', async v => { await api('totp', 'DELETE', v); toast('两步验证已关闭'); load(); }, true, field('验证码', codeInput(true), '也可以填一个恢复码')) }, '关闭两步验证')));
    paint(tag('', 'x', '没有开启'), p('开启后，别人就算知道密码也登录不了。需要在手机上装一个验证器，例如 Google Authenticator、Microsoft Authenticator 或 1Password。'),
      form([field('登录密码', passInput())], '开始设置', async v => scan(await api('totp/start', 'POST', v))));
  };
  const scan = r => {
    const f = form([field('验证器里显示的 6 位数字', codeInput(true))], '开启', async v => done((await api('totp/on', 'POST', v)).codes), cancel());
    paint(tag('warn', 'wait', '设置中'), p('用验证器扫描二维码。扫不了就手动输入下面的密钥。'), h('div', { class: 'qrbox' }, qrCode(r.qr), h('div', {}, h('div', { class: 'code mono' }, r.secret.match(/.{1,4}/g).join(' ')), h('button', { class: 'link', type: 'button', onclick: () => copy(r.secret) }, '复制密钥'))), f);
    f.elements.code.focus();
  };
  const done = codes => paint(tag('good', 'ok', '已开启'), h('div', { class: 'note' }, icon('warn'), h('span', {}, h('b', {}, '请现在保存这些恢复码。'), '手机丢失时用它们登录，每个只能用一次，关掉这个页面后不再显示。')), h('div', { class: 'code mono codes' }, codes.map(c => h('span', {}, c))),
    h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onclick: () => copy(codes.join('\n')) }, '复制恢复码'), h('button', { class: 'btn pri', type: 'button', onclick: load }, '我已保存')));
  paint('', h('div', { class: 'sk line' })); load();
  return box;
}
// sealed copies of the backup on the nodes, which only the recovery code opens
const recovery = (name = 'code') => h('input', { name, required: true, autocomplete: 'off', spellcheck: false, autocapitalize: 'characters', maxLength: 40, placeholder: 'XXXXX-XXXXX-XXXXX-XXXXX-XXXXX' });
const restored = r => { toast(`已恢复 ${r.sites} 个域名、${r.nodes} 个节点` + (r.cf ? '。故障切换已暂停，需要时重新打开' : '')); render(true); };
const OSTATE = { ok: ['good', 'ok', '已存最新一份'], wait: ['', 'wait', '等待下载'], old: ['warn', 'warn', '节点程序要更新到 1.8.0'], offline: ['bad', 'x', '离线'], error: ['bad', 'x', '没有存成'], here: ['', 'server', '和面板同一台，不存'] };
function offsiteCard() {
  const box = h('section', { class: 'card', id: 'offsite' }), p = t => h('p', { class: 'small muted' }, t), btn = (t, onclick, c = '') => h('button', { class: 'btn ' + c, type: 'button', onclick }, t);
  const paint = (mark, ...kids) => box.replaceChildren(h('div', { class: 'row' }, h('h2', {}, '异地备份'), mark), h('div', { class: 'body' }, ...kids));
  const tryTo = fn => async e => { const b = e.currentTarget; b.disabled = true; try { await fn(); } catch (err) { toast(err.message, true); } b.disabled = false; };
  let timer;
  const show = code => {
    const text = `自建 CDN 面板（${location.host}）异地备份恢复码\n\n${code}\n\n面板服务器坏了以后，用它打开节点上的加密备份。`;
    paint(tag('warn', 'wait', '请保存恢复码'), h('div', { class: 'note' }, icon('warn'), h('span', {}, h('b', {}, '把恢复码存到面板以外的地方。'), '面板服务器坏了以后，只有它能打开节点上的备份。丢了就打不开，也没有别的办法。')), h('div', { class: 'code mono big' }, code),
      h('div', { class: 'actions' }, btn('复制', () => copy(code)), btn('存成文件', () => { const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' })); h('a', { href: url, download: 'cdn-恢复码.txt' }).click(); setTimeout(() => URL.revokeObjectURL(url), 5000); }), btn('我已保存', tryTo(async () => { await api('offsite/saved', 'POST'); load(); }), 'pri')));
  };
  const start = (title, text) => askPass(title, text, '生成恢复码', async v => show((await api('offsite/start', 'POST', v)).code));
  const load = async () => {
    clearTimeout(timer);
    let r;
    try { r = await have('offsite'); } catch (e) { return paint('', p(e.message)); }
    if (r.find || r.empty && !r.on) return seek(r);
    if (!r.on) return paint(tag('', 'x', '没有开启'), p('备份和面板在同一台服务器上，服务器坏了备份也会丢。开启后，每天的备份会加密存到各个节点，保留最近 7 天。节点只有加密后的文件，看不到里面的内容。'),
      h('div', { class: 'actions' }, btn('开启异地备份', () => start('开启异地备份', '会生成一个恢复码，用来加密备份。请准备好存放它的地方，例如密码管理器。'), 'pri')));
    paint(r.saved ? tag('good', 'ok', '已开启') : tag('warn', 'warn', '恢复码还没保存'), r.error && h('div', { class: 'note bad' }, icon('warn'), h('span', {}, r.error)),
      !r.saved && h('div', { class: 'note' }, icon('warn'), h('span', {}, '还没有确认保存恢复码。没有它，节点上的备份打不开。')),
      p(r.last ? `最新一份是 ${cn(r.last.at, { ...md, ...hm })} 加密的，${bytes(r.last.size)}。每台节点保留最近 7 天，每天一份。` : '正在准备第一份备份。'),
      r.nodes.length ? h('ul', { class: 'files' }, r.nodes.map(n => h('li', {}, h('div', { class: 'row' }, h('span', {}, h('b', {}, n.name), n.count > 0 && h('span', { class: 'small muted' }, ` 共 ${n.count} 份`)), tag(...OSTATE[n.state])), n.error && h('p', { class: 'small muted wrap' }, n.error)))) : p('还没有节点。'),
      h('div', { class: 'actions' }, btn('关闭', () => confirmBox('关闭异地备份？', '以后的备份只存在面板服务器上。节点上已有的副本会留着，用现在的恢复码还能打开。', '关闭', async () => { await api('offsite', 'DELETE'); }), 'danger'),
        btn('换一个恢复码', () => start('换一个恢复码？', '以后的备份用新的恢复码加密。节点上以前的备份仍要用旧的恢复码打开，请先不要丢掉。')),
        btn('查看恢复码', () => askPass('查看恢复码', '请确认旁边没有别人。', '查看', async v => show((await api('offsite/code', 'POST', v)).code)), r.saved ? '' : 'pri')));
    if (r.nodes.some(n => n.state === 'wait')) timer = setTimeout(() => box.isConnected && !document.querySelector('dialog') && load(), 10000);
  };
  // a new, empty panel in place of a lost one
  const seek = r => {
    const f = r.find;
    if (!f) return paint('', p('换了新服务器？如果原来的面板开过异地备份，可以从节点取回。先把面板域名指向这台服务器，节点就会自动找过来。'), h('div', { class: 'actions' }, btn('从节点取回备份', tryTo(async () => { await api('offsite/find', 'POST'); load(); }), 'pri')));
    paint(tag('warn', 'wait', '正在等节点'), p(`节点每 20 秒联系一次面板，连上后会把手里最新的一份交过来。${cn(f.until, hm)} 前有效。`),
      f.got.length ? h('ul', { class: 'files' }, f.got.map(b => h('li', {}, h('div', { class: 'row' }, h('span', {}, h('b', { class: 'mono' }, when(b.name)), h('span', { class: 'small muted wrap' }, ` ${bytes(b.size)}，来自 ${b.from.join('、')}`)), btn('恢复', () => askPass('用这份备份恢复？', '域名、节点、规则、证书和各项设置会回到备份时的样子。节点不用重新安装。这里填现在这个面板的登录密码。', '恢复', async v => restored(await api('backup/restore', 'POST', { ...v, found: b.id })), false, field('恢复码', recovery(), '开启异地备份时保存的 25 位恢复码')), 'pri'))))) : p('还没有节点交来备份。如果一直没有，请检查面板域名是不是已经指向这台服务器。'),
      h('div', { class: 'actions' }, btn('重新开始', tryTo(async () => { await api('offsite/find', 'POST'); load(); }))));
    timer = setTimeout(() => box.isConnected && load(), 5000);
  };
  const when = n => `${n.slice(0, 4)}-${n.slice(4, 6)}-${n.slice(6, 8)} ${n.slice(9, 11)}:${n.slice(11, 13)}`;
  paint('', h('div', { class: 'sk line' })); load();
  return box;
}
// one backup a day, kept on the server that runs the panel
const BKIND = { auto: '自动', hand: '手动', before: '恢复前' };
function backupCard() {
  const box = h('section', { class: 'card' });
  const paint = (...kids) => box.replaceChildren(h('div', { class: 'row' }, h('h2', {}, '备份与恢复'), h('span', { class: 'small muted' }, '每天自动备份')), h('div', { class: 'body' }, ...kids));
  const when = b => cn(b.at, { ...md, ...hm });
  const warn = '备份之后新增的域名和节点会被移除，设置回到备份时的样子。登录密码不变。恢复前会先把现在的设置另存一份。';
  const save = b => askPass('下载备份', '文件里有证书私钥、节点凭据和令牌，请放在安全的地方，不要发给别人。', '下载', async v => {
    let r;
    try { r = await fetch('/api/backup/file', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CDN-Panel': '1' }, body: JSON.stringify({ name: b.name, ...v }) }); } catch { throw new Error('连不上面板，请检查网络'); }
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || '下载失败');
    const url = URL.createObjectURL(await r.blob()), a = h('a', { href: url, download: 'cdn-panel-' + b.name });
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 30000);
  });
  const upload = () => {
    const file = h('input', { type: 'file', accept: '.gz,.cdnbak,application/gzip', required: true, onchange: () => { const on = /\.cdnbak$/i.test(file.files[0]?.name || ''); code.hidden = !on; code.querySelector('input').disabled = !on; } }), code = field('恢复码', recovery(), '从节点上取来的加密备份要用它打开');
    code.hidden = true; code.querySelector('input').disabled = true;
    askPass('用文件恢复', warn, '恢复', async v => {
      if (file.files[0].size > 6 << 20) throw new Error('文件太大，不是面板的备份');
      const data = await new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(r.result.split(',')[1]); r.onerror = () => no(new Error('读不了这个文件')); r.readAsDataURL(file.files[0]); });
      restored(await api('backup/restore', 'POST', { ...v, data }));
    }, true, field('备份文件', file, '以前下载的 .json.gz 文件，或节点上的 .cdnbak 文件'), code);
  };
  const load = async () => {
    let r;
    try { r = await have('backup'); } catch (e) { return paint(h('p', { class: 'small muted' }, e.message)); }
    const now = h('button', { class: 'btn', type: 'button', onclick: async () => { now.disabled = true; now.classList.add('busy'); try { await api('backup', 'POST'); toast('已备份'); } catch (e) { toast(e.message, true); } load(); } }, '立即备份');
    const row = b => h('li', {}, h('div', { class: 'row' }, h('span', {}, h('b', {}, when(b)), h('span', { class: 'small muted' }, ` ${BKIND[b.kind]} · ${bytes(b.size)}`)), h('span', { class: 'actions' }, h('button', { class: 'link', type: 'button', onclick: () => save(b) }, '下载'),
      h('button', { class: 'link', type: 'button', onclick: () => askPass(`恢复到 ${when(b)}？`, warn, '恢复', async v => restored(await api('backup/restore', 'POST', { ...v, name: b.name })), true) }, '恢复'), h('button', { class: 'link danger', type: 'button', onclick: () => confirmBox('删除这份备份？', `${when(b)} 的备份会从面板服务器上删除，不能找回。`, '删除', () => api('backup/' + b.name, 'DELETE')) }, '删除'))));
    paint(r.error && h('div', { class: 'note bad' }, icon('warn'), h('span', {}, r.error)), h('p', { class: 'small muted' }, `包含域名、节点、规则、证书和各项设置，不含访问统计。保留最近 ${r.keep.auto} 份自动备份。`),
      r.files.length ? h('ul', { class: 'files' }, r.files.slice(0, 5).map(row)) : h('p', { class: 'small muted' }, '还没有备份'), r.files.length > 5 && fold('backups', `更早的 ${r.files.length - 5} 份`, h('ul', { class: 'files' }, r.files.slice(5).map(row))),
      h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onclick: upload }, '用文件恢复'), now));
  };
  paint(h('div', { class: 'sk line' })); load();
  return box;
}
// The panel hands its own update to the server it runs on and restarts meanwhile; this card keeps asking until it is back.
function updateCard() {
  const box = h('section', { class: 'card' }, h('div', { class: 'row' }, h('h2', {}, '面板更新')), h('div', { class: 'sk line' }));
  let timer, seen;
  const again = s => { clearTimeout(timer); timer = setTimeout(() => box.isConnected && load(), s * 1000); };
  const load = async force => {
    let u;
    try { u = await api('update' + (force ? '?again=1' : '')); } catch (e) { if (seen) again(4); else paint(h('span', {}), e.message); return; }
    const working = ['wait', 'applying'].includes(u.state);
    if (seen && !working && u.state === 'done') { toast(u.message || '已更新'); setTimeout(() => location.reload(), 1200); return; }
    const now = `现在是 v${u.version}${u.commit ? `（${u.commit.slice(0, 7)}）` : ''}`, bad = u.latest.error;
    if (working) {
      seen = true; again(4);
      return paint(tag('warn', 'wait', '更新中'), `${u.message}。面板会重启，通常一两分钟，完成后这里自动刷新。网站访问不受影响。`, h('div', { class: 'sk line' }));
    }
    seen = false;
    const state = u.available ? tag('warn', 'bolt', '有新版本') : bad ? tag('warn', 'warn', '查不到新版本') : u.older ? tag('', 'ok', '比 GitHub 新') : tag('good', 'ok', '已是最新');
    const text = [u.state === 'failed' && h('span', { class: 'badt' }, `上次更新没有成功：${u.message}`),
      bad ? `${now}。${bad}。` : u.available ? `${now}，GitHub 上有 v${u.latest.version}（${u.latest.commit.slice(0, 7)}）。` : u.older ? `${now}，GitHub 上还是 v${u.latest.version}。先把新程序上传到 GitHub，其他面板才能更新到这一版。` : `${now}，已是最新。`,
      !u.ready && '还不能在这里更新：请用 SSH 登录面板服务器，运行一次 cdn-panel update。'].filter(Boolean).map(t => h('p', { class: 'small muted' }, t));
    const check = h('button', { class: 'btn', type: 'button', onclick: () => { check.disabled = true; check.classList.add('busy'); load(true); } }, '检查新版本');
    if (!u.ready || bad || u.older) return paint(state, text, h('div', { class: 'actions' }, check));
    paint(state, text, form([field('登录密码', h('input', { name: 'password', type: 'password', required: true, autocomplete: 'current-password' })), toggle('nodes', true, '接着更新全部节点', '面板更新好以后，逐台更新落后的在线节点')], u.available ? '更新面板' : '重新检查并更新', async v => { await api('update', 'POST', v); seen = true; load(); }, check));
  };
  const paint = (state, text, ...more) => box.replaceChildren(h('div', { class: 'row' }, h('h2', {}, '面板更新'), state), h('div', { class: 'body' }, typeof text === 'string' ? h('p', { class: 'small muted' }, text) : text, ...more));
  load();
  return box;
}

// ---------- certificates ----------
// time to worry: an uploaded one has to be replaced by hand, an automatic one should have been renewed long before
const certLate = (own, start, end, t) => end - t < (own ? 30 * 86400 : Math.min(14 * 86400, start ? (end - start) / 5 : 14 * 86400));
function certState(r, t) {
  const days = Math.floor((r.expires - t) / 86400);
  if (!r.enabled) return ['', 'x', '已停用'];
  if (r.ask?.state === 'wait') return ['warn', 'wait', { test: '正在测试', renew: '正在续期', auto: '正在换回自动' }[r.ask.kind]];
  if (!r.expires) return r.error ? ['bad', 'x', '申请失败'] : r.dns === 'ok' ? ['warn', 'wait', '正在申请'] : r.dns === 'unknown' ? ['', 'wait', '检查中'] : ['warn', 'wait', '等 DNS 指向节点'];
  if (days < 0) return ['bad', 'warn', '已过期'];
  if (r.own) return certLate(1, r.start, r.expires, t) ? [days > 7 ? 'warn' : 'bad', 'warn', '请换新证书'] : ['good', 'ok', '正常'];
  if (r.error) return ['bad', 'warn', '续期失败'];
  if (r.due) return ['warn', 'warn', r.dns === 'ok' ? '正在续期' : '无法自动续期'];
  return ['good', 'ok', '正常'];
}
const certNodes = r => { const ok = r.nodes.filter(n => n.state === 'ok').length, all = r.nodes.length; return !all || !r.expires ? '—' : ok === all ? all > 1 ? `${all} 台一致` : '已安装' : `${ok} / ${all} 台已更新`; };
// the boxes for a certificate and its key, filled from files or by pasting
function pemBoxes() {
  const full = h('textarea', { name: 'fullchain', rows: 6, class: 'mono', required: true, spellcheck: false, placeholder: '-----BEGIN CERTIFICATE-----\n…' }), key = h('textarea', { name: 'privkey', rows: 5, class: 'mono', required: true, spellcheck: false, autocomplete: 'off', placeholder: '-----BEGIN PRIVATE KEY-----\n…' });
  const file = h('input', { type: 'file', multiple: true, accept: '.pem,.crt,.cer,.key,.txt', 'aria-label': '选择证书和私钥文件', onchange: async e => {
    for (const x of e.target.files) { if (x.size > 60000) { toast(`${x.name} 太大，不像证书`, true); continue; } const text = await x.text(), has = k => text.includes(k); if (has('PRIVATE KEY-----')) key.value = (text.match(/-----BEGIN [A-Z ]*PRIVATE KEY-----[^]*?-----END [A-Z ]*PRIVATE KEY-----/) || [text])[0]; if (has('BEGIN CERTIFICATE') || has('BEGIN TRUSTED')) full.value = text.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[^]*?-----END [A-Z ]*PRIVATE KEY-----\s*/g, ''); if (!has('-----BEGIN ')) toast(`${x.name} 不是文本格式的证书，请先转成 PEM`, true); }
    e.target.value = ''; full.dispatchEvent(new Event('input', { bubbles: true })); } });
  return [field('选择文件（也可以直接粘贴到下面）', file), field('证书', full, '通常叫 fullchain.pem，要包含中间证书'), field('私钥', key, '通常叫 privkey.pem 或 .key')];
}
const noteBox = v => field('备注', h('input', { name: 'note', value: v || '', maxLength: 100, autocomplete: 'off', placeholder: '如 主站，明年 3 月换' }), '只有你能看到');
function certUpload(r) {
  const more = h('div', { hidden: true, class: 'note' }), yes = h('input', { type: 'checkbox' }); let seen = '';
  const d = dialog(`给 ${r.domain} ${r.own ? '更换' : '上传'}证书`, h('p', { class: 'small muted lead2' }, '上传后所有节点改用这张证书。它不会自动续期，到期前要自己换。私钥只保存在你的面板和节点上，不会再显示出来。'), form([...pemBoxes(), more], '上传', async v => {
    const body = { fullchain: v.fullchain, privkey: v.privkey }, mark = v.fullchain + v.privkey;
    if (!(yes.checked && seen === mark)) {
      const got = await api(`certs/${r.domain}/check`, 'POST', body);
      if (!got.trusted) { seen = mark; yes.checked = false; more.hidden = false; more.replaceChildren(icon('warn'), h('span', {}, got.why + '。', h('label', { class: 'pickall' }, yes, '仍然使用'))); throw new Error('请看上面的提示。确定要用就勾选后再点“上传”'); }
    }
    await api('certs/' + r.domain, 'PUT', { ...body, anyway: yes.checked }); d.close(); toast('已上传，约一分钟内到达全部节点'); render(true);
  }));
}
// any certificate: it is read first, then the domains it fits are offered
function certImport(g) {
  const found = h('div', { hidden: true, class: 'body' }), yes = h('input', { type: 'checkbox' }); let ready = null;
  const f = form([...pemBoxes(), found], '识别证书', async v => {
    const body = { fullchain: v.fullchain, privkey: v.privkey };
    if (!ready) {
      const got = await api('certs/fits', 'POST', body); yes.checked = false;
      found.hidden = false; found.replaceChildren(...[h('div', { class: 'row small' }, h('span', { class: 'muted' }, '包含的域名'), h('b', { class: 'right' }, got.names.slice(0, 4).join('、') + (got.names.length > 4 ? ` 等 ${got.names.length} 个` : ''))), h('div', { class: 'row small' }, h('span', { class: 'muted' }, '签发机构'), h('b', { class: 'right' }, got.issuer || '—')), h('div', { class: 'row small' }, h('span', { class: 'muted' }, '到期时间'), h('b', {}, cn(got.expires, ymd))),
        !got.trusted && h('div', { class: 'note' }, icon('warn'), h('span', {}, got.why + '。', h('label', { class: 'pickall' }, yes, '仍然使用'))),
        got.fits.length ? h('div', { class: 'fd' }, '用在哪些域名', got.fits.map(x => h('label', { class: 'pickall' }, h('input', { type: 'checkbox', 'data-d': x.domain, checked: true }), x.domain, x.own && h('span', { class: 'small muted' }, '（替换现在上传的证书）')))) : h('div', { class: 'note' }, icon('warn'), h('span', {}, '“我的域名”里没有这张证书能用的域名，请先添加域名。')), got.fits.length > 0 && noteBox('')].filter(Boolean));
      if (got.fits.length) { ready = got; go.textContent = '导入'; found.scrollIntoView({ block: 'nearest' }); } return;
    }
    const domains = [...found.querySelectorAll('[data-d]:checked')].map(i => i.dataset.d); if (!domains.length) throw new Error('请选择用在哪些域名'); if (!ready.trusted && !yes.checked) throw new Error('请看上面的提示。确定要用就先勾选“仍然使用”');
    const r = await api('certs', 'POST', { ...body, domains, note: v.note, anyway: yes.checked }); d.close(); toast(`已导入到 ${r.count} 个域名，约一分钟内到达全部节点`); render(true); });
  const go = f.querySelector('[type=submit]'); f.addEventListener('input', e => { if (e.target.matches('textarea')) { ready = null; found.hidden = true; found.replaceChildren(); go.textContent = '识别证书'; } });
  const d = dialog('导入证书', h('p', { class: 'small muted lead2' }, '适合买来的证书、泛域名证书和 Cloudflare 源证书。导入后不会自动续期，到期前要自己换。私钥只保存在你的面板和节点上，不会再显示出来。'), f);
}
const certWhy = r => !r.enabled ? '域名已停用' : r.dns === 'none' ? '查不到 DNS 记录，请先把域名指向节点' : r.dns === 'other' ? '没有只指向你的节点，或者开着 Cloudflare 小黄云' : r.dns === 'unknown' ? '正在检查 DNS' : r.error || '已指向节点，正在自动申请';
function certApply(g) {
  const rows = g.rows.filter(r => !r.own && !r.expires);
  const d = dialog('申请证书', h('p', { class: 'small muted lead2' }, '域名指向节点后会自动申请，平时不用点这里。没有成功的域名可以看原因，处理好以后再申请一次。'), g.blocked && h('p', { class: 'small badt' }, g.blocked + '。'),
    rows.length ? h('ul', { class: 'rank' }, rows.map(r => { const wait = r.ask?.state === 'wait', b = h('button', { class: 'btn', type: 'button', disabled: !!g.blocked || wait || !r.enabled || ['none', 'other'].includes(r.dns), onclick: () => { b.disabled = true; api(`certs/${r.domain}/renew`, 'POST').then(() => { d.close(); toast('已交给节点申请，约一分钟内有结果'); render(true); }, e => { b.disabled = false; toast(e.message, true); }); } }, wait ? '申请中' : '立即申请'); return h('li', { class: 'row' }, h('div', {}, h('b', {}, r.domain), h('p', { class: 'small muted' }, certWhy(r))), b); })) : h('div', { class: 'note good' }, icon('ok'), h('span', {}, '所有域名都有证书了。')),
    h('div', { class: 'actions' }, h('a', { class: 'btn', href: '#/sites', onclick: () => d.close() }, '去添加域名'), h('button', { class: 'btn pri', type: 'button', onclick: () => d.close() }, '关闭')));
}
function certEdit(r) {
  const d = dialog(`编辑 ${r.domain}`, form([noteBox(r.note)], '保存备注', async v => { await api(`certs/${r.domain}/note`, 'PUT', v); d.close(); toast('已保存'); render(true); }), h('div', { class: 'cardfoot' }, h('div', {}, h('b', {}, r.own ? '更换证书' : '改用自己的证书'), h('p', { class: 'small muted' }, r.own ? '换成新买的或重新签发的证书' : '买来的证书或 Cloudflare 源证书')), h('button', { class: 'btn', type: 'button', onclick: () => { d.close(); certUpload(r); } }, r.own ? '更换' : '上传')));
}
function certDialog(r, g) {
  const line = (k, ...v) => h('div', { class: 'row' }, h('span', { class: 'muted' }, k), h('span', { class: 'right' }, ...v)), st = certState(r, g.now), wait = r.ask?.state === 'wait', deep = h('div', { class: 'body' });
  const test = e => { const b = e.currentTarget; b.disabled = true; api(`certs/${r.domain}/test`, 'POST').then(() => { d.close(); toast('已交给节点，约一分钟内有结果'); render(true); }, x => { b.disabled = false; toast(x.message, true); }); };
  const d = dialog(r.domain, h('div', { class: 'tags' }, tag(...st), tag('', r.own ? 'user' : 'sync', r.own ? '自己上传' : '自动证书')),
    r.error && h('div', { class: 'note bad' }, icon('warn'), h('span', {}, r.error)), r.why && h('div', { class: 'note' }, icon('warn'), h('span', {}, r.why + '。')),
    !r.own && r.enabled && ['other', 'none'].includes(r.dns) && h('div', { class: 'note' }, icon('warn'), h('span', {}, r.dns === 'none' ? '查不到这个域名的 DNS 记录。' : '这个域名没有只指向你的节点，或者开着 Cloudflare 小黄云。', '面板不会替它申请证书，免得白白用掉次数。')),
    h('div', { class: 'body' }, r.note && line('备注', r.note), line('签发机构', r.issuer || '—'), line('签发时间', r.start ? cn(r.start, ymd) : '—'), line('到期时间', r.expires ? `${cn(r.expires, ymd)}（剩 ${Math.max(0, Math.floor((r.expires - g.now) / 86400))} 天）` : '—'),
      r.nodes.map(n => line(n.name, h('span', { class: 'small fdot ' + (n.state === 'ok' ? 'on' : n.state === 'old' ? 'log' : 'off') }, (n.state === 'ok' ? '正在使用' : n.state === 'old' ? '还在用旧证书' : '还没有证书') + (n.online ? '' : '，节点离线')))),
      r.ask && line(`上次${r.ask.name}`, wait ? '等待节点返回结果…' : h('span', { class: r.ask.state === 'ok' ? 'goodt' : 'badt' }, `${r.ask.message}（${ago(r.ask.done || r.ask.ts, g.now)}）`))), deep,
    g.blocked && h('p', { class: 'small badt' }, g.blocked + '。'),
    h('div', { class: 'actions wrapb' }, !r.own && h('button', { class: 'btn', type: 'button', disabled: !!g.blocked || wait || !r.enabled, onclick: test }, '测试续期'), h('button', { class: 'btn pri', type: 'button', onclick: () => d.close() }, '关闭')));
  if (r.expires) api('certs/' + r.domain).then(x => { if (!x.count) return;
    const save = () => { const a = h('a', { href: URL.createObjectURL(new Blob([x.pem], { type: 'application/x-pem-file' })), download: r.domain + '.pem' }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); };
    deep.replaceChildren(h('div', { class: 'cdeep' }, h('span', { class: 'muted' }, '包含的域名'), h('p', {}, x.names.join('、') || '—'), h('span', { class: 'muted' }, 'SHA-256 指纹'), h('p', { class: 'mono small' }, x.sha256), h('span', { class: 'muted' }, '序列号'), h('p', { class: 'mono small' }, x.serial || '—')), h('button', { class: 'link', type: 'button', onclick: save }, '下载证书（不含私钥）')); }, e => deep.replaceChildren(h('p', { class: 'small muted' }, e.message)));
}
function certCard(r, g) {
  const st = certState(r, g.now), wait = r.ask?.state === 'wait', can = !g.blocked && !wait && r.enabled, left = Math.max(0, Math.floor((r.expires - g.now) / 86400)), old = r.expires && r.nodes.some(n => n.state !== 'ok');
  const ask = (kind, text) => api(`certs/${r.domain}/${kind}`, 'POST').then(() => { toast(text); render(true); });
  const fact = (k, v, sub, cls) => h('div', { class: 'cfact' }, h('span', { class: 'small muted' }, k), h('b', { class: cls || '' }, v), sub && h('span', { class: 'small muted' }, sub)), used = r.expires > r.start ? Math.min(100, Math.max(0, (g.now - r.start) / (r.expires - r.start) * 100)) : 0;
  return h('article', { class: 'card ccard' }, h('div', { class: 'ctop' }, h('span', { class: 'tile' }, icon('cert')), h('div', { class: 'cname' }, h('div', { class: 'ctitle' }, h('h2', { class: 'cut' }, r.domain), tag(...st), tag('', r.own ? 'user' : 'sync', r.own ? '自己上传' : '自动证书')), h('p', { class: 'small muted cut' }, r.note ? '备注：' + r.note : r.expires ? r.issuer || '—' : r.error ? '还没有证书' : certWhy(r))),
      h('div', { class: 'actions cbtns' }, h('button', { class: 'btn', type: 'button', 'aria-label': `查看 ${r.domain} 的证书`, onclick: () => certDialog(r, g) }, '查看'), h('button', { class: 'btn', type: 'button', 'aria-label': `编辑 ${r.domain} 的证书`, onclick: () => certEdit(r) }, '编辑'),
        r.own ? h('button', { class: 'btn danger', type: 'button', disabled: !can, 'aria-label': `删除 ${r.domain} 上传的证书`, onclick: () => confirmBox('删除上传的证书？', '会先申请好自动证书再替换，网站不会中断。你上传的证书会从面板和节点上删除。', '删除并换回自动', () => ask('auto', '已交给节点，约一分钟内有结果'), true) }, '删除')
          : h('button', { class: 'btn', type: 'button', disabled: !can || !r.expires && ['none', 'other'].includes(r.dns), 'aria-label': `${r.expires ? '续期' : '申请'} ${r.domain} 的证书`, onclick: () => r.expires ? confirmBox('现在就续期？', '平时不用手动续期，到期前会自动换新。Let’s Encrypt 每周只给同一个域名签发 5 张证书，请不要反复续期。', '续期', () => ask('renew', '已交给节点，约一分钟内有结果'), false) : ask('renew', '已交给节点申请，约一分钟内有结果').catch(e => toast(e.message, true)) }, wait ? '处理中' : r.expires ? '续期' : '申请'))),
    r.error && h('p', { class: 'small badt' }, r.error), r.expires > 0 && h('div', { class: 'cfacts' }, fact('生效时间', r.start ? cn(r.start, ymd) : '—'), fact('到期时间', cn(r.expires, ymd), `剩 ${left} 天`, st[0] === 'bad' ? 'badt' : ''), fact('来源', r.own ? '自己上传' : 'ACME 自动申请', r.issuer), fact('节点', certNodes(r), '', old ? 'warnt' : '')),
    r.expires > 0 && h('div', { class: 'bar' + (st[0] === 'bad' ? ' bad' : st[0] === 'warn' ? ' warn' : ''), role: 'img', 'aria-label': `有效期已过 ${Math.round(used)}%` }, fill('cert' + r.domain, used)));
}
async function pageCerts(arg) {
  const g = await have('certs'), rows = g.rows, live = rows.filter(r => r.enabled), wrong = r => r.enabled && ['bad', 'warn'].includes(certState(r, g.now)[0]) && r.ask?.state !== 'wait', bad = rows.filter(wrong), first = live.filter(r => r.expires).sort((a, b) => a.expires - b.expires)[0], busyNow = rows.some(r => r.ask?.state === 'wait');
  clearTimeout(state.soon);
  if (busyNow) state.soon = setTimeout(() => route().page === 'certs' && !document.querySelector('dialog,.main input:focus') && render(true, true), 5000);
  const open = arg && rows.find(r => r.domain === arg);
  if (open && state.opened !== arg) { state.opened = arg; setTimeout(() => certDialog(open, g), 60); } else if (!arg) state.opened = '';
  const all = h('button', { class: 'btn', disabled: !!g.blocked || busyNow || !live.some(r => !r.own && r.dns === 'ok'), onclick: e => { const b = e.currentTarget; b.disabled = true; api('certs/test', 'POST').then(r => { toast(`正在测试 ${r.count} 个域名，每个约半分钟`); render(true); }, x => { b.disabled = false; toast(x.message, true); }); } }, '测试全部续期');
  const top = h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => render(true).then(() => toast('已刷新')) }, icon('sync'), '刷新'), all, h('button', { class: 'btn', disabled: !!g.blocked, onclick: () => certImport(g) }, icon('down'), '导入证书'), h('button', { class: 'btn pri', onclick: () => certApply(g) }, icon('plus'), '申请证书'));
  const list = h('div', { class: 'stack' }), look = state.cert ||= { q: '', only: 'all' };
  const kinds = { all: ['全部', () => true], bad: ['需要处理', wrong], own: ['自己上传', r => r.own] };
  if (!rows.some(kinds[look.only][1])) look.only = 'all';
  const pills = h('div', { class: 'pills', role: 'group', 'aria-label': '筛选' }, Object.entries(kinds).filter(([k, [, on]]) => k === 'all' || rows.some(on)).map(([k, [name, on]]) => h('button', { type: 'button', 'data-f': k, onclick: () => { look.only = k; paint(); } }, name, h('span', {}, String(rows.filter(on).length)))));
  const paint = () => { for (const b of pills.children) b.setAttribute('aria-pressed', String(b.dataset.f === look.only)); const q = look.q.trim().toLowerCase(), got = rows.filter(r => (!q || (r.domain + ' ' + r.note).toLowerCase().includes(q)) && kinds[look.only][1](r)); list.replaceChildren(...got.length ? got.map(r => certCard(r, g)) : [h('p', { class: 'card muted' }, '没有符合条件的证书')]); };
  paint();
  return [head('证书', '每个域名的 HTTPS 证书。自动申请、自动续期，也可以导入自己的', rows.length > 0 && top), g.blocked && rows.length > 0 && h('div', { class: 'note' }, icon('warn'), h('span', {}, g.blocked + '，之后才能在这里操作。', h('a', { href: '#/nodes', class: 'strong' }, '去看节点'))),
    rows.length ? h('div', { class: 'stack' }, h('div', { class: 'grid g3s' }, stat('正常', 'cert', String(live.length - bad.length), `共 ${live.length} 个域名`, 'green'), stat('需要处理', 'warn', String(bad.length), bad.length ? bad.slice(0, 2).map(r => r.domain).join('、') + (bad.length > 2 ? ' 等' : '') : '没有问题'), stat('最近到期', 'wait', first ? `${Math.max(0, Math.floor((first.expires - g.now) / 86400))} 天` : '—', first ? first.domain : '还没有证书', 'violet')),
      rows.length > 1 && h('div', { class: 'finder' }, pills, h('label', { class: 'search' }, icon('find'), h('input', { type: 'search', value: look.q, placeholder: '搜索域名或备注', 'aria-label': '搜索域名或备注', autocomplete: 'off', oninput: e => { look.q = e.target.value; paint(); } }))), list,
      card('证书是怎么管理的', '', h('ol', { class: 'rules' }, [['申请', `域名指向节点后，主节点${g.primary ? `（${g.primary}）` : ''}自动向 Let’s Encrypt 申请，再发给其他节点。`], ['续期', '到期前自动换新。如果节点自带的续期没有成功，面板会让它再试，并在这里写明原因。'], ['测试续期', '走一遍完整的验证流程，但不换证书，也不占用申请次数。换过 DNS 或防火墙后可以测一次。'], ['导入', '适合买来的证书和 Cloudflare 源证书，一张可以用在多个域名。不会自动续期，到期前 30 天开始提醒。']].map(([a, b]) => h('li', {}, h('b', {}, a), h('span', { class: 'muted' }, '：' + b))))))
      : h('section', { class: 'card empty' }, h('span', { class: 'tile big' }, icon('cert')), h('b', {}, '还没有域名'), h('a', { href: '#/sites', class: 'strong' }, '去添加'))];
}

// ---------- shell ----------
const state = { folds: new Set(), find: {}, at: 0, view: '', sr: '24h', sk: 'page', who: 'human', log: { minutes: '60' }, range: '24h', metric: 'bytes', table: false, data: null };
const NAV = [['home', 'grid', '总览'], ['sites', 'globe', '我的域名', '加速'], ['nodes', 'server', '自建节点'], ['certs', 'cert', '证书'], ['guard', 'shield', '防护规则', '安全'], ['help', 'book', '使用教程', '面板'], ['events', 'list', '操作记录'], ['account', 'lock', '账户安全']];
const FEW = ['home', 'sites', 'nodes', 'guard'];  // what fits at the bottom of a phone; the rest is under "more"
const signOut = () => api('logout', 'POST').then(login, e => toast(e.message, true));
let seq = 0;
function route() { const [, page = 'home', arg, tab = ''] = location.hash.split('/'); return { page: page || 'home', arg: arg && decodeURIComponent(arg), tab }; }
function shell(page) {
  const app = document.getElementById('app');
  if (!app.querySelector('.main')) {
    const again = h('button', { class: 'x', type: 'button', 'aria-label': '刷新', title: '刷新', onclick: () => { if (!calm.matches) again.firstChild.animate({ transform: ['none', 'rotate(360deg)'] }, { duration: 600, easing: 'ease-out' }); changed() ? toast('有未保存的修改，先保存或放弃', true) : render(true); } }, icon('sync'));
    app.replaceChildren(h('aside', { class: 'side' }, h('div', { class: 'brand' }, h('img', { src: '/icon.svg', alt: '' }), h('div', {}, h('b', {}, '自建 CDN'), h('span', { class: 'small muted' }, location.host))),
      h('nav', { class: 'nav', 'aria-label': '主菜单' }, NAV.map(([k, i, t, group]) => [group && h('span', { class: 'group', 'aria-hidden': 'true' }, group), h('a', { href: '#/' + k, 'data-k': k, class: FEW.includes(k) ? '' : 'rest' }, icon(i), t)]), h('button', { type: 'button', class: 'morebtn', 'aria-haspopup': 'dialog', onclick: moreMenu }, icon('more'), '更多')),
      h('div', { class: 'foot' }, h('button', { class: 'btn', onclick: signOut }, icon('out'), '退出'))),
      h('div', { class: 'wrap0' }, h('header', { class: 'topbar' }, h('div', { id: 'crumb' }), h('button', { class: 'quickbtn', type: 'button', 'aria-label': '搜索域名、页面和设置', onclick: quickFind }, icon('find'), h('span', {}, '搜索域名、页面和设置'), h('kbd', {}, /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘ K' : 'Ctrl K')),
        h('div', { class: 'actions' }, h('a', { class: 'chip', id: 'alive', href: '#/nodes', hidden: true }), h('span', { class: 'small muted', id: 'fresh' }), themeButton(), again)), h('main', { class: 'main' })));
  }
  const at = route(), name = NAV.find(i => i[0] === page)?.[2] || '总览';
  app.querySelector('#crumb').replaceChildren(...(page === 'site' ? [h('a', { href: '#/sites', class: 'x', 'aria-label': '返回我的域名' }, icon('back')), h('b', { class: 'cut' }, at.arg)] : [h('img', { src: '/icon.svg', alt: '' }), h('b', { class: 'cut' }, name)]));
  document.title = (page === 'site' ? at.arg : name) + ' · 自建 CDN';
  for (const a of app.querySelectorAll('.nav a')) {
    const on = a.dataset.k === (page === 'site' ? 'sites' : page);
    a.classList.toggle('on', on); on ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current');
  }
  app.querySelector('.morebtn').classList.toggle('on', !FEW.includes(page) && page !== 'site');
  return app.querySelector('.main');
}
function moreMenu() {
  const d = dialog('更多', h('div', { class: 'moremenu' }, NAV.filter(i => !FEW.includes(i[0])).map(([k, i, t], n) => h('a', { href: '#/' + k, autofocus: !n, onclick: () => d.close() }, icon(i), t)), h('button', { type: 'button', onclick: () => { d.close(); signOut(); } }, icon('out'), '退出登录')));
}
// every page, domain and settings card by name
const SETTINGS = { security: ['防刷', 'WAF 防火墙', 'WordPress 登录保护', '国家和地区', '恶意 IP 名单', 'IP 名单', '防盗链', '浏览器标识黑名单', '限速', '下载限速', 'HTTPS 与响应头'], cache: ['WordPress 一键加速', '缓存规则', '快速操作'], rules: ['页面规则', '响应头', '请求头'], pages: ['错误页', '维护页'], origin: ['主源站', '其他源站', '网络'] };
function places() {
  const sites = state.data?.sites || [], out = NAV.map(([k, i, t]) => [i, t, '页面', '#/' + k]);
  for (const x of sites) out.push(['globe', x.domain, '域名', '#/site/' + x.domain]);
  for (const [k, t] of Object.entries(GTABS)) if (k) out.push(['shield', t, '防护规则', '#/guard/' + k]);
  for (const t of ['备份与恢复', '异地备份', '登录两步验证', '修改登录密码']) out.push(['lock', t, '账户安全', '#/account', t]);
  for (const x of sites) for (const [k, t] of Object.entries(TABS)) if (k) out.push(['globe', t, x.domain, `#/site/${x.domain}/${k}`], ...(SETTINGS[k] || []).map(c => ['globe', c, `${x.domain} · ${t}`, `#/site/${x.domain}/${k}`, c]), ...(k ? [] : [['globe', '修改记录', `${x.domain} · ${t}`, `#/site/${x.domain}`, '修改记录']]));
  return out;
}
function quickFind() {
  if (document.querySelector('dialog,.login')) return;
  const all = places(), list = h('ul', { class: 'hits', role: 'listbox', id: 'hits', 'aria-label': '结果' }); let rows = [], at = 0;
  const input = h('input', { type: 'search', role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'hits', 'aria-label': '搜索域名、页面和设置', placeholder: '例如：缓存、白名单，或者域名', autocomplete: 'off', spellcheck: false, autofocus: true, oninput: () => { at = 0; paint(); }, onkeydown: e => {
    if (e.isComposing) return;
    if (e.key === 'Enter') { e.preventDefault(); rows[at] && open(rows[at]); }
    else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); if (rows.length) { at = (at + (e.key === 'ArrowDown' ? 1 : rows.length - 1)) % rows.length; mark(); } }
  } });
  const open = r => { d.close(); leave(() => { state.jump = r[4] || ''; location.hash === r[3] ? render() : location.hash = r[3]; }); };
  const mark = () => { [...list.children].forEach((l, i) => l.setAttribute('aria-selected', String(i === at))); const on = list.children[at]; if (on?.id) { input.setAttribute('aria-activedescendant', on.id); on.scrollIntoView({ block: 'nearest' }); } };
  const paint = () => {
    const words = input.value.trim().toLowerCase().split(/\s+/).filter(Boolean), here = route().page === 'site' ? route().arg : '';
    const fit = r => { const t = r[1].toLowerCase(), s = r[2].toLowerCase(); if (!words.every(w => t.includes(w) || s.includes(w))) return -1; return (words.some(w => t.startsWith(w)) ? 4 : words.some(w => t.includes(w)) ? 2 : 0) + (r[2] === '页面' || r[2] === '域名' ? 2 : 0) + (here && r[2].startsWith(here) ? 1 : 0); };
    rows = words.length ? all.map((r, i) => [fit(r), i, r]).filter(r => r[0] >= 0).sort((a, b) => b[0] - a[0] || a[1] - b[1]).slice(0, 30).map(r => r[2]) : all.filter(r => r[2] === '页面' || r[2] === '域名');
    list.replaceChildren(...rows.length ? rows.map((r, i) => h('li', { role: 'option', id: 'hit' + i, onclick: () => open(r), onpointermove: () => { if (at !== i) { at = i; [...list.children].forEach((l, j) => l.setAttribute('aria-selected', String(j === i))); } } }, icon(r[0]), h('b', { class: 'cut' }, r[1]), h('span', { class: 'small muted cut' }, r[2]))) : [h('li', { class: 'none muted' }, '没有找到，换个词试试')]);
    mark();
  };
  const d = dialog('快速前往', input, list); d.classList.add('quick0'); paint();
}
// nothing typed into a settings page is lost by walking away from it
function leave(then) {
  const f = changed();
  if (!f) return then();
  const d = dialog('离开这个页面？', h('p', { class: 'muted' }, '这一页的修改还没有保存，离开后会丢失。'), h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onclick: () => d.close() }, '留在这里'), h('button', { class: 'btn danger fill', type: 'button', onclick: () => { f.classList.remove('dirty'); d.close(); then(); } }, '不保存，离开')));
}
function themeButton() {
  const all = { auto: ['half', '跟随系统'], light: ['sun', '浅色'], dark: ['moon', '深色'] }, b = h('button', { class: 'x', type: 'button', onclick: () => { const k = Object.keys(all), t = k[(k.indexOf(theme.read()) + 1) % 3]; theme.set(t); paint(t); toast('外观：' + all[t][1]); } });
  const paint = t => { b.replaceChildren(icon(all[t][0])); b.title = `外观：${all[t][1]}`; b.setAttribute('aria-label', b.title + '，点击切换'); };
  paint(all[theme.read()] ? theme.read() : 'auto');
  return b;
}
const skeleton = () => [h('div', { class: 'head' }, h('div', { class: 'sk title' })), h('div', { class: 'grid g4' }, [1, 2, 3, 4].map(() => h('div', { class: 'card sk box' }))), h('div', { class: 'card sk tall' })];
const busy = on => document.getElementById('busy').classList.toggle('on', on);
let entering;
async function render(refetch, silent) {  // refetch: someone asked for it, so nothing kept will do
  const { page, arg, tab } = route(), view = [page, arg, tab].join('|'), fresh = state.view !== view, me = ++seq;
  if (document.querySelector('.main') && fresh) shell(page);
  const wait = setTimeout(() => { if (me !== seq || silent) return; busy(true); if (fresh) { shell(page).replaceChildren(...skeleton()); state.view = ''; } }, 140);
  used.clear();
  if (refetch && !silent) kept.clear();
  try {
    let out;
    if (page === 'events') out = await pageEvents();
    else if (page === 'account') out = pageAccount();
    else if (page === 'certs') out = await pageCerts(arg);
    else {
      const all = 'overview?range=' + state.range, path = all + (page === 'site' && !tab ? '&domain=' + encodeURIComponent(arg) : '');
      if (path !== all && !kept.has(path) && kept.has(all)) {  // all but the chart is known already
        state.data = { ...JSON.parse(kept.get(all).text), series: [], part: true }; state.at = kept.get(all).at;
        used.add(path); pull(path).then(() => state.view === view && redraw(), e => state.view === view && toast(e.message, true));
      } else {
        const data = await have(path);
        if (me !== seq) return;
        state.data = data; state.at = kept.get(path)?.at || Date.now();
      }
      clearTimeout(state.soon);
      if (page === 'nodes' && state.data.nodes.some(updating)) state.soon = setTimeout(() => state.view === view && !reading() && render(false, true), 4500);
      const d = state.data;
      if (page === 'site' && !d.sites.some(x => x.domain === arg)) throw new Error('没有这个域名');
      out = page === 'site' ? await pageSite(d, d.sites.find(x => x.domain === arg), tab) : page === 'sites' ? pageSites(d) : page === 'nodes' ? pageNodes(d) : page === 'guard' ? await pageGuard(d, arg) : page === 'help' ? pageHelp(d) : pageHome(d);
    }
    if (me !== seq) return;
    const m = shell(page); m.replaceChildren(...out.flat(Infinity).filter(Boolean));
    m.classList.remove('enter'); clearTimeout(entering);
    if (fresh) { m.getBoundingClientRect(); m.classList.add('enter'); entering = setTimeout(() => m.classList.remove('enter'), 1000); }
    jumps(m); state.view = view; tick(); warm(); if (state.data) renew(state.data.build);
    if (state.jump) { const to = state.jump; state.jump = ''; setTimeout(() => jump(to), 80); }
    const now = document.querySelector('.tabs [aria-current]');
    if (now) now.parentNode.scrollLeft = now.offsetLeft - now.parentNode.offsetLeft - 60;
  } catch (e) {
    if (me !== seq || document.querySelector('.login')) return;
    const m = shell(page);
    if (state.view === view) { if (!silent) toast(e.message, true); }
    else m.replaceChildren(h('section', { class: 'card empty' }, h('span', { class: 'tile big' }, icon('warn')), h('b', {}, e.message), h('button', { class: 'btn', onclick: () => render(true) }, '重试')));
  } finally { clearTimeout(wait); if (me === seq) busy(false); }
}
function tick() {
  const f = document.getElementById('fresh'), a = document.getElementById('alive'), d = state.data;
  if (!f || !d) return;
  const s = Math.round((Date.now() - state.at) / 1000), on = d.nodes.filter(n => n.online).length;
  f.textContent = s < 3 ? '刚刚更新' : s < 60 ? `${s} 秒前更新` : `${Math.floor(s / 60)} 分钟前更新`;
  const text = `${on} / ${d.nodes.length} 台在线`;
  if (a.dataset.t !== text) { a.dataset.t = text; a.hidden = !d.nodes.length; a.replaceChildren(h('i', { class: 'live' + (on < d.nodes.length ? ' warn' : '') }), `${on} / ${d.nodes.length}`, h('span', {}, ' 台在线')); a.setAttribute('aria-label', text); }
}
function login() {
  seq++; forget(); state.data = null; state.view = ''; last.clear(); busy(false); document.querySelectorAll('dialog').forEach(d => d.remove());
  if (document.querySelector('.login')) return;
  const code = codeInput(false), step = field('验证码', code, '手机验证器里的 6 位数字，也可以填一个恢复码'); step.hidden = true;
  const f = form([field('登录密码', passInput()), step], '登录', async v => {
    if ((await api('login', 'POST', v)).need === 'code') { step.hidden = false; code.required = true; code.focus(); return; } document.getElementById('app').replaceChildren(); render(true); });
  document.getElementById('app').replaceChildren(h('div', { class: 'login' }, h('section', { class: 'card' }, h('img', { src: '/icon.svg', alt: '' }), h('h1', {}, '自建 CDN 控制台'), h('p', { class: 'muted' }, '登录后查看和管理节点'), f)));
  f.elements.password.focus();
}
document.addEventListener('click', e => {
  const a = e.target.closest?.('a[href^="#/"]');
  if (!a || !changed() || e.metaKey || e.ctrlKey || e.shiftKey || a.getAttribute('href') === location.hash) return;
  e.preventDefault(); leave(() => { location.hash = a.getAttribute('href'); });
});
addEventListener('beforeunload', e => { if (changed()) e.preventDefault(); });
addEventListener('keydown', e => {
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName);
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k' || e.key === '/' && !typing && !e.metaKey && !e.ctrlKey && !e.altKey) { if (document.querySelector('.main')) { e.preventDefault(); quickFind(); } }
});
addEventListener('hashchange', () => { scrollTo(0, 0); render(); });
setInterval(tick, 1000);
/** Asks again for what is on the page now, and draws it anew if something changed. */
const poll = () => Promise.all([...used].map(p => pull(p).then(r => r[1]))).then(r => { if (state.owed || r.some(Boolean)) redraw(); else { state.at = Date.now(); tick(); } }, () => {});
const look = () => {
  const { page, arg, tab } = route();
  // settings, reports and logs are never replaced while someone is reading or typing
  if (!reading() && !tab && !(page === 'guard' && arg) && ['home', 'sites', 'site', 'nodes', 'guard'].includes(page)) poll();
};
setInterval(look, 20000);
document.addEventListener('visibilitychange', () => { if (!document.hidden && Date.now() - state.at > 20000) look(); });
render();
if (window.isSecureContext) navigator.serviceWorker?.register('/sw.js').catch(() => {});
