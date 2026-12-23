'use strict';
// Rules drawn as a chart. Loaded before app.js, whose helpers (h, s, api, card, …) are used once a page is shown.
const NW = 176, NH = 66; // size of a step on the canvas
const KIND = { // type: icon, colour, words, what it does
  start: ['user', 'green', '开始', '每个请求从这里进来'], ip: ['find', 'blue', 'IP 匹配', '来源 IP 在你填的名单里吗'], geo: ['globe', 'blue', '国家和地区', '访客来自这些国家或地区吗'], ua: ['server', 'blue', '浏览器标识', '浏览器标识里有这些字吗'], path: ['list', 'blue', '网址路径', '访问的是这些路径吗'],
  bad: ['lock', 'violet', '恶意 IP 名单', '来源 IP 在公开的恶意名单上吗'], waf: ['shield', 'violet', '安全防护', '网址里有攻击写法吗'], check: ['pulse', 'orange', '浏览器验证', '网页访客约 1 秒自动通过，程序过不去'], block: ['x', 'red', '阻止', '返回 403，请求不会到达源站'],
};
const EXITS = { start: ['yes'], check: ['yes'], block: [] }, exits = t => EXITS[t] || ['yes', 'no'];
const EXIT = { yes: '是', no: '否' }, exitName = (n, e) => n.type === 'start' ? '开始后' : n.type === 'check' ? '通过后' : EXIT[e];
const CMODE = { off: '停用', log: '只记录', block: '生效' }, CMODETAG = { off: ['', 'x'], log: ['warn', 'list'], block: ['good', 'ok'] };
const portY = (n, e) => exits(n.type).length < 2 ? NH / 2 : e === 'yes' ? 21 : NH - 21;
const copyOf = x => JSON.parse(JSON.stringify(x));
const actText = (act, graphs) => { const m = /^flow-(\d+)-(\d+)$/.exec(act || ''); if (!m) return ACT[act] || act; const g = graphs?.[m[1]]; return g ? `${g.name} · ${g.nodes[m[2]] || '已删除的节点'}` : '已删除的规则流程'; };
function curve(x1, y1, x2, y2) { const d = Math.max(36, Math.abs(x2 - x1) / 2, x2 < x1 ? 90 : 0); return `M${x1} ${y1}C${x1 + d} ${y1} ${x2 - d} ${y2} ${x2} ${y2}`; }
const linesOf = g => g.nodes.flatMap(n => exits(n.type).filter(e => n[e]).map(e => { const to = g.nodes.find(i => i.id === n[e]); return to && { from: n, e, to, d: curve(n.x + NW, n.y + portY(n, e), to.x, to.y + NH / 2) }; })).filter(Boolean);
function around(nodes) { const xs = nodes.map(n => n.x), ys = nodes.map(n => n.y), x = Math.min(...xs), y = Math.min(...ys); return { x, y, w: Math.max(...xs) + NW - x, h: Math.max(...ys) + NH - y }; }
function follows(g, from, to) { const seen = new Set(), go = id => { if (id === to) return true; if (!id || seen.has(id)) return false; seen.add(id); const n = g.nodes.find(i => i.id === id); return n && exits(n.type).some(e => go(n[e])); }; return go(from); }
function lacking(n) { return { ip: () => !n.ips.length && '还没有填写 IP', geo: () => !n.countries.length && '还没有选择国家', ua: () => !n.words.length && !n.empty && '还没有填写文字', path: () => !n.paths.length && !n.methods.length && '还没有填写路径', bad: () => !n.kinds.length && '还没有选择名单', waf: () => !n.kinds.length && '还没有打开检查' }[n.type]?.() || ''; }
function brief(n, g) {
  const some = (list, f = x => x) => list.slice(0, 1).map(f).join('') + (list.length > 1 ? ` 等 ${list.length} 个` : '');
  return lacking(n) || { start: () => '所有请求', ip: () => some(n.ips), geo: () => n.countries.length > 2 ? some(n.countries, cname) : n.countries.map(cname).join('、'), ua: () => n.words.length ? some(n.words) : '没有标识的访客', path: () => [n.methods.join(' '), some(n.paths)].filter(Boolean).join(' '),
    bad: () => n.kinds.map(k => g.bad.find(b => b.id === k)?.name || k).join('、'), waf: () => n.kinds.length === g.classes.length ? '全部检查' : `${n.kinds.length} 项检查`, check: () => '通过后继续', block: () => '返回 403' }[n.type]();
}
function sketch(g) {
  const b = around(g.nodes), v = s('svg', { class: 'gsketch', viewBox: `${b.x - 20} ${b.y - 20} ${b.w + 40} ${b.h + 40}`, 'aria-hidden': 'true' });
  v.append(...linesOf(g).map(l => s('path', { d: l.d, class: 'gl-' + l.e })), ...g.nodes.map(n => s('rect', { x: n.x, y: n.y, width: NW, height: NH, rx: 14, class: 'gk-' + KIND[n.type][1] })));
  return v;
}
const edited = () => state.draft && JSON.stringify(state.draft.g) !== state.draft.base;
// ---------- all charts ----------
async function guardGraph(_, d) {
  const g = await api('graphs'), { tab } = route();
  if (tab) return chartEditor(g, tab);
  const draft = edited() && state.draft, save = (x, mode) => api('graphs/' + x.id, 'PUT', { ...x, mode }).then(() => { toast(mode === 'off' ? '已停用' : '已保存，约半分钟内对所有节点生效'); render(true); }, e => toast(e.message, true));
  const where = x => x.all ? '全部域名' : x.sites.length ? x.sites.slice(0, 2).join('、') + (x.sites.length > 2 ? ` 等 ${x.sites.length} 个` : '') : '还没有选域名';
  const total = x => Object.entries(g.hits).filter(([k]) => k.startsWith(x.id + '-')).reduce((a, [, v]) => [a[0] + v.n, a[1] + v.seen], [0, 0]);
  const start = t => { state.draft = { key: 'new', base: '', g: { name: t ? t.name : '新流程', mode: 'log', all: false, sites: [], nodes: t ? copyOf(t.nodes) : [{ id: 1, type: 'start', name: '开始', x: 0, y: 120, yes: 0 }] } }; location.hash = '#/guard/graph/new'; };
  const full = g.list.length >= g.most[0];
  return [g.old.length > 0 && h('div', { class: 'note' }, icon('warn'), h('span', {}, `${g.old.join('、')} 的节点程序还不支持规则画布，更新后才会执行。`, h('a', { href: '#/nodes', class: 'strong' }, '去更新'))),
    draft && h('div', { class: 'note info' }, icon('list'), h('span', {}, `“${draft.g.name || '新流程'}”有还没保存的修改。`), h('span', { class: 'actions' }, h('a', { class: 'strong', href: '#/guard/graph/' + draft.key }, '继续编辑'), h('button', { class: 'link danger', onclick: () => { state.draft = null; render(); } }, '放弃'))),
    h('div', { class: 'stack' }, h('div', { class: 'row top' }, h('p', { class: 'muted small gwide' }, '把条件和处理方式连成一条线：请求从“开始”出发，每一步按“是”或“否”走下一条线，走到没有连线的地方就放行。白名单、你登录面板用的 IP 和节点不受影响。'), h('button', { class: 'btn pri', disabled: full, title: full ? `最多 ${g.most[0]} 个` : null, onclick: () => start() }, icon('plus'), '新建流程')),
      g.list.length ? h('div', { class: 'grid gcards' }, g.list.map(x => { const [n, seen] = total(x); return h('section', { class: 'card gcard' },
        h('div', { class: 'row top' }, h('div', { class: 'cut' }, h('h2', { class: 'cut' }, x.name), h('p', { class: 'small muted cut', title: x.sites.join('、') }, where(x))), tag(...CMODETAG[x.mode], CMODE[x.mode])),
        h('a', { class: 'gthumb', href: '#/guard/graph/' + x.id, 'aria-label': '编辑流程 ' + x.name }, sketch(x)),
        h('div', { class: 'row small' }, h('span', { class: 'muted' }, '近 24 小时'), h('b', { class: n ? 'badt' : '' }, [n && `拦了 ${num(n)} 次`, seen && `记录 ${num(seen)} 次`].filter(Boolean).join('，') || '没有命中')),
        h('div', { class: 'cardfoot' }, h('div', { class: 'actions' }, h('a', { class: 'btn', href: '#/guard/graph/' + x.id }, '编辑'), h('button', { class: 'btn', disabled: full, onclick: () => { start({ ...x, name: (x.name + ' 副本').slice(0, 30) }); state.draft.g.all = x.all; state.draft.g.sites = [...x.sites]; } }, '复制')),
          h('div', { class: 'actions' }, x.mode === 'off' ? h('button', { class: 'link', onclick: () => save(x, 'log') }, '启用（只记录）') : h('button', { class: 'link', onclick: () => save(x, 'off') }, '停用'), h('button', { class: 'link danger', onclick: () => confirmBox('删除这个流程？', `“${x.name}”会从所有节点上移除，不能恢复。只想暂停可以选“停用”。`, '删除', () => api('graphs/' + x.id, 'DELETE').then(() => { if (state.draft?.key === String(x.id)) state.draft = null; toast('已删除'); })) }, '删除')))); }))
        : h('section', { class: 'card empty' }, h('span', { class: 'tile big' }, icon('shield')), h('b', {}, '还没有规则流程'), '从下面的模板开始最快，也可以新建一个空白的'),
      card('从模板开始', '选一个会打开画布，改成你要的样子再保存。新流程默认“只记录”，不会拦人', h('div', { class: 'gtpls' }, g.templates.map(t => h('button', { type: 'button', class: 'gtpl', disabled: full, onclick: () => start(t) }, sketch(t), h('b', {}, t.name), h('span', { class: 'small muted' }, t.hint))))))];
}
// ---------- one chart ----------
function chartEditor(info, key) {
  const saved = info.list.find(x => String(x.id) === key);
  if (!saved && key !== 'new') return [h('section', { class: 'card empty' }, h('b', {}, '没有这个规则流程'), h('a', { href: '#/guard/graph', class: 'strong' }, '回到列表'))];
  if (state.draft?.key !== key || !edited()) state.draft = { key, base: saved ? JSON.stringify(saved) : '', g: saved ? copyOf(saved) : { name: '新流程', mode: 'log', all: false, sites: [], nodes: [{ id: 1, type: 'start', name: '开始', x: 0, y: 120, yes: 0 }] } };
  const me = state.draft; let g = me.g, sel = null, k = 1, ox = 0, oy = 0, lock = false, way = null, pane = 'set', drag = null; const undo = [], fingers = new Map();
  const world = h('div', { class: 'gworld' }), wires = s('svg', { class: 'gwires', width: 1, height: 1, 'aria-hidden': 'true' }), map = s('svg', { class: 'gmap', 'aria-hidden': 'true' }), side = h('aside', { class: 'card gside', 'aria-label': '节点属性' }), zoomed = h('span', { class: 'small muted gzoom' });
  const view = h('div', { class: 'gview', tabIndex: 0, role: 'application', 'aria-label': '规则画布。用 Tab 选节点，方向键移动，Delete 删除，连线在右侧属性里选择' }, world), byId = id => g.nodes.find(n => n.id === id), cards = new Map();
  const saveB = h('button', { class: 'btn pri', type: 'button', onclick: () => save() }, '保存'), undoB = h('button', { class: 'btn', type: 'button', title: '撤销（Ctrl+Z）', onclick: () => back() }, icon('back'), '撤销'), title = h('h1', { class: 'cut' }), badge = h('span');
  const keep = () => { undo.push(JSON.stringify(g)); if (undo.length > 60) undo.shift(); };
  const back = () => { if (!undo.length) return; me.g = g = JSON.parse(undo.pop()); if (sel && !byId(sel.id)) sel = null; way = null; draw(); };
  const head = () => { const dirty = edited(); saveB.disabled = !dirty; saveB.textContent = dirty ? '保存' : '已保存'; undoB.disabled = !undo.length; title.textContent = g.name || '新流程'; badge.replaceChildren(tag(...CMODETAG[g.mode], CMODE[g.mode])); };
  // what the picture shows
  const place = () => { world.style.transform = `translate(${ox}px,${oy}px) scale(${k})`; view.style.backgroundSize = `${22 * k}px ${22 * k}px`; view.style.backgroundPosition = `${ox}px ${oy}px`; zoomed.textContent = Math.round(k * 100) + '%'; small(); };
  const small = () => { const w = view.clientWidth || 800, t = view.clientHeight || 500, eye = { x: -ox / k, y: -oy / k, w: w / k, h: t / k }, b = around(g.nodes), x = Math.min(b.x, eye.x), y = Math.min(b.y, eye.y), r = Math.max(b.x + b.w, eye.x + eye.w), z = Math.max(b.y + b.h, eye.y + eye.h);
    map.setAttribute('viewBox', `${x} ${y} ${r - x} ${z - y}`); map.replaceChildren(s('rect', { x: eye.x, y: eye.y, width: eye.w, height: eye.h, class: 'geye' }), ...g.nodes.map(n => s('rect', { x: n.x, y: n.y, width: NW, height: NH, rx: 12, class: 'gk-' + KIND[n.type][1] }))); };
  const lines = (loose) => {
    const went = new Set((way?.way || []).map(([id, e]) => id + e)), out = [];
    for (const l of linesOf(g)) { const on = sel?.e === l.e && sel.id === l.from.id, pick = ev => { ev.stopPropagation(); sel = { id: l.from.id, e: l.e }; pane = 'set'; draw(); }; const hit = s('path', { d: l.d, class: 'ghit' }); hit.addEventListener('pointerdown', pick); out.push(s('path', { d: l.d, class: `gline gl-${l.e}${on ? ' sel' : ''}${went.has(l.from.id + l.e) ? ' went' : ''}` }), hit); }
    for (const n of g.nodes) for (const e of exits(n.type)) if (!n[e] && !(loose?.id === n.id && loose.e === e)) { const x = n.x + NW, y = n.y + portY(n, e), t = s('text', { x: x + 34, y: y + 4, class: 'gpass' + (went.has(n.id + e) ? ' went' : '') }, '放行'); out.push(s('path', { d: `M${x} ${y}h28`, class: 'gline gstub' + (went.has(n.id + e) ? ' went' : '') }), t); }
    if (loose) out.push(s('path', { d: curve(loose.x1, loose.y1, loose.x, loose.y), class: 'gline gl-' + loose.e + ' sel' }));
    wires.replaceChildren(...out);
  };
  const paint = () => {
    const went = new Map(way?.way || []); cards.clear();
    world.replaceChildren(wires, ...g.nodes.map(n => {
      const [ic, colour] = KIND[n.type], hit = info.hits[`${g.id}-${n.id}`], bad = lacking(n), kids = exits(n.type);
      const box = h('div', { class: `gnode g-${colour}${sel?.id === n.id && !sel.e ? ' sel' : ''}${went.has(n.id) ? ' went' : ''}${way && went.has(n.id) && way.way.at(-1)[0] === n.id && way.end !== 'pass' ? ' stop' : ''}`, tabIndex: 0, role: 'button', 'aria-label': `${n.name}，${brief(n, info)}`, 'aria-pressed': String(sel?.id === n.id) },
        n.type !== 'start' && h('i', { class: 'gin' }), h('span', { class: 'gico' }, icon(ic)), h('span', { class: 'gtext' }, h('b', { class: 'cut' }, n.name), h('span', { class: 'cut small ' + (bad ? 'warnt' : 'muted'), title: brief(n, info) }, brief(n, info))),
        kids.map(e => h('i', { class: 'gout ' + e, 'data-e': e, title: '按住拖到下一个节点' }, kids.length > 1 && h('em', {}, EXIT[e]))), hit && h('span', { class: 'ghits' + (hit.n ? ' bad' : '') , title: `近 24 小时：拦了 ${hit.n} 次，记录 ${hit.seen} 次` }, num(hit.n + hit.seen)));
      box.style.transform = `translate(${n.x}px,${n.y}px)`; box.dataset.id = n.id; for (const o of box.querySelectorAll('.gout')) o.style.top = portY(n, o.dataset.e) - 8 + 'px';
      box.addEventListener('focus', () => { if (!drag && !quiet && box.matches(':focus-visible') && sel?.id !== n.id) choose(n.id); }); cards.set(n.id, box); return box;
    })); lines();
  };
  const draw = () => { const typing = document.activeElement?.closest?.('.gnode')?.dataset.id; paint(); place(); panel(); head(); if (typing) refocus(cards.get(Number(typing)) || view); };
  let quiet = false; const refocus = el => { quiet = true; el.focus({ preventScroll: true }); quiet = false; }; // moving the focus by hand is not the reader choosing a step
  const choose = id => { sel = id ? { id } : null; pane = 'set'; draw(); if (id) refocus(cards.get(id)); };
  // where the picture stands
  const zoom = (to, cx = view.clientWidth / 2, cy = view.clientHeight / 2) => { to = Math.min(1.6, Math.max(.25, to)); ox = cx - (cx - ox) * to / k; oy = cy - (cy - oy) * to / k; k = to; place(); };
  const fit = all => { // all: however small it gets; otherwise names stay readable and the start is in sight
    const b = around(g.nodes), w = view.clientWidth, t = view.clientHeight; if (!w) return; k = Math.min(1.1, Math.max(all === true ? .25 : .7, Math.min((w - 60) / (b.w + 40), (t - 90) / b.h))); ox = Math.max(24, (w - (b.w + 40) * k) / 2) - b.x * k; oy = (t - b.h * k) / 2 - b.y * k; place(); };
  const tidy = () => { // every step one column behind the last step that leads to it
    const level = new Map(), start = g.nodes.find(n => n.type === 'start'), go = (id, l) => { if ((level.get(id) ?? -1) >= l) return; level.set(id, l); const n = byId(id); for (const e of exits(n.type)) if (n[e]) go(n[e], l + 1); };
    keep(); go(start.id, 0); const far = Math.max(...level.values()) + 1, cols = {}; for (const n of g.nodes) (cols[level.get(n.id) ?? far] ||= []).push(n);
    const all = linesOf(g), want = n => { const from = all.filter(l => l.to === n && level.has(l.from.id)); return from.length ? from.reduce((t, l) => t + l.from.y + (exits(l.from.type).length < 2 ? 0 : (l.e === 'yes' ? -60 : 60) * (level.get(n.id) - level.get(l.from.id))), 0) / from.length : n === start ? 200 : 400; };
    for (const c of Object.keys(cols).map(Number).sort((a, b) => a - b)) { const list = cols[c].map(n => [want(n), n]).sort((a, b) => a[0] - b[0]); let y = -1e9, moved = 0; for (const i of list) { const at = Math.max(i[0], y + NH + 34); moved += at - i[0]; i[0] = y = at; } for (const [at, n] of list) { n.x = c * (NW + 64); n.y = Math.round(at - moved / list.length); } }
    draw(); fit(); };
  // changes
  const link = (id, e, to) => { const n = byId(id); if (n[e] === to) return; if (to && (byId(to).type === 'start' || follows(g, to, id))) { toast(byId(to).type === 'start' ? '不能连回“开始”' : '这样连会绕成一个圈，请求就没有尽头了', true); lines(); return; } keep(); n[e] = to; way = null; draw(); };
  const remove = () => { if (!sel) return; if (sel.e) { const { id, e } = sel; sel = { id }; link(id, e, 0); return; } const n = byId(sel.id); if (n.type === 'start') { toast('“开始”不能删除', true); return; } keep(); g.nodes = g.nodes.filter(i => i !== n); for (const i of g.nodes) for (const e of exits(i.type)) if (i[e] === n.id) i[e] = 0; sel = null; way = null; draw(); view.focus({ preventScroll: true }); };
  const add = (type, from) => {
    if (g.nodes.length >= info.most[1]) { toast(`一个流程最多 ${info.most[1]} 个节点`, true); return; }
    keep(); const id = Math.max(...g.nodes.map(n => n.id)) + 1, n = { id, type, name: KIND[type][2], ...Object.fromEntries(exits(type).map(e => [e, 0])), ...{ ip: { ips: [] }, geo: { countries: [] }, ua: { words: [], empty: false }, path: { paths: [], methods: [] }, bad: { kinds: info.bad.map(b => b.id) }, waf: { kinds: info.classes.map(c => c.id) } }[type], ...(from && copyOf(from)), id };
    const prev = !from && (sel && byId(sel.id) || g.nodes.find(i => i.type === 'start')), e = prev && exits(prev.type).find(i => !prev[i]);
    if (from) { n.x = from.x + 30; n.y = from.y + NH + 30; for (const i of exits(type)) n[i] = 0; } else if (e) { prev[e] = id; n.x = prev.x + NW + 64; n.y = prev.y + (exits(prev.type).length < 2 ? 0 : e === 'yes' ? -55 : 55); } else { n.x = Math.round((view.clientWidth / 2 - ox) / k - NW / 2); n.y = Math.round((view.clientHeight / 2 - oy) / k - NH / 2); }
    while (g.nodes.some(i => Math.abs(i.x - n.x) < NW && Math.abs(i.y - n.y) < NH + 8)) n.y += NH + 24;
    g.nodes.push(n); way = null; choose(id); const x = n.x * k + ox, y = n.y * k + oy; if (x < 0 || y < 0 || x + NW * k > view.clientWidth || y + NH * k > view.clientHeight) fit(); };
  // hands
  const at = ev => { const r = view.getBoundingClientRect(); return [ev.clientX - r.left, ev.clientY - r.top]; };
  view.addEventListener('pointerdown', ev => {
    if (ev.target.closest('.gtools,.gmap') || ev.button > 0) return;
    fingers.set(ev.pointerId, at(ev)); view.setPointerCapture(ev.pointerId); const [x, y] = at(ev), box = ev.target.closest('.gnode'), port = ev.target.closest('.gout');
    if (fingers.size === 2) { const [a, b] = [...fingers.values()]; drag = { how: 'pinch', d: Math.hypot(a[0] - b[0], a[1] - b[1]), k }; lines(); return; }
    if (port && !lock) { const n = byId(Number(box.dataset.id)), e = port.dataset.e; drag = { how: 'line', id: n.id, e, x1: n.x + NW, y1: n.y + portY(n, e) }; } else if (box) drag = { how: 'node', id: Number(box.dataset.id), x, y, was: JSON.stringify(g), nx: byId(Number(box.dataset.id)).x, ny: byId(Number(box.dataset.id)).y }; else drag = { how: 'pan', x, y, ox, oy };
  });
  view.addEventListener('pointermove', ev => {
    const [x, y] = at(ev); if (fingers.has(ev.pointerId)) fingers.set(ev.pointerId, [x, y]); if (!drag) return;
    if (drag.how === 'pinch') { const [a, b] = [...fingers.values()]; if (b) zoom(drag.k * Math.hypot(a[0] - b[0], a[1] - b[1]) / drag.d, (a[0] + b[0]) / 2, (a[1] + b[1]) / 2); return; }
    if (drag.how === 'line') { drag.moved = true; lines({ ...drag, x: (x - ox) / k, y: (y - oy) / k }); const to = under(ev); for (const [id, b] of cards) b.classList.toggle('aim', id === to && id !== drag.id); return; }
    if (!drag.moved && Math.hypot(x - drag.x, y - drag.y) < 4) return; drag.moved = true;
    if (drag.how === 'pan') { ox = drag.ox + x - drag.x; oy = drag.oy + y - drag.y; place(); } else if (!lock) { const n = byId(drag.id); n.x = Math.round(drag.nx + (x - drag.x) / k); n.y = Math.round(drag.ny + (y - drag.y) / k); cards.get(n.id).style.transform = `translate(${n.x}px,${n.y}px)`; lines(); small(); }
  });
  const under = ev => { const b = document.elementFromPoint(ev.clientX, ev.clientY)?.closest('.gnode'); return b && view.contains(b) ? Number(b.dataset.id) : 0; };
  const drop = ev => {
    fingers.delete(ev.pointerId); const was = drag; if (!was) return; drag = null; for (const b of cards.values()) b.classList.remove('aim'); if (ev.type === 'pointercancel') { if (was.how === 'node') { const n = byId(was.id); n.x = was.nx; n.y = was.ny; } draw(); return; }
    if (was.how === 'line') { const to = was.moved && under(ev); if (to && to !== was.id) link(was.id, was.e, to); else { lines(); if (!was.moved) choose(was.id); } }
    else if (was.how === 'node') { if (was.moved && !lock) { undo.push(was.was); head(); } else choose(was.id); } else if (was.how === 'pan' && !was.moved) choose(0);
  };
  view.addEventListener('pointerup', drop); view.addEventListener('pointercancel', drop);
  view.addEventListener('wheel', ev => { if (!ev.ctrlKey && !ev.metaKey) return; ev.preventDefault(); const [x, y] = at(ev); zoom(k * Math.exp(-ev.deltaY * .006), x, y); }, { passive: false });
  view.addEventListener('keydown', ev => {
    const go = { ArrowLeft: [-10, 0], ArrowRight: [10, 0], ArrowUp: [0, -10], ArrowDown: [0, 10] }[ev.key], n = sel && !sel.e && byId(sel.id);
    if (go && !lock) { ev.preventDefault(); if (n) { if (!ev.repeat) keep(); n.x += go[0]; n.y += go[1]; cards.get(n.id).style.transform = `translate(${n.x}px,${n.y}px)`; lines(); small(); head(); } else { ox -= go[0] * 4; oy -= go[1] * 4; place(); } }
    else if ((ev.key === 'Delete' || ev.key === 'Backspace') && !lock) { ev.preventDefault(); remove(); } else if (ev.key === 'Escape') choose(0); else if (ev.key.toLowerCase() === 'z' && (ev.ctrlKey || ev.metaKey) && !lock) { ev.preventDefault(); back(); }
    else if ((ev.key === 'Enter' || ev.key === ' ') && ev.target.closest('.gnode')) { ev.preventDefault(); choose(Number(ev.target.closest('.gnode').dataset.id)); } });
  map.addEventListener('pointerdown', ev => { ev.stopPropagation(); const p = new DOMPoint(ev.clientX, ev.clientY).matrixTransform(map.getScreenCTM().inverse()); ox = view.clientWidth / 2 - p.x * k; oy = view.clientHeight / 2 - p.y * k; place(); });
  // the column on the right
  const change = (n, set) => { if (!n.kept) { keep(); Object.defineProperty(n, 'kept', { value: true, configurable: true }); } set(); way = null; const b = byId(n.id); if (b) paint(); lines(); head(); };
  const linesIn = t => t.value.split('\n').map(x => x.trim()).filter(Boolean);
  const live = (el, set, n) => { delete n.kept; el.addEventListener('input', () => change(n, set)); return el; };
  const onOff = (name, on, text, hint, set, n) => { const t = toggle(name, on, text, hint), i = t.querySelector('input'); live(i, () => set(i.checked), n); return t; };
  function props(n) {
    const name = live(h('input', { value: n.name, maxLength: 30, autocomplete: 'off' }), () => { n.name = name.value.trim() || KIND[n.type][2]; }, n), many = (key, holder) => { const t = area(key, n[key], holder); return live(t, () => { n[key] = linesIn(t); }, n); };
    const kinds = list => list.map(c => onOff('k.' + c.id, n.kinds.includes(c.id), c.name, c.hint, on => { n.kinds = list.map(i => i.id).filter(i => i === c.id ? on : n.kinds.includes(i)); }, n));
    const own = { ip: () => [field('IP 地址', many('ips', '1.2.3.4\n10.0.0.0/8'), '一行一个，支持单个 IP、网段和范围')], geo: () => { const b = countryPick('cc', n.countries, info.codes); b.addEventListener('input', () => queueMicrotask(() => pick())); b.addEventListener('change', () => queueMicrotask(() => pick())); b.addEventListener('keydown', () => queueMicrotask(() => pick())); const pick = () => { const now = b.read(); if (String(now) !== String(n.countries)) change(n, () => { n.countries = now; }); }; delete n.kept; return [h('div', { class: 'fd' }, '国家和地区', b)]; },
      ua: () => [field('包含这些文字', many('words', 'curl/\npython-requests'), '一行一个，不分大小写，至少 3 个字符，可用 * 表示任意内容'), onOff('empty', n.empty, '没有标识的也算', '正常浏览器都会带标识', on => { n.empty = on; }, n)],
      path: () => [field('路径', many('paths', '/admin/*\n/wp-login.php'), '一行一个，以 / 开头，区分大小写，* 表示任意内容。不看 ? 后面的参数'), h('div', { class: 'fd' }, '请求方法', h('div', { class: 'gmethods' }, info.methods.map(m => { const i = h('input', { type: 'checkbox', checked: n.methods.includes(m) }); live(i, () => { n.methods = info.methods.filter(x => x === m ? i.checked : n.methods.includes(x)); }, n); return h('label', {}, i, m); })), h('span', { class: 'h' }, '不选表示全部方法'))],
      bad: () => kinds(info.bad), waf: () => [h('p', { class: 'small muted' }, '只检查网址、参数和浏览器标识，看不到提交的表单和上传文件的内容。'), h('div', { class: 'gkinds' }, kinds(info.classes))], check: () => [h('p', { class: 'small muted' }, '只对网页有效。图片、接口、App 和提交表单不会要求验证，会直接走“通过后”的线。')], block: () => [h('p', { class: 'small muted' }, '走到这里的请求返回 403 页面。反复命中的 IP 会按“扫描漏洞”自动封禁。')], start: () => [] }[n.type]();
    const next = exits(n.type).map(e => { const t = h('select', { onchange: () => link(n.id, e, Number(t.value)) }, h('option', { value: 0, defaultSelected: !n[e] }, '放行（不再检查）'), g.nodes.filter(i => i !== n && i.type !== 'start' && (i.id === n[e] || !follows(g, i.id, n.id))).map(i => h('option', { value: i.id, defaultSelected: i.id === n[e] }, `${i.name}（${i.id}）`))); return h('label', { class: 'fd' }, h('span', {}, h('i', { class: 'gkey ' + e }), exitName(n, e)), t); });
    return [h('div', { class: 'row top' }, h('div', { class: 'ghead g-' + KIND[n.type][1] }, h('span', { class: 'gico' }, icon(KIND[n.type][0])), h('div', {}, h('h2', {}, KIND[n.type][2]), h('p', { class: 'small muted' }, KIND[n.type][3]))), h('button', { class: 'x', type: 'button', 'aria-label': '取消选择', onclick: () => choose(0) }, icon('x'))),
      n.type !== 'start' && field('显示名称', name), own, next.length > 0 && h('div', { class: 'gnext' }, h('b', { class: 'small' }, '接下来去哪里'), next), n.type !== 'start' && h('div', { class: 'cardfoot' }, h('button', { class: 'link', type: 'button', onclick: () => add(n.type, n) }, '复制节点'), h('button', { class: 'link danger', type: 'button', onclick: remove }, '删除节点'))];
  }
  function flowProps() {
    const name = live(h('input', { value: g.name, maxLength: 30, autocomplete: 'off' }), () => { g.name = name.value.trim(); }, g), list = h('div', { class: 'gsites' }, info.sites.map(d => { const i = h('input', { type: 'checkbox', checked: g.sites.includes(d) }); live(i, () => { g.sites = info.sites.filter(x => x === d ? i.checked : g.sites.includes(x)); }, g); return h('label', {}, i, h('span', { class: 'cut' }, d)); })); list.hidden = g.all;
    const bad = g.nodes.filter(lacking);
    return [h('div', {}, h('h2', {}, '流程设置'), h('p', { class: 'small muted' }, '点画布上的节点可以改它的设置')), field('流程名称', name), h('div', { class: 'fd' }, '怎么执行', seg2(g.mode, CMODE, v => { keep(); g.mode = v; draw(); }, '怎么执行'), h('span', { class: 'h' }, { off: '不发给节点，可以慢慢画', log: '走到“阻止”或“浏览器验证”时只记在日志里，不会真的拦', block: '会真的阻止访客。建议先“只记录”一两天，看过日志再打开' }[g.mode])),
      onOff('all', g.all, '用在全部域名', '以后添加的域名也会使用', on => { g.all = on; list.hidden = on; }, g), list, bad.length > 0 && h('div', { class: 'note' }, icon('warn'), h('span', {}, bad.map(n => `“${n.name}”${lacking(n)}`).join('；')))];
  }
  function tryIt() {
    const last = state.tried ||= { ip: '', url: '/', method: 'GET', ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0 Safari/537.36', passed: false }, out = h('div', { 'aria-live': 'polite' }), uas = h('input', { name: 'ua', value: last.ua, autocomplete: 'off', spellcheck: false }); uas.setAttribute('list', 'g-uas');
    const show = () => { if (!way) return out.replaceChildren(); const n = byId(way.way.at(-1)[0]), said = { pass: ['good', 'ok', '放行', '没有被这个流程拦下'], block: ['bad', 'x', '阻止', `被“${n?.name}”拦下`], check: ['', 'warn', '要求浏览器验证', '真实浏览器约 1 秒自动通过'] }[way.end];
      out.replaceChildren(...[h('div', { class: 'note gap ' + said[0] }, icon(said[1]), h('span', {}, h('b', {}, said[2]), '：' + said[3] + '。', way.free ? '不过这个 IP 在白名单里，实际上不会被检查。' : '')), h('ol', { class: 'gsteps small' }, way.way.map(([id, e]) => { const i = byId(id); return i && h('li', {}, i.name, e && exits(i.type).length > 1 ? h('span', { class: 'gkey2 ' + e }, EXIT[e]) : ''); })), h('div', { class: 'row small' }, h('span', { class: 'muted' }, '来自'), h('b', {}, cname(way.cc))), way.on.length > 0 && h('div', { class: 'row small' }, h('span', { class: 'muted' }, '恶意名单'), h('b', { class: 'badt' }, way.on.join('、')))].filter(Boolean)); };
    const f = form([field('来源 IP', h('input', { name: 'ip', value: last.ip, required: true, placeholder: '8.8.8.8', autocomplete: 'off', spellcheck: false })), field('网址', h('input', { name: 'url', value: last.url, required: true, autocomplete: 'off', spellcheck: false }), '如 /wp-login.php 或 /?id=1'), field('请求方法', select('method', last.method, Object.fromEntries(info.methods.map(m => [m, m])))), field('浏览器标识', uas), h('datalist', { id: 'g-uas' }, ['curl/8.5.0', 'python-requests/2.31', 'sqlmap/1.8', last.ua].map(v => h('option', { value: v }))), toggle('passed', last.passed, '已经通过浏览器验证', '')], '试一试', async v => { state.tried = v; way = await api('graphs/try', 'POST', { ...v, graph: g }); paint(); show(); });
    show(); return [h('div', {}, h('h2', {}, '试一试'), h('p', { class: 'small muted' }, '假设来了这样一个请求，看它在当前画布上怎么走。不用保存，也不会真的访问网站')), f, out];
  }
  function panel() {
    const n = sel && byId(sel.id), tabs = seg2(pane, { set: n ? '节点属性' : '流程设置', try: '试一试' }, v => { pane = v; panel(); }, '右侧内容'); tabs.classList.add('gtabs');
    side.replaceChildren(tabs, h('div', { class: 'gform' }, ...(pane === 'try' ? tryIt() : n ? props(n) : flowProps()).flat(Infinity).filter(Boolean)));
  }
  async function save(sure) {
    if (!g.name) { choose(0); toast('请给流程起个名字', true); return; }
    if (g.mode === 'block' && !sure && (!me.base || JSON.parse(me.base).mode !== 'block')) { confirmBox('让这个流程真的拦人？', `走到“阻止”的访客会看到 403 页面，用在${g.all ? '全部域名' : g.sites.join('、') || '…'}。建议先用“试一试”检查，再“只记录”一两天。`, '保存并生效', () => save(true), false); return; }
    saveB.disabled = true; saveB.classList.add('busy');
    try { const r = await api('graphs' + (me.key === 'new' ? '' : '/' + me.key), me.key === 'new' ? 'POST' : 'PUT', g); state.draft = null; toast(g.mode === 'off' ? '已保存' : '已保存，约半分钟内对所有节点生效'); if (me.key === 'new') location.replace('#/guard/graph/' + r.id); else if (!sure) render(true); } catch (e) { if (sure) throw e; toast(e.message, true); } finally { saveB.classList.remove('busy'); head(); }
  }
  const lockB = h('button', { type: 'button', 'aria-pressed': 'false', 'aria-label': '锁定画布', title: '锁定：只能查看，不能拖动', onclick: () => { lock = !lock; lockB.setAttribute('aria-pressed', String(lock)); view.classList.toggle('locked', lock); } }, icon('lock'));
  const wide = h('button', { class: 'btn', type: 'button', 'aria-pressed': 'false', onclick: () => { const on = edit.classList.toggle('gwhole'); wide.setAttribute('aria-pressed', String(on)); wide.textContent = on ? '退出全屏' : '全屏'; setTimeout(fit, 60); } }, '全屏');
  view.append(h('div', { class: 'gtools gzooms' }, h('button', { type: 'button', 'aria-label': '放大', title: '放大', onclick: () => zoom(k * 1.2) }, icon('plus')), h('button', { type: 'button', 'aria-label': '缩小', title: '缩小', onclick: () => zoom(k / 1.2) }, s('svg', { class: 'i', viewBox: '0 0 24 24', 'aria-hidden': 'true' }, s('path', { d: 'M5 12h14' }))), h('button', { type: 'button', 'aria-label': '显示全部', title: '显示全部', onclick: () => fit(true) }, s('svg', { class: 'i', viewBox: '0 0 24 24', 'aria-hidden': 'true' }, s('path', { d: 'M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5' }))), lockB), map, zoomed);
  draw(); new ResizeObserver((_, o) => { if (!view.isConnected) return; if (!view.seen) { view.seen = true; fit(); } else small(); }).observe(view);
  const edit = h('div', { class: 'gpage' }, h('div', { class: 'gbar row' }, h('div', { class: 'gname' }, h('a', { class: 'btn', href: '#/guard/graph', 'aria-label': '返回流程列表' }, icon('back'), '返回'), title, badge), h('div', { class: 'actions' }, undoB, h('button', { class: 'btn', type: 'button', onclick: tidy }, '自动排列'), wide, saveB)),
    h('div', { class: 'gedit' }, h('div', { class: 'gmain' }, h('div', { class: 'gadd', role: 'toolbar', 'aria-label': '添加节点' }, h('span', { class: 'small muted' }, '添加节点'), Object.entries(KIND).filter(([t]) => t !== 'start').map(([t, [ic, colour, name, hint]]) => h('button', { type: 'button', class: 'gchip g-' + colour, title: hint, onclick: () => add(t) }, icon(ic), name))), view, h('p', { class: 'small muted gtip' }, '拖动节点右边的圆点连线，拖空白处移动画布，按住 Ctrl 滚动缩放。没有连线的出口就是放行。')), side));
  return [edit];
}
