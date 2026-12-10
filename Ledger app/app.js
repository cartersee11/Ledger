/* Ledger — a private, on-device spending tracker.
 *
 * Privacy model
 *  - Everything you enter (and every receipt photo) is encrypted with AES-256-GCM before it is stored.
 *  - The key is derived from your 6-digit passcode (PBKDF2-SHA256, 600,000 rounds) and lives only in memory
 *    while the app is unlocked. It is never stored anywhere.
 *  - The app never talks to any server. The page's Content-Security-Policy forbids it, and there is no code
 *    that sends data. Receipt reading (OCR) runs on the phone from files bundled with the app.
 *  - Receipt photos are re-drawn before saving, which strips location and other hidden photo data.
 */
'use strict';
(() => {
  // Refuse to run inside someone else's frame.
  if (window.top !== window.self) { document.body.textContent = ''; return; }

  const $ = (s, r = document) => r.querySelector(s);
  const enc = new TextEncoder(), dec = new TextDecoder();

  /* ======================= tiny DOM helper (no innerHTML with data) ======================= */
  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    if (props) for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'style') Object.assign(el.style, v);
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (k === 'value' || k === 'checked' || k === 'selected' || k === 'disabled') el[k] = v;
      else el.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid == null || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  /* ======================= IndexedDB key/value ======================= */
  let dbp;
  const db = () => dbp || (dbp = new Promise((res, rej) => {
    const r = indexedDB.open('ledger', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  }));
  async function idb(mode, fn) {
    const d = await db();
    return new Promise((res, rej) => {
      const tx = d.transaction('kv', mode); let out;
      const r = fn(tx.objectStore('kv'));
      if (r) r.onsuccess = () => { out = r.result; };
      tx.oncomplete = () => res(out);
      tx.onerror = tx.onabort = () => rej(tx.error);
    });
  }
  const kvGet = k => idb('readonly', s => s.get(k));
  const kvSet = (k, v) => idb('readwrite', s => s.put(v, k));
  const kvDel = k => idb('readwrite', s => s.delete(k));
  const kvKeys = () => idb('readonly', s => s.getAllKeys());
  const kvClear = () => idb('readwrite', s => s.clear());

  /* ======================= crypto ======================= */
  const ITER = 600000;
  async function deriveKey(pin, salt, iter) {
    const base = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  // `label` is bound into the ciphertext so records can't be swapped around.
  async function seal(key, bytes, label) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(label) }, key, bytes);
    return { iv, ct: new Uint8Array(ct) };
  }
  async function unseal(key, box, label) {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: box.iv, additionalData: enc.encode(label) }, key, box.ct));
  }

  /* ======================= session ======================= */
  let KEY = null;   // CryptoKey, memory only
  let S = null;     // decrypted state, memory only
  let saving = Promise.resolve();
  function save() {
    const snapshot = JSON.stringify(S), key = KEY;
    saving = saving.then(async () => {
      if (!key) return;
      await kvSet('state', await seal(key, enc.encode(snapshot), 'state'));
    }).catch(e => { console.error(e); toast('Could not save — storage may be full'); });
    return saving;
  }
  async function putImage(id, blob) {
    const buf = new Uint8Array(await blob.arrayBuffer());
    await kvSet('img:' + id, await seal(KEY, buf, 'img:' + id));
  }
  async function getImageURL(id) {
    const box = await kvGet('img:' + id);
    if (!box) return null;
    const bytes = await unseal(KEY, box, 'img:' + id);
    return URL.createObjectURL(new Blob([bytes], { type: 'image/jpeg' }));
  }

  const uid = () => (crypto.randomUUID ? crypto.randomUUID() : [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, '0')).join(''));

  function freshState() {
    return {
      v: 1,
      cards: [
        { id: uid(), name: 'MC Debit' },
        { id: uid(), name: 'MC Credit' },
        { id: uid(), name: 'AMEX Credit' },
      ],
      categories: [
        { id: uid(), name: 'Gas', emoji: '⛽' },
        { id: uid(), name: 'Groceries', emoji: '🛒' },
        { id: uid(), name: 'Clothes', emoji: '👕' },
        { id: uid(), name: 'Dining out', emoji: '🍽️' },
        { id: uid(), name: 'Other', emoji: '📦' },
      ],
      entries: [],
      goals: [],
      settings: { autoLock: 60 },
    };
  }

  /* ======================= formatting ======================= */
  const fmtUSD = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' });
  const money = c => fmtUSD.format((c || 0) / 100);
  const moneyShort = c => { const d = (c || 0) / 100; return d >= 1000 ? '$' + (d / 1000).toFixed(d >= 10000 ? 0 : 1) + 'k' : '$' + Math.round(d); };
  function toCents(str) {
    const s = String(str || '').replace(/[^0-9.]/g, '');
    if (!s) return null;
    const n = parseFloat(s);
    return isFinite(n) && n >= 0 ? Math.round(n * 100) : null;
  }
  const pad2 = n => String(n).padStart(2, '0');
  const dateStr = d => `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
  const today = () => dateStr(new Date());
  const monthOf = ds => ds.slice(0, 7);
  function addMonths(mk, n) { const [y, m] = mk.split('-').map(Number); const d = new Date(y, m - 1 + n, 1); return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}`; }
  function monthLabel(mk, short) { const [y, m] = mk.split('-').map(Number); return new Date(y, m - 1, 1).toLocaleDateString('en-US', short ? { month: 'short' } : { month: 'long', year: 'numeric' }); }
  function dayLabel(ds) {
    if (ds === today()) return 'Today';
    const y = new Date(); y.setDate(y.getDate() - 1);
    if (ds === dateStr(y)) return 'Yesterday';
    const [Y, M, D] = ds.split('-').map(Number);
    return new Date(Y, M - 1, D).toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric' });
  }
  const catOf = id => S.categories.find(c => c.id === id) || { name: 'Uncategorized', emoji: '•' };
  const cardOf = id => S.cards.find(c => c.id === id) || { name: '—' };
  const sum = arr => arr.reduce((a, e) => a + e.amount, 0);
  const inMonth = mk => S.entries.filter(e => monthOf(e.date) === mk);

  let toastT;
  function toast(msg, opt = {}) {
    const t = $('#toast'); t.textContent = ''; t.append(msg);
    if (opt.action) t.append(h('button', { onclick: () => { t.classList.remove('show'); opt.onAction(); } }, opt.action));
    t.classList.toggle('has-action', !!opt.action);
    t.classList.add('show'); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove('show'), opt.ms || 2400);
  }

  /* ======================= dates (weeks) ======================= */
  const D = ds => { const [y, m, d] = ds.split('-').map(Number); return new Date(y, m - 1, d); };
  const addDays = (ds, n) => { const x = D(ds); x.setDate(x.getDate() + n); return dateStr(x); };
  const weekStart = ds => addDays(ds, -((D(ds).getDay() + 6) % 7));   // Monday
  const fmtShort = ds => D(ds).toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  const weekdayName = ds => D(ds).toLocaleDateString('en-US', { weekday: 'long' });

  /* ======================= motion & haptics ======================= */
  const RM = matchMedia('(prefers-reduced-motion: reduce)');
  function haptic() {
    try {
      if (navigator.vibrate) { navigator.vibrate(8); return; }
      // iOS 18+: toggling a hidden "switch" checkbox gives a light tap.
      const inp = h('input', { type: 'checkbox', switch: true });
      const lab = h('label', { 'aria-hidden': 'true', style: { display: 'none' } }, inp);
      document.head.append(lab); lab.click(); lab.remove();
    } catch (_) {}
  }
  const shown = new Map();
  function countUp(el) {
    const to = +el.dataset.count, key = el.dataset.key || null;
    const from = key && shown.has(key) ? shown.get(key) : 0;
    if (key) shown.set(key, to);
    if (RM.matches || from === to) { el.textContent = money(to); return; }
    const t0 = performance.now(), dur = 750;
    const step = now => {
      const p = Math.min(1, (now - t0) / dur), e = 1 - Math.pow(1 - p, 3);
      el.textContent = money(Math.round(from + (to - from) * e));
      if (p < 1) requestAnimationFrame(step);
    };
    el.textContent = money(from); requestAnimationFrame(step);
  }
  function animateIn(root) {
    root.querySelectorAll('[data-count]').forEach(countUp);
    requestAnimationFrame(() => requestAnimationFrame(() => {
      root.querySelectorAll('[data-w]').forEach(el => { el.style.width = el.dataset.w; });
      root.querySelectorAll('[data-h]').forEach(el => { el.style.height = el.dataset.h; });
    }));
  }
  const countEl = (cents, key, cls = 'num') => h('span', { class: cls, 'data-count': cents, 'data-key': key }, money(cents));
  function celebrate() {
    haptic();
    if (RM.matches) return;
    const el = h('div', { class: 'done-check', 'aria-hidden': 'true' });
    el.innerHTML = '<svg viewBox="0 0 52 52"><circle cx="26" cy="26" r="24"/><path d="M15 27.5l7 7 15-15"/></svg>'; // static markup, no data
    document.body.append(el); setTimeout(() => el.remove(), 900);
  }

  /* ======================= calculator-style amount pad ======================= */
  function amountPad(initialCents, autoOpen) {
    let s = initialCents != null ? (initialCents / 100).toFixed(2) : '';
    const disp = h('button', { type: 'button', class: 'amount-disp num', 'aria-label': 'Amount' });
    const keys = h('div', { class: 'keypad' });
    const pretty = () => { const [i, d] = s.split('.'); return (+(i || 0)).toLocaleString('en-US') + (d !== undefined ? '.' + d : ''); };
    const draw = () => { disp.textContent = ''; disp.append(h('span', { class: 'cur' }, '$'), s ? pretty() : h('span', { class: 'ph' }, '0'), h('span', { class: 'caret' })); };
    const press = k => {
      if (k === '⌫') s = s.slice(0, -1);
      else if (k === '.') { if (s.includes('.')) return; s = (s || '0') + '.'; }
      else {
        const [i, d] = s.split('.');
        if (d !== undefined && d.length >= 2) return;
        if (d === undefined && i.length >= 6) return;
        s = s === '0' ? k : s + k;
      }
      haptic(); draw();
      if (!RM.matches) { disp.classList.remove('bump'); void disp.offsetWidth; disp.classList.add('bump'); }
    };
    for (const k of ['1', '2', '3', '4', '5', '6', '7', '8', '9', '.', '0', '⌫'])
      keys.append(h('button', { type: 'button', class: 'key' + (k === '⌫' || k === '.' ? ' fn' : ''), 'aria-label': k === '⌫' ? 'Delete digit' : k, onclick: () => press(k) }, k));
    const api = {
      disp, keys,
      get value() { return s; },
      set value(v) { s = String(v); draw(); },
      open() { keys.hidden = false; disp.classList.add('active'); },
      close() { keys.hidden = true; disp.classList.remove('active'); },
    };
    disp.addEventListener('click', () => { if (document.activeElement && document.activeElement.blur) document.activeElement.blur(); api.open(); });
    draw(); autoOpen ? api.open() : api.close();
    return api;
  }

  /* ======================= quick-repeat picks ======================= */
  function quickPicks(n = 6) {
    const m = new Map(), now = Date.now();
    for (const e of S.entries) {
      const name = (e.merchant || '').trim(); if (!name) continue;
      const k = name.toLowerCase();
      let r = m.get(k); if (!r) m.set(k, r = { merchant: name, score: 0, last: 0, combos: new Map() });
      r.score += 1 + Math.max(0, 1 - (now - (e.created || 0)) / (30 * 864e5));
      const ck = e.categoryId + '|' + e.cardId; r.combos.set(ck, (r.combos.get(ck) || 0) + 1);
      if ((e.created || 0) >= r.last) { r.last = e.created || 0; r.merchant = name; }
    }
    return [...m.values()].sort((a, b) => b.score - a.score).map(r => {
      const [categoryId, cardId] = [...r.combos.entries()].sort((a, b) => b[1] - a[1])[0][0].split('|');
      return { merchant: r.merchant, categoryId, cardId };
    }).filter(q => S.cards.some(c => c.id === q.cardId) && S.categories.some(c => c.id === q.categoryId)).slice(0, n);
  }
  function quickChip(q, onPick, extra) {
    const c = catOf(q.categoryId);
    return h('button', { type: 'button', class: 'qchip' + (extra ? ' ' + extra : ''), onclick: () => { haptic(); onPick(q); } },
      h('span', { class: 'qe' }, c.emoji || '•'),
      h('span', { class: 'qt' }, h('b', null, q.merchant), h('small', null, `${c.name} · ${cardOf(q.cardId).name}`)));
  }

  /* ======================= insights ======================= */
  function insights() {
    const out = [], t = today(), mk = monthOf(t), day = +t.slice(8);
    const cur = inMonth(mk);
    const lastSame = inMonth(addMonths(mk, -1)).filter(e => +e.date.slice(8) <= day);
    const byCat = arr => arr.reduce((m, e) => m.set(e.categoryId, (m.get(e.categoryId) || 0) + e.amount), new Map());
    const a = byCat(cur), b = byCat(lastSame);
    let best = null;
    for (const id of new Set([...a.keys(), ...b.keys()])) {
      const x = a.get(id) || 0, y = b.get(id) || 0;
      if (y < 1000) continue;
      const pct = (x - y) / y;
      if (!best || Math.abs(pct) > Math.abs(best.pct)) best = { id, pct, x, y };
    }
    if (best && Math.abs(best.pct) >= 0.1) {
      const c = catOf(best.id);
      out.push({ e: c.emoji, t: `${c.name} is ${best.pct < 0 ? 'down' : 'up'} ${Math.round(Math.abs(best.pct) * 100)}%`, s: `vs. this point last month · ${money(best.x)} vs ${money(best.y)}` });
    }
    const wk = weekStart(t), week = S.entries.filter(e => e.date >= wk && e.date <= t);
    if (week.length >= 2) {
      const byDay = new Map(); for (const e of week) byDay.set(e.date, (byDay.get(e.date) || 0) + e.amount);
      const [d, amt] = [...byDay.entries()].sort((x, y) => y[1] - x[1])[0];
      const n = week.filter(e => e.date === d).length;
      out.push({ e: '📅', t: `Your biggest day this week was ${d === t ? 'today' : weekdayName(d)}`, s: `${money(amt)} across ${n} purchase${n > 1 ? 's' : ''}` });
    }
    const stores = new Map();
    for (const e of cur) { const k = (e.merchant || '').trim().toLowerCase(); if (!k) continue; const r = stores.get(k) || { name: e.merchant.trim(), n: 0, amt: 0, cat: e.categoryId }; r.n++; r.amt += e.amount; stores.set(k, r); }
    const top = [...stores.values()].sort((x, y) => y.n - x.n || y.amt - x.amt)[0];
    if (top && top.n >= 3) out.push({ e: catOf(top.cat).emoji, t: `You've been to ${top.name} ${top.n} times this month`, s: `${money(top.amt)} total` });
    if (cur.length) out.push({ e: '📈', t: `You're averaging ${money(Math.round(sum(cur) / day))} a day`, s: `in ${monthLabel(mk, true)} so far` });
    const spentDays = new Set(cur.map(e => e.date)).size;
    if (S.entries.length >= 5 && day - spentDays >= 2) out.push({ e: '🌿', t: `${day - spentDays} no-spend days this month`, s: 'Days with nothing logged' });
    const g = S.goals.filter(g => !g.done && g.track && g.cost).map(g => ({ g, p: (g.saved || 0) / g.cost })).filter(x => x.p < 1).sort((x, y) => y.p - x.p)[0];
    if (g) out.push({ e: '🎯', t: `${money(g.g.cost - (g.g.saved || 0))} to go on ${g.g.name}`, s: `${Math.round(g.p * 100)}% of the way there` });
    return out.slice(0, 5);
  }

  /* ======================= weekly recap ======================= */
  // On Sunday it covers the week ending today; Monday–Wednesday it covers last week.
  function recapWeekNow() {
    const t = today(), wd = (D(t).getDay() + 6) % 7;
    if (wd === 6) return weekStart(t);
    if (wd <= 2) return addDays(weekStart(t), -7);
    return null;
  }
  function latestRecapWeek() { return recapWeekNow() || addDays(weekStart(today()), -7); }

  function openRecap(wk) {
    const end = addDays(wk, 6), t = today();
    const es = S.entries.filter(e => e.date >= wk && e.date <= end);
    const prev = S.entries.filter(e => e.date >= addDays(wk, -7) && e.date <= addDays(wk, -1));
    const total = sum(es), ptotal = sum(prev);
    const range = `${fmtShort(wk)} – ${fmtShort(end)}`;
    const slide = (...kids) => h('section', { class: 'slide' }, ...kids);
    const bars = rows => { const max = Math.max(1, ...rows.map(r => r.v)); return rows.map(r => h('div', { class: 'rbar' },
      h('div', { class: 'rtop' }, h('span', null, r.label), h('span', { class: 'num' }, money(r.v))),
      h('div', { class: 'rtrack' }, h('div', { class: 'rfill', 'data-w': `${r.v / max * 100}%` })))); };
    const slides = [];

    let cmp = 'Nothing logged the week before to compare';
    if (ptotal > 0) { const d = total - ptotal; cmp = d === 0 ? 'Exactly the same as the week before' : `${money(Math.abs(d))} ${d < 0 ? 'less' : 'more'} than the week before${d < 0 ? ' 🎉' : ''}`; }
    slides.push(slide(h('div', { class: 'kicker' }, 'Your week'), h('div', { class: 'range' }, range),
      h('div', { class: 'mega num', 'data-count': total }, money(0)),
      h('div', { class: 'rsub' }, es.length ? `${es.length} purchase${es.length > 1 ? 's' : ''} · ${cmp}` : 'A quiet week. Nothing logged.')));

    if (es.length) {
      const byCat = new Map(); for (const e of es) byCat.set(e.categoryId, (byCat.get(e.categoryId) || 0) + e.amount);
      const cats = [...byCat.entries()].sort((a, b) => b[1] - a[1]);
      const topC = catOf(cats[0][0]);
      slides.push(slide(h('div', { class: 'kicker' }, 'Where it went'),
        h('div', { class: 'headline' }, `${topC.emoji} ${topC.name} led the week`),
        h('div', { class: 'rsub' }, `${Math.round(cats[0][1] / total * 100)}% of your spending`),
        h('div', { class: 'rbars' }, bars(cats.slice(0, 5).map(([id, v]) => ({ label: `${catOf(id).emoji} ${catOf(id).name}`, v }))))));

      const big = [...es].sort((a, b) => b.amount - a.amount)[0];
      const byDay = new Map(); for (const e of es) byDay.set(e.date, (byDay.get(e.date) || 0) + e.amount);
      const [bd, bdAmt] = [...byDay.entries()].sort((a, b) => b[1] - a[1])[0];
      const lastDay = end < t ? end : t;
      let quiet = 0; for (let d = wk; d <= lastDay; d = addDays(d, 1)) if (!byDay.has(d)) quiet++;
      slides.push(slide(h('div', { class: 'kicker' }, 'Highlights'),
        h('div', { class: 'stat' }, h('small', null, 'Biggest purchase'), h('b', null, `${big.merchant || catOf(big.categoryId).name}`), h('span', { class: 'num' }, `${money(big.amount)} · ${weekdayName(big.date)}`)),
        h('div', { class: 'stat' }, h('small', null, 'Busiest day'), h('b', null, weekdayName(bd)), h('span', { class: 'num' }, money(bdAmt))),
        h('div', { class: 'stat' }, h('small', null, 'No-spend days'), h('b', null, quiet ? `${quiet} 🌿` : 'None this week'), h('span', null, quiet ? 'Days with nothing logged' : 'Every day had something'))));

      const byCard = S.cards.map(c => ({ label: c.name, v: sum(es.filter(e => e.cardId === c.id)) })).filter(r => r.v > 0).sort((a, b) => b.v - a.v);
      slides.push(slide(h('div', { class: 'kicker' }, 'By card'),
        h('div', { class: 'headline' }, `${byCard[0].label} did the most work`),
        h('div', { class: 'rbars' }, bars(byCard))));
    }

    const goals = S.goals.filter(g => !g.done && g.track);
    slides.push(slide(h('div', { class: 'kicker' }, 'Looking ahead'),
      goals.length ? [h('div', { class: 'headline' }, 'Your goals'),
        h('div', { class: 'rbars' }, goals.slice(0, 4).map(g => h('div', { class: 'rbar' },
          h('div', { class: 'rtop' }, h('span', null, g.name), h('span', { class: 'num' }, `${Math.min(100, Math.round((g.saved || 0) / g.cost * 100))}%`)),
          h('div', { class: 'rtrack' }, h('div', { class: 'rfill', 'data-w': `${Math.min(100, (g.saved || 0) / g.cost * 100)}%` })))))]
        : h('div', { class: 'headline' }, 'Have a good week 👋'),
      h('button', { class: 'rdone', onclick: () => close() }, 'Done')));

    const segs = h('div', { class: 'segs' }, slides.map(() => h('i')));
    const track = h('div', { class: 'slides' }, slides);
    const ov = h('div', { class: 'recap', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Weekly recap' },
      segs, h('button', { class: 'rclose', 'aria-label': 'Close', onclick: () => close() }, '✕'), track);
    const seen = new Set();
    const go = i => track.scrollTo({ left: i * track.clientWidth, behavior: RM.matches ? 'auto' : 'smooth' });
    const idx = () => Math.round(track.scrollLeft / Math.max(1, track.clientWidth));
    const onSlide = () => {
      const i = idx();
      [...segs.children].forEach((s, k) => s.classList.toggle('on', k <= i));
      if (!seen.has(i)) { seen.add(i); animateIn(slides[i]); }
    };
    track.addEventListener('scroll', () => { clearTimeout(track._t); track._t = setTimeout(onSlide, 60); }, { passive: true });
    track.addEventListener('click', ev => {
      if (ev.target.closest('button')) return;
      const i = idx(); go(ev.clientX > window.innerWidth * 0.33 ? Math.min(slides.length - 1, i + 1) : Math.max(0, i - 1));
    });
    function close() { ov.classList.add('closing'); setTimeout(() => ov.remove(), RM.matches ? 0 : 220); render(); }
    document.body.append(ov);
    onSlide();
    if (S.recapSeen !== wk && wk === recapWeekNow()) { S.recapSeen = wk; save(); }
  }

  /* ======================= swipe rows ======================= */
  let openSwipe = null;
  const SWIPE_W = 148;
  function closeSwipe() { if (openSwipe) { openSwipe.classList.remove('open'); openSwipe.querySelector('.item').style.transform = ''; openSwipe = null; } }
  function swipeRow(e) {
    const row = entryRow(e, true);
    const wrap = h('div', { class: 'swipe' },
      h('div', { class: 'swipe-acts' },
        h('button', { class: 'sa-edit', onclick: () => { closeSwipe(); openEntry(e); } }, 'Edit'),
        h('button', { class: 'sa-del', onclick: () => deleteEntry(e) }, 'Delete')),
      row);
    let x0 = 0, y0 = 0, dx = 0, base = 0, decided = false, dragging = false, moved = false, pid = null;
    row.addEventListener('pointerdown', ev => {
      if (ev.pointerType === 'mouse' && ev.button !== 0) return;
      x0 = ev.clientX; y0 = ev.clientY; dx = 0; decided = false; dragging = false; moved = false; pid = ev.pointerId;
      base = wrap.classList.contains('open') ? -SWIPE_W : 0;
      if (openSwipe && openSwipe !== wrap) closeSwipe();
    });
    row.addEventListener('pointermove', ev => {
      if (ev.pointerId !== pid) return;
      const mx = ev.clientX - x0, my = ev.clientY - y0;
      if (!decided) {
        if (Math.abs(mx) < 8 && Math.abs(my) < 8) return;
        decided = true; dragging = Math.abs(mx) > Math.abs(my) * 1.2;
        if (dragging) { row.setPointerCapture(pid); row.style.transition = 'none'; }
      }
      if (!dragging) return;
      moved = true;
      dx = Math.max(-SWIPE_W - 40, Math.min(0, base + mx));
      row.style.transform = `translateX(${dx}px)`;
    });
    const end = () => {
      pid = null;
      if (!dragging) return;
      row.style.transition = '';
      const open = dx < -SWIPE_W / 2.5;
      wrap.classList.toggle('open', open);
      row.style.transform = open ? `translateX(${-SWIPE_W}px)` : '';
      if (open) { if (openSwipe !== wrap) haptic(); openSwipe = wrap; } else if (openSwipe === wrap) openSwipe = null;
      dragging = false;
    };
    row.addEventListener('pointerup', end); row.addEventListener('pointercancel', end);
    row.addEventListener('click', () => {
      if (moved) { moved = false; return; }
      if (wrap.classList.contains('open')) { closeSwipe(); return; }
      openEntry(e);
    });
    return wrap;
  }

  function deleteEntry(e) {
    closeSwipe();
    const i = S.entries.findIndex(x => x.id === e.id); if (i < 0) return;
    const [removed] = S.entries.splice(i, 1);
    save(); render(); haptic();
    let undone = false;
    toast('Entry deleted', { action: 'Undo', ms: 5000, onAction: () => { undone = true; S.entries.push(removed); save(); render(); } });
    // The receipt photo is kept until the undo window has passed.
    setTimeout(() => { if (!undone && removed.receiptId && KEY) kvDel('img:' + removed.receiptId).catch(() => {}); }, 5600);
  }

  /* ======================= lock screen ======================= */
  const lockState = { mode: 'unlock', pin: '', first: '', busy: false, then: null };
  const FAILS = 'ledger.fails', UNTIL = 'ledger.until';

  function buildPad() {
    const pad = $('#pad'); pad.textContent = '';
    for (const k of ['1', '2', '3', '4', '5', '6', '7', '8', '9', '', '0', '⌫']) {
      if (!k) { pad.append(h('span')); continue; }
      pad.append(h('button', { class: k === '⌫' ? 'ghost' : '', 'aria-label': k === '⌫' ? 'Delete' : k, onclick: () => press(k) }, k === '⌫' ? 'Delete' : k));
    }
  }
  function drawDots() { [...$('#dots').children].forEach((d, i) => d.classList.toggle('on', i < lockState.pin.length)); }
  function setMsg(msg, err) { const m = $('#lockMsg'); m.textContent = msg || ' '; m.classList.toggle('err', !!err); }
  function shake() { const d = $('#dots'); d.classList.remove('shake'); void d.offsetWidth; d.classList.add('shake'); }
  function padDisabled(on) { $('#pad').querySelectorAll('button').forEach(b => { b.disabled = on; }); }

  function lockedFor() { return Math.max(0, (+localStorage.getItem(UNTIL) || 0) - Date.now()); }
  let cooldownT;
  function showCooldown() {
    clearInterval(cooldownT);
    const tick = () => {
      const ms = lockedFor();
      if (ms <= 0) { clearInterval(cooldownT); padDisabled(false); setMsg('Enter your passcode'); return; }
      padDisabled(true); setMsg(`Too many tries. Wait ${Math.ceil(ms / 1000)}s`, true);
    };
    tick(); cooldownT = setInterval(tick, 1000);
  }

  function press(k) {
    if (lockState.busy) return;
    if (k === '⌫') { lockState.pin = lockState.pin.slice(0, -1); drawDots(); haptic(); return; }
    if (lockState.pin.length >= 6) return;
    lockState.pin += k; drawDots(); haptic();
    if (lockState.pin.length === 6) setTimeout(submitPin, 120);
  }
  document.addEventListener('keydown', e => {
    if ($('#lock').hidden) return;
    if (/^[0-9]$/.test(e.key)) press(e.key);
    else if (e.key === 'Backspace') press('⌫');
  });

  async function submitPin() {
    const pin = lockState.pin; lockState.pin = '';
    const mode = lockState.mode;
    if (mode === 'setup1' || mode === 'change1') {
      lockState.first = pin; lockState.mode = mode === 'setup1' ? 'setup2' : 'change2';
      drawDots(); setMsg('Enter it again to confirm'); return;
    }
    if (mode === 'setup2' || mode === 'change2') {
      if (pin !== lockState.first) { shake(); drawDots(); lockState.mode = mode === 'setup2' ? 'setup1' : 'change1'; setMsg("Those didn't match. Try again.", true); return; }
      lockState.busy = true; setMsg('Setting up encryption…');
      try { mode === 'setup2' ? await createVault(pin) : await rekey(pin); }
      catch (e) { console.error(e); setMsg('Something went wrong. Try again.', true); lockState.mode = mode === 'setup2' ? 'setup1' : 'change1'; }
      lockState.busy = false; drawDots(); return;
    }
    if (mode === 'unlock' || mode === 'verify') {
      if (lockedFor() > 0) { drawDots(); showCooldown(); return; }
      lockState.busy = true; setMsg(mode === 'verify' ? 'Checking…' : 'Unlocking…');
      const ok = await tryUnlock(pin, mode === 'verify');
      lockState.busy = false; drawDots();
      if (!ok) {
        const fails = (+localStorage.getItem(FAILS) || 0) + 1;
        localStorage.setItem(FAILS, fails);
        shake();
        if (fails >= 5) { localStorage.setItem(UNTIL, Date.now() + Math.min(3600e3, 30e3 * 2 ** (fails - 5))); showCooldown(); }
        else setMsg(`Wrong passcode${fails >= 3 ? ` (${5 - fails} ${5 - fails === 1 ? 'try' : 'tries'} before a pause)` : ''}`, true);
        return;
      }
      localStorage.removeItem(FAILS); localStorage.removeItem(UNTIL);
    }
  }

  async function createVault(pin) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    KEY = await deriveKey(pin, salt, ITER);
    S = freshState();
    await kvSet('meta', { v: 1, salt, iter: ITER, created: Date.now() });
    await save();
    try { await navigator.storage?.persist?.(); } catch (_) {}
    enterApp();
    toast('All set. Your data is encrypted on this phone.');
  }

  async function tryUnlock(pin, verifyOnly) {
    try {
      const meta = await kvGet('meta');
      const key = await deriveKey(pin, meta.salt, meta.iter);
      const box = await kvGet('state');
      const state = JSON.parse(dec.decode(await unseal(key, box, 'state')));
      if (verifyOnly) { hideLock(); lockState.then?.(); lockState.then = null; return true; }
      KEY = key; S = state;
      S.settings ||= { autoLock: 60 };
      try { await navigator.storage?.persist?.(); } catch (_) {}
      enterApp();
      return true;
    } catch (_) { return false; }
  }

  // Change passcode: re-encrypt everything under a new key.
  async function rekey(pin) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const newKey = await deriveKey(pin, salt, ITER);
    const keys = (await kvKeys()).filter(k => String(k).startsWith('img:'));
    const re = [];
    for (const k of keys) re.push([k, await seal(newKey, await unseal(KEY, await kvGet(k), k), k)]);
    const st = await seal(newKey, enc.encode(JSON.stringify(S)), 'state');
    await idb('readwrite', s => { for (const [k, v] of re) s.put(v, k); s.put(st, 'state'); s.put({ v: 1, salt, iter: ITER, created: Date.now() }, 'meta'); });
    KEY = newKey;
    hideLock(); toast('Passcode changed');
  }

  function showLock(mode, title, msg, note) {
    lockState.mode = mode; lockState.pin = ''; lockState.first = '';
    $('#lockTitle').textContent = title; setMsg(msg); $('#lockNote').textContent = note || '';
    drawDots(); padDisabled(false); $('#lock').hidden = false;
    if (mode === 'unlock' && lockedFor() > 0) showCooldown();
  }
  function hideLock() { $('#lock').hidden = true; }

  function lockNow() {
    // Throw away the key and all decrypted data by reloading the page.
    KEY = null; S = null;
    $('#cover').hidden = false;
    location.reload();
  }

  /* ======================= auto-lock & privacy cover ======================= */
  let hiddenAt = 0, idleT;
  const IDLE_MS = 5 * 60e3;
  function resetIdle() { clearTimeout(idleT); if (KEY) idleT = setTimeout(lockNow, IDLE_MS); }
  ['pointerdown', 'keydown', 'touchstart'].forEach(ev => document.addEventListener(ev, resetIdle, { passive: true }));
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      $('#cover').hidden = false; hiddenAt = Date.now();
      if (KEY && S.settings.autoLock === 0) lockNow();
    } else {
      if (KEY && Date.now() - hiddenAt >= S.settings.autoLock * 1000) lockNow();
      else $('#cover').hidden = true;
    }
  });
  window.addEventListener('pagehide', () => { $('#cover').hidden = false; });
  window.addEventListener('pageshow', e => { if (e.persisted && KEY) lockNow(); else if (!document.hidden) $('#cover').hidden = true; });

  /* ======================= app shell ======================= */
  let tab = 'home';
  let curMonth = monthOf(today());
  const filt = { card: '', cat: '', q: '' };

  function enterApp() {
    hideLock(); $('#app').hidden = false; $('#cover').hidden = true;
    render(true); resetIdle();
  }
  document.querySelectorAll('.tab').forEach(b => b.addEventListener('click', () => {
    if (tab !== b.dataset.tab) haptic();
    tab = b.dataset.tab; closeSwipe(); render(true); window.scrollTo(0, 0);
  }));
  $('#fab').addEventListener('click', () => { haptic(); openEntry(); });

  function render(anim) {
    if (!S) return;
    openSwipe = null;
    document.querySelectorAll('.tab').forEach(b => b.classList.toggle('on', b.dataset.tab === tab));
    const main = $('#main'); main.textContent = '';
    main.classList.remove('view-enter');
    if (anim) { void main.offsetWidth; main.classList.add('view-enter'); }
    main.append(...({ home: viewHome, activity: viewActivity, trends: viewTrends, goals: viewGoals }[tab])().flat(Infinity).filter(Boolean));
    animateIn(main);
  }

  function header(title, ...right) {
    return h('div', { class: 'head' }, h('h1', null, title), h('div', { class: 'row-btns' }, ...right));
  }
  const gearBtn = () => h('button', { class: 'icon-btn', 'aria-label': 'Settings', onclick: openSettings }, h('span', { class: 'ti ti-gear' }));
  const lockBtn = () => h('button', { class: 'icon-btn', 'aria-label': 'Lock now', onclick: lockNow }, h('span', { class: 'ti ti-lock' }));

  function monthNav(onChange) {
    const nowMk = monthOf(today());
    return h('div', { class: 'month-nav' },
      h('button', { 'aria-label': 'Previous month', onclick: () => { curMonth = addMonths(curMonth, -1); onChange(); } }, '‹'),
      h('span', { class: 'm' }, monthLabel(curMonth)),
      h('button', { 'aria-label': 'Next month', disabled: curMonth >= nowMk, onclick: () => { curMonth = addMonths(curMonth, 1); onChange(); } }, '›'));
  }

  function entryRow(e, bare) {
    const c = catOf(e.categoryId);
    return h('button', { class: 'item', onclick: bare ? null : () => openEntry(e) },
      h('span', { class: 'emo' }, c.emoji || '•'),
      h('span', { class: 'mid' },
        h('div', { class: 't1' }, e.merchant || c.name),
        h('div', { class: 't2' }, [c.name, cardOf(e.cardId).name, e.receiptId ? '🧾' : null].filter(Boolean).join(' · '))),
      h('span', { class: 'amt num' }, money(e.amount)));
  }

  function catBars(entries, limit) {
    const total = sum(entries);
    const by = new Map();
    for (const e of entries) by.set(e.categoryId, (by.get(e.categoryId) || 0) + e.amount);
    let rows = [...by.entries()].sort((a, b) => b[1] - a[1]);
    if (!rows.length) return [h('div', { class: 'empty' }, 'No spending yet')];
    if (limit) rows = rows.slice(0, limit);
    const max = rows[0][1];
    return rows.map(([id, amt]) => {
      const c = catOf(id);
      return h('div', { class: 'hbar' },
        h('div', { class: 'top' },
          h('span', null, `${c.emoji || ''} ${c.name}`),
          h('span', { class: 'amt num' }, money(amt), h('span', { class: 'pct' }, `${Math.round(amt / total * 100)}%`))),
        h('div', { class: 'track' }, h('div', { class: 'fill', 'data-w': `${(amt / max) * 100}%` })));
    });
  }

  /* ---------- Home ---------- */
  function viewHome() {
    const mk = monthOf(today());
    const cur = inMonth(mk);
    const total = sum(cur);
    const day = +today().slice(8);
    const lastSoFar = sum(inMonth(addMonths(mk, -1)).filter(e => +e.date.slice(8) <= day));
    let pace = 'Nothing logged last month to compare yet';
    if (lastSoFar > 0) {
      const d = total - lastSoFar;
      pace = d === 0 ? 'Right on pace with last month' : `${money(Math.abs(d))} ${d > 0 ? 'more' : 'less'} than this point last month`;
    }
    const recent = [...S.entries].sort((a, b) => b.date.localeCompare(a.date) || b.created - a.created).slice(0, 5);
    const goals = S.goals.filter(g => !g.done && g.track);
    const setAside = goals.reduce((a, g) => a + (g.saved || 0), 0);
    const picks = quickPicks();
    const tips = insights();
    const wk = recapWeekNow();
    const showRecap = wk && S.recapSeen !== wk && S.entries.some(e => e.date >= addDays(wk, -7) && e.date <= addDays(wk, 6));
    const hour = new Date().getHours();
    const hello = hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';

    return [
      h('div', { class: 'head' },
        h('div', null, h('div', { class: 'hello' }, hello), h('h1', null, 'Ledger')),
        h('div', { class: 'row-btns' }, lockBtn(), gearBtn())),
      h('div', { class: 'card hero' },
        h('div', { class: 'label' }, `Spent in ${monthLabel(mk, true)}`),
        countEl(total, 'home-total', 'big num'),
        h('div', { class: 'sub' }, pace),
        h('div', { class: 'tiles' }, S.cards.map(c => h('div', { class: 'tile' },
          h('div', { class: 't' }, c.name), countEl(sum(cur.filter(e => e.cardId === c.id)), 'card-' + c.id, 'v num'))))),
      showRecap ? h('button', { class: 'recap-banner', onclick: () => openRecap(wk) },
        h('span', { class: 'rb-e' }, '🗓️'),
        h('span', { class: 'rb-t' }, h('b', null, 'Your week in review'), h('small', null, `${fmtShort(wk)} – ${fmtShort(addDays(wk, 6))} · tap to see`)),
        h('span', { class: 'rb-go' }, '›')) : null,
      picks.length ? [
        h('div', { class: 'sec-title' }, 'Quick add'),
        h('div', { class: 'hscroll qchips' }, picks.map(q => quickChip(q, q => openEntry(null, q)))),
      ] : null,
      [
        h('div', { class: 'sec-title' }, 'Insights'),
        tips.length
          ? h('div', { class: 'hscroll insights' }, tips.map(x => h('div', { class: 'insight' }, h('span', { class: 'ie' }, x.e), h('b', null, x.t), h('small', null, x.s))))
          : h('div', { class: 'hscroll insights' }, h('div', { class: 'insight' }, h('span', { class: 'ie' }, '✨'), h('b', null, 'Insights show up as you log'), h('small', null, 'Add a few purchases and patterns will appear here'))),
      ],
      h('div', { class: 'card' },
        h('h2', null, 'Top categories', h('button', { class: 'link', onclick: () => { tab = 'trends'; curMonth = mk; render(true); } }, 'Trends')),
        catBars(cur, 4)),
      h('div', { class: 'card' },
        h('h2', null, 'Recent', h('button', { class: 'link', onclick: () => { tab = 'activity'; render(true); } }, 'See all')),
        recent.length ? h('div', { class: 'list flush' }, recent.map(e => entryRow(e)))
          : h('div', { class: 'empty' }, 'Tap + to log your first purchase')),
      goals.length ? h('div', { class: 'card tap', onclick: () => { tab = 'goals'; render(true); } },
        h('h2', null, 'Set aside', h('small', null, `${goals.length} goal${goals.length > 1 ? 's' : ''}`)),
        countEl(setAside, 'home-aside', 'mid-num num')) : null,
    ];
  }

  /* ---------- Activity ---------- */
  function viewActivity() {
    let list = inMonth(curMonth);
    if (filt.card) list = list.filter(e => e.cardId === filt.card);
    if (filt.cat) list = list.filter(e => e.categoryId === filt.cat);
    if (filt.q) { const q = filt.q.toLowerCase(); list = list.filter(e => (e.merchant + ' ' + (e.note || '')).toLowerCase().includes(q)); }
    list.sort((a, b) => b.date.localeCompare(a.date) || b.created - a.created);
    const groups = new Map();
    for (const e of list) { if (!groups.has(e.date)) groups.set(e.date, []); groups.get(e.date).push(e); }

    const sel = (val, opts, label, on) => h('select', { 'aria-label': label, onchange: e => { on(e.target.value); render(); } },
      h('option', { value: '' }, label), opts.map(o => h('option', { value: o.id, selected: o.id === val }, o.emoji ? `${o.emoji} ${o.name}` : o.name)));

    return [
      header('Activity', gearBtn()),
      monthNav(() => render(true)),
      h('div', { class: 'filters' },
        sel(filt.card, S.cards, 'All cards', v => { filt.card = v; }),
        sel(filt.cat, S.categories, 'All categories', v => { filt.cat = v; })),
      h('div', { class: 'field', style: { marginBottom: '4px' } },
        h('input', { type: 'search', placeholder: 'Search store or note', value: filt.q, autocomplete: 'off', autocorrect: 'off', spellcheck: 'false',
          onchange: e => { filt.q = e.target.value.trim(); render(); }, style: { paddingTop: '11px' } })),
      h('div', { class: 'day' }, h('span', null, `${list.length} item${list.length === 1 ? '' : 's'}${list.length ? ' · swipe left to edit or delete' : ''}`), h('span', { class: 'num' }, money(sum(list)))),
      list.length ? [...groups.entries()].map(([d, es]) => [
        h('div', { class: 'day' }, h('span', null, dayLabel(d)), h('span', { class: 'num' }, money(sum(es)))),
        h('div', { class: 'list' }, es.map(swipeRow)),
      ]) : h('div', { class: 'empty' }, 'Nothing here'),
    ];
  }

  /* ---------- Trends ---------- */
  let trendSel = null;
  function viewTrends() {
    const nowMk = monthOf(today());
    const cur = inMonth(curMonth);
    const prevMk = addMonths(curMonth, -1);
    const prev = inMonth(prevMk);
    const months = Array.from({ length: 6 }, (_, i) => addMonths(curMonth, i - 5));
    const totals = months.map(m => sum(inMonth(m)));
    const max = Math.max(1, ...totals);
    if (!trendSel || !months.includes(trendSel)) trendSel = curMonth;
    const selIdx = months.indexOf(trendSel);

    const ids = new Set([...cur, ...prev].map(e => e.categoryId));
    const rows = [...ids].map(id => ({ id, a: sum(cur.filter(e => e.categoryId === id)), b: sum(prev.filter(e => e.categoryId === id)) }))
      .sort((x, y) => y.a - x.a || y.b - x.b);
    const chg = (a, b) => {
      if (b === 0 && a === 0) return '—';
      if (b === 0) return 'new';
      const p = Math.round((a - b) / b * 100);
      return p === 0 ? '0%' : `${p > 0 ? '▲' : '▼'} ${Math.abs(p)}%`;
    };
    const curTotal = sum(cur), prevTotal = sum(prev);
    const rw = latestRecapWeek();

    return [
      header('Trends', gearBtn()),
      h('button', { class: 'recap-banner subtle', onclick: () => openRecap(rw) },
        h('span', { class: 'rb-e' }, '🗓️'),
        h('span', { class: 'rb-t' }, h('b', null, 'Weekly recap'), h('small', null, `${fmtShort(rw)} – ${fmtShort(addDays(rw, 6))}`)),
        h('span', { class: 'rb-go' }, '›')),
      monthNav(() => { trendSel = curMonth; render(true); }),
      h('div', { class: 'card' },
        h('h2', null, 'By category', countEl(curTotal, null, 'small-num num')),
        catBars(cur)),
      h('div', { class: 'card' },
        h('h2', null, 'Last 6 months', h('small', null, 'tap a bar')),
        h('div', { class: 'vsel' },
          h('span', { class: 'muted' }, monthLabel(trendSel)),
          countEl(totals[selIdx], 'trend-sel', 'v num')),
        h('div', { class: 'vbars', role: 'list' }, months.map((m, i) => h('button', {
          class: 'vcol' + (m === trendSel ? ' sel' : ''), role: 'listitem',
          'aria-label': `${monthLabel(m)}: ${money(totals[i])}`,
          onclick: () => { trendSel = m; haptic(); render(); },
        }, h('div', { class: 'vb', 'data-h': `${Math.max(2, totals[i] / max * 100)}%` })))),
        h('div', { class: 'baseline' }),
        h('div', { class: 'vlabels' }, months.map(m => h('span', { class: m === trendSel ? 'sel' : '' }, monthLabel(m, true))))),
      h('div', { class: 'card' },
        h('h2', null, `${monthLabel(curMonth, true)} vs ${monthLabel(prevMk, true)}`, curMonth === nowMk ? h('small', null, 'month in progress') : null),
        rows.length ? h('table', { class: 'cmp' },
          h('thead', null, h('tr', null, h('th', null, 'Category'), h('th', null, monthLabel(curMonth, true)), h('th', null, monthLabel(prevMk, true)), h('th', null, 'Change'))),
          h('tbody', null,
            rows.map(r => { const c = catOf(r.id); return h('tr', null, h('td', null, `${c.emoji || ''} ${c.name}`), h('td', { class: 'num' }, money(r.a)), h('td', { class: 'num muted' }, money(r.b)), h('td', { class: 'chg num' }, chg(r.a, r.b))); }),
            h('tr', null, h('td', null, h('b', null, 'Total')), h('td', { class: 'num' }, h('b', null, money(curTotal))), h('td', { class: 'num muted' }, money(prevTotal)), h('td', { class: 'chg num' }, chg(curTotal, prevTotal)))))
          : h('div', { class: 'empty' }, 'No spending in either month')),
    ];
  }

  /* ---------- Goals ---------- */
  function viewGoals() {
    const active = S.goals.filter(g => !g.done);
    const tracked = active.filter(g => g.track), reminders = active.filter(g => !g.track), done = S.goals.filter(g => g.done);
    const setAside = tracked.reduce((a, g) => a + (g.saved || 0), 0);

    const goalRow = g => {
      const pct = g.cost ? Math.min(100, Math.round((g.saved || 0) / g.cost * 100)) : 0;
      return h('div', { class: 'goal' },
        h('div', { class: 'g1' },
          h('button', { class: 'name', onclick: () => openGoal(g), style: { textAlign: 'left' } }, g.name),
          h('span', { class: 'num', style: { fontWeight: 650 } }, money(g.cost))),
        g.note ? h('div', { class: 'faint' }, g.note) : null,
        g.track ? [
          h('div', { class: 'g2' }, countEl(g.saved || 0, 'goal-' + g.id, 'num'), h('span', { class: 'num' }, pct >= 100 ? 'Ready ✓' : `${pct}% · ${money(Math.max(0, g.cost - (g.saved || 0)))} to go`)),
          h('div', { class: 'track' }, h('div', { class: 'fill', 'data-w': `${pct}%` })),
          h('div', { class: 'acts' },
            h('button', { class: 'pill pri', onclick: () => openMoney(g, 1) }, '+ Add money'),
            h('button', { class: 'pill', onclick: () => openMoney(g, -1) }, '− Take out'),
            h('button', { class: 'pill', onclick: () => openGoal(g) }, 'Edit')),
        ] : h('div', { class: 'acts' }, h('button', { class: 'pill', onclick: () => openGoal(g) }, 'Edit')),
      );
    };

    return [
      header('Goals', h('button', { class: 'btn-sm pri', onclick: () => openGoal() }, '+ New')),
      h('div', { class: 'card hero' },
        h('div', { class: 'label' }, 'Set aside so far'),
        countEl(setAside, 'goals-aside', 'big num'),
        h('div', { class: 'sub' }, tracked.length ? `across ${tracked.length} savings goal${tracked.length > 1 ? 's' : ''}` : 'Add a goal to start saving toward something')),
      h('div', { class: 'card' }, h('h2', null, 'Saving toward'),
        tracked.length ? tracked.map(goalRow) : h('div', { class: 'empty' }, 'Things you’re putting money aside for')),
      h('div', { class: 'card' }, h('h2', null, 'Future purchases', h('small', null, 'reminders')),
        reminders.length ? reminders.map(goalRow) : h('div', { class: 'empty' }, 'Things you want to buy someday, and what they cost')),
      done.length ? h('div', { class: 'card' }, h('h2', null, 'Bought ✓'),
        done.map(g => h('div', { class: 'goal' }, h('div', { class: 'g1' }, h('button', { class: 'name muted', onclick: () => openGoal(g) }, g.name), h('span', { class: 'num muted' }, money(g.cost)))))) : null,
    ];
  }

  /* ======================= sheets ======================= */
  let sheetCleanup = null;
  function openSheet(title, body, { right, onClose, cls } = {}) {
    closeSheet(true);
    const host = $('#sheetHost');
    const scrim = h('div', { class: 'scrim', onclick: () => closeSheet() });
    const sheet = h('div', { class: 'sheet' + (cls ? ' ' + cls : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      h('div', { class: 'grab' }),
      h('div', { class: 'sheet-head' }, h('button', { class: 'x', onclick: () => closeSheet() }, 'Cancel'), h('h2', null, title), right || h('span', { style: { width: '50px' } })),
      body);
    host.append(scrim, sheet);
    document.body.style.overflow = 'hidden';
    sheetCleanup = onClose || null;
    return sheet;
  }
  function closeSheet(instant) {
    const host = $('#sheetHost');
    const live = [...host.children].filter(el => !el.classList.contains('closing'));
    if (!live.length) { if (instant) host.textContent = ''; return; }
    const f = sheetCleanup; sheetCleanup = null;
    if (instant || RM.matches) live.forEach(el => el.remove());
    else { live.forEach(el => el.classList.add('closing')); setTimeout(() => live.forEach(el => el.remove()), 220); }
    document.body.style.overflow = '';
    f && f();
  }

  function field(label, input) { return h('div', { class: 'field' }, h('label', null, label), input); }
  function chips(items, selected, onPick) {
    const wrap = h('div', { class: 'chips' });
    const draw = () => {
      wrap.textContent = '';
      for (const it of items) wrap.append(h('button', { type: 'button', class: 'chip' + (it.id === selected ? ' on' : ''), onclick: () => { haptic(); selected = it.id; onPick(it.id); draw(); } }, it.emoji ? `${it.emoji} ${it.name}` : it.name));
    };
    draw();
    return Object.assign(wrap, { set: id => { selected = id; onPick(id); draw(); } });
  }

  /* ---------- Add / edit spending ---------- */
  function openEntry(existing, preset) {
    const e = existing ? { ...existing } : {
      id: uid(), amount: null, date: today(), merchant: preset ? preset.merchant : '', note: '',
      categoryId: preset ? preset.categoryId : (S.categories[0] || {}).id,
      cardId: preset ? preset.cardId : (lastCardId() || (S.cards[0] || {}).id), receiptId: null, created: Date.now(),
    };
    let pendingImg = null, removeImg = false;
    const urls = [];
    const track = u => { if (u) urls.push(u); return u; };

    const pad = amountPad(e.amount, !existing);
    const merchantIn = h('input', { placeholder: 'e.g. Wawa, Kroger', value: e.merchant || '', autocomplete: 'off', autocapitalize: 'words' });
    const dateIn = h('input', { type: 'date', value: e.date, max: today() });
    const noteIn = h('textarea', { placeholder: 'Optional', rows: 2 }, e.note || '');
    const catChips = chips(S.categories, e.categoryId, id => { e.categoryId = id; });
    const cardChips = chips(S.cards, e.cardId, id => { e.cardId = id; });

    // quick-repeat row (new entries only)
    const picks = existing ? [] : quickPicks(8);
    const qrow = picks.length ? h('div', { class: 'hscroll qchips in-sheet' }) : null;
    const drawQ = () => {
      if (!qrow) return;
      qrow.textContent = '';
      const cur = merchantIn.value.trim().toLowerCase();
      picks.forEach(q => qrow.append(quickChip(q, q => {
        merchantIn.value = q.merchant; catChips.set(q.categoryId); cardChips.set(q.cardId); drawQ(); pad.open();
      }, q.merchant.toLowerCase() === cur && e.categoryId === q.categoryId && e.cardId === q.cardId ? 'on' : '')));
    };
    drawQ();

    // receipt
    const fileIn = h('input', { type: 'file', accept: 'image/*', hidden: true, onchange: onFile });
    const receiptBox = h('div');
    const ocrNote = h('div', { class: 'ocr-note', hidden: true });
    const ocrBar = h('div', { class: 'ocr-bar', hidden: true }, h('div'));

    async function drawReceipt() {
      receiptBox.textContent = '';
      let url = null;
      if (pendingImg) url = track(URL.createObjectURL(pendingImg));
      else if (e.receiptId && !removeImg) url = track(await getImageURL(e.receiptId).catch(() => null));
      if (!url) {
        receiptBox.append(h('div', { class: 'receipt' },
          h('button', { type: 'button', class: 'btn-sm', onclick: () => fileIn.click() }, h('span', { class: 'ti ti-cam' }), 'Add receipt photo'),
          h('span', { class: 'faint' }, 'Optional')));
        return;
      }
      receiptBox.append(h('div', { class: 'receipt' },
        h('img', { class: 'thumb', src: url, alt: 'Receipt', onclick: () => viewImage(url) }),
        h('div', { style: { display: 'flex', flexDirection: 'column', gap: '8px', alignItems: 'flex-start' } },
          h('button', { type: 'button', class: 'btn-sm pri', onclick: readIt }, '✨ Read receipt for me'),
          h('div', { style: { display: 'flex', gap: '8px' } },
            h('button', { type: 'button', class: 'btn-sm', onclick: () => fileIn.click() }, 'Replace'),
            h('button', { type: 'button', class: 'btn-sm', onclick: () => { pendingImg = null; removeImg = true; drawReceipt(); } }, 'Remove')))));
    }

    async function onFile() {
      const f = fileIn.files && fileIn.files[0]; fileIn.value = '';
      if (!f) return;
      try { pendingImg = await cleanImage(f); removeImg = false; await drawReceipt(); }
      catch (err) { console.error(err); toast('Could not open that image'); }
    }

    async function readIt() {
      const blob = pendingImg || (e.receiptId && !removeImg ? await imageBlob(e.receiptId) : null);
      if (!blob) return;
      ocrNote.hidden = false; ocrBar.hidden = false; ocrNote.textContent = 'Reading receipt on your phone… (first time takes a bit longer)';
      const bar = ocrBar.firstChild; bar.style.width = '5%';
      try {
        const text = await runOCR(blob, p => { bar.style.width = `${Math.max(5, Math.round(p * 100))}%`; });
        const r = parseReceipt(text);
        const got = [];
        const flash = el => { const f = el.closest('.field'); f.classList.remove('filled'); void f.offsetWidth; f.classList.add('filled'); };
        if (r.total != null) { pad.value = (r.total / 100).toFixed(2); flash(pad.disp); got.push('total'); }
        if (r.date) { dateIn.value = r.date; flash(dateIn); got.push('date'); }
        if (r.merchant) { merchantIn.value = r.merchant; flash(merchantIn); got.push('store'); }
        if (r.category) { const c = S.categories.find(c => c.name.toLowerCase() === r.category); if (c) { catChips.set(c.id); got.push('category'); } }
        ocrNote.textContent = got.length ? `Filled in ${got.join(', ')}. Double-check before saving.` : "Couldn't make out the details. Type them in instead.";
        haptic();
      } catch (err) {
        console.error(err); ocrNote.textContent = 'Receipt reading failed on this device. You can still type it in.';
      } finally { ocrBar.hidden = true; }
    }

    async function doSave() {
      const amt = toCents(pad.value);
      if (!amt) { toast('Enter an amount'); pad.open(); return; }
      if (!e.cardId || !e.categoryId) { toast('Pick a category and card'); return; }
      e.amount = amt; e.merchant = merchantIn.value.trim(); e.note = noteIn.value.trim(); e.date = dateIn.value || today();
      const oldReceipt = existing ? existing.receiptId : null;
      if (pendingImg) { const rid = uid(); await putImage(rid, pendingImg); e.receiptId = rid; }
      else if (removeImg) e.receiptId = null;
      if (oldReceipt && oldReceipt !== e.receiptId) await kvDel('img:' + oldReceipt);
      const i = S.entries.findIndex(x => x.id === e.id);
      if (i >= 0) S.entries[i] = e; else S.entries.push(e);
      await save();
      closeSheet(); render(); celebrate();
      toast(existing ? 'Updated' : `Saved ${money(e.amount)}${e.merchant ? ' · ' + e.merchant : ''}`);
    }

    const body = h('div', null,
      qrow,
      h('div', { class: 'field amount-field' }, h('label', null, 'Amount'), pad.disp, pad.keys),
      field('Store / description', merchantIn),
      h('div', { class: 'field' }, h('label', null, 'Category'), catChips),
      h('div', { class: 'field' }, h('label', null, 'Card'), cardChips),
      field('Date', dateIn),
      h('div', { class: 'field' }, h('label', null, 'Receipt'), receiptBox, ocrBar, ocrNote, fileIn),
      field('Note', noteIn),
      existing ? h('button', { class: 'btn danger', onclick: () => { closeSheet(); deleteEntry(existing); } }, 'Delete entry') : null,
      h('div', { class: 'save-bar' }, h('button', { class: 'btn', onclick: doSave }, existing ? 'Save changes' : 'Save')));

    const sheet = openSheet(existing ? 'Edit' : 'New spending', body, { onClose: () => urls.forEach(u => URL.revokeObjectURL(u)) });
    // Typing in a text field hides the number pad so the phone keyboard has room.
    sheet.addEventListener('focusin', ev => { if (ev.target.matches('input, textarea, select')) pad.close(); });
    merchantIn.addEventListener('input', drawQ);
    drawReceipt();
  }
  function lastCardId() { const l = [...S.entries].sort((a, b) => b.created - a.created)[0]; return l && S.cards.some(c => c.id === l.cardId) ? l.cardId : null; }

  async function imageBlob(id) { const box = await kvGet('img:' + id); return box ? new Blob([await unseal(KEY, box, 'img:' + id)], { type: 'image/jpeg' }) : null; }

  // Re-draw the photo on a canvas: shrinks it and drops EXIF (GPS location, device info).
  async function cleanImage(file) {
    const url = URL.createObjectURL(file);
    try {
      const img = await new Promise((res, rej) => { const i = new Image(); i.onload = () => res(i); i.onerror = rej; i.src = url; });
      const max = 1800, w = img.naturalWidth, hh = img.naturalHeight, s = Math.min(1, max / Math.max(w, hh));
      const c = document.createElement('canvas'); c.width = Math.round(w * s); c.height = Math.round(hh * s);
      const ctx = c.getContext('2d'); ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, c.width, c.height); ctx.drawImage(img, 0, 0, c.width, c.height);
      return await new Promise((res, rej) => c.toBlob(b => b ? res(b) : rej(new Error('encode')), 'image/jpeg', 0.85));
    } finally { URL.revokeObjectURL(url); }
  }

  function viewImage(url) {
    const v = h('div', { class: 'viewer', onclick: () => v.remove() }, h('img', { src: url, alt: 'Receipt' }), h('button', null, 'Done'));
    document.body.append(v);
  }

  /* ---------- On-device receipt reading ---------- */
  let ocrWorker = null, ocrProgress = () => {};
  function loadScript(src) { return new Promise((res, rej) => { const s = h('script', { src }); s.onload = res; s.onerror = rej; document.head.append(s); }); }
  async function runOCR(blob, onProgress) {
    ocrProgress = onProgress;
    if (!window.Tesseract) await loadScript('vendor/tesseract/tesseract.min.js');
    if (!ocrWorker) {
      const abs = p => new URL(p, location.href).href;
      ocrWorker = await window.Tesseract.createWorker('eng', 1, {
        workerPath: abs('vendor/tesseract/worker.min.js'),
        corePath: abs('vendor/tesseract/core'),
        langPath: abs('vendor/tesseract/lang'),
        workerBlobURL: false, cacheMethod: 'none', gzip: true,
        logger: m => { if (m.status === 'recognizing text') ocrProgress(m.progress); },
      });
    }
    const { data } = await ocrWorker.recognize(blob);
    return data.text || '';
  }

  const CAT_WORDS = {
    gas: ['gallon', 'gal ', 'fuel', 'unleaded', 'regular', 'diesel', 'pump', 'shell', 'exxon', 'mobil', 'chevron', 'sunoco', 'speedway', 'citgo', 'marathon', 'valero', 'bp ', 'sheetz', 'wawa', 'quiktrip', 'racetrac', 'circle k'],
    groceries: ['grocery', 'produce', 'kroger', 'publix', 'aldi', 'whole foods', 'trader joe', 'safeway', 'food lion', 'wegmans', 'giant', 'stop & shop', 'shoprite', 'harris teeter', 'h-e-b', 'heb', 'meijer', 'sprouts', 'lidl', 'costco', 'sam\'s club', 'market'],
    'dining out': ['restaurant', 'grill', 'cafe', 'café', 'coffee', 'starbucks', 'dunkin', 'mcdonald', 'chick-fil-a', 'chipotle', 'pizza', 'taco', 'burger', 'wendy', 'subway', 'panera', 'server', 'table', 'gratuity', 'tip', 'kitchen', 'bar ', 'diner'],
    clothes: ['apparel', 'clothing', 'old navy', 'gap', 'h&m', 'zara', 'nike', 'adidas', 'tj maxx', 'marshalls', 'ross', 'uniqlo', 'nordstrom', 'macy', 'kohl', 'american eagle', 'shirt', 'jeans', 'dress', 'shoe'],
  };
  function parseReceipt(text) {
    const lines = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const amtRe = /\$?\s?(\d{1,5}(?:,\d{3})*[.,]\s?\d{2})(?!\d)/g;
    const amts = l => [...l.matchAll(amtRe)].map(m => Math.round(parseFloat(m[1].replace(/\s/g, '').replace(/,(?=\d{3}\b)/g, '').replace(',', '.')) * 100)).filter(n => n > 0 && n < 10000000);

    let total = null;
    const prio = [/grand\s*total/i, /(amount|balance|total)\s*due|amount\s*paid|you\s*paid/i, /\btota[l1]\b|\btotal/i];
    outer: for (const re of prio) {
      for (let i = lines.length - 1; i >= 0; i--) {
        const l = lines[i];
        if (!re.test(l)) continue;
        if (/sub\s*-?\s*tota|tax|sav(ed|ings)|discount|items?\s*sold|points/i.test(l) && !/grand/i.test(l)) continue;
        let a = amts(l);
        if (!a.length && lines[i + 1]) a = amts(lines[i + 1]);
        if (a.length) { total = a[a.length - 1]; break outer; }
      }
    }
    if (total == null) { const all = lines.flatMap(amts); if (all.length) total = Math.max(...all); }

    let date = null;
    const ok = (y, m, d) => { y = +y; m = +m; d = +d; if (y < 100) y += 2000; if (m < 1 || m > 12 || d < 1 || d > 31) return null; const s = `${y}-${pad2(m)}-${pad2(d)}`; return s <= today() && y >= 2000 ? s : null; };
    let m;
    if ((m = text.match(/\b(20\d{2})[-/.](\d{1,2})[-/.](\d{1,2})\b/))) date = ok(m[1], m[2], m[3]);
    if (!date && (m = text.match(/\b(\d{1,2})[/.-](\d{1,2})[/.-](\d{4}|\d{2})\b/))) date = ok(m[3], m[1], m[2]);
    if (!date && (m = text.match(/\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+(\d{1,2}),?\s+(20\d{2})/i)))
      date = ok(m[3], 'janfebmaraprmayjunjulaugsepoctnovdec'.indexOf(m[1].toLowerCase().slice(0, 3)) / 3 + 1, m[2]);

    let merchant = '';
    for (const l of lines.slice(0, 6)) {
      const letters = (l.match(/[a-z]/gi) || []).length;
      if (letters < 3 || letters / l.length < 0.6) continue;
      if (/receipt|welcome|thank|store\s*#|tel|phone|www|http|\.com|cashier|order/i.test(l)) continue;
      merchant = l.replace(/[^a-z0-9&'.\- ]/gi, '').replace(/\s+/g, ' ').trim().toLowerCase().replace(/\b[a-z]/g, c => c.toUpperCase()).slice(0, 40);
      break;
    }

    const low = ' ' + text.toLowerCase().replace(/\s+/g, ' ') + ' ';
    let category = null, best = 0;
    for (const [cat, words] of Object.entries(CAT_WORDS)) {
      const score = words.reduce((a, w) => a + (low.includes(w) ? 1 : 0), 0);
      if (score > best) { best = score; category = cat; }
    }
    return { total, date, merchant, category };
  }

  /* ---------- Goals sheets ---------- */
  function openGoal(existing) {
    const g = existing ? { ...existing } : { id: uid(), name: '', cost: null, saved: 0, track: true, note: '', done: false, created: Date.now() };
    const nameIn = h('input', { placeholder: 'e.g. New laptop, Trip to Miami', value: g.name, autocapitalize: 'sentences', autocomplete: 'off' });
    const costIn = h('input', { inputmode: 'decimal', placeholder: '$0.00', class: 'num', value: g.cost != null ? (g.cost / 100).toFixed(2) : '' });
    const savedIn = h('input', { inputmode: 'decimal', placeholder: '$0.00', class: 'num', value: g.saved ? (g.saved / 100).toFixed(2) : '' });
    const noteIn = h('input', { placeholder: 'Optional', value: g.note || '', autocomplete: 'off' });
    const savedField = field('Already saved', savedIn);
    const trackIn = h('input', { type: 'checkbox', checked: g.track, onchange: () => { savedField.hidden = !trackIn.checked; } });
    savedField.hidden = !g.track;

    async function doSave() {
      const name = nameIn.value.trim(), cost = toCents(costIn.value);
      if (!name) { toast('Give it a name'); return; }
      if (!cost) { toast('Enter what it costs'); return; }
      Object.assign(g, { name, cost, note: noteIn.value.trim(), track: trackIn.checked, saved: trackIn.checked ? (toCents(savedIn.value) || 0) : (g.saved || 0) });
      const i = S.goals.findIndex(x => x.id === g.id);
      if (i >= 0) S.goals[i] = g; else S.goals.push(g);
      await save(); closeSheet(); render();
    }
    const body = h('div', null,
      field('What is it?', nameIn),
      field('Cost', costIn),
      h('div', { class: 'field' }, h('div', { class: 'toggle-row' },
        h('div', null, h('div', { style: { fontWeight: 550 } }, 'Save toward it'), h('div', { class: 'faint' }, 'Off = just a reminder of the price')),
        h('label', { class: 'switch' }, trackIn, h('span')))),
      savedField,
      field('Note', noteIn),
      h('button', { class: 'btn', onclick: doSave }, existing ? 'Save changes' : 'Add goal'),
      existing ? h('button', { class: 'btn sec', onclick: async () => { const x = S.goals.find(x => x.id === g.id); x.done = !x.done; await save(); closeSheet(); render(); toast(x.done ? 'Nice! Marked as bought' : 'Moved back to goals'); } }, existing.done ? 'Move back to goals' : 'Mark as bought ✓') : null,
      existing ? h('button', { class: 'btn danger', onclick: async () => { if (!confirm(`Delete “${g.name}”?`)) return; S.goals = S.goals.filter(x => x.id !== g.id); await save(); closeSheet(); render(); } }, 'Delete goal') : null);
    openSheet(existing ? 'Edit goal' : 'New goal', body);
    if (!existing) setTimeout(() => nameIn.focus(), 250);
  }

  function openMoney(g, dir) {
    const pad = amountPad(null, true);
    const body = h('div', null,
      h('p', { class: 'muted', style: { margin: '0 4px 12px' } }, `${g.name}: ${money(g.saved || 0)} of ${money(g.cost)}`),
      h('div', { class: 'field amount-field' }, h('label', null, dir > 0 ? 'Add to savings' : 'Take out of savings'), pad.disp, pad.keys),
      h('div', { class: 'save-bar' }, h('button', { class: 'btn', onclick: async () => {
        const a = toCents(pad.value); if (!a) { toast('Enter an amount'); return; }
        const x = S.goals.find(x => x.id === g.id);
        const before = x.saved || 0;
        x.saved = Math.max(0, before + dir * a);
        await save(); closeSheet(); render(); celebrate();
        toast(x.saved >= x.cost && before < x.cost ? `🎉 You've saved enough for ${x.name}!` : `${money(x.saved)} saved toward ${x.name}`);
      } }, dir > 0 ? 'Add' : 'Take out')));
    openSheet(dir > 0 ? 'Add money' : 'Take out', body);
  }

  /* ---------- Settings ---------- */
  function openSettings() {
    const listEditor = (title, items, kind) => {
      const wrap = h('div', { class: 'field set-list' });
      const draw = () => {
        wrap.textContent = '';
        for (const it of items) {
          const used = S.entries.some(e => (kind === 'card' ? e.cardId : e.categoryId) === it.id);
          wrap.append(h('div', { class: 'srow' },
            kind === 'cat' ? h('input', { class: 'emo-in', value: it.emoji || '', 'aria-label': 'Emoji', maxlength: 8, onchange: ev => { it.emoji = ev.target.value.trim(); save(); } }) : null,
            h('input', { value: it.name, 'aria-label': 'Name', autocomplete: 'off', onchange: ev => { const v = ev.target.value.trim(); if (v) { it.name = v; save(); } else ev.target.value = it.name; } }),
            h('button', { class: 'rm', onclick: () => {
              if (used) { toast(`Used by past entries — rename it instead`); return; }
              if (items.length <= 1) { toast('Keep at least one'); return; }
              items.splice(items.indexOf(it), 1); save(); draw();
            } }, 'Remove')));
        }
        wrap.append(h('div', { class: 'srow' }, h('button', { class: 'link', onclick: () => {
          items.push(kind === 'cat' ? { id: uid(), name: 'New category', emoji: '🏷️' } : { id: uid(), name: 'New card' }); save(); draw();
          const ins = wrap.querySelectorAll('input:not(.emo-in)'); const last = ins[ins.length - 1]; last.focus(); last.select();
        } }, kind === 'cat' ? '+ Add category' : '+ Add card')));
      };
      draw();
      return [h('div', { class: 'sec-title' }, title), wrap];
    };

    const lockSel = h('select', { 'aria-label': 'Auto-lock', onchange: ev => { S.settings.autoLock = +ev.target.value; save(); } },
      [[0, 'Immediately'], [60, 'After 1 minute'], [300, 'After 5 minutes']].map(([v, l]) => h('option', { value: v, selected: S.settings.autoLock === v }, l)));

    const body = h('div', null,
      listEditor('Cards', S.cards, 'card'),
      h('p', { class: 'faint', style: { margin: '-4px 4px 0' } }, 'Use nicknames only — never type card numbers here.'),
      listEditor('Categories', S.categories, 'cat'),
      h('div', { class: 'sec-title' }, 'Security'),
      h('div', { class: 'field' }, h('label', null, 'Lock when I leave the app'), lockSel),
      h('button', { class: 'btn sec', onclick: () => { closeSheet(); changePasscode(); } }, 'Change passcode'),
      h('button', { class: 'btn sec', onclick: lockNow }, 'Lock now'),
      h('div', { class: 'field', style: { marginTop: '12px' } }, h('div', { class: 'info' },
        '🔒 Everything here is encrypted on this phone with your passcode and never leaves it — no accounts, no servers, no tracking. Receipts are read on the phone itself.',
        h('br'), h('br'),
        '⚠️ There’s no way to recover a forgotten passcode, and no backups. Deleting the app from your home screen also deletes its data.')),
      h('button', { class: 'btn danger', onclick: eraseAll }, 'Erase all data'),
      h('p', { class: 'faint', style: { textAlign: 'center' } }, `${S.entries.length} entries · ${S.goals.length} goals`));
    openSheet('Settings', body);
  }

  function changePasscode() {
    lockState.then = () => {
      showLock('change1', 'New passcode', 'Enter a new 6-digit passcode', 'Avoid easy ones like 123456 or your birthday.');
    };
    showLock('verify', 'Change passcode', 'Enter your current passcode');
    $('#lockNote').textContent = '';
    // allow backing out
    const pad = $('#pad'); const cancel = pad.lastElementChild.previousElementSibling.previousElementSibling;
    if (cancel && cancel.tagName === 'SPAN') cancel.replaceWith(h('button', { class: 'ghost', onclick: () => { lockState.then = null; hideLock(); buildPad(); } }, 'Cancel'));
  }

  async function eraseAll() {
    const typed = prompt('This permanently deletes everything in Ledger and can’t be undone.\n\nType ERASE to confirm.');
    if (typed !== 'ERASE') { if (typed != null) toast('Not erased'); return; }
    await saving; KEY = null; S = null;
    await kvClear(); localStorage.clear();
    location.reload();
  }

  /* ======================= start ======================= */
  async function start() {
    buildPad();
    if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
    let meta = null;
    try { meta = await kvGet('meta'); } catch (e) { console.error(e); }
    if (!meta) showLock('setup1', 'Welcome to Ledger', 'Create a 6-digit passcode',
      'Your passcode encrypts everything on this phone. If you forget it, the data can’t be recovered — by anyone.');
    else showLock('unlock', 'Ledger', 'Enter your passcode');
  }
  // Wrap setup-confirm / change flows so the "change" path returns to the app afterwards.
  const _hide = hideLock;
  hideLock = function () { _hide(); buildPad(); };
  start();
})();
