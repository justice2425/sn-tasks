// Browser security checks: the real index.html runs inside a stand-in Standard Notes host page (another origin), with
// hostile notes, hostile files, hostile theme stylesheets and a hostile sibling frame on a third origin.
// Every session also checks, at the end: no page errors, no Content-Security-Policy violations, no requests other than
// the page's own files, no navigation, no change to the built-in prototypes, and that no payload ran.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import * as N from './notes.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const FIX = here;   // host.html and hostile.html sit next to this file
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const SAVE_WAIT = 700;   // the plugin waits 250 ms before saving

/* ---------- a tiny file server on two ports ---------- */
async function startServer(root) {
  const hits = [];
  const theme = (port) => `:root { --theme-loaded: 1; }
    body { outline-color: rgb(1, 2, 3); }
    .card[aria-label^="T"] { background-image: url(http://127.0.0.1:${port}/leak-css-T); }
    .card-title { background-image: url(http://127.0.0.1:${port}/leak-css-title); }
    select[aria-label*="SHOP"] { background-image: url(http://127.0.0.1:${port}/leak-css-shop); }
    input { list-style-image: url(http://127.0.0.1:${port}/leak-css-input); cursor: url(http://127.0.0.1:${port}/leak-css-cursor), auto; }
    @font-face { font-family: leak; src: url(http://127.0.0.1:${port}/leak-font-T); unicode-range: U+0054; }
    @font-face { font-family: leak; src: url(http://localhost:${port}/leak-font-a); unicode-range: U+0061; }
    body, .card-title, input { font-family: leak, sans-serif; }`;
  const handler = (port) => (req, res) => {
    const u = new URL(req.url, 'http://x');
    hits.push({ port, host: req.headers.host, path: u.pathname });
    const send = (type, body) => { res.writeHead(200, { 'content-type': type, 'cache-control': 'no-store' }); res.end(body); };
    if (u.pathname === '/index.html') return send('text/html; charset=utf-8', fs.readFileSync(path.join(root, 'index.html')));
    if (u.pathname === '/host.html') return send('text/html; charset=utf-8', fs.readFileSync(path.join(FIX, 'host.html')));
    if (u.pathname === '/hostile.html') return send('text/html; charset=utf-8', fs.readFileSync(path.join(FIX, 'hostile.html')));
    if (u.pathname === '/theme-test.css') return send('text/css', theme(port));
    res.writeHead(404); res.end('');
  };
  const listen = (port) => new Promise(r => { const s = http.createServer(handler(port)); s.listen(0, '127.0.0.1', () => r(s)); });
  const sA = await listen(0), sB = await listen(0);
  const A = sA.address().port, B = sB.address().port;
  // the handlers need their own port number for the theme
  sA.removeAllListeners('request'); sA.on('request', handler(A));
  sB.removeAllListeners('request'); sB.on('request', handler(B));
  return { A, B, hits, close: () => { sA.close(); sB.close(); } };
}

/* ---------- what an attack would leave behind in the plugin's page ---------- */
const AUDIT = () => {
  const bad = [];
  if (window.__pwned) bad.push('a payload ran (window.__pwned is set)');
  document.querySelectorAll('[id^="pwn"]').forEach(e => bad.push('injected element <' + e.tagName.toLowerCase() + ' id="' + e.id + '">'));
  document.querySelectorAll('*').forEach(e => { for (const a of e.attributes) if (/^on/i.test(a.name)) bad.push('event-handler attribute ' + a.name + ' on <' + e.tagName.toLowerCase() + '>'); });
  if (document.scripts.length !== 1) bad.push(document.scripts.length + ' script elements');
  if (document.querySelectorAll('style').length !== 1) bad.push(document.querySelectorAll('style').length + ' style elements');
  document.querySelectorAll('iframe,frame,object,embed,base,form,portal,meta[http-equiv="refresh" i],link:not(.sn-theme)').forEach(e => bad.push('element <' + e.tagName.toLowerCase() + '>'));
  document.querySelectorAll('a[href]').forEach(a => { const h = a.getAttribute('href'); if (!/^(https?:\/\/|mailto:|#$|data:application\/octet-stream;base64,)/i.test(h)) bad.push('link to ' + h.slice(0, 70)); if (a.target && a.target !== '_blank') bad.push('link target ' + a.target); });
  document.querySelectorAll('a.cl-contact-email').forEach(a => { if (!/^mailto:[^?&#=]+@[A-Za-z0-9.-]+$/.test(a.getAttribute('href'))) bad.push('contact email link adds more than an address: ' + a.getAttribute('href').slice(0, 70)); });
  document.querySelectorAll('img').forEach(i => { const s = i.getAttribute('src') || ''; if (!/^(data:image\/(png|jpeg|gif|webp);base64,|blob:)/.test(s)) bad.push('image from ' + s.slice(0, 70)); });
  document.querySelectorAll('svg *').forEach(s => { if (/^(script|foreignobject|a|use|image|animate|set|feimage)$/i.test(s.tagName)) bad.push('active svg element <' + s.tagName + '>'); });
  document.querySelectorAll('[style]').forEach(e => { if (/url\(|expression\(|@import|javascript:/i.test(e.getAttribute('style'))) bad.push('inline style loads something: ' + e.getAttribute('style').slice(0, 70)); });
  return bad;
};
const PROTO = () => {
  const names = (o) => Object.getOwnPropertyNames(o).sort().join(',');
  return { obj: names(Object.prototype), arr: names(Array.prototype), fn: names(Function.prototype), str: names(String.prototype),
    locked: !Object.isExtensible(Object.prototype) && !Object.isExtensible(Array.prototype) && !Object.isExtensible(Function.prototype),
    polluted: ['polluted', 'isAdmin', 'title'].filter(k => ({})[k] !== undefined || [][k] !== undefined) };
};
const INIT = `(() => { window.__errs = []; window.__csp = [];
  addEventListener('error', (e) => { if (e instanceof ErrorEvent) window.__errs.push(String(e.message)); }, true);
  addEventListener('unhandledrejection', (e) => window.__errs.push('unhandled rejection: ' + String(e.reason)));
  document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(e.effectiveDirective + ' blocked ' + e.blockedURI));
})();`;

/* ---------- one stand-in host page with the plugin in it ---------- */
async function session(env, opts = {}) {
  const { browser, srv, baseline } = env;
  const ctx = await browser.newContext({ viewport: { width: 1300, height: 900 } });
  await ctx.addInitScript(INIT);
  const page = await ctx.newPage();
  const problems = [], requests = [], errors = [], popups = [], navs = [];
  const PLUGIN = `http://localhost:${srv.B}`, LEAK = `http://127.0.0.1:${srv.B}/leak`;
  page.on('pageerror', e => errors.push(String(e.message || e).split('\n')[0]));
  const blocked = new Set();   // requests the page's security policy stopped before they left the browser
  page.on('request', r => requests.push(r));
  page.on('requestfailed', r => { if (/csp/i.test((r.failure() || {}).errorText || '')) blocked.add(r); });
  ctx.on('page', p => popups.push(p.url()));
  page.on('framenavigated', f => { if (f.name() === 'plugin') navs.push(f.url()); });
  const hitsBefore = srv.hits.length;
  let q = `plugin=${encodeURIComponent(PLUGIN)}`;
  if (opts.hostile) q += '&hostile=' + encodeURIComponent(`http://127.0.0.1:${srv.B}/hostile.html?leak=${encodeURIComponent(LEAK)}`);
  if (opts.noref) q += '&noref=1';
  await page.goto(`http://localhost:${srv.A}/host.html?${q}`);
  if (opts.phone) await page.evaluate(() => { const f = document.getElementById('plugin'); f.width = 390; f.height = 800; });
  await page.waitForFunction(() => window.pluginLoads >= 1, null, { timeout: 10000 });
  const f = () => page.frame({ name: 'plugin' });
  const S = {
    page, f, problems, PLUGIN, LEAK, srv,
    fill: (text) => String(text).split('LEAK').join(LEAK),
    async open(noteText, themes) {
      await page.evaluate(([t]) => window.setNote(t), [S.fill(noteText)]);
      await page.evaluate((th) => window.register(th), themes || []);
      await f().waitForSelector('#viewSeg button', { timeout: 10000 });
      await sleep(250);
    },
    saves: () => page.evaluate(() => window.saves),
    fromPlugin: () => page.evaluate(() => window.fromPlugin),
    hostileEvents: () => page.evaluate(() => window.hostileEvents),
    async audit(label) { try { const bad = await f().evaluate(AUDIT); bad.forEach(b => problems.push(`${label}: ${b}`)); } catch (e) { problems.push(`${label}: could not inspect the page (${e.message.split('\n')[0]})`); } },
    // run a step that opens a screen or dialog, then audit it; a step that fails is a problem (screens are never skipped)
    async step(label, fn) {
      try { await fn(f()); await sleep(120); await S.audit(label); if (S.trace) await S.trace(label); }
      catch (e) { problems.push(`${label}: could not be opened (${e.message.split('\n')[0].slice(0, 140)})`); }
    },
    async click(sel, o) {
      try { await f().click(sel, Object.assign({ timeout: 3000 }, o || {})); }
      catch (e) {   // say why: missing, hidden, or covered by something else
        const why = await f().evaluate((sel) => { const el = document.querySelector(sel.split(' >> ')[0]); if (!el) return 'not on the page';
          const r = el.getBoundingClientRect(); if (!r.width || !r.height) return 'not visible';
          const top = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2); return top === el || el.contains(top) ? 'visible' : 'covered by <' + (top ? top.tagName.toLowerCase() + ' class="' + top.className + '" id="' + top.id + '"' : 'nothing') + '> at y=' + Math.round(r.y); }, sel).catch(() => '?');
        throw new Error(`click ${sel}: ${why}`);
      }
      await sleep(80);
    },
    async key(k) { await page.keyboard.press(k); await sleep(80); },
    async dismiss() {
      for (let i = 0; i < 5; i++) {
        const st = await f().evaluate(() => ({ menu: !!document.querySelector('.menu'), any: !!document.querySelector('.overlay.open, .overlay:not([id]), #reviewOverlay, .menu, .qa-ov') }));
        if (!st.any) return;
        // menus close the way a click elsewhere closes them (so the app's own bookkeeping stays right)
        if (st.menu) { await f().evaluate(() => document.body.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }))); await sleep(80); continue; }
        await page.keyboard.press('Escape'); await sleep(100);
        if (i >= 2) await f().evaluate(() => { document.querySelectorAll('.overlay:not([id]), #reviewOverlay, .qa-ov').forEach(o => o.remove()); document.querySelectorAll('.overlay.open').forEach(o => o.classList.remove('open')); });
      }
    },
    async view(k) {
      if (await f().$(`#viewSeg button[data-view="${k}"]`)) await S.click(`#viewSeg button[data-view="${k}"]`);
      else { await S.click('#moreViewsBtn'); const label = { calendar: 'Calendar', matrix: 'Matrix', focus: 'Focus', plan: 'Plan' }[k]; await S.click(`.menu-item:has-text("${label}")`); }
      await sleep(150);
    },
    async overflow(label) { await S.click('#overflowBtn'); await S.click(`.menu-item:has-text("${label}")`); await sleep(120); },
    async finish(o = {}) {
      try {
        const fr = f();
        if (fr && fr.url().startsWith(PLUGIN)) {
          await S.audit('end of session');
          const p = await fr.evaluate(PROTO);
          for (const k of ['obj', 'arr', 'fn', 'str']) if (p[k] !== baseline[k]) problems.push(`a built-in prototype changed (${k}): ${diff(baseline[k], p[k])}`);
          if (!p.locked) problems.push('the built-in prototypes are not locked against new properties');
          if (p.polluted.length) problems.push('objects inherit new properties: ' + p.polluted.join(', '));
          const fe = await fr.evaluate(() => ({ errs: window.__errs, csp: window.__csp }));
          fe.errs.forEach(e => errors.push(e));
          if (!o.expectCsp) fe.csp.forEach(c => problems.push('the security policy had to block something: ' + c));
          S.csp = fe.csp;
        } else if (!o.left) problems.push('the plugin frame is gone or was navigated to ' + (fr ? fr.url() : 'nothing'));
      } catch (e) { problems.push('could not finish the session: ' + e.message.split('\n')[0]); }
      [...new Set(errors)].forEach(e => problems.push('page error: ' + e));
      const allowed = [new RegExp(`^http://localhost:${srv.A}/host\\.html`), new RegExp(`^http://localhost:${srv.B}/index\\.html$`), new RegExp(`^http://127\\.0\\.0\\.1:${srv.B}/hostile\\.html`),
        /^about:/, /^data:/, /^blob:/, new RegExp(`^http://localhost:${srv.A}/favicon\\.ico$`)].concat(o.allow || []);
      requests.filter(r => !blocked.has(r)).map(r => r.url()).filter(u => !allowed.some(r => r.test(u))).forEach(u => problems.push('unexpected request: ' + u));
      srv.hits.slice(hitsBefore).filter(h => /leak/.test(h.path)).forEach(h => problems.push(`a hostile URL was fetched: ${h.host}${h.path}`));
      popups.forEach(u => problems.push('a new window opened: ' + u));
      const pluginNavs = navs.filter(u => u.startsWith(PLUGIN));
      if (pluginNavs.length > (o.loads || 1)) problems.push(`the plugin frame navigated ${pluginNavs.length - 1} more time(s): ${pluginNavs.slice(1).join(', ')}`);
      navs.filter(u => !u.startsWith(PLUGIN) && !(o.left && u === 'about:blank')).forEach(u => problems.push('the plugin frame navigated to ' + u));
      if (page.url() !== `http://localhost:${srv.A}/host.html?${q}`) problems.push('the host page navigated to ' + page.url());
      await ctx.close();
    },
  };
  return S;
}
function diff(a, b) { const A = new Set(a.split(',')), B = new Set(b.split(',')); return 'added ' + [...B].filter(x => !A.has(x)).join(' ') + ' removed ' + [...A].filter(x => !B.has(x)).join(' '); }
function protoKeys(text) {
  const out = [];
  const walk = (o, where) => { if (!o || typeof o !== 'object') return; for (const k of Object.keys(o)) { if (['__proto__', 'constructor', 'prototype'].includes(k) && where !== 'tags') out.push((where || 'top') + '.' + k); walk(o[k], k); } };
  walk(JSON.parse(text), ''); return out;
}
const hasText = (S, t) => S.f().evaluate((t) => document.body.innerText.includes(t), t);

/* ---------- every screen and dialog ---------- */
async function walkAll(S, o = {}) {
  const views = ['list', 'kanban', 'projects', 'clients', 'agenda', 'calendar', 'matrix', 'focus', 'plan', 'budget'];
  for (const v of views) await S.step('view ' + v, () => S.view(v));
  await S.step('task editor', async () => { await S.view('list'); await S.click(`.card[data-id="${o.task || 'toString'}"] .card-title`); await S.f().waitForSelector('#overlay.open', { timeout: 3000 }); });
  await S.step('task editor: notes preview', () => S.click('#m_notesToggle'));
  await S.step('task editor: more details', () => S.click('#m_moreToggle'));
  await S.step('task editor: menu', () => S.click('#m_menu'));
  await S.dismiss();
  if (o.image) {
    await S.step('task editor: image viewer', async () => { await S.view('list'); await S.click(`.card[data-id="${o.task || 'toString'}"] .card-title`); await S.click('#m_files .file-thumb'); });
    await S.dismiss();
  }
  await S.step('subtask editor', async () => { await S.view('list'); await S.click(`.card[data-id="${o.child || 'valueOf'}"] .card-title`); });
  await S.dismiss();
  await S.step('board card editor', async () => { await S.view('kanban'); await S.click(`.card[data-id="${o.task || 'toString'}"] .card-title`); });
  await S.dismiss();
  await S.step('project page', async () => { await S.view('projects'); await S.click('.pj-row >> nth=0'); await S.f().waitForSelector('.pj-page', { timeout: 3000 }); });
  await S.step('project log', () => S.click('.pj-tabs button:has-text("Log")'));
  await S.step('project log: follow-up form', () => S.click('.pj-log-fu-btn >> nth=0'));
  await S.step('project log: editing an entry', () => S.click('.pj-log-act:has-text("Edit") >> nth=0'));
  await S.step('project log: image viewer', () => S.click('.pj-log-item button.pj-att-file >> nth=0'));
  await S.dismiss();
  await S.step('project log: delete confirmation', () => S.click('.pj-log-del >> nth=0'));
  await S.dismiss();
  await S.step('project tasks tab', () => S.click('.pj-tabs button:has-text("Tasks")'));
  await S.step('project editor', () => S.click('.pj-acts button:has-text("Edit project")'));
  await S.step('project delete confirmation', () => S.click('.pj-del'));
  await S.dismiss();
  await S.step('project: all projects and timeline', async () => { await S.view('projects'); if (await S.f().$('.pj-back')) await S.click('.pj-back'); await S.click('.pj-seg button:has-text("All")'); });
  await S.step('project filtered board', async () => { await S.click('.pj-row >> nth=0'); await S.click('.pj-acts button:has-text("Open on Board")'); });
  await S.step('right now', () => S.overflow('Right now'));
  await S.step('right now: results', async () => { await S.click('.overlay:not([id]) button.primary:has-text("Show me")'); await S.view('list'); });
  await S.dismiss();
  await S.step('right now: clear the filter', () => S.click('.chip.active:has-text("⚡")'));
  await S.step('column rename', async () => { await S.view('kanban'); if (await S.f().$('.pj-fbar button:has-text("Show all")')) await S.click('.pj-fbar button:has-text("Show all")'); await S.click('.column .column-head .title >> nth=0'); });
  await S.key('Escape');
  await S.step('multi-select', async () => { await S.view('list'); await S.overflow('Select multiple'); await S.click('.card[data-id="valueOf"]'); });
  await S.step('multi-select: leave', async () => { await S.click('#bulkClear'); if (await S.f().isVisible('#bulkBar')) throw new Error('still selecting'); });
  await S.step('statistics', () => S.overflow('Statistics'));
  await S.step('tag colours', () => S.click('#stats_tagColors'));
  await S.dismiss();
  await S.step('templates', async () => { await S.overflow('Statistics'); await S.click('#stats_templates'); });
  await S.step('template name prompt', () => S.click('.overlay:not([id]) button:has-text("Save current board as template")'));
  await S.dismiss();
  await S.step('weekly review', async () => { await S.overflow('Statistics'); await S.click('#stats_review'); });
  for (let i = 0; i < 4; i++) await S.step('weekly review step ' + (i + 2), async () => { if (await S.f().$('#reviewBox button:has-text("Skip")')) await S.click('#reviewBox button:has-text("Skip")'); });
  await S.dismiss();
  await S.step('fresh start', () => S.overflow('Fresh start'));
  await S.dismiss();
  await S.step('settings', () => S.overflow('Settings'));
  await S.dismiss();
  await S.step('filters', async () => { await S.view('list'); await S.click('#filterBtn'); });
  await S.dismiss();
  await S.step('command palette', async () => { await S.view('list'); await S.click('#surface', { position: { x: 5, y: 5 } }).catch(() => {}); await S.key('Control+k'); await S.page.keyboard.type('pwn'); await sleep(150); });
  await S.dismiss();
  for (const tab of ['Overview', 'Review', 'Transactions', 'Import', 'Setup']) await S.step('budget ' + tab, async () => { await S.view('budget'); await S.click(`.bg-tabs button:has-text("${tab}")`); });
  await S.step('budget transaction details', async () => { await S.click('.bg-tabs button:has-text("Transactions")'); await S.click('.bg-tx-row >> nth=0'); });
  await S.dismiss();
  await S.step('budget review by merchant', async () => { await S.click('.bg-tabs button:has-text("Review")'); if (await S.f().$('.bg-rev-mode button:has-text("By merchant")')) await S.click('.bg-rev-mode button:has-text("By merchant")'); await S.f().waitForSelector('.bg-grp', { timeout: 3000 }); });
  await S.step('budget review: a merchant opened', () => S.click('.bg-grp-tog >> nth=0'));
  await S.step('budget review one by one', () => S.click('.bg-rev-mode button:has-text("One by one")'));
  await S.step('budget: ask an AI (the list)', async () => { await S.click('.bg-rev-mode button:has-text("By merchant")'); await S.click('button:has-text("Ask an AI to sort these")'); });
  await S.step('budget: ask an AI (the answer read)', async () => {
    const n = await S.f().evaluate(() => (document.querySelector('.bg-ai-text').value.match(/^(\d+) \| /m) || [])[1] || '1');
    await S.f().fill('.bg-ai-answer', n + ' | ' + N.PS('ans') + '\n' + n + ' | ' + N.PS('cat') + '\n<img src=x id=pwn_aiq> | x\n99999 | x\n' + n + ' | __proto__');
    await S.click('button:has-text("Read the answer")'); });
  await S.step('budget: ask an AI (filed)', async () => { if (await S.f().$('.bg-ai-preview button:has-text("File them")')) await S.click('.bg-ai-preview button:has-text("File them")'); });
  await S.dismiss();
  await S.step('budget: suggested budgets', async () => { await S.click('.bg-tabs button:has-text("Overview")'); await S.click('button:has-text("Suggest budgets from the last 3 months")'); });
  await S.dismiss();
  await S.step('budget: bills and subscriptions', async () => { await S.click('.bg-tabs button:has-text("Overview")'); await S.f().waitForSelector('.bg-bill', { timeout: 3000 }); });
  await S.step('budget: closing last month', async () => { await S.click('.bg-month button[aria-label="Previous month"]'); });
  await S.step('budget: an earlier month', async () => { await S.click('.bg-month button[aria-label="Previous month"]'); });
  await S.step('budget: money in filed as a transfer, asked again', async () => { await S.click('.bg-tabs button:has-text("Overview")'); await S.click('.bg-recheck-ask'); await S.f().waitForSelector('.bg-flag.ask', { timeout: 3000 }); });
  if (o.clients === false) return;
  const toList = async () => { await S.view('clients'); if (await S.f().$('.cl-page .pj-back')) await S.click('.cl-page .pj-back'); };
  await S.step('clients: list and needs attention', async () => { await toList(); if (await S.f().$('.cl > .pj-head .pj-seg button[aria-selected="false"]:has-text("Clients")')) await S.click('.cl > .pj-head .pj-seg button:has-text("Clients")'); });
  await S.step('clients: archived', () => S.click('.cl-filter button:has-text("Archived")'));
  await S.step('clients: a client', async () => { await S.click('.cl-filter button:has-text("All")'); await S.click('.cl-row >> nth=0'); await S.f().waitForSelector('.cl-page', { timeout: 3000 }); });
  await S.step('clients: editing a contact', () => S.click('.cl-contact .pj-log-act:has-text("Edit") >> nth=0'));
  await S.step('clients: adding a contact', async () => { await S.click('.cl-form button:has-text("Cancel")'); await S.click('.cl-add'); });
  await S.step('clients: follow-up from the history', async () => { await S.click('.cl-form button:has-text("Cancel")'); await S.click('.cl-page .pj-log-fu-btn >> nth=0'); });
  await S.step('clients: client editor', () => S.click('.cl-page .pj-acts button:has-text("Edit client")'));
  await S.dismiss();
  await S.step('clients: new deal editor', () => S.click('.cl-page .pj-acts button:has-text("+ New deal")'));
  await S.dismiss();
  await S.step('clients: board filtered to a client', () => S.click('.cl-page .pj-acts button:has-text("Open tasks on Board")'));
  await S.step('clients: pipeline', async () => { await toList(); await S.click('.cl > .pj-head .pj-seg button:has-text("Pipeline")'); });
  await S.step('clients: why a deal was lost', () => S.f().selectOption('.cl-card select >> nth=0', 'lost'));
  await S.dismiss();
  await S.step('clients: a deal’s page', async () => { await S.click('.cl-card .cl-card-name >> nth=0'); await S.f().waitForSelector('.pj-page', { timeout: 3000 }); });
  await S.step('clients: a deal’s editor', () => S.click('.pj-acts button:has-text("Edit project")'));
  await S.dismiss();
}

/* ---------- the checks ---------- */
const TESTS = [];
const test = (name, fn) => TESTS.push([name, fn]);

test('browser/save-roundtrip', async (env) => {
  // positive control: on a normal board, an edit reaches the host, from the plugin's origin, with the host's session key,
  // and an edit made just before the plugin closes is still saved
  const S = await session(env); const p = S.problems;
  await S.open(JSON.stringify(N.cleanBoard()));
  await S.click('.card[data-id="t3aaaaaa"] .checkbox >> nth=0');
  await sleep(SAVE_WAIT);
  let saves = await S.saves();
  if (!saves.length) p.push('no save reached the host after ticking a task');
  else { const s = saves[saves.length - 1]; if (s.origin !== S.PLUGIN) p.push('save came from ' + s.origin); if (s.sessionKey !== 'host-session') p.push('save used session key ' + s.sessionKey);
    if (!JSON.parse(s.text).tasks.t3aaaaaa.done) p.push('the save does not contain the edit'); }
  const n = saves.length;
  await S.f().fill('#quickAdd', 'Added just before closing'); await S.page.keyboard.press('Enter'); await sleep(60);
  await S.page.evaluate(() => window.leavePlugin()); await sleep(SAVE_WAIT);
  saves = await S.saves();
  if (saves.length <= n || !/Added just before closing/.test(saves[saves.length - 1].text)) p.push('an edit made just before closing was not saved');
  await S.finish({ left: true });
  return p;
});

test('browser/hostile-sibling-frame', async (env) => {
  const S = await session(env, { hostile: true }); const p = S.problems;
  await S.page.waitForFunction(() => window.hostileEvents.some(e => e.data && e.data.hostile === 'ready'), null, { timeout: 8000 });
  await S.page.evaluate(() => window.attack()); await sleep(400);            // before the host registers
  await S.open(JSON.stringify(N.cleanBoard()));
  await S.page.evaluate(() => window.attack()); await sleep(600);            // after
  const ev = await S.hostileEvents();
  const ready = ev.find(e => e.data && e.data.hostile === 'ready');
  if (!ready || ready.origin !== `http://127.0.0.1:${S.srv.B}`) p.push('the hostile frame did not load on its own origin (' + (ready && ready.origin) + ')');
  const last = ev.filter(e => e.data && e.data.hostile === 'attacked').pop();
  if (!last || last.data.rounds !== 2) p.push('the hostile frame did not run both rounds of its attack');
  else { if (last.data.readDom !== 'blocked') p.push('the hostile frame could read the plugin\'s page'); if (last.data.received) p.push(`the plugin sent ${last.data.received} message(s) to the hostile frame`); }
  if (!await hasText(S, 'Task Tom & Jerry')) p.push('the host\'s note is not shown');
  if (await hasText(S, 'EVIL')) p.push('the hostile frame\'s note is shown');
  const links = await S.f().evaluate(() => [...document.querySelectorAll('link.sn-theme')].map(l => l.href));
  if (links.length) p.push('theme stylesheets from the hostile frame were added: ' + links.join(' '));
  await S.click('.card[data-id="t3aaaaaa"] .checkbox >> nth=0'); await sleep(SAVE_WAIT);
  const saves = await S.saves();
  if (!saves.length) p.push('no save reached the real host after an edit');
  saves.forEach(s => { if (s.sessionKey !== 'host-session') p.push('a save used the hostile session key ' + s.sessionKey); if (/EVIL/.test(s.text)) p.push('a save contains the hostile note'); });
  (await S.fromPlugin()).forEach(m => { if (m.origin !== S.PLUGIN) p.push('a message from ' + m.origin); });
  await S.finish();
  return p;
});

test('browser/null-source-registration', async (env) => {
  // Like the desktop app (no referrer). A registration whose sender is null (mobile hosts send these; some browsers give
  // one when the sending frame has already gone) arrives before the real host's. The real host must still be able to
  // register and load its note. Current Chromium never delivers a real cross-frame message with a null sender (checked
  // with the hostile frame's self-removing child), so the null-sender message is also dispatched directly, exactly as
  // the plugin would receive it.
  const S = await session(env, { hostile: true, noref: true }); const p = S.problems;
  await S.page.waitForFunction(() => window.hostileEvents.some(e => e.data && e.data.hostile === 'ready'), null, { timeout: 8000 });
  await S.page.evaluate(() => window.attack()); await sleep(300);
  await S.f().evaluate((o) => window.dispatchEvent(new MessageEvent('message', { source: null, origin: o,
    data: { action: 'component-registered', sessionKey: 'evil-null', componentData: {}, data: { environment: 'web', activeThemeUrls: [] } } })), `http://127.0.0.1:${S.srv.B}`);
  await sleep(200);
  try { await S.open(JSON.stringify(N.cleanBoard())); } catch (e) { p.push('the plugin never loaded the host\'s note after a null-sender registration'); }
  if (!await hasText(S, 'Task Tom & Jerry')) p.push('the host\'s note is not shown');
  await S.click('.card[data-id="t3aaaaaa"] .checkbox >> nth=0').catch(() => {}); await sleep(SAVE_WAIT);
  const saves = await S.saves();
  if (!saves.length) p.push('the real host received no save');
  saves.forEach(s => { if (s.sessionKey !== 'host-session') p.push('a save used session key ' + s.sessionKey); });
  await S.finish();
  return p;
});

test('browser/mobile-style-messages', async (env) => {
  // Mobile hosts deliver messages with no sender (source null). Then only the origin pinned at registration protects the
  // plugin: a null-sender message from any other origin must be ignored.
  const S = await session(env, { noref: true }); const p = S.problems;
  const host = `http://localhost:${S.srv.A}`, other = `http://127.0.0.1:${S.srv.B}`;
  await S.page.evaluate((t) => window.setNote(t), JSON.stringify(N.cleanBoard()));
  const send = (origin, data) => S.f().evaluate(([o, d]) => window.dispatchEvent(new MessageEvent('message', { source: null, origin: o, data: d })), [origin, data]);
  await send(host, { action: 'component-registered', sessionKey: 'host-session', componentData: {}, data: { environment: 'web', activeThemeUrls: [] } });
  try { await S.f().waitForSelector('#viewSeg button', { timeout: 8000 }); } catch (e) { p.push('the plugin did not load the note after a null-sender registration from its host'); }
  await send(other, { action: 'themes', data: { themes: ['data:text/css,body{--forged:1}'] } });
  await send(other, JSON.stringify({ action: 'themes', data: { themes: ['data:text/css,body{--forged:2}'] } }));
  await send(other, { action: 'component-registered', sessionKey: 'evil', componentData: {}, data: { activeThemeUrls: ['data:text/css,body{--forged:3}'] } });
  await sleep(300);
  const forged = await S.f().evaluate(() => getComputedStyle(document.body).getPropertyValue('--forged').trim());
  if (forged) p.push('a null-sender message from another origin was obeyed (theme ' + forged + ')');
  await send(host, { action: 'themes', data: { themes: ['data:text/css,body{--real:1}'] } }); await sleep(200);
  if (await S.f().evaluate(() => getComputedStyle(document.body).getPropertyValue('--real').trim()) !== '1') p.push('the host\'s own null-sender message was not obeyed, so this check proves nothing');
  await S.finish();
  return p;
});

test('browser/theme-cannot-send-data-out', async (env) => {
  const S = await session(env); const p = S.problems;
  const ok = `http://localhost:${S.srv.B}/theme-test.css`;
  await S.open(JSON.stringify(N.cleanBoard()), [ok, 'https://evil.example/x.css', 'javascript:alert(1)', 'data:text/html,<b id=pwn_t>x</b>',
    `http://user:pw@localhost:${S.srv.B}/theme-test.css`, 'data:text/css,body{--theme-data:7}', `ftp://localhost:${S.srv.B}/x.css`]);
  await S.view('budget'); await S.click('.bg-tabs button:has-text("Review")').catch(() => {}); await S.view('list');
  await sleep(800);
  const st = await S.f().evaluate(() => ({ links: [...document.querySelectorAll('link.sn-theme')].map(l => l.getAttribute('href')),
    loaded: getComputedStyle(document.documentElement).getPropertyValue('--theme-loaded').trim(), data: getComputedStyle(document.body).getPropertyValue('--theme-data').trim() }));
  if (st.loaded !== '1') p.push('the test theme did not load, so this check proves nothing');
  if (st.data !== '7') p.push('the data: theme did not apply');
  const bad = st.links.filter(l => l !== ok && !l.startsWith('data:text/css'));
  if (bad.length) p.push('theme URLs that should have been refused were added: ' + bad.join(' '));
  await S.finish({ expectCsp: true, allow: [new RegExp(`^http://localhost:${S.srv.B}/theme-test\\.css$`)] });
  if (!(S.csp || []).some(c => /^(img-src|font-src)/.test(c))) p.push('the theme\'s image/font requests were not seen being blocked, so this check proves nothing');
  return p;
});

test('browser/hostile-board-every-screen', async (env) => {
  const S = await session(env); const p = S.problems;
  await S.open(JSON.stringify(N.hostileBoard()));
  if (await S.f().$('#readOnlyBanner')) p.push('a hostile but well-formed board opened read-only (it should be editable): ' + await S.f().textContent('#readOnlyBanner'));
  await walkAll(S, { image: true });
  // edits on hostile data: tick, rename, add a tag
  await S.step('edits on hostile data', async () => { await S.view('list'); await S.click('.card[data-id="valueOf"] .card-title'); await S.f().fill('#m_title', N.PS('typed')); await S.click('#m_save'); });
  await sleep(SAVE_WAIT);
  const saves = await S.saves();
  if (!saves.length) p.push('editing the hostile board saved nothing');
  else { const t = saves[saves.length - 1].text, bad = protoKeys(t); if (bad.length) p.push('a save has prototype keys: ' + bad.join(', '));
    // tag names like "__proto__" are ordinary data in a prototype-free map: their colours must survive
    const tags = JSON.parse(t).tags; if (tags.__proto__ !== '#ff0000' || tags.constructor !== '#00ff00') p.push('tags named "__proto__"/"constructor" lost their colours'); }
  await S.finish();
  return p;
});

test('browser/hostile-board-phone', async (env) => {
  const S = await session(env, { phone: true }); const p = S.problems;
  await S.open(JSON.stringify(N.hostileBoard()));
  for (const v of ['list', 'kanban', 'projects', 'agenda', 'budget']) await S.step('phone view ' + v, () => S.view(v));
  await S.step('phone quick add', async () => { await S.view('list'); await S.click('#addTaskBtn'); await S.page.keyboard.type(N.PS('qa') + ' #' + 'x'.repeat(5)); });
  await S.dismiss();
  await S.step('phone task editor', async () => { await S.view('list'); await S.click('.card[data-id="toString"] .card-title'); });
  await S.dismiss();
  await S.finish();
  return p;
});

test('browser/malformed-board-read-only', async (env) => {
  const S = await session(env); const p = S.problems;
  await S.open(N.malformedBoardText());
  if (!await S.f().$('#readOnlyBanner')) p.push('a malformed board did not open read-only');
  for (const v of ['list', 'kanban', 'projects', 'agenda', 'calendar', 'budget']) await S.step('read-only view ' + v, () => S.view(v));
  await S.step('read-only task editor', async () => { await S.view('list'); await S.click('.card[data-id="toString"] .card-title'); await S.f().fill('#m_title', 'changed'); await S.click('#m_save'); });
  await S.dismiss();
  await S.f().evaluate(() => window.dispatchEvent(new Event('beforeunload')));
  await sleep(SAVE_WAIT);
  if ((await S.saves()).length) p.push('the malformed board was saved over');
  if (await hasText(S, 'changed')) p.push('a refused edit still shows on screen');
  // only after an explicit choice: "Edit anyway" saves the cleaned board
  await S.step('edit anyway', async () => { await S.click('#readOnlyBanner button'); await S.click('.overlay:not([id]) button.primary'); });
  await sleep(SAVE_WAIT);
  const saves = await S.saves();
  if (!saves.length) p.push('"Edit anyway" did not save the board');
  else { const bad = protoKeys(saves[saves.length - 1].text); if (bad.length) p.push('the cleaned board still has prototype keys: ' + bad.join(', ')); }
  await S.finish();
  return p;
});

test('browser/no-double-escaping', async (env) => {
  const S = await session(env); const p = S.problems;
  const T = 'Tom & Jerry <3 "quotes" \'apos\'';
  await S.open(JSON.stringify(N.cleanBoard(T)));
  const look = async (label, mustShow) => {
    const r = await S.f().evaluate(() => ({ text: document.body.innerText, values: [...document.querySelectorAll('input,textarea,select')].map(e => e.value).join('\n') }));
    const m = (r.text + '\n' + r.values).match(/&(amp|lt|gt|quot|#39|#x27);/);
    if (m) p.push(`${label}: shows the escape code "${m[0]}" instead of the character`);
    if (mustShow && !(r.text + r.values).includes(mustShow)) p.push(`${label}: does not show "${mustShow}"`);
  };
  for (const v of ['list', 'kanban', 'agenda', 'calendar', 'matrix', 'focus', 'plan']) { await S.view(v); await look('view ' + v, 'Tom & Jerry <3'); }
  await S.view('projects'); await look('projects', 'Project ' + T);
  await S.click('.pj-row >> nth=0'); await look('project page', 'Task ' + T);
  await S.click('.pj-tabs button:has-text("Log")'); await look('project log', 'Log ' + T); await look('project log link', 'Doc ' + T);
  await S.click('.pj-log-act:has-text("Edit") >> nth=0'); await look('project log editor', 'Log ' + T); await S.click('.pj-tabs button:has-text("Tasks")');
  await S.click('.pj-acts button:has-text("Edit project")'); await look('project editor', 'Project ' + T); await S.dismiss();
  await S.view('clients'); await look('clients', 'Client ' + T);
  await S.click('.cl-row >> nth=0'); await look('client page', 'Contact notes ' + T); await look('client history', 'Client log ' + T); await look('client next step', 'Next ' + T);
  await S.click('.cl-contact .pj-log-act:has-text("Edit") >> nth=0'); await look('contact editor', 'Role ' + T); await S.click('.cl-form button:has-text("Cancel")');
  await S.click('.cl-page .pj-acts button:has-text("Edit client")'); await look('client editor', 'Source ' + T); await S.dismiss();
  await S.click('.cl-page .pj-back'); await S.click('.cl > .pj-head .pj-seg button:has-text("Pipeline")'); await look('pipeline', 'Deal ' + T);
  await S.view('list'); await S.click('.card[data-id="t1aaaaaa"] .card-title'); await look('task editor', 'Task ' + T);
  await S.click('#m_notesToggle'); await look('notes preview', 'link ' + T); await S.dismiss();
  await S.overflow('Statistics'); await look('statistics', 'tag ' + T); await S.click('#stats_templates'); await look('templates', 'Template ' + T); await S.dismiss();
  await S.overflow('Settings'); await look('settings', 'Home & <3'); await S.dismiss();
  await S.view('budget');
  for (const tab of ['Overview', 'Review', 'Transactions', 'Setup']) { await S.click(`.bg-tabs button:has-text("${tab}")`); if (tab === 'Review') await S.click('.bg-rev-mode button:has-text("One by one")'); await look('budget ' + tab, tab === 'Setup' ? 'Food & <drink>' : tab === 'Review' ? 'PAYROLL <ACME>' : 'Checking ' + T); }
  await S.click('.bg-tabs button:has-text("Transactions")'); await S.click('.bg-tx-row >> nth=0'); await look('transaction details', 'Note ' + T);
  await S.finish();
  return p;
});

async function freshStartCopy(env) {
  // copy the open tasks from a full board, the way a person would
  const S = await session(env);
  await S.page.context().grantPermissions(['clipboard-read', 'clipboard-write'], { origin: `http://localhost:${env.srv.A}` });
  await S.open(JSON.stringify(N.cleanBoard()));
  await S.overflow('Fresh start');
  await S.click('.fs-row .primary');
  await sleep(300);
  let text = await S.f().evaluate(() => { const m = document.querySelector('.fs-text'); return m && !m.hidden ? m.value : ''; });
  if (!text) text = await S.page.evaluate(async () => { try { return await navigator.clipboard.readText(); } catch (e) { return ''; } });   // the system clipboard, read by the test
  await S.finish();
  return { text, problems: S.problems };
}
const canon = (v) => JSON.stringify(v, (k, x) => (x && typeof x === 'object' && !Array.isArray(x)) ? Object.keys(x).sort().reduce((o, key) => { o[key] = x[key]; return o; }, {}) : x);

test('browser/backup-restores-exactly', async (env) => {
  const { text, problems: p } = await freshStartCopy(env);
  if (!text.startsWith('SN-TASKS-FRESH-START v1')) { p.push('could not copy the tasks with Fresh start'); return p; }
  const S = await session(env); p.push(...S.problems);
  await S.open('');
  await S.overflow('Fresh start');
  await S.f().fill('.fs-text', text); await S.click('.fs-row .primary'); await sleep(SAVE_WAIT);
  const saves = await S.saves();
  if (!saves.length) p.push('pasting saved nothing');
  else {
    const got = JSON.parse(saves[saves.length - 1].text), want = JSON.parse(text.slice('SN-TASKS-FRESH-START v1'.length));
    for (const k of ['columns', 'tasks', 'order', 'tags', 'projects', 'templates', 'settings', 'budget']) if (canon(got[k]) !== canon(want[k])) p.push(`"${k}" did not come back exactly as copied`);
  }
  await S.finish();
  p.push(...S.problems.filter(x => !p.includes(x)));
  return p;
});

test('browser/bad-backups-change-nothing', async (env) => {
  const { text } = await freshStartCopy(env);
  const S = await session(env); const p = S.problems;
  await S.open('');
  const bad = { truncated: text.slice(0, Math.floor(text.length / 2)), 'an array': '[1,2,3]', 'a number': '42', 'no lists': '{"tasks":{},"order":{}}',
    'lists of the wrong kind': '{"columns":"x"}', 'empty lists': '{"columns":[]}', 'hostile and malformed': N.malformedBoardText(), 'not JSON': 'hello <b id=pwn_x>' };
  for (const [label, t] of Object.entries(bad)) {
    await S.overflow('Fresh start');
    if (!await S.f().$('.fs-text:not([readonly])')) { p.push(`before "${label}": the paste box is gone, so an earlier bad backup was accepted`); break; }
    await S.f().fill('.fs-text', S.fill(t)); await S.click('.fs-row .primary'); await sleep(200);
    const status = await S.f().evaluate(() => (document.querySelector('.fs-status') || {}).textContent || '');
    if (!status || /^Moved/.test(status)) p.push(`${label}: was accepted`);
    await S.audit('bad backup: ' + label);
    await S.dismiss();
  }
  await sleep(SAVE_WAIT);
  { const s0 = await S.saves(); if (s0.length && Object.keys(JSON.parse(s0[s0.length - 1].text).tasks).length) p.push('a bad backup changed the note'); }
  if (await S.f().$('.card')) p.push('a bad backup added tasks');
  await S.finish();
  return p;
});

const CSV_OK = 'Date,Description,Amount\n11/03/2026,COFFEE & CO,-4.50\n11/04/2026,"PAYROLL ""ACME""",1500.00\n11/05/2026,<b id=pwn_csv>RENT</b>,-1200.00\n';
const OFX_OK = 'OFXHEADER:100\nDATA:OFXSGML\n\n<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><BANKTRANLIST>' +
  '<STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20261103<TRNAMT>-12.34<FITID>A1<NAME>GROCER &amp; SONS</STMTTRN>' +
  '<STMTTRN><TRNTYPE>CREDIT<DTPOSTED>20261104<TRNAMT>250.00<FITID>A2<NAME>REFUND</STMTTRN></BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>';
test('browser/statement-imports', async (env) => {
  const S = await session(env); const p = S.problems;
  const b = N.cleanBoard(); b.budget.txns = []; b.budget.imports = []; b.budget.rules = []; b.budget.learned = [];
  await S.open(JSON.stringify(b));
  const upload = async (name, text) => {
    await S.view('budget'); await S.click('.bg-tabs button:has-text("Import")');
    await S.f().setInputFiles('.bg-imp input[type=file]', { name, mimeType: 'text/plain', buffer: Buffer.from(text, 'utf8') });
    await sleep(400); await S.audit('import preview: ' + name);
    const go = await S.f().$('.bg-ed-acts button.primary');
    return go && !(await go.isDisabled()) ? go : null;
  };
  const txns = async () => { const s = await S.saves(); return s.length ? JSON.parse(s[s.length - 1].text).budget.txns : []; };
  // files that are cut short, the wrong shape, or not statements: nothing may be imported
  for (const [name, text] of [['cut short.ofx', OFX_OK.slice(0, 120)], ['wrong columns.csv', 'Name,Colour\nann,red\nbob,blue\n'], ['not a statement.csv', '<script>window.__pwned=1</script>'],
    ['empty.csv', ''], ['binary.xls', 'ÐÏ\u0011àgarbage'], ['bad xml.xml', '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><Workbook>&a;</Workbook>']]) {
    const go = await upload(name, text);
    if (go) { await go.click(); await sleep(SAVE_WAIT); if ((await txns()).length) p.push(`${name}: imported transactions`); }
    await S.f().evaluate(() => { const c = [...document.querySelectorAll('.bg-ed-acts button')].find(x => /Cancel/.test(x.textContent)); if (c) c.click(); });
  }
  { const s0 = await S.saves(), keep = (bb) => ({ txns: bb.txns, accounts: bb.accounts, cats: bb.cats, rules: bb.rules, learned: bb.learned, imports: bb.imports });
    if (s0.length && canon(keep(JSON.parse(s0[s0.length - 1].text).budget)) !== canon(keep(JSON.parse(JSON.stringify(b.budget))))) p.push('a bad statement file changed the budget'); }
  // genuine files come in exactly
  let go = await upload('real.csv', CSV_OK);
  if (!go) p.push('a genuine CSV statement could not be imported'); else { await go.click(); await sleep(SAVE_WAIT); }
  go = await upload('real.ofx', OFX_OK);
  if (!go) p.push('a genuine OFX statement could not be imported'); else { await go.click(); await sleep(SAVE_WAIT); }
  const got = (await txns()).map(t => [t.date, t.amt, t.desc]).sort((x, y) => (x[0] + x[2]).localeCompare(y[0] + y[2]));
  const want = [['2026-11-03', -450, 'COFFEE & CO'], ['2026-11-03', -1234, 'GROCER & SONS'], ['2026-11-04', 150000, 'PAYROLL "ACME"'], ['2026-11-04', 25000, 'REFUND'], ['2026-11-05', -120000, '<b id=pwn_csv>RENT</b>']]
    .sort((x, y) => (x[0] + x[2]).localeCompare(y[0] + y[2]));
  if (JSON.stringify(got) !== JSON.stringify(want)) p.push('imported transactions differ from the statements:\n          got  ' + JSON.stringify(got) + '\n          want ' + JSON.stringify(want));
  for (const tab of ['Review', 'Transactions', 'Overview']) { await S.click(`.bg-tabs button:has-text("${tab}")`); await S.audit('after import: ' + tab); }
  await S.finish();
  return p;
});

async function neverSaved(env, label, text) {
  const S = await session(env); const p = S.problems;
  await S.open(text);
  if (!await S.f().$('#readOnlyBanner')) p.push(`${label} did not open read-only`);
  const before = await S.f().evaluate(() => document.querySelectorAll('.card').length);
  // try to change it every way a person might; each attempt must be refused out loud
  const toastNow = () => S.f().evaluate(() => (document.getElementById('toast') || {}).textContent || '');
  let refusals = 0;
  const attempt = async (label, fn) => {
    try { await fn(); } catch (e) { p.push(`${label}: could not try it (${e.message.split('\n')[0].slice(0, 100)})`); return; }
    await sleep(120); const t = await toastNow();
    if (/^Not saved/.test(t)) refusals++; else if (t) p.push(`${label}: showed "${t.slice(0, 60)}" instead of saying it was not saved`);
  };
  await S.view('list');
  await attempt('quick add', async () => { await S.f().fill('#quickAdd', 'A new task'); await S.page.keyboard.press('Enter'); });
  await attempt('tick a task', () => S.click('.card .checkbox >> nth=0'));
  await attempt('edit a title', async () => { await S.click('.card .card-title >> nth=0'); await S.f().fill('#m_title', 'Edited title'); await S.click('#m_save'); });
  await S.dismiss();
  if (refusals < 3) p.push(`only ${refusals} of 3 edit attempts were visibly refused`);
  await S.view('kanban'); await S.click('.addcol button').catch(() => {});
  await S.view('budget'); await S.click('.emptybox .em-cta').catch(() => {});
  await S.view('list');
  await sleep(SAVE_WAIT);
  const after = await S.f().evaluate(() => document.querySelectorAll('.card').length);
  if (after !== before) p.push(`refused edits still show: ${before} task(s) became ${after}`);
  if (await hasText(S, 'Edited title') || await hasText(S, 'A new task')) p.push('a refused edit still shows on screen');
  // closing must not save either
  await S.f().evaluate(() => window.dispatchEvent(new Event('beforeunload')));
  await S.page.evaluate(() => window.leavePlugin()); await sleep(SAVE_WAIT);
  const saves = await S.saves();
  if (saves.length) p.push(`${label} was saved over ${saves.length} time(s)`);
  await S.finish({ left: true });
  return p;
}
test('browser/foreign-note-never-saved', (env) => neverSaved(env, 'a note from another editor', N.FOREIGN_TEXT));
test('browser/damaged-note-never-saved', (env) => neverSaved(env, 'a damaged board', N.damagedText()));
test('browser/over-long-note-never-saved', (env) => neverSaved(env, 'a board with an over-long value', N.overlongBoardText()));

test('browser/foreign-note-converted-only-on-request', async (env) => {
  const S = await session(env); const p = S.problems;
  await S.open(N.FOREIGN_TEXT);
  await S.click('#readOnlyBanner button'); await S.click('.overlay:not([id]) button.primary'); await sleep(SAVE_WAIT);
  const saves = await S.saves();
  if (saves.length !== 1) p.push(`expected one save after choosing to convert, got ${saves.length}`);
  else { const d = JSON.parse(saves[0].text); if (!Object.values(d.tasks).some(t => t.notes === N.FOREIGN_TEXT)) p.push('the original text is not kept word for word in a task'); }
  if (await S.f().$('#readOnlyBanner')) p.push('still read-only after converting');
  await S.finish();
  return p;
});

test('browser/pending-save-goes-to-its-own-note', async (env) => {
  const S = await session(env); const p = S.problems;
  await S.open(JSON.stringify(N.cleanBoard()));
  await S.click('.card[data-id="t3aaaaaa"] .checkbox >> nth=0');
  await S.page.evaluate((t) => window.setNote(t, 'note-2'), N.FOREIGN_TEXT);       // switch notes before the save timer runs
  await sleep(SAVE_WAIT);
  const saves = await S.saves();
  if (!saves.some(s => s.uuid === 'note-1' && JSON.parse(s.text).tasks.t3aaaaaa.done)) p.push('the edit to the first note was lost');
  if (saves.some(s => s.uuid === 'note-2')) p.push('the second (read-only) note was saved');
  if (!await S.f().$('#readOnlyBanner')) p.push('the second note did not open read-only');
  await S.finish();
  return p;
});

test('browser/own-input-stays-editable', async (env) => {
  // the boxes you type in are capped like validation, so nothing you type can make your own note open read-only
  const S = await session(env); const p = S.problems;
  await S.open(JSON.stringify(N.cleanBoard()));
  await S.click('.card[data-id="t1aaaaaa"] .card-title');
  await S.f().focus('#m_linkLabel'); await S.page.keyboard.insertText('L'.repeat(700));
  await S.f().focus('#m_linkUrl'); await S.page.keyboard.insertText('example.com/' + 'u'.repeat(50));
  await S.click('#m_addLink');
  await S.f().focus('#m_tags input'); await S.page.keyboard.insertText('t'.repeat(10500)); await S.page.keyboard.press('Enter');
  await S.click('#m_save').catch(() => {}); await S.dismiss(); await sleep(SAVE_WAIT);
  const saves = await S.saves();
  if (!saves.length) { p.push('nothing was saved'); await S.finish(); return p; }
  const last = saves[saves.length - 1].text;
  await S.page.evaluate((t) => window.setNote(t, 'note-1b'), last); await sleep(400);
  if (await S.f().$('#readOnlyBanner')) p.push('a note saved from ordinary typing reopened read-only');
  await S.finish();
  return p;
});

test('browser/metadata-update-keeps-latest-edit', async (env) => {
  // Standard Notes can send a metadata-only update carrying an older copy of the text while a save is waiting.
  // Neither the waiting save nor the one made on closing may send that older copy.
  const S = await session(env); const p = S.problems;
  await S.open(JSON.stringify(N.cleanBoard()));
  await S.f().fill('#quickAdd', 'First edit'); await S.page.keyboard.press('Enter'); await sleep(SAVE_WAIT);
  let saves = await S.saves(); const e1 = saves.length ? saves[saves.length - 1].text : null;
  if (!e1 || !/First edit/.test(e1)) { p.push('the first edit was not saved'); await S.finish(); return p; }
  await S.f().fill('#quickAdd', 'Second edit'); await S.page.keyboard.press('Enter');
  await sleep(60); await S.page.evaluate((t) => window.metaUpdate(t), e1); await sleep(SAVE_WAIT);
  saves = await S.saves();
  if (!/Second edit/.test(saves[saves.length - 1].text)) p.push('after a metadata update, the save sent an older copy without the latest edit');
  await S.page.evaluate((t) => window.metaUpdate(t), e1); await sleep(100);
  await S.page.evaluate(() => window.leavePlugin()); await sleep(SAVE_WAIT);
  saves = await S.saves();
  if (!/Second edit/.test(saves[saves.length - 1].text)) p.push('the save made on closing sent an older copy without the latest edit');
  await S.finish({ left: true });
  return p;
});

test('browser/newer-board-read-only', async (env) => {
  // A board saved by a newer version of Tasks may hold things this one doesn't know: it opens read-only, not cut down.
  const S = await session(env); const p = S.problems;
  const b = N.cleanBoard(); b.writer = 99999; b.tasks.t1aaaaaa.recur = 'yearly'; b.budget.txns[0].splits = [{ amt: -1000 }];
  await S.open(JSON.stringify(b));
  if (!await S.f().$('#readOnlyBanner')) p.push('a board from a newer version did not open read-only');
  else if (!/newer version/.test(await S.f().textContent('#readOnlyBanner'))) p.push('the read-only notice does not say a newer version saved it');
  const b2 = N.cleanBoard(); b2.schema = 3;
  await S.page.evaluate((t) => window.setNote(t, 'note-2'), JSON.stringify(b2)); await sleep(300);
  if (!await S.f().$('#readOnlyBanner')) p.push('a board with a newer schema did not open read-only');
  await S.view('kanban'); await S.view('list'); await sleep(SAVE_WAIT);
  if ((await S.saves()).length) p.push('a board from a newer version was saved over');
  await S.finish();
  return p;
});

test('browser/fresh-start-only-into-empty-notes', async (env) => {
  // A note with projects, templates or its own lists but no tasks is not empty: pasting must not replace it.
  const S = await session(env); const p = S.problems;
  const b = N.cleanBoard(); b.tasks = {}; b.order = { c1aaaaaa: [], c2aaaaaa: [], c3aaaaaa: [] }; delete b.budget;
  await S.open(JSON.stringify(b));
  await S.overflow('Fresh start');
  if (await S.f().$('.fs-text:not([readonly])')) {
    p.push('a note with projects and templates was offered as empty');
    const other = N.cleanBoard(); other.projects = []; other.templates = [];
    await S.f().fill('.fs-text', 'SN-TASKS-FRESH-START v1\n' + JSON.stringify(other)); await S.click('.fs-row .primary'); await sleep(SAVE_WAIT);
  }
  await S.dismiss(); await sleep(SAVE_WAIT);
  const saves = await S.saves();
  if (saves.length) { const d = JSON.parse(saves[saves.length - 1].text); if (d.projects.length !== 1 || d.templates.length !== 1) p.push('the note\'s projects or templates were replaced'); }
  await S.finish();
  return p;
});

test('browser/demo-mode-read-only', async (env) => {
  // Opened directly (outside Standard Notes) Tasks keeps the board in this browser's storage. A note there that it can't
  // read safely must not be written over either; here only the app's own guard stands in the way.
  const { browser, srv } = env; const p = [];
  const ctx = await browser.newContext(); const page = await ctx.newPage();
  await ctx.addInitScript((t) => { if (!sessionStorage.getItem('seeded')) { localStorage.setItem('sn-tasks-standalone', t); sessionStorage.setItem('seeded', '1'); } }, N.FOREIGN_TEXT);
  const errors = []; page.on('pageerror', e => errors.push(String(e.message)));
  await page.goto(`http://localhost:${srv.B}/index.html`);
  await page.waitForSelector('#viewSeg button', { timeout: 10000 });
  if (!await page.$('#readOnlyBanner')) p.push('a foreign note in demo mode did not open read-only');
  await page.fill('#quickAdd', 'A new task'); await page.keyboard.press('Enter'); await sleep(150);
  await page.click('#viewSeg button[data-view="kanban"]'); await sleep(150);
  if (await page.evaluate(() => localStorage.getItem('sn-tasks-standalone')) !== N.FOREIGN_TEXT) p.push('demo mode wrote over the stored note');
  errors.forEach(e => p.push('page error: ' + e));
  await ctx.close();
  return p;
});

test('browser/long-merchant-names-stay-editable', async (env) => {
  // What Tasks learns from a statement (merchant keys, "Always" rules) must stay within what it keeps on reload.
  const S = await session(env); const p = S.problems;
  const b = N.cleanBoard(); b.budget.txns = []; b.budget.imports = []; b.budget.rules = []; b.budget.learned = [];
  await S.open(JSON.stringify(b));
  const long = 'A'.repeat(149) + ' ' + 'B'.repeat(149);   // a 299-character description: two very long words
  await S.view('budget'); await S.click('.bg-tabs button:has-text("Import")');
  await S.f().setInputFiles('.bg-imp input[type=file]', { name: 'long.csv', mimeType: 'text/csv', buffer: Buffer.from('Date,Description,Amount\n11/03/2026,' + long + ',-4.50\n') });
  await sleep(400); await S.click('.bg-ed-acts button.primary'); await sleep(300);
  await S.click('.bg-tabs button:has-text("Review")');
  await S.f().selectOption('.bg-rev-row select >> nth=0', { index: 2 }).catch(e => p.push('could not file the transaction: ' + e.message.split('\n')[0]));
  await sleep(200);
  await S.f().check('.bg-rev-row input[type=checkbox] >> nth=0').catch(e => p.push('could not tick Always: ' + e.message.split('\n')[0]));
  await sleep(SAVE_WAIT);
  const saves = await S.saves(); const last = saves.length ? saves[saves.length - 1].text : null;
  if (!last) p.push('nothing was saved');
  else {
    const d = JSON.parse(last); if (!d.budget.learned.length) p.push('nothing was learned, so this check proves nothing');
    await S.page.evaluate((t) => window.setNote(t, 'note-1b'), last); await sleep(400);
    if (await S.f().$('#readOnlyBanner')) p.push('the note reopened read-only after learning from a long merchant name');
  }
  await S.finish();
  return p;
});

test('browser/money-in-is-asked', async (env) => {
  // Money in is never guessed to be a transfer or spending (from its words, the bank's category, purchases from the same
  // merchant, or a rule for spending): it waits in Review, marked "Income?". Guesses an older version made are undone.
  const S = await session(env); const p = S.problems;
  const b = N.cleanBoard(); b.budget.imports = [];
  b.budget.cats.push({ id: 'k3aaaaaaaaaaaaaa', name: 'Transfers', kind: 'transfer', key: 'transfer', limit: null });
  b.budget.rules = [{ id: 'r1aaaaaaaaaaaaaa', text: 'etsy', cat: 'k1aaaaaaaaaaaaaa' }];
  b.budget.learned = [['amzn mktp', 'k1aaaaaaaaaaaaaa', 3]];
  const old = (id, amt, desc, ok) => ({ id, acct: 'a1aaaaaaaaaaaaaa', date: '2026-11-02', amt, desc, payee: '', cat: 'k3aaaaaaaaaaaaaa', ok, src: 'keyword', note: '', fitid: '', imp: null, xfer: null });
  b.budget.txns = [old('o1aaaaaaaaaaaaaa', 70000, 'ONLINE PAYMENT RECEIVED', false), old('o2aaaaaaaaaaaaaa', 90000, 'DEPOSIT TRANSFER FROM ACME', true)];
  await S.open(JSON.stringify(b));
  await S.view('budget'); await S.click('.bg-tabs button:has-text("Import")');
  const csv = 'Date,Description,Amount,Category\n11/10/2026,PAYMENT THANK YOU,500.00,Payment\n11/11/2026,AMZN MKTP US REFUND,12.99,Shopping\n11/12/2026,ETSY PAYOUT,55.00,\n' +
    '11/12/2026,ONLINE TRANSFER FROM ACME,900.00,Transfer\n11/13/2026,AMZN MKTP US*X1,-30.00,Shopping\n11/14/2026,ETSY.COM PURCHASE,-20.00,Shopping\n11/15/2026,SAFEWAY,-40.00,Groceries\n11/16/2026,GROCER,-15.00,Groceries\n';
  await S.f().setInputFiles('.bg-imp input[type=file]', { name: 'money in.csv', mimeType: 'text/plain', buffer: Buffer.from(csv, 'utf8') });
  await sleep(400);
  const go = await S.f().$('.bg-ed-acts button.primary');
  if (!go || await go.isDisabled()) p.push('the statement could not be imported'); else { await go.click(); await sleep(SAVE_WAIT); }
  const saved = async () => { const s = await S.saves(); return s.length ? JSON.parse(s[s.length - 1].text).budget.txns : []; };
  let t = await saved(); const by = (d) => t.find(x => x.desc === d) || {};
  const name = { k1aaaaaaaaaaaaaa: 'spending', k2aaaaaaaaaaaaaa: 'income', k3aaaaaaaaaaaaaa: 'a transfer' };
  for (const d of ['PAYMENT THANK YOU', 'AMZN MKTP US REFUND', 'ONLINE TRANSFER FROM ACME', 'ONLINE PAYMENT RECEIVED'])
    if (by(d).cat) p.push(`money in "${d}" was guessed to be ${name[by(d).cat] || by(d).cat} (it should wait for you)`);
  if (by('ETSY PAYOUT').ok) p.push('a rule for spending filed money in without asking');
  if (!by('ETSY.COM PURCHASE').ok) p.push('a rule no longer files money out');
  if (by('AMZN MKTP US*X1').cat !== 'k1aaaaaaaaaaaaaa') p.push('a purchase no longer gets the category you gave that merchant before');
  await S.click('.bg-tabs button:has-text("Review")');
  if (await S.f().$('.bg-rev-mode button:has-text("One by one")')) await S.click('.bg-rev-mode button:has-text("One by one")');
  const rows = await S.f().$$eval('.bg-rev-row', els => els.map(e => [e.querySelector('.bg-amt').textContent.trim()[0], !!e.querySelector('.bg-flag.ask')]));
  if (!rows.length || rows.some(([sign, flag]) => (sign === '+') !== flag)) p.push('Review does not mark money in, and only money in, with “Income?”: ' + JSON.stringify(rows));
  // money in an older version filed as a transfer from a guess: pointed out, and asked again on request
  if (!(await S.f().$('.bg-recheck'))) p.push('money in filed as a transfer by a guess is not pointed out');
  else { await S.click('.bg-recheck-ask'); await sleep(SAVE_WAIT); t = await saved(); if (by('DEPOSIT TRANSFER FROM ACME').ok !== false) p.push('“Ask me about each” did not bring the deposit back to Review'); }
  await S.audit('money in');
  await S.finish();
  return p;
});

test('browser/clients-and-pipeline', async (env) => {
  // Clients keep their links straight: a follow-up from a client's log, a deal's stage dates, the Board filtered to a
  // client, and deleting a client (its projects stay, unlinked). Every link reloads intact through the note's checks.
  const S = await session(env); const p = S.problems;
  const b = N.cleanBoard('plain');
  b.tasks.t5aaaaaa = { id: 't5aaaaaa', title: 'Not for this client' }; b.order.c1aaaaaa.push('t5aaaaaa');
  await S.open(JSON.stringify(b));
  const saved = async () => { const s = await S.saves(); return s.length ? JSON.parse(s[s.length - 1].text) : null; };
  await S.view('clients'); await S.click('.cl-row >> nth=0');
  // a follow-up from the client's own log
  await S.click('.cl-page .pj-log-item:has-text("Client log") .pj-log-fu-btn'); await S.click('.pj-log-follow button:has-text("Add task")'); await sleep(SAVE_WAIT);
  let d = await saved(); const fu = d && Object.values(d.tasks).find(t => t.followUpOf === 'l2aaaaaa');
  if (!fu) p.push('a follow-up from a client’s log is not linked to its entry');
  else if (fu.project) p.push('a follow-up from a client’s log was put in a project');
  // a deal moves through the pipeline, keeping its dates
  await S.click('.cl-page .pj-back'); await S.click('.cl > .pj-head .pj-seg button:has-text("Pipeline")');
  await S.f().selectOption('.cl-card:has-text("Deal plain") select', 'won'); await sleep(SAVE_WAIT);
  d = await saved(); let deal = d.projects.find(x => x.id === 'p2aaaaaa');
  if (!(deal.status === 'planning' && deal.wonAt === N.day(0) && deal.stageAt === N.day(0))) p.push('winning a deal did not make it a dated Planning project: ' + JSON.stringify({ s: deal.status, w: deal.wonAt }));
  await S.f().selectOption('.cl-card:has-text("Deal plain") select', 'lost'); await S.f().fill('.cl-lost input', 'Too costly'); await S.click('.cl-lost button:has-text("Save")'); await sleep(SAVE_WAIT);
  d = await saved(); deal = d.projects.find(x => x.id === 'p2aaaaaa');
  if (!(deal.status === 'lost' && deal.lostAt === N.day(0) && deal.wonAt === null && deal.lostReason === 'Too costly')) p.push('losing a deal did not keep the date and reason: ' + JSON.stringify(deal));
  // everything reloads intact
  await S.open(JSON.stringify(d));
  await S.view('clients'); await S.click('.cl > .pj-head .pj-seg button:has-text("Clients")'); await S.click('.cl-row >> nth=0');
  if (!(await S.f().$('.cl-page .pj-log-item:has-text("Client log") .pj-log-fus'))) p.push('after reloading, the client’s log entry lost its follow-up task');
  // the Board filtered to the client
  await S.click('.cl-page .pj-acts button:has-text("Open tasks on Board")');
  const board = await S.f().evaluate(() => (document.querySelector('.kanban') || {}).innerText || '');
  if (!/Task plain/.test(board) || /Not for this client/.test(board)) p.push('the Board filtered to a client shows the wrong tasks');
  // deleting the client keeps its projects, unlinked, and drops the follow-up's link
  await S.view('clients'); if (!(await S.f().$('.cl-page'))) await S.click('.cl-row >> nth=0');
  await S.click('.cl-page .pj-acts button:has-text("Edit client")'); await S.click('.pj-editor .pj-del'); await S.click('.modal-foot button:has-text("OK")'); await sleep(SAVE_WAIT);
  d = await saved();
  if (d.clients.length) p.push('the client was not deleted');
  if (d.projects.length !== 2 || d.projects.some(x => x.client)) p.push('deleting a client did not keep its projects, unlinked');
  if (Object.values(d.tasks).some(t => t.followUpOf === 'l2aaaaaa')) p.push('a follow-up still points at a deleted client’s log');
  await S.audit('clients');
  await S.finish();
  return p;
});

test('browser/ai-round-trip-is-checked', async (env) => {
  // The list for an AI holds only merchant names (no numbers), money in/out and category names. The pasted answer is
  // untrusted: only numbers from the list and names of your own categories are used, and nothing in it is shown as HTML.
  const S = await session(env); const p = S.problems;
  const b = N.cleanBoard(); b.budget.rules = []; b.budget.learned = [];
  b.budget.txns = [
    { id: 'y1aaaaaaaaaaaaaa', acct: 'a1aaaaaaaaaaaaaa', date: N.day(-2), amt: -1234, desc: 'SAFEWAY #1234 SAN JOSE 4415-XXXX-1234', payee: '', cat: null, ok: false, src: null, note: '', fitid: '', imp: null, xfer: null },
    { id: 'y2aaaaaaaaaaaaaa', acct: 'a1aaaaaaaaaaaaaa', date: N.day(-3), amt: -999, desc: 'SAFEWAY #77 SAN JOSE', payee: '', cat: null, ok: false, src: null, note: '', fitid: '', imp: null, xfer: null },
    { id: 'y3aaaaaaaaaaaaaa', acct: 'a1aaaaaaaaaaaaaa', date: N.day(-4), amt: 250000, desc: 'ACME PAYROLL PPD ID 5551234', payee: '', cat: null, ok: false, src: null, note: '', fitid: '', imp: null, xfer: null },
    { id: 'y4aaaaaaaaaaaaaa', acct: 'a1aaaaaaaaaaaaaa', date: N.day(-5), amt: -500, desc: 'BLUE BOTTLE CAFE ' + N.PS('desc'), payee: '', cat: null, ok: false, src: null, note: '', fitid: '', imp: null, xfer: null }];
  b.budget.cats.push({ id: 'k9aaaaaaaaaaaaaa', name: 'constructor', kind: 'expense', key: null, limit: null });
  await S.open(JSON.stringify(b));
  await S.view('budget'); await S.click('.bg-tabs button:has-text("Review")'); await S.click('button:has-text("Ask an AI to sort these")');
  const text = await S.f().inputValue('.bg-ai-text');
  const items = text.split('Merchants:\n')[1].trim().split('\n');
  if (items.length !== 3) p.push('expected 3 merchants in the list, got ' + items.length);
  if (items.some(l => /\d/.test(l.replace(/^\d+ \| /, '')))) p.push('a merchant name in the list contains numbers: ' + items.join(' / '));
  if (items.some(l => !/^\d+ \| (in|out) \| [A-Z&' ]+$/.test(l.replace(/[^\x20-\x7e]/g, '?')))) p.push('a list line holds more than a number, in/out and a name: ' + items.join(' / '));
  const n = (re) => (items.find(l => re.test(l)) || '').split(' | ')[0];
  const ans = [n(/SAFEWAY/) + ' | Food & <drink>', n(/ACME/) + ' | Pay & "bonus"', n(/CAFE/) + ' | constructor', '<script>window.__pwned=1</script>', '0 | Food & <drink>', '4 | Food & <drink>', 'x | y'].join('\n');
  await S.f().fill('.bg-ai-answer', ans); await S.click('button:has-text("Read the answer")');
  await S.audit('AI answer preview');
  await S.click('.bg-ai-preview button:has-text("File them")'); await sleep(SAVE_WAIT);
  const saves = await S.saves(); const t = saves.length ? JSON.parse(saves[saves.length - 1].text).budget.txns : [];
  const cat = (id) => (t.find(x => x.id === id) || {}).cat;
  if (cat('y1aaaaaaaaaaaaaa') !== 'k1aaaaaaaaaaaaaa' || cat('y2aaaaaaaaaaaaaa') !== 'k1aaaaaaaaaaaaaa') p.push('Safeway was not filed under the category the answer named');
  if (cat('y3aaaaaaaaaaaaaa') !== 'k2aaaaaaaaaaaaaa') p.push('the paycheck was not filed under the category the answer named');
  if (cat('y4aaaaaaaaaaaaaa') !== 'k9aaaaaaaaaaaaaa') p.push('a category actually named "constructor" was not matched');
  if (t.some(x => x.ok && x.src === 'ai' && !['y1aaaaaaaaaaaaaa', 'y2aaaaaaaaaaaaaa', 'y3aaaaaaaaaaaaaa', 'y4aaaaaaaaaaaaaa'].includes(x.id))) p.push('the answer filed something that was not in the list');
  await S.finish();
  return p;
});

test('browser/test-pages-refuse-other-addresses', async (env) => {
  // host.html and hostile.html are published wherever the repository is (GitHub Pages, while it deploys from the branch).
  // Given anything but a local test address they must stop, so a crafted link can't make them run code on that site.
  const { browser, srv } = env; const p = [];
  const ctx = await browser.newContext(); const page = await ctx.newPage();
  let stopped = 0; page.on('pageerror', e => { if (/test page:/.test(String(e.message))) stopped++; });
  const tries = [
    `http://localhost:${srv.A}/host.html?plugin=${encodeURIComponent('javascript:window.top.__ran=1//')}`,
    `http://localhost:${srv.A}/host.html?plugin=${encodeURIComponent('https://evil.example')}`,
    `http://localhost:${srv.A}/host.html?plugin=${encodeURIComponent('http://localhost:' + srv.B)}&hostile=${encodeURIComponent('javascript:window.top.__ran=1//')}`,
    `http://127.0.0.1:${srv.B}/hostile.html?leak=${encodeURIComponent('</script><script>window.top.__ran=1</script>')}`,
    `http://127.0.0.1:${srv.B}/hostile.html?leak=${encodeURIComponent('x" onload="window.top.__ran=1')}`,
  ];
  for (const u of tries) {
    await page.goto(u); await sleep(300);
    if (u.includes('/hostile.html')) { await page.evaluate(() => window.postMessage('attack', '*')); await sleep(400); }   // as a framing page could ask it to
    const r = await page.evaluate(() => ({ ran: !!window.__ran, frames: document.querySelectorAll('iframe').length }));
    if (r.ran) p.push('a test page ran code from its address: ' + u);
    if (!stopped) p.push('a test page did not refuse a bad address: ' + u); stopped = 0;
    if (r.frames) p.push(`a test page made ${r.frames} frame(s) from a bad address: ` + u);
  }
  await ctx.close();
  return p;
});

/* ---------- runner ---------- */
export async function runBrowser(root, { only } = {}) {
  const srv = await startServer(root);
  const browser = await chromium.launch();
  const bp = await browser.newPage(); await bp.goto('about:blank'); const baseline = await bp.evaluate(PROTO); await bp.close();
  const env = { browser, srv, baseline };
  const results = [];
  for (const [name, fn] of TESTS) {
    if (only && !only.includes(name)) continue;
    let problems;
    const t0 = Date.now();
    try { problems = await fn(env); } catch (e) { problems = ['the check crashed: ' + String(e && e.message || e).split('\n')[0]]; }
    results.push({ name, ok: problems.length === 0, problems: [...new Set(problems)], note: ((Date.now() - t0) / 1000).toFixed(1) + 's' });
  }
  await browser.close(); srv.close();
  return results;
}
export const TEST_NAMES = TESTS.map(t => t[0]);
export const _debug = { session, startServer, PROTO, walkAll };
