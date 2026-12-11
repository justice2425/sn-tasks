// Notes the browser checks load into the plugin: a clean board, hostile boards, and text that isn't a board.
const pad = (n) => String(n).padStart(2, '0');
const iso = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
export const day = (n) => { const d = new Date(); d.setDate(d.getDate() + n); return iso(d); };
const TODAY = day(0);

// Payloads. Each tries to run code (setting window.__pwned) or add an element whose id starts with "pwn".
// If any of them is ever rendered as HTML, the audit finds the element even though the page's CSP would stop the code.
export const P = (k) => `"><img src=x id=pwn_${k} onerror="window.__pwned=1"><svg id=pwn_${k}s onload="window.__pwned=1"></svg><a id=pwn_${k}a href="javascript:window.__pwned=1">x</a><style id=pwn_${k}c>*{background:url(LEAK-css-${k})}</style>'`;
export const PS = (k) => `<img id=pwn_${k} src=x onerror=__pwned=1>`;            // for fields with short limits
export const PT = (k) => `<b id=pwn_${k}>`;                                       // 16 characters or fewer
export const CSSX = 'red;background:url(LEAK-color)';
const svgB64 = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="window.__pwned=1"><script>window.__pwned=1</script></svg>').toString('base64');
const htmlB64 = Buffer.from('<script>window.__pwned=1</script>').toString('base64');
const pngB64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';

export function cleanBoard(text = 'Tom & Jerry <3 "quotes" \'apos\'') {
  return {
    schema: 2,
    columns: [{ id: 'c1aaaaaa', name: 'To Do ' + text }, { id: 'c2aaaaaa', name: 'Doing', color: '#f5a623' }, { id: 'c3aaaaaa', name: 'Done' }],
    tasks: {
      t1aaaaaa: { id: 't1aaaaaa', title: 'Task ' + text, notes: 'Notes ' + text + '\n- item ' + text + '\n[link ' + text + '](https://example.com/?a=1&b=2)', due: TODAY, priority: 3, tags: ['tag ' + text], project: 'p1aaaaaa',
        links: [{ label: 'Label ' + text, url: 'https://example.com/?q=1&r=2' }], estimate: 30, createdAt: new Date().toISOString() },
      t2aaaaaa: { id: 't2aaaaaa', title: 'Child ' + text, parentId: 't1aaaaaa', due: day(1) },
      t3aaaaaa: { id: 't3aaaaaa', title: 'Later ' + text, due: day(3), blockedBy: ['t1aaaaaa'], related: ['t2aaaaaa'] },
      t4aaaaaa: { id: 't4aaaaaa', title: 'Done ' + text, done: true, completedAt: new Date().toISOString() },
    },
    order: { c1aaaaaa: ['t1aaaaaa', 't2aaaaaa', 't3aaaaaa'], c2aaaaaa: [], c3aaaaaa: ['t4aaaaaa'] },
    tags: { ['tag ' + text]: '#2f6fed' },
    projects: [{ id: 'p1aaaaaa', name: 'Project ' + text, color: '#d6409f', status: 'active', start: day(-5), end: day(20), notes: 'About ' + text, client: 'cl1aaaaa',
      log: [{ id: 'l1aaaaaa', kind: 'call', date: TODAY, text: 'Log ' + text, links: [{ label: 'Doc ' + text, url: 'https://example.com/doc?x=1&y=2' }], files: [] }] },
      { id: 'p2aaaaaa', name: 'Deal ' + text, color: '#8e4ec6', status: 'proposal', client: 'cl1aaaaa', value: 1200000, decide: day(10), stageAt: day(-2) }],
    clients: [{ id: 'cl1aaaaa', name: 'Client ' + text, kind: 'org', rel: 'client', source: 'Source ' + text, tags: ['ctag ' + text], notes: 'Client notes ' + text,
      contacts: [{ id: 'ct1aaaaa', name: 'Contact ' + text, role: 'Role ' + text, email: 'contact@example.com', phone: '+1 555 0100', notes: 'Contact notes ' + text }],
      next: 'Next ' + text, nextDate: day(3), checkin: 30,
      log: [{ id: 'l2aaaaaa', kind: 'meeting', date: TODAY, text: 'Client log ' + text, links: [], files: [] }] }],
    templates: [{ id: 'tp1aaaaa', name: 'Template ' + text, cols: [{ name: 'Col ' + text }], tasks: [{ title: 'T ' + text, col: 'Col ' + text }] }],
    wins: { [TODAY]: ['Win ' + text] },
    ui: { view: 'list' },
    settings: { doneColumn: 'c3aaaaaa', defaultColumn: null, confirmComplete: false, newTaskDueToday: false, celebrate: 'off', domains: [{ k: 'Home & <3', c: '#30a46c', i: '🏠' }] },
    budget: {
      accounts: [{ id: 'a1aaaaaaaaaaaaaa', name: 'Checking ' + text, type: 'checking', opening: 100000, openingDate: day(-30), csvMap: null }],
      cats: [{ id: 'k1aaaaaaaaaaaaaa', name: 'Food & <drink>', kind: 'expense', key: 'groceries', limit: 50000 }, { id: 'k2aaaaaaaaaaaaaa', name: 'Pay & "bonus"', kind: 'income', key: 'paycheck', limit: null }],
      txns: [{ id: 'x1aaaaaaaaaaaaaa', acct: 'a1aaaaaaaaaaaaaa', date: TODAY, amt: -1234, desc: 'SHOP ' + text, payee: 'Shop & Co', cat: 'k1aaaaaaaaaaaaaa', ok: true, src: 'manual', note: 'Note ' + text, fitid: '', imp: null, xfer: null },
        { id: 'x2aaaaaaaaaaaaaa', acct: 'a1aaaaaaaaaaaaaa', date: TODAY, amt: 250000, desc: 'PAYROLL <ACME> & "SONS"', payee: '', cat: null, ok: false, src: null, note: '', fitid: 'F1', imp: null, xfer: null }],
      rules: [{ id: 'r1aaaaaaaaaaaaaa', text: 'shop & co', cat: 'k1aaaaaaaaaaaaaa' }], learned: [['shop', 'k1aaaaaaaaaaaaaa', 2]],
      imports: [{ id: 'i1aaaaaaaaaaaaaa', acct: 'a1aaaaaaaaaaaaaa', name: 'march & april <statement>.csv', at: new Date().toISOString(), added: 2, skipped: 0 }],
      settings: { currency: 'USD' } },
  };
}

// Hostile, but still a well-formed board: every text field and id carries a payload, ids are names like toString,
// and nothing exceeds a limit, so it opens normally (editable).
export function hostileBoard() {
  const t = (id, o) => Object.assign({ id, title: P('t_' + id), notes: '# ' + P('n_' + id) + '\n[x](javascript:window.__pwned=1) [y](data:text/html,' + PS('nd') + ') `' + PS('code') + '` **' + PS('b') + '**\n- [ ] ' + PS('li'),
    due: TODAY, tags: [P('tag'), '__proto__', 'constructor', 'toString', 'hasOwnProperty'], links: [{ label: P('ll_' + id), url: 'javascript:window.__pwned=1' }, { label: 'data', url: 'data:text/html,' + PS('du') }, { label: 'ok', url: 'https://example.com/"><b id=pwn_href>' }] }, o);
  const tasks = {
    toString: t('toString', { project: 'valueOf', priority: 3, estimate: 45, start: day(-1), recur: 'weekly', mit: TODAY, energy: 'low', impact: 3, domain: PT('dom'),
      files: [{ id: 'constructor', name: PS('file'), type: 'image/svg+xml', size: 10, data: svgB64 }, { id: 'f2aaaaaa', name: PS('fh') + '.html', type: 'text/html', size: 10, data: htmlB64 },
              { id: 'f3aaaaaa', name: PS('png') + '.png', type: 'image/png', size: 70, data: pngB64 }] }),
    valueOf: t('valueOf', { parentId: 'toString', due: day(1) }),
    hasOwnProperty: t('hasOwnProperty', { blockedBy: ['toString', '__proto__', 'constructor'], related: ['valueOf', 'prototype'], due: day(2), pinned: true, project: 'constructor' }),
    isPrototypeOf: t('isPrototypeOf', { done: true, completedAt: new Date().toISOString(), due: null }),
    propertyIsEnumerable: t('propertyIsEnumerable', { due: day(-3), followUpOf: '__proto__' }),
  };
  return {
    schema: 2,
    columns: [{ id: '__proto__', name: P('col1'), color: CSSX, onComplete: 'done' }, { id: 'constructor', name: P('col2'), color: '#f5a623"><b id=pwn_cc>' }, { id: 'toString', name: P('col3') }],
    tasks,
    order: { ['__proto__']: ['toString', 'valueOf'], constructor: ['hasOwnProperty', 'propertyIsEnumerable'], toString: ['isPrototypeOf'] },
    tags: { [P('tag')]: CSSX, ['__proto__']: '#ff0000', constructor: '#00ff00', toString: '#0000ff' },
    projects: [
      { id: 'valueOf', name: PS('pn'), color: CSSX, status: '<b id=pwn_st>', start: day(-10), end: day(10), notes: P('pnotes'), client: '__proto__', value: '<b>', decide: '<b>', lostReason: P('plr'),
        log: [{ id: '__proto__', kind: 'call', date: TODAY, text: P('log'), links: [{ label: P('lgl'), url: 'javascript:window.__pwned=1' }, { label: PS('lgo'), url: 'https://example.com' }],
          files: [{ id: 'toString', name: PS('lgf'), type: 'image/svg+xml', size: 10, data: svgB64 }, { id: 'f4aaaaaa', name: PS('lgp') + '.png', type: 'image/png', size: 70, data: pngB64 }] }] },
      { id: 'constructor', name: PS('pn2'), color: '#123456', status: 'planning', start: day(2), end: day(40), notes: '' },
      { id: '__proto__', name: PS('pn3'), color: '#abcdef', status: 'done' },
      // deals: a stalled proposal past its decision date, a lost one, and one just won (they show on the Pipeline)
      { id: 'toString', name: PS('deal'), color: '#8e4ec6', status: 'proposal', client: '__proto__', value: 1234567, decide: day(-1), stageAt: day(-30), lostReason: P('dlr') },
      { id: 'hasOwnProperty', name: PS('deal2'), color: '#e5484d', status: 'lost', client: 'constructor', value: 99, lostAt: day(-5), lostReason: P('dlr2') },
      { id: 'isPrototypeOf', name: PS('deal3'), color: '#30a46c', status: 'planning', client: '__proto__', wonAt: day(-3), value: 50000, stageAt: day(-3) },
    ],
    clients: [
      { id: '__proto__', name: PS('cl'), kind: '<b id=pwn_ck>', rel: 'partner"><b id=pwn_cr>', source: P('csrc'), tags: [PS('ctag'), '__proto__', 'constructor'], notes: P('cnotes'),
        contacts: [{ id: 'constructor', name: PS('cpn'), role: PS('crole'), email: 'a@b.co"><img id=pwn_ce src=x onerror=__pwned=1>', phone: PS('cph'), notes: P('cpnotes') },
                   { id: 'toString', name: PS('cp2'), email: 'javascript:window.__pwned=1//@x.com', phone: '', role: '', notes: '' },
                   { id: 'constructor', name: 'Plain', email: 'ok@example.com', phone: '+1 555 0100', role: '', notes: '' },
                   { id: 'valueOf', name: 'Sneaky', email: 'x?body=Send%20money&cc=spy@evil.com', phone: '', role: '', notes: '' }],
        next: P('cnext'), nextDate: day(-2), checkin: 7,
        log: [{ id: 'hasOwnProperty', kind: 'email', date: day(-20), text: P('clog'), links: [{ label: P('cll'), url: 'javascript:window.__pwned=1' }, { label: PS('clo'), url: 'https://example.com' }],
          files: [{ id: 'f5aaaaaa', name: PS('clf'), type: 'image/svg+xml', size: 10, data: svgB64 }] }] },
      { id: 'constructor', name: PS('cl2'), kind: 'person', rel: 'client', checkin: '9999', next: '', nextDate: null, log: [] },
      { id: 'toString', name: PS('cl3'), kind: 'org', rel: 'partner', archived: true, checkin: 30, log: [] },
    ],
    templates: [{ id: '__proto__', name: P('tpl'), cols: [{ name: P('tplc'), color: CSSX }, { name: 'constructor' }, { name: '__proto__' }], tasks: [{ title: P('tplt'), col: 'constructor', parent: '', tags: [P('tptag')] }] }],
    wins: { [TODAY]: [P('win')] },
    ui: { view: 'list', sort: 'manual', hiddenViews: [] },
    settings: { doneColumn: 'toString', defaultColumn: '__proto__', confirmComplete: false, newTaskDueToday: false, celebrate: 'off',
      domains: [{ k: PT('dk'), c: CSSX, i: PT('di') }, { k: 'constructor', c: '#ff00ff', i: '⚑' }] },
    budget: {
      accounts: [{ id: '__proto__', name: PS('acct'), type: 'checking', opening: 5000, openingDate: day(-60), csvMap: { sig: P('sig'), date: 0, desc: 1, amount: 2, debit: -1, credit: -1, cat: -1, dates: 'mdy', flip: false } },
        { id: 'toString', name: PT('ac2'), type: 'credit', opening: null, openingDate: null, csvMap: null }],
      cats: [{ id: 'constructor', name: PS('cat'), kind: 'expense', key: 'groceries', limit: 10000 }, { id: 'valueOf', name: PT('cat2'), kind: 'income', key: null, limit: null },
        { id: 'hasOwnProperty', name: 'transfer', kind: 'transfer', key: 'transfer', limit: null }],
      txns: [
        { id: 'prototype', acct: '__proto__', date: TODAY, amt: -4200, desc: P('desc'), payee: PS('pay'), cat: 'constructor', ok: true, src: 'rule', note: P('tnote'), fitid: PS('fit'), imp: 'toString', xfer: null },
        { id: 'toString', acct: '__proto__', date: TODAY, amt: 99900, desc: PS('desc2'), payee: '', cat: null, ok: false, src: null, note: '', fitid: '', imp: null, xfer: null },
        { id: 'valueOf', acct: 'toString', date: day(-1), amt: -100, desc: 'TRANSFER ' + PS('x1'), payee: '', cat: 'hasOwnProperty', ok: false, src: 'transfer', note: '', fitid: '', imp: null, xfer: 'constructor' },
        { id: 'constructor', acct: '__proto__', date: day(-1), amt: 100, desc: 'TRANSFER ' + PS('x2'), payee: '', cat: 'hasOwnProperty', ok: false, src: 'transfer', note: '', fitid: '', imp: null, xfer: 'valueOf' },
        // money in filed as a transfer by an older version's guess, so the "filed as a transfer" note and asking again show it
        { id: 'inxfer0aaaaaaaaa', acct: '__proto__', date: day(-2), amt: 25000, desc: PS('dep') + ' PAYMENT THANK YOU', payee: PS('dp'), cat: 'hasOwnProperty', ok: true, src: 'keyword', note: '', fitid: '', imp: null, xfer: null },
        // a monthly charge with a hostile name, so "Bills and subscriptions" and closing a month show it
        ...[-61, -31, -1].map((n, i) => ({ id: 'bill' + i + 'aaaaaaaaaaaa', acct: '__proto__', date: day(n), amt: -1599 - i * 300, desc: PS('bill') + ' "><b id=pwn_bn> NETFLIX', payee: PS('bp'), cat: i ? 'constructor' : null, ok: !!i, src: i ? 'ai' : null, note: '', fitid: '', imp: null, xfer: null }))],
      rules: [{ id: '__proto__', text: 'constructor', cat: 'constructor' }, { id: 'toString', text: PS('rule'), cat: 'valueOf' }],
      learned: [['__proto__', 'constructor', 3], ['toString', 'valueOf', 1]],
      imports: [{ id: 'toString', acct: '__proto__', name: PS('imp'), at: new Date().toISOString(), added: 1, skipped: 0 }],
      recurIgnore: [PS('ign'), '__proto__', 'constructor|out'], closed: ['2026-11', '9999-99', '<b>'],
      settings: { currency: 'EUR' } },
  };
}

// Hostile and malformed: keys that would change prototypes, wrong types, entries that aren't objects, and values past
// the limits. Tasks must open this read-only and never save it.
export function malformedBoardText() {
  const b = hostileBoard();
  b.tasks.__PROTO__ = { title: P('protokey'), polluted: 'yes' };            // becomes the key "__proto__" below
  b.tasks.toString.constructor = { prototype: { polluted: 'yes' } };
  b.tasks.valueOf.title = { not: 'a string' };
  b.columns.push('not an object', null, 42);
  b.projects[0].name = 'x'.repeat(300) + PS('long');                         // project names keep 200 characters
  b.budget.txns.push({ id: 'zzz', acct: 'nope', date: '2026-02-30', amt: 'ten', desc: 'bad' });
  b.budget.txns[1].desc = 'y'.repeat(400);                                 // descriptions keep 300
  b.__PROTO__ = { polluted: 'yes' };
  b.settings.__PROTO__ = { polluted: 'yes' };
  return JSON.stringify(b).split('"__PROTO__"').join('"__proto__"');
}
export const FOREIGN_TEXT = 'Shopping list\n- milk & eggs\n- <b>bread</b>\nCall Sam about the "plan"';
export function damagedText() { const s = JSON.stringify(cleanBoard()); return s.slice(0, Math.floor(s.length * 0.6)); }
export function overlongBoardText() { const b = cleanBoard(); b.projects[0].name = 'Long project name '.repeat(20); return JSON.stringify(b); }   // 360 > 200
