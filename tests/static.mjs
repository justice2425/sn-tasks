// Static security checks for index.html. Each check has a name; a failing check lists exactly what it found.
// These read the code without running it. The browser checks (browser.mjs) run it.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import * as acorn from 'acorn';
import * as walk from 'acorn-walk';

// The one Content-Security-Policy the page may have. SCRIPT_HASH is replaced with the hash of the page's one script.
export const EXPECTED_CSP = "default-src 'none'; script-src 'SCRIPT_HASH'; " +
  "style-src 'unsafe-inline' data: https://app.standardnotes.com http://localhost:* http://127.0.0.1:*; " +
  "font-src data:; img-src data: blob:; connect-src 'none'; media-src 'none'; frame-src 'none'; worker-src 'none'; " +
  "manifest-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'";

// Reviewed functions. Their exact code is pinned by hash in pinned.json: changing one fails "static/pinned-builders"
// until someone has reviewed the change and updated the hash (run: node run.mjs --print-pins).
export const PINNED = ['escapeHtml', 'escapeAttr', 'safeUrl', 'renderMarkdown', 'icon', 'el', 'elH', 'fileDataUri',
  'fileDownloadUri', 'safeFileName', 'isAllowedThemeUrl', 'activateThemes', 'readHtmlTable', 'readSpreadsheetXml',
  'post', 'listen', 'handle', 'hexOr', 'save', 'flush', 'saveOut', 'persist'];
// Markup builders whose output may go into innerHTML / elH (their own code is pinned above).
const BUILDERS = new Set(['icon', 'renderMarkdown']);
const ESCAPERS = new Set(['escapeHtml', 'escapeAttr']);

export function loadPage(root) {
  const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  const src = scripts.length ? scripts[0][2] : '';
  const offset = scripts.length ? html.slice(0, scripts[0].index + scripts[0][0].indexOf(src)).split('\n').length - 1 : 0;
  return { html, scripts, src, offset };
}
export const scriptHash = (src) => 'sha256-' + crypto.createHash('sha256').update(src, 'utf8').digest('base64');
const norm = (s) => s.replace(/\s+/g, ' ').trim();
export const fnHash = (s) => crypto.createHash('sha256').update(norm(s), 'utf8').digest('hex').slice(0, 16);

/* ---------- scope analysis: which declaration does each identifier refer to? ---------- */
function analyse(ast) {
  const decls = new Map();            // scope node -> Map(name -> binding)
  const isFn = (n) => /Function/.test(n.type);
  const declare = (scope, name, binding) => { if (!decls.has(scope)) decls.set(scope, new Map()); decls.get(scope).set(name, binding); };
  const patternNames = (p, out = []) => {
    if (!p) return out;
    if (p.type === 'Identifier') out.push(p);
    else if (p.type === 'ObjectPattern') p.properties.forEach(q => patternNames(q.type === 'RestElement' ? q.argument : q.value, out));
    else if (p.type === 'ArrayPattern') p.elements.forEach(e => patternNames(e, out));
    else if (p.type === 'AssignmentPattern') patternNames(p.left, out);
    else if (p.type === 'RestElement') patternNames(p.argument, out);
    return out;
  };
  walk.fullAncestor(ast, (n, _s, anc) => {
    const parents = anc.slice(0, -1);
    const fnScope = () => { for (let i = parents.length - 1; i >= 0; i--) if (isFn(parents[i]) || parents[i].type === 'Program') return parents[i]; };
    const blockScope = () => { for (let i = parents.length - 1; i >= 0; i--) { const p = parents[i]; if (['BlockStatement', 'ForStatement', 'ForInStatement', 'ForOfStatement', 'Program', 'SwitchStatement', 'StaticBlock'].includes(p.type) || isFn(p)) return p; } };
    if (n.type === 'VariableDeclaration') {
      const scope = n.kind === 'var' ? fnScope() : blockScope();
      n.declarations.forEach(d => patternNames(d.id).forEach(id => declare(scope, id.name, { kind: n.kind, decl: d, id, simple: d.id.type === 'Identifier', scope })));
    } else if (n.type === 'FunctionDeclaration') {
      declare(blockScope(), n.id.name, { kind: 'function', decl: n, id: n.id, simple: true });
      n.params.forEach(p => patternNames(p).forEach(id => declare(n, id.name, { kind: 'param', decl: n, id })));
    } else if (n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression') {
      if (n.id) declare(n, n.id.name, { kind: 'fnexpr', decl: n, id: n.id });
      n.params.forEach(p => patternNames(p).forEach(id => declare(n, id.name, { kind: 'param', decl: n, id })));
    } else if (n.type === 'CatchClause' && n.param) {
      patternNames(n.param).forEach(id => declare(n, id.name, { kind: 'catch', decl: n, id }));
    } else if (n.type === 'ClassDeclaration') {
      declare(blockScope(), n.id.name, { kind: 'class', decl: n, id: n.id });
    }
  });
  // references
  const refs = [];                 // { id, binding (or null = global), parent, grand, ancestors }
  const bindingOf = new Map();     // Identifier node -> binding
  walk.fullAncestor(ast, (n, _s, anc) => {
    if (n.type !== 'Identifier') return;
    const parent = anc[anc.length - 2], grand = anc[anc.length - 3];
    if (parent && parent.type === 'MemberExpression' && parent.property === n && !parent.computed) return;
    if (parent && (parent.type === 'Property' || parent.type === 'MethodDefinition' || parent.type === 'PropertyDefinition') && parent.key === n && !parent.computed && !(parent.shorthand && parent.value === n)) return;
    if (parent && ['LabeledStatement', 'BreakStatement', 'ContinueStatement'].includes(parent.type)) return;
    let binding = null;
    for (let i = anc.length - 2; i >= 0; i--) { const d = decls.get(anc[i]); if (d && d.has(n.name)) { binding = d.get(n.name); break; } }
    const r = { id: n, binding, parent, grand, anc: anc.slice() };
    refs.push(r); bindingOf.set(n, binding);
  });
  return { decls, refs, bindingOf };
}

export function runStatic(root, pins, pinsFormat) {
  const results = [];
  const check = (name, fn) => {
    let problems;
    try { problems = fn(); } catch (e) { problems = ['the check itself failed: ' + (e && e.stack || e)]; }
    results.push({ name, ok: problems.length === 0, problems });
  };
  const { html, scripts, src, offset } = loadPage(root);
  let ast = null, A = null;
  try { ast = acorn.parse(src, { ecmaVersion: 'latest', locations: true }); A = analyse(ast); } catch (e) { /* reported below */ }
  const line = (n) => n.loc ? n.loc.start.line + offset : '?';
  const code = (n) => norm(src.slice(n.start, n.end)).slice(0, 160);
  const markup = html.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '<script></script>').replace(/<!--[\s\S]*?-->/g, '');

  check('static/parses', () => ast ? [] : ['the page script does not parse']);
  if (!ast) return { results, fnSources: {} };

  /* ---- CSP ---- */
  check('static/csp-exact', () => {
    const metas = [...html.matchAll(/<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/gi)];
    if (metas.length !== 1) return [`expected exactly 1 Content-Security-Policy meta tag, found ${metas.length}`];
    const c = metas[0][0].match(/content\s*=\s*"([^"]*)"/i);
    const want = EXPECTED_CSP.replace('SCRIPT_HASH', scriptHash(src));
    const p = [];
    if (!c || c[1] !== want) p.push('Content-Security-Policy differs from the expected policy.\n      found:    ' + (c ? c[1] : '(none)') + '\n      expected: ' + want);
    if (html.search(/<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy/i) > html.search(/<script\b/i)) p.push('the policy must come before the script');
    if (!/<meta name="referrer" content="no-referrer"\s*\/?>/.test(html)) p.push('missing <meta name="referrer" content="no-referrer">');
    return p;
  });
  check('static/one-inline-script', () => {
    const p = [];
    if (scripts.length !== 1) p.push(`expected exactly 1 <script>, found ${scripts.length}`);
    scripts.forEach(s => { if (/\bsrc\s*=/i.test(s[1])) p.push('a script loads code from a URL: <script' + s[1] + '>'); if (/type\s*=\s*["']?module/i.test(s[1])) p.push('module scripts are not allowed'); });
    return p;
  });
  check('static/markup-inert', () => {
    const p = [];
    for (const m of markup.matchAll(/<([a-z][\w-]*)\b([^>]*)>/gi)) {
      const [whole, tag, attrs] = m;
      if (/^(iframe|frame|object|embed|base|form|link|img|video|audio|source|track|portal|applet)$/i.test(tag)) p.push('element <' + tag + '> in the page markup');
      if (/\son[a-z]+\s*=/i.test(attrs)) p.push('inline event handler: ' + whole.slice(0, 100));
      for (const a of attrs.matchAll(/(?:^|\s)(href|src|srcset|action|formaction|xlink:href|ping|poster|data)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/gi)) {
        const v = a[3] ?? a[4] ?? a[5] ?? '';
        if (!v.startsWith('#')) p.push('URL attribute in markup: ' + whole.slice(0, 100));
      }
    }
    if (/javascript:/i.test(markup)) p.push('"javascript:" appears in the markup');
    const css = [...markup.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/gi)].map(x => x[1]).join('\n') + [...markup.matchAll(/style\s*=\s*"([^"]*)"/gi)].map(x => x[1]).join('\n');
    for (const u of css.matchAll(/url\(\s*['"]?([^'")]*)/gi)) if (!/^data:/i.test(u[1])) p.push('CSS loads a URL: url(' + u[1] + ')');
    if (/@import/i.test(css)) p.push('CSS @import in the page');
    return p;
  });

  /* ---- forbidden APIs ---- */
  const globalRefs = A.refs.filter(r => r.binding === null);
  const members = [];
  walk.ancestor(ast, { MemberExpression(n, anc) { members.push({ n, anc: anc.slice() }); } });
  const propName = (m) => !m.computed ? m.property.name : (m.property.type === 'Literal' ? String(m.property.value) : null);
  const objName = (m) => m.object.type === 'Identifier' ? m.object.name : (m.object.type === 'ThisExpression' ? 'this' : null);
  const WINDOWISH = new Set(['window', 'self', 'top', 'parent', 'globalThis', 'frames', 'opener']);
  const inFunction = (anc, name) => anc.some(a => (a.type === 'FunctionDeclaration' && a.id && a.id.name === name));

  check('static/no-network-apis', () => {
    const BAD = ['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel',
      'Worker', 'SharedWorker', 'importScripts', 'BroadcastChannel', 'MessageChannel', 'WebTransport', 'Request', 'navigator.sendBeacon',
      'serviceWorker', 'sendBeacon', 'indexedDB', 'caches', 'sessionStorage', 'cookie', 'ping'];
    const p = [];
    globalRefs.forEach(r => { if (BAD.includes(r.id.name)) p.push(`line ${line(r.id)}: ${r.id.name}`); });
    members.forEach(({ n }) => { const k = propName(n); if (BAD.includes(k)) p.push(`line ${line(n)}: .${k} (${code(n)})`); });
    walk.simple(ast, { ImportExpression(n) { p.push(`line ${line(n)}: dynamic import()`); } });
    // localStorage only in the two demo-mode branches (a page opened directly, outside Standard Notes)
    globalRefs.filter(r => r.id.name === 'localStorage').forEach(r => { if (!inFunction(r.anc, 'load') && !inFunction(r.anc, 'saveOut')) p.push(`line ${line(r.id)}: localStorage outside demo mode`); });
    if (globalRefs.filter(r => r.id.name === 'localStorage').length !== 2) p.push('expected exactly 2 uses of localStorage (demo mode only), found ' + globalRefs.filter(r => r.id.name === 'localStorage').length);
    // new Image() only as a decoder for a picked file (its src is checked in static/url-sinks)
    return p;
  });
  check('static/no-eval-or-console', () => {
    const p = [];
    globalRefs.forEach(r => {
      if (['eval', 'console', 'execScript'].includes(r.id.name)) p.push(`line ${line(r.id)}: ${r.id.name}`);
      if (r.id.name === 'Function' && r.parent && (r.parent.type === 'NewExpression' || r.parent.type === 'CallExpression') && r.parent.callee === r.id) p.push(`line ${line(r.id)}: Function constructor`);
      if (['setTimeout', 'setInterval'].includes(r.id.name) && r.parent.type === 'CallExpression' && r.parent.callee === r.id) {
        const a = r.parent.arguments[0];
        const stringy = !a || (a.type === 'Literal') || a.type === 'TemplateLiteral' || a.type === 'BinaryExpression' || a.type === 'TaggedTemplateExpression' ||
          (a.type === 'CallExpression' && a.callee.type === 'Identifier' && a.callee.name === 'String');
        if (stringy) p.push(`line ${line(r.id)}: ${r.id.name} with something other than a function: ${code(r.parent)}`);
      }
    });
    members.forEach(({ n }) => { const k = propName(n); if ((k === 'write' || k === 'writeln') && objName(n) === 'document') p.push(`line ${line(n)}: document.${k}`); if (k === 'constructor' && n.computed) p.push(`line ${line(n)}: ['constructor'] access`); });
    return p;
  });
  check('static/no-navigation-apis', () => {
    const p = [];
    globalRefs.forEach(r => { if (['location', 'history', 'open', 'navigation', 'opener'].includes(r.id.name)) p.push(`line ${line(r.id)}: ${r.id.name}`); });
    members.forEach(({ n }) => {
      const k = propName(n), o = objName(n);
      if (['location', 'history', 'navigation'].includes(k)) p.push(`line ${line(n)}: .${k} (${code(n)})`);
      if (k === 'domain' && o === 'document') p.push(`line ${line(n)}: document.domain`);
      if (k === 'name' && WINDOWISH.has(o)) p.push(`line ${line(n)}: window.name`);
      if ((k === 'open' || k === 'close') && (WINDOWISH.has(o) || o === 'document')) p.push(`line ${line(n)}: ${code(n)}`);
      if (['submit', 'requestSubmit', 'pushState', 'replaceState'].includes(k)) p.push(`line ${line(n)}: .${k}`);
    });
    // .click() only on the file pickers and the add-task button
    const CLICK_OK = new Set(['fin', 'fi', "$('#addTaskBtn')"]);
    walk.simple(ast, { CallExpression(n) {
      if (n.callee.type === 'MemberExpression' && propName(n.callee) === 'click' && n.arguments.length === 0) {
        const recv = norm(src.slice(n.callee.object.start, n.callee.object.end));
        if (!CLICK_OK.has(recv)) p.push(`line ${line(n)}: ${recv}.click()`);
      }
    } });
    walk.simple(ast, { AssignmentExpression(n) {
      if (n.left.type === 'MemberExpression' && propName(n.left) === 'target' && !(n.right.type === 'Literal' && n.right.value === '_blank')) p.push(`line ${line(n)}: link target other than _blank: ${code(n)}`);
    } });
    return p;
  });

  /* ---- postMessage ---- */
  check('static/postmessage-guarded', () => {
    const p = [];
    const calls = []; walk.ancestor(ast, { CallExpression(n, anc) { if (n.callee.type === 'MemberExpression' && propName(n.callee) === 'postMessage') calls.push({ n, anc: anc.slice() }); } });
    if (calls.length !== 1) p.push(`expected exactly 1 postMessage call, found ${calls.length}` + calls.map(c => `\n      line ${line(c.n)}: ${code(c.n)}`).join(''));
    calls.forEach(({ n, anc }) => {
      if (code(n.callee) !== 'window.parent.postMessage') p.push(`line ${line(n)}: posts to ${code(n.callee.object)} (only window.parent is allowed)`);
      if (!inFunction(anc, 'post')) p.push(`line ${line(n)}: postMessage outside post()`);
      const t = n.arguments[1];
      const b = t && t.type === 'Identifier' ? A.bindingOf.get(t) : null;
      const guard = "/^https?:\\/\\/[^/]+$/i.test(parentOrigin) ? parentOrigin : '*'";
      if (!b || b.kind !== 'const' || !b.decl.init || code(b.decl.init) !== guard) p.push(`line ${line(n)}: target origin must be the pinned host origin: const target = ${guard}`);
    });
    const listeners = []; walk.ancestor(ast, { CallExpression(n, anc) { if (n.callee.type === 'MemberExpression' && propName(n.callee) === 'addEventListener' && n.arguments[0] && n.arguments[0].value === 'message') listeners.push({ n, anc: anc.slice() }); } });
    if (listeners.length !== 2) p.push(`expected 2 message listeners (window, and document for mobile), found ${listeners.length}`);
    listeners.forEach(({ n, anc }) => { if (!inFunction(anc, 'listen')) p.push(`line ${line(n)}: message listener outside listen()`); if (!(n.arguments[1] && n.arguments[1].name === 'onMsg')) p.push(`line ${line(n)}: message listener is not onMsg`); });
    globalRefs.forEach(r => { if (r.id.name === 'onmessage') p.push(`line ${line(r.id)}: onmessage`); });
    members.forEach(({ n }) => { if (propName(n) === 'onmessage') p.push(`line ${line(n)}: .onmessage`); });
    return p;
  });

  /* ---- HTML sinks: constant, escaped, or a vetted builder ---- */
  const memo = new Map(), busy = new Set();
  const fnOf = (b) => {
    if (!b) return null;
    if (b.kind === 'function') return b.decl;
    if (b.kind === 'const' && b.simple && b.decl.init && /Function/.test(b.decl.init.type)) return b.decl.init;
    return null;
  };
  const writesTo = (b) => A.refs.filter(r => r.binding === b);
  function returnsOf(fn) {
    if (fn.type === 'ArrowFunctionExpression' && fn.expression) return [fn.body];
    const out = [];
    walk.recursive(fn.body, null, { Function() {}, ReturnStatement(n, st, c) { out.push(n.argument || { type: 'Literal', value: null }); } });
    return out;
  }
  const STRMETHODS = new Set(['padStart', 'padEnd', 'toUpperCase', 'toLowerCase', 'trim', 'slice', 'substring']);
  function safe(n) {
    if (!n) return true;
    if (memo.has(n)) return memo.get(n);
    if (busy.has(n)) return true;            // a cycle (html += html): the other contributions decide
    busy.add(n); const v = safeRaw(n); busy.delete(n); memo.set(n, v); return v;
  }
  let why = [];
  const no = (n, reason) => { why.push(`${reason}: ${code(n)}`); return false; };
  function safeRaw(n) {
    switch (n.type) {
      case 'Literal': return true;
      case 'TemplateLiteral': return n.expressions.every(safe);
      case 'BinaryExpression': return n.operator === '+' ? safe(n.left) && safe(n.right) : true;   // every other operator yields a number or boolean
      case 'UnaryExpression': return true;
      case 'UpdateExpression': return true;
      case 'ConditionalExpression': return safe(n.consequent) && safe(n.alternate);
      case 'LogicalExpression': return safe(n.left) && safe(n.right);
      case 'SequenceExpression': return safe(n.expressions[n.expressions.length - 1]);
      case 'AssignmentExpression': return n.operator === '=' ? safe(n.right) : (n.operator === '+=' ? safe(n.left) && safe(n.right) : true);
      case 'MemberExpression': return (!n.computed && n.property.name === 'length') || no(n, 'a property value');
      case 'Identifier': {
        if (['undefined', 'NaN', 'Infinity'].includes(n.name)) return true;
        const b = A.bindingOf.get(n);
        if (!b || !['const', 'let', 'var'].includes(b.kind) || !b.simple) return no(n, b ? 'a ' + b.kind + ' value' : 'a global');
        if (b.decl.init && !(b.decl.init.type === 'ArrayExpression' ? safeArray(b.decl.init) : safe(b.decl.init))) return no(n, 'set from an unsafe value');
        for (const r of writesTo(b)) {
          const P = r.parent;
          if (P.type === 'AssignmentExpression' && P.left === r.id && !safe(P)) return no(P, 'assigned an unsafe value');
          if (P.type === 'MemberExpression' && P.object === r.id) {
            const k = propName(P), G = r.grand;
            if (k === 'push' && G.type === 'CallExpression' && G.callee === P) { if (!G.arguments.every(safe)) return no(G, 'pushes an unsafe value'); }
            else if (G && G.type === 'AssignmentExpression' && G.left === P) return no(G, 'changed in place');      // x[i] = ..., x.prop = ...
            else if (['unshift', 'splice', 'fill', 'concat', 'copyWithin'].includes(k)) return no(G, 'changed in place');
          }
          if (P.type === 'ForOfStatement' || P.type === 'ForInStatement') { if (P.left === r.id) return false; }
        }
        return true;
      }
      case 'CallExpression': {
        const c = n.callee;
        if (c.type === 'Identifier') {
          const cb = A.bindingOf.get(c);
          if ((ESCAPERS.has(c.name) || BUILDERS.has(c.name)) && cb && cb.kind === 'function') return true;   // the one pinned definition
          if (['Number', 'parseInt', 'parseFloat'].includes(c.name) && !A.bindingOf.get(c)) return true;
          if (c.name === 'String' && !A.bindingOf.get(c)) return n.arguments.every(safe);
          const b = A.bindingOf.get(c), fn = fnOf(b);
          if (fn && writesTo(b).every(r => !(r.parent.type === 'AssignmentExpression' && r.parent.left === r.id))) return returnsOf(fn).every(safe) || no(n, 'returns an unsafe value');
          return no(n, 'an unknown function');
        }
        if (c.type === 'MemberExpression') {
          const k = propName(c);
          if (objName(c) === 'Math' && !A.bindingOf.get(c.object)) return true;
          if (k === 'toFixed') return true;
          if (k === 'join') return safeArray(c.object) && n.arguments.every(safe);
          if (STRMETHODS.has(k)) return safe(c.object) && n.arguments.every(safe);
        }
        return no(n, 'an unknown function');
      }
      default: return no(n, 'a ' + n.type);
    }
  }
  function safeArray(n) {
    if (n.type === 'ArrayExpression') return n.elements.every(e => e && e.type !== 'SpreadElement' && safe(e));
    if (n.type === 'Identifier') return safe(n);
    if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression' && propName(n.callee) === 'map') {
      const f = n.arguments[0]; return !!f && /Function/.test(f.type) && returnsOf(f).every(safe);
    }
    if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression' && ['filter', 'slice'].includes(propName(n.callee))) return safeArray(n.callee.object);
    return false;
  }
  const sinks = [];   // { kind, node, value }
  walk.ancestor(ast, {
    AssignmentExpression(n, anc) {
      if (n.left.type !== 'MemberExpression') return;
      const k = propName(n.left);
      if (['innerHTML', 'outerHTML', 'srcdoc'].includes(k)) {
        if (k === 'innerHTML' && inFunctionExpr(anc, 'elH')) return;   // elH's own body: its callers are checked instead
        sinks.push({ kind: k, node: n, value: n.operator === '+=' ? null : n.right, anc: anc.slice() });
      }
    },
    CallExpression(n, anc) {
      const c = n.callee;
      if (c.type === 'Identifier' && c.name === 'elH') sinks.push({ kind: 'elH()', node: n, value: n.arguments[2] });
      if (c.type === 'MemberExpression') {
        const k = propName(c);
        if (k === 'insertAdjacentHTML') sinks.push({ kind: k, node: n, value: n.arguments[1] });
        if (k === 'createContextualFragment' || k === 'setHTMLUnsafe' || k === 'parseHTMLUnsafe') sinks.push({ kind: k, node: n, value: null });
        if (k === 'parseFromString' && !(inFunction(anc, 'readHtmlTable') || inFunction(anc, 'readSpreadsheetXml'))) sinks.push({ kind: 'DOMParser outside the reviewed readers', node: n, value: null });
      }
    },
  });
  function inFunctionExpr(anc, name) { return anc.some(a => a.type === 'VariableDeclarator' && a.id.name === name); }
  check('static/html-sinks', () => {
    const p = [];
    sinks.forEach(s => { why = []; if (!s.value || !safe(s.value)) p.push(`line ${line(s.node)}: ${s.kind} gets a value that is not fixed text, escaped, or from a vetted builder: ${code(s.node)}` + (why.length ? '\n        because of ' + why.slice(0, 3).join('\n        and ') : '')); });
    return p;
  });
  check('static/text-helper', () => {
    const p = [];
    const want = {
      el: "const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }",
      elH: "const elH = (tag, cls, html) => { const e = document.createElement(tag); if (cls) e.className = cls; e.innerHTML = html; return e; }",
    };
    for (const [k, v] of Object.entries(want)) { const i = norm(src).indexOf(v); if (i < 0) p.push(`${k}() is not the reviewed definition: ${v}`); }
    return p;
  });

  /* ---- URL sinks ---- */
  check('static/url-sinks', () => {
    const p = [];
    const ELEM = (obj) => { if (obj.type !== 'Identifier') return false; const b = A.bindingOf.get(obj); if (!b || !b.decl) return false;
      const inits = [b.decl.init, ...writesTo(b).filter(r => r.parent.type === 'AssignmentExpression' && r.parent.left === r.id).map(r => r.parent.right)].filter(Boolean);
      return inits.some(i => (i.type === 'CallExpression' && ((i.callee.type === 'Identifier' && ['el', 'elH'].includes(i.callee.name)) || code(i.callee) === 'document.createElement')) || (i.type === 'NewExpression' && i.callee.name === 'Image') ||
        (i.type === 'ConditionalExpression' && [i.consequent, i.alternate].some(x => x.type === 'CallExpression' && x.callee.name === 'el'))); };
    const from = (r, fname) => { if (r.type === 'CallExpression' && r.callee.type === 'Identifier' && r.callee.name === fname) return true;
      if (r.type === 'Identifier') { const b = A.bindingOf.get(r); return !!(b && b.kind === 'const' && b.decl.init && b.decl.init.type === 'CallExpression' && code(b.decl.init.callee) === fname); } return false; };
    walk.ancestor(ast, { AssignmentExpression(n, anc) {
      if (n.left.type !== 'MemberExpression') return;
      const k = propName(n.left), r = n.right;
      if (k === 'href') {
        const ok = from(r, 'safeUrl') || from(r, 'fileDownloadUri') || (inFunction(anc, 'activateThemes') && r.type === 'Identifier' && r.name === 'url');
        if (!ok) p.push(`line ${line(n)}: href set from something other than safeUrl()/fileDownloadUri(): ${code(n)}`);
      }
      if (k === 'src' && (ELEM(n.left.object) || n.left.object.type !== 'Identifier')) {
        if (!(from(r, 'fileDataUri') || from(r, 'URL.createObjectURL'))) p.push(`line ${line(n)}: src set from something other than fileDataUri()/a picked file: ${code(n)}`);
      }
      if (k === 'download' && !from(r, 'safeFileName')) p.push(`line ${line(n)}: download name not from safeFileName(): ${code(n)}`);
      if (['action', 'formAction', 'data', 'codebase', 'ping', 'background', 'poster', 'srcset', 'lowsrc', 'dynsrc'].includes(k) && ELEM(n.left.object)) p.push(`line ${line(n)}: .${k} on an element`);
    } });
    walk.simple(ast, { CallExpression(n) {
      if (n.callee.type === 'MemberExpression' && ['setAttribute', 'setAttributeNS'].includes(propName(n.callee))) {
        const a = n.arguments[n.callee.property.name === 'setAttributeNS' ? 1 : 0];
        if (!a || a.type !== 'Literal' || typeof a.value !== 'string') p.push(`line ${line(n)}: setAttribute with a computed name`);
        else if (/^(on|href$|src$|srcdoc$|srcset$|style$|action$|formaction$|xlink:href$|data$|ping$|target$)/i.test(a.value)) p.push(`line ${line(n)}: setAttribute('${a.value}', …)`);
      }
    } });
    return p;
  });

  /* ---- prototype hardening ---- */
  check('static/prototype-hardening', () => {
    const want = "[Object.prototype, Array.prototype, Function.prototype, String.prototype].forEach(p => Object.preventExtensions(p));";
    const top = ast.body.find(s => s.type === 'ExpressionStatement' && code(s) === want);
    const bridge = ast.body.findIndex(s => s.type === 'VariableDeclaration' && s.declarations[0].id.name === 'SNBridge');
    if (!top) return ['the built-in prototypes are not locked at the start of the script: ' + want];
    if (ast.body.indexOf(top) > bridge) return ['the prototypes must be locked before any other code runs'];
    if (!/^\s*['"]use strict['"]/.test(src)) return ['the script must start with "use strict" so a blocked change fails loudly'];
    return [];
  });

  /* ---- the save on closing respects read-only ---- */
  // The bridge refuses too, but this layer must not be dropped quietly: every flushNow() sits under `if (… && !readOnly)`.
  check('static/unload-respects-read-only', () => {
    const p = [], calls = [];
    walk.ancestor(ast, { CallExpression(n, anc) { if (n.callee.type === 'MemberExpression' && propName(n.callee) === 'flushNow') calls.push({ n, anc: anc.slice() }); } });
    if (!calls.length) p.push('no flushNow() call found: the save on closing has moved; update this check');
    calls.forEach(({ n, anc }) => {
      const guarded = anc.some(a => a.type === 'IfStatement' && /(^|&&\s*)!readOnly(\s*&&|$)/.test(code(a.test).replace(/[()]/g, '')));
      if (!guarded) p.push(`line ${line(n)}: flushNow() is not inside an if that requires !readOnly`);
    });
    return p;
  });

  /* ---- reviewed functions pinned by hash ---- */
  // a reviewed function is the one function declaration with that name (or, for el/elH, the one const arrow)
  const fnDecls = {}, fnConsts = {};
  walk.simple(ast, {
    FunctionDeclaration(n) { if (PINNED.includes(n.id.name)) (fnDecls[n.id.name] = fnDecls[n.id.name] || []).push(src.slice(n.start, n.end)); },
    VariableDeclarator(n) { if (n.id.type === 'Identifier' && PINNED.includes(n.id.name) && n.init && /Function/.test(n.init.type)) (fnConsts[n.id.name] = fnConsts[n.id.name] || []).push(src.slice(n.start, n.end)); },
  });
  const fnSources = {};
  PINNED.forEach(k => { fnSources[k] = fnDecls[k] || fnConsts[k] || []; });
  check('static/pinned-builders', () => {
    const p = [];
    PINNED.forEach(k => {
      const s = fnSources[k] || [];
      if (s.length !== 1) { p.push(`${k}: expected exactly one definition, found ${s.length}`); return; }
      const h = fnHash(s[0]);
      if (!pins || pins[k] !== h) p.push(`${k} changed (hash ${h}, pinned ${pins ? pins[k] : 'none'}). Have the change reviewed, then update tests/pinned.json.`);
    });
    return p;
  });

  /* ---- manifests: versions and URLs ---- */
  check('static/manifests', () => {
    const p = [];
    let ext, pkg; try { ext = JSON.parse(fs.readFileSync(path.join(root, 'ext.json'), 'utf8')); pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')); } catch (e) { return ['ext.json or package.json is not valid JSON']; }
    if (ext.version !== pkg.version) p.push(`ext.json version ${ext.version} ≠ package.json version ${pkg.version}`);
    if (ext.download_url !== `https://github.com/justice2425/sn-tasks/archive/refs/tags/v${ext.version}.zip`) p.push('ext.json download_url does not point at the matching tag: ' + ext.download_url);
    if (ext.url !== 'https://justice2425.github.io/sn-tasks/index.html') p.push('ext.json url changed: ' + ext.url);
    if (ext.latest_url !== 'https://justice2425.github.io/sn-tasks/ext.json') p.push('ext.json latest_url changed: ' + ext.latest_url);
    if (ext.identifier !== 'com.justice2425.tasks') p.push('ext.json identifier changed: ' + ext.identifier);
    // WRITER names the data format: it changes only on purpose (with tests/pinned.json "format"), never past this version
    const w = src.match(/const WRITER = (\d+);/), v = String(ext.version).split('.').map(Number), vn = v[0] * 10000 + v[1] * 100 + v[2];
    if (!w) p.push('index.html has no WRITER (data format) number');
    else {
      if (pins && pinsFormat !== undefined && Number(w[1]) !== pinsFormat) p.push(`index.html WRITER is ${w[1]} but tests/pinned.json records data format ${pinsFormat}. Change both together, and only when saved boards gain things older versions wouldn't keep.`);
      if (Number(w[1]) > vn) p.push(`index.html WRITER (${w[1]}) is newer than this version (${ext.version})`);
    }
    const extra = Object.keys(ext).filter(k => !['identifier', 'name', 'content_type', 'area', 'version', 'description', 'url', 'download_url', 'latest_url'].includes(k));
    if (extra.length) p.push('unexpected ext.json fields: ' + extra.join(', '));
    return p;
  });

  return { results, fnSources };
}
