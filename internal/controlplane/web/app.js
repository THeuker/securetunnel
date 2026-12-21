// SecureTunnel web console. Plain DOM, no dependencies, no HTML from
// strings: the page runs under a strict CSP with Trusted Types, so every
// node is built with h() and every value goes in as text.
'use strict';

const RANK = { viewer: 1, operator: 2, admin: 3 };
const ROLES = ['viewer', 'operator', 'admin'];
const state = { me: null, settings: {}, orgs: null, token: 0 };

// --- DOM ---

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k in el && typeof v !== 'string') el[k] = v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  append(el, kids);
  return el;
}

function append(el, ...kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

const $ = (id) => document.getElementById(id);
const clear = (el) => { el.replaceChildren(); return el; };
const announce = (msg) => { $('announce').textContent = msg; };

// --- API ---

class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function api(method, path, body) {
  const opts = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
  if (method !== 'GET') opts.headers['X-St-Console'] = '1';
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch('/api/v1' + path, opts);
  } catch {
    throw new ApiError(0, 'The control plane could not be reached. Check your connection and try again.');
  }
  if (res.status === 401) {
    signedOut();
    throw new ApiError(401, 'Your session has ended. Sign in again.');
  }
  const type = res.headers.get('Content-Type') || '';
  const data = type.includes('json') ? await res.json().catch(() => null) : await res.text();
  if (!res.ok) throw new ApiError(res.status, (data && data.error) || `The request failed (${res.status}).`);
  return data;
}

const enc = encodeURIComponent;
const can = (need) => state.me && RANK[state.me.role] >= RANK[need];
const isStaff = () => state.me && !state.me.org;

// --- time ---

const never = (t) => !t || t.startsWith('0001-');
const rtf = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
const dtf = new Intl.DateTimeFormat('en', { dateStyle: 'medium', timeStyle: 'short' });

function ago(t, none = 'Never') {
  if (never(t)) return h('span', { class: 'is-muted', text: none });
  const d = new Date(t);
  const s = (d.getTime() - Date.now()) / 1000;
  const a = Math.abs(s);
  let text;
  if (a < 45) text = s < 0 ? 'just now' : 'in a few seconds';
  else if (a < 3600) text = rtf.format(Math.round(s / 60), 'minute');
  else if (a < 86400) text = rtf.format(Math.round(s / 3600), 'hour');
  else if (a < 86400 * 45) text = rtf.format(Math.round(s / 86400), 'day');
  else text = dtf.format(d);
  return h('time', { datetime: t, title: dtf.format(d), class: 'num', text });
}

const when = (t) => never(t) ? h('span', { class: 'is-muted', text: 'Never' }) : h('time', { datetime: t, class: 'num', text: dtf.format(new Date(t)) });

// --- routing: #/orgs/acme/resources?limit=500 ---

function route() {
  const [path, query] = location.hash.replace(/^#\/?/, '').split('?');
  const parts = path.split('/').filter(Boolean).map(decodeURIComponent);
  return { parts, q: new URLSearchParams(query || '') };
}

function go(hash) {
  if (location.hash === hash) render();
  else location.hash = hash;
}

const ORG_TABS = [
  { id: 'resources', label: 'Resources', need: 'viewer', view: resourcesView },
  { id: 'sites', label: 'Sites and connectors', need: 'viewer', view: sitesView },
  { id: 'domains', label: 'Domains', need: 'viewer', view: domainsView },
  { id: 'policies', label: 'Policies', need: 'viewer', view: policiesView },
  { id: 'users', label: 'Users', need: 'viewer', view: usersView },
  { id: 'sign-in', label: 'Sign-in', need: 'viewer', view: orgSignInView },
  { id: 'admins', label: 'Admins', need: 'admin', view: adminsView },
  { id: 'tokens', label: 'API tokens', need: 'admin', view: tokensView },
  { id: 'audit', label: 'Audit log', need: 'viewer', view: auditView },
];

const PROVIDER_TABS = [
  { id: 'edges', label: 'Edges', need: 'viewer', view: edgesView },
  { id: 'staff', label: 'Staff', need: 'admin', view: adminsView },
  { id: 'tokens', label: 'API tokens', need: 'admin', view: tokensView },
  { id: 'sign-in', label: 'Staff sign-in', need: 'admin', view: providerSignInView },
  { id: 'audit', label: 'Audit log', need: 'viewer', view: auditView },
];

async function render() {
  const token = ++state.token;
  const { parts, q } = route();
  const main = clear($('main'));
  const context = clear($('context'));

  if (!isStaff() && parts[0] !== 'orgs') return go(`#/orgs/${enc(state.me.org)}/resources`);
  if (!isStaff() && parts[1] !== state.me.org) return go(`#/orgs/${enc(state.me.org)}/${enc(parts[2] || 'resources')}`);

  let ctx;
  if (parts[0] === 'orgs' && parts[1]) {
    const tabs = ORG_TABS.filter((t) => can(t.need));
    const tab = tabs.find((t) => t.id === parts[2]) || tabs[0];
    ctx = { kind: 'org', org: parts[1], base: `/orgs/${enc(parts[1])}`, tab, tabs, extra: parts[3], q, token };
  } else if (parts[0] === 'provider' && isStaff()) {
    const tabs = PROVIDER_TABS.filter((t) => can(t.need));
    const tab = tabs.find((t) => t.id === parts[1]) || tabs[0];
    ctx = { kind: 'provider', base: '', tab, tabs, q, token };
  } else {
    ctx = { kind: 'home', q, token };
  }
  barNav(ctx);
  contextHead(context, ctx);
  document.title = (ctx.tab ? ctx.tab.label + ' - ' : '') + (ctx.org ? ctx.org + ' - ' : '') + 'SecureTunnel console';
  if (ctx.kind === 'home') return orgsView(main, ctx);
  return ctx.tab.view(main, ctx);
}

const stale = (ctx) => ctx.token !== state.token;

function barNav(ctx) {
  const nav = clear($('bar-nav'));
  if (!isStaff()) return;
  const link = (href, label, current) => h('a', { href, text: label, 'aria-current': current ? 'page' : null });
  append(nav, [
    link('#/', 'Organizations', ctx.kind !== 'provider'),
    link('#/provider/edges', 'Provider', ctx.kind === 'provider'),
  ]);
}

function contextHead(el, ctx) {
  if (ctx.kind === 'home') { el.hidden = true; return; }
  el.hidden = false;
  const head = h('div', { class: 'context-head' });
  if (ctx.kind === 'org') {
    const title = h('div', {}, h('h1', { text: ctx.org }), h('p', { class: 'context-sub', text: 'Organization' }));
    append(head, title);
    if (isStaff()) append(head, orgSwitcher(ctx, title));
  } else {
    append(head, h('div', {}, h('h1', { text: 'Provider' }), h('p', { class: 'context-sub', text: 'Edges, staff and settings for the whole instance' })));
  }
  const tabs = h('nav', { class: 'tabs', 'aria-label': ctx.kind === 'org' ? 'Organization' : 'Provider' },
    ctx.tabs.map((t) => h('a', {
      href: ctx.kind === 'org' ? `#/orgs/${enc(ctx.org)}/${t.id}` : `#/provider/${t.id}`,
      text: t.label, 'aria-current': t === ctx.tab ? 'page' : null,
    })));
  append(el, [head, tabs]);
}

function orgSwitcher(ctx, title) {
  const sel = h('select', { id: 'org-switch', 'aria-label': 'Switch organization' },
    h('option', { value: ctx.org, text: ctx.org }));
  const wrap = h('div', { class: 'switcher' }, h('label', { for: 'org-switch', text: 'Switch to' }), sel);
  const fill = (orgs) => {
    clear(sel);
    for (const o of orgs) append(sel, h('option', { value: o.slug, text: o.name && o.name !== o.slug ? `${o.name} (${o.slug})` : o.slug, selected: o.slug === ctx.org }));
    const cur = orgs.find((o) => o.slug === ctx.org);
    if (cur && cur.name && cur.name !== cur.slug) title.querySelector('.context-sub').textContent = cur.name;
  };
  sel.addEventListener('change', () => go(`#/orgs/${enc(sel.value)}/${ctx.tab.id}`));
  if (state.orgs) fill(state.orgs);
  else api('GET', '/orgs').then((o) => { state.orgs = o || []; if (!stale(ctx)) fill(state.orgs); }).catch(() => {});
  return wrap;
}

// --- building blocks ---

function viewHead(title, line, ...actions) {
  return h('div', { class: 'view-head' },
    h('div', {}, h('h2', { text: title }), line ? h('p', { text: line }) : null),
    actions.length ? h('div', { class: 'actions' }, actions) : null);
}

function failed(err, retry) {
  return h('div', { class: 'failed', role: 'alert' },
    h('p', { class: 'strong', text: err.status === 403 ? 'You do not have access to this.' : 'This could not be loaded.' }),
    h('p', { text: err.message }),
    retry ? h('button', { type: 'button', class: 'btn', text: 'Try again', onclick: retry }) : null);
}

function empty(title, line, action) {
  return h('div', { class: 'empty' }, h('p', { class: 'strong', text: title }), h('p', { text: line }), action || null);
}

function skeleton(cols, rows = 3) {
  return h('div', { class: 'table-wrap', 'aria-busy': 'true' },
    h('table', { class: 'skeleton', 'aria-label': 'Loading' },
      h('tbody', {}, Array.from({ length: rows }, () => h('tr', {}, Array.from({ length: cols }, () => h('td', {}, h('span'))))))));
}

// table renders rows with labelled cells, which stack on small screens.
function table(head, rows) {
  return h('div', { class: 'table-wrap' },
    h('table', { class: 'stack' },
      h('thead', {}, h('tr', {}, head.map((c) => h('th', { scope: 'col', text: c })))),
      h('tbody', {}, rows.map((cells) => {
        const tr = h('tr', { class: cells.isNew ? 'is-new' : null });
        cells.forEach((c, i) => {
          const isAct = i === cells.length - 1 && head[i] === '';
          append(tr, h('td', { class: isAct ? 'act' : (c && c.cls) || null, 'data-label': head[i] || null }, c && c.node !== undefined ? c.node : c));
        });
        return tr;
      }))));
}

const mono = (text) => h('span', { class: 'mono', text });
const cell = (node, cls) => ({ node, cls });

// loader shows a skeleton, then calls draw with the data, or an error with a retry.
async function loader(el, ctx, cols, load, draw) {
  const run = async () => {
    clear(el).append(skeleton(cols));
    try {
      const data = await load();
      if (stale(ctx)) return;
      clear(el);
      draw(data);
    } catch (err) {
      if (stale(ctx) || err.status === 401) return;
      clear(el).append(failed(err, run));
    }
  };
  await run();
  return run;
}

function copyButton(text, label = 'Copy') {
  const b = h('button', { type: 'button', class: 'btn btn-small', text: label });
  b.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(text);
      b.textContent = 'Copied';
      announce('Copied to the clipboard');
      setTimeout(() => { b.textContent = label; }, 2000);
    } catch {
      b.textContent = 'Select and copy';
    }
  });
  return b;
}

function secret(title, line, lines, extra) {
  return h('div', { class: 'graphite', role: 'region', 'aria-label': title },
    h('h3', { text: title }), h('p', { text: line }),
    lines.map((l) => h('div', { class: 'cmd' }, h('code', { text: l }), copyButton(l))),
    extra || null,
    h('div', { class: 'actions' }, h('button', { type: 'button', class: 'btn btn-small', text: 'Done', onclick: (e) => e.target.closest('.graphite').remove() })));
}

// form builds a panel from field specs; onSubmit gets the values and may throw.
function form({ title, fields, submit, onSubmit, cancel, primary = true }) {
  const err = h('p', { class: 'form-error', role: 'alert' });
  const inputs = {};
  const rows = {};
  const values = () => Object.fromEntries(Object.entries(inputs).map(([k, i]) => [k, i.type === 'checkbox' ? i.checked : i.value.trim()]));
  const refresh = () => {
    const v = values();
    for (const f of fields) if (f.show) {
      const on = f.show(v);
      rows[f.name].hidden = !on;
      inputs[f.name].disabled = !on;
    }
  };
  const grid = h('div', { class: 'grid' }, fields.map((f) => {
    const id = 'f-' + f.name + '-' + Math.random().toString(36).slice(2, 7);
    let input;
    if (f.type === 'select') {
      input = h('select', { id, name: f.name, required: f.required }, f.options.map((o) => {
        const [value, label] = Array.isArray(o) ? o : [o, o];
        return h('option', { value, text: label, selected: value === f.value });
      }));
    } else if (f.type === 'textarea') {
      input = h('textarea', { id, name: f.name, class: f.code ? 'code' : null, required: f.required, spellcheck: f.code ? 'false' : null, placeholder: f.placeholder, readOnly: f.readOnly });
      input.value = f.value || '';
    } else if (f.type === 'checkbox') {
      input = h('input', { id, name: f.name, type: 'checkbox', checked: !!f.value, disabled: f.readOnly });
    } else {
      input = h('input', {
        id, name: f.name, type: f.type || 'text', required: f.required, pattern: f.pattern, placeholder: f.placeholder,
        autocomplete: f.autocomplete || 'off', spellcheck: 'false', inputmode: f.inputmode, min: f.min, max: f.max, readOnly: f.readOnly,
        'aria-describedby': f.help ? id + '-help' : null,
      });
      input.value = f.value === undefined ? '' : String(f.value);
    }
    inputs[f.name] = input;
    input.addEventListener('change', refresh);
    const help = f.help ? h('span', { class: 'help', id: id + '-help', text: f.help }) : null;
    const row = f.type === 'checkbox'
      ? h('div', { class: 'field' + (f.wide ? ' wide' : '') }, h('label', { class: 'check', for: id }, input, f.label), help)
      : h('div', { class: 'field' + (f.wide ? ' wide' : '') }, h('label', { for: id, text: f.label }), input, help);
    rows[f.name] = row;
    return row;
  }));
  const btn = h('button', { type: 'submit', class: primary ? 'btn btn-primary' : 'btn', text: submit });
  const el = h('form', { class: 'panel', novalidate: false },
    title ? h('h3', { text: title }) : null, grid,
    h('div', { class: 'actions' }, btn, cancel ? h('button', { type: 'button', class: 'btn btn-quiet', text: 'Cancel', onclick: cancel }) : null, err));
  el.addEventListener('submit', async (e) => {
    e.preventDefault();
    err.textContent = '';
    btn.disabled = true;
    btn.classList.add('is-busy');
    try {
      await onSubmit(values(), el);
    } catch (x) {
      if (x.status !== 401) err.textContent = x.message;
    } finally {
      btn.disabled = false;
      btn.classList.remove('is-busy');
    }
  });
  refresh();
  el.inputs = inputs;
  return el;
}

// disclosure is a button that shows and hides a panel built on first open.
function disclosure(label, build, holder) {
  const b = h('button', { type: 'button', class: 'btn', text: label, 'aria-expanded': 'false' });
  let panel = null;
  const close = () => { if (panel) panel.remove(); panel = null; b.setAttribute('aria-expanded', 'false'); b.focus(); };
  b.addEventListener('click', () => {
    if (panel) return close();
    panel = build(close);
    holder.prepend(panel);
    b.setAttribute('aria-expanded', 'true');
    const first = panel.querySelector('input:not([type=hidden]), select, textarea');
    if (first) first.focus();
  });
  return b;
}

function confirmAction({ title, body, ok, typed }) {
  const dlg = $('dialog');
  $('dialog-title').textContent = title;
  $('dialog-body').textContent = body;
  $('dialog-ok').textContent = ok;
  const input = $('dialog-input');
  const box = $('dialog-confirm');
  box.hidden = !typed;
  input.value = '';
  input.required = !!typed;
  if (typed) $('dialog-label').textContent = `Type ${typed} to confirm`;
  const okBtn = $('dialog-ok');
  const sync = () => { okBtn.disabled = !!typed && input.value.trim() !== typed; };
  input.oninput = sync;
  sync();
  return new Promise((resolve) => {
    const f = $('dialog-form');
    f.onsubmit = (e) => {
      e.preventDefault();
      const v = e.submitter ? e.submitter.value : 'ok';
      if (v === 'ok' && okBtn.disabled) return;
      dlg.close(v);
    };
    dlg.onclose = () => resolve(dlg.returnValue === 'ok');
    dlg.returnValue = '';
    dlg.showModal();
    (typed ? input : $('dialog-cancel')).focus();
  });
}

// act runs an action from a row button and shows failures above the view.
async function act(btn, msgEl, fn) {
  btn.disabled = true;
  btn.classList.add('is-busy');
  clear(msgEl);
  try {
    await fn();
  } catch (x) {
    if (x.status !== 401) append(msgEl, h('div', { class: 'failed', role: 'alert' }, h('p', { text: x.message })));
  } finally {
    btn.disabled = false;
    btn.classList.remove('is-busy');
  }
}

const list = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);
const NAME = '[a-z0-9]([a-z0-9-]*[a-z0-9])?';
const nameHelp = 'Lowercase letters, digits and dashes.';

// --- organizations ---

async function orgsView(main, ctx) {
  const holder = h('div');
  const body = h('div');
  append(main, viewHead('Organizations', 'Each organization has its own sites, resources, sign-in and admins.',
    can('admin') ? disclosure('New organization', (close) => form({
      title: 'New organization',
      fields: [
        { name: 'slug', label: 'Short name', required: true, pattern: NAME, help: 'Used in URLs and the API. ' + nameHelp, placeholder: 'acme' },
        { name: 'name', label: 'Display name', placeholder: 'Acme Corporation' },
      ],
      submit: 'Create organization', cancel: close,
      onSubmit: async (v) => {
        await api('POST', '/orgs', { slug: v.slug, name: v.name || v.slug });
        state.orgs = null;
        go(`#/orgs/${enc(v.slug)}/sites`);
      },
    }), holder) : null), holder, body);
  await loader(body, ctx, 3, () => api('GET', '/orgs'), (orgs) => {
    state.orgs = orgs || [];
    if (!state.orgs.length) return append(body, empty('No organizations yet', 'Create one for each customer. Each gets its own sites, resources and sign-in.'));
    append(body, table(['Organization', 'Short name', 'Created'], state.orgs.map((o) => [
      cell(h('a', { href: `#/orgs/${enc(o.slug)}/resources`, class: 'strong', text: o.name || o.slug })),
      mono(o.slug),
      ago(o.created_at),
    ])));
  });
}

// --- resources: the ledger ---

function accessCell(r) {
  if (r.type === 'tcp' || r.access === 'public') return h('span', {}, 'Public', h('span', { class: 'sub', text: r.type === 'tcp' ? 'TCP is never behind sign-in' : 'No sign-in' }));
  const rules = [];
  if (r.allow_emails && r.allow_emails.length) rules.push(r.allow_emails.join(', '));
  if (r.allow_domains && r.allow_domains.length) rules.push('@' + r.allow_domains.join(', @'));
  if (r.allow_groups && r.allow_groups.length) rules.push('groups ' + r.allow_groups.join(', '));
  let sub = rules.length ? rules.join('; ') : 'Anyone in the organization';
  if (r.policy_only) sub = 'Policies decide';
  return h('span', {}, 'Single sign-on', h('span', { class: 'sub', text: sub }));
}

async function resourcesView(main, ctx) {
  const holder = h('div');
  const msg = h('div');
  const body = h('div');
  let sites = [];
  const addForm = (close) => form({
    title: 'Add a resource',
    fields: [
      { name: 'type', label: 'Type', type: 'select', options: [['http', 'HTTP, by hostname'], ['tcp', 'TCP, by port']], value: 'http' },
      { name: 'name', label: 'Name', required: true, pattern: NAME, help: nameHelp, placeholder: 'wiki' },
      { name: 'hostname', label: 'Hostname', required: true, placeholder: state.settings.default_domain ? `wiki.${ctx.org}.${state.settings.default_domain}` : 'wiki.example.com',
        help: state.settings.default_domain ? `Under ${ctx.org}.${state.settings.default_domain}, or a verified domain.` : 'Under a verified domain.', show: (v) => v.type === 'http' },
      { name: 'listen_port', label: 'Port on the edges', type: 'number', required: true, min: 1, max: 65535, inputmode: 'numeric', show: (v) => v.type === 'tcp' },
      { name: 'site', label: 'Site', type: 'select', required: true, options: sites.map((s) => s.name) },
      { name: 'target', label: 'Target in the site', required: true, placeholder: '10.0.0.5:8080', help: 'host:port, as the connector reaches it.' },
      { name: 'scheme', label: 'Target speaks', type: 'select', options: [['http', 'HTTP'], ['https', 'HTTPS']], show: (v) => v.type === 'http' },
      { name: 'access', label: 'Access', type: 'select', options: [['sso', 'Single sign-on'], ['public', 'Public, no sign-in']], show: (v) => v.type === 'http' },
      { name: 'allow_emails', label: 'Allow emails', placeholder: 'ana@example.com, li@example.com', show: (v) => v.type === 'http' && v.access === 'sso' && !v.policy_only },
      { name: 'allow_domains', label: 'Allow email domains', placeholder: 'example.com', show: (v) => v.type === 'http' && v.access === 'sso' && !v.policy_only },
      { name: 'allow_groups', label: 'Allow groups', placeholder: 'engineering', show: (v) => v.type === 'http' && v.access === 'sso' && !v.policy_only },
      { name: 'policy_only', label: 'Only policies decide (no built-in rule)', type: 'checkbox', wide: true, show: (v) => v.type === 'http' && v.access === 'sso' },
    ],
    submit: 'Add resource', cancel: close,
    onSubmit: async (v) => {
      const r = { name: v.name, type: v.type, site: v.site, target: v.target };
      if (v.type === 'tcp') r.listen_port = Number(v.listen_port);
      else {
        Object.assign(r, { hostname: v.hostname.toLowerCase(), scheme: v.scheme, access: v.access });
        if (v.access === 'sso') {
          if (v.policy_only) r.policy_only = true;
          else Object.assign(r, { allow_emails: list(v.allow_emails), allow_domains: list(v.allow_domains), allow_groups: list(v.allow_groups) });
        }
      }
      await api('POST', `${ctx.base}/resources`, r);
      close();
      announce(`Resource ${v.name} added`);
      draw.fresh = v.name;
      await reload();
    },
  });
  const addBtn = can('operator') ? disclosure('Add resource', addForm, holder) : null;
  append(main, viewHead('Resources', 'What the edges publish, and where each request goes.', addBtn), msg, holder, body);

  const draw = (data) => {
    const [res, siteList, conns] = data;
    sites = siteList || [];
    if (addBtn) addBtn.disabled = !sites.length;
    if (!sites.length) return append(body, empty('No sites yet', 'A resource lives in a site. Add a site and enroll a connector there first.',
      h('a', { class: 'btn btn-primary', href: `#/orgs/${enc(ctx.org)}/sites`, text: 'Go to sites' })));
    if (!res || !res.length) return append(body, empty('No resources yet', 'Add one to publish an app or a TCP service from one of your sites.'));
    append(body, table(['Resource', 'Address', '', 'Site', 'Target', 'Access', ''], res.map((r) => {
      const live = conns[r.site] || [];
      const active = live.filter((c) => c.status === 'active');
      const row = [
        cell(h('span', { class: 'strong', text: r.name })),
        r.type === 'tcp'
          ? cell(h('span', {}, mono(':' + r.listen_port), h('span', { class: 'sub', text: 'TCP on every edge' })))
          : cell(h('span', {}, mono(r.hostname), h('span', { class: 'sub', text: r.scheme === 'https' ? 'HTTPS to the target' : 'HTTP to the target' }))),
        cell(h('span', { class: 'arrow', 'aria-hidden': 'true', text: '→' }), 'tight'),
        cell(h('span', {}, r.site, h('span', { class: active.length ? 'sub' : 'sub is-bad', text: active.length ? `${active.length} connector${active.length > 1 ? 's' : ''}` : 'No connector' }))),
        mono(r.target),
        cell(accessCell(r)),
        can('operator') ? h('button', {
          type: 'button', class: 'btn btn-small btn-danger', text: 'Delete', 'aria-label': `Delete ${r.name}`,
          onclick: async (e) => {
            const b = e.currentTarget;
            if (!await confirmAction({ title: `Delete ${r.name}?`, body: 'The edges stop serving it within a second. You can add it again later.', ok: 'Delete resource' })) return;
            act(b, msg, async () => { await api('DELETE', `${ctx.base}/resources/${enc(r.name)}`); announce(`Resource ${r.name} deleted`); await reload(); });
          },
        }) : '',
      ];
      row.isNew = draw.fresh === r.name;
      return row;
    })));
  };
  const load = async () => {
    const [res, siteList] = await Promise.all([api('GET', `${ctx.base}/resources`), api('GET', `${ctx.base}/sites`)]);
    const conns = {};
    await Promise.all((siteList || []).map(async (s) => { conns[s.name] = await api('GET', `${ctx.base}/sites/${enc(s.name)}/connectors`) || []; }));
    return [res, siteList, conns];
  };
  const reload = await loader(body, ctx, 6, load, draw);
}

// --- sites and connectors ---

function enrollLines(kind, tok) {
  const server = tok.server || state.settings.server || 'https://<control plane>:9443';
  const dir = tok.name + '-state';
  return [
    `st ${kind} enroll -server ${server} -token ${tok.token} -ca-sha256 ${tok.ca_sha256} -dir ${dir}`,
    kind === 'connector' ? `st connector -state-dir ${dir}` : `st edge -config edge.yaml`,
  ];
}

async function sitesView(main, ctx) {
  const holder = h('div');
  const msg = h('div');
  const body = h('div');
  append(main, viewHead('Sites and connectors', 'A site is a network that connectors reach into. Each connector dials out to the edges.',
    can('operator') ? disclosure('Add site', (close) => form({
      title: 'Add a site',
      fields: [{ name: 'name', label: 'Name', required: true, pattern: NAME, help: nameHelp, placeholder: 'office' }],
      submit: 'Add site', cancel: close,
      onSubmit: async (v) => { await api('POST', `${ctx.base}/sites`, { name: v.name }); close(); announce(`Site ${v.name} added`); await reload(); },
    }), holder) : null), msg, holder, body);

  const siteBlock = (s, conns) => {
    const out = h('div');
    const blk = h('section', { class: 'block', 'aria-labelledby': 'site-' + s.name },
      h('div', { class: 'view-head' },
        h('div', {}, h('h3', { id: 'site-' + s.name, text: s.name }), h('p', { class: 'note', text: `Added ${dtf.format(new Date(s.created_at))}` })),
        can('operator') ? h('div', { class: 'actions' }, disclosure('New connector', (close) => form({
          title: `Enroll a connector in ${s.name}`,
          fields: [{ name: 'name', label: 'Connector name', required: true, pattern: NAME, help: nameHelp + ' One name per machine.', placeholder: 'nuc-1' }],
          submit: 'Create enrollment token', cancel: close,
          onSubmit: async (v) => {
            const tok = await api('POST', `${ctx.base}/sites/${enc(s.name)}/enrollment-tokens`, { name: v.name });
            close();
            out.prepend(secret(`Enroll ${v.name}`,
              `Run these on the machine in ${s.name}. The token works once and expires ${dtf.format(new Date(tok.expires_at))}.`,
              enrollLines('connector', tok)));
          },
        }), out)) : null),
      out,
      conns.length
        ? table(['Connector', 'Status', 'Last contact', 'Certificate until', ''], conns.map((c) => [
          cell(h('span', { class: 'strong', text: c.name })),
          cell(h('span', { class: c.status === 'active' ? '' : 'is-bad', text: c.status === 'active' ? 'Active' : 'Revoked' })),
          ago(c.last_seen),
          when(c.cert_not_after),
          can('operator') && c.status === 'active' ? h('button', {
            type: 'button', class: 'btn btn-small btn-danger', text: 'Revoke', 'aria-label': `Revoke ${c.name}`,
            onclick: async (e) => {
              const b = e.currentTarget;
              if (!await confirmAction({ title: `Revoke ${c.name}?`, body: 'Its certificate stops working at once and its tunnels close. To use the machine again, enroll it under a new name.', ok: 'Revoke connector', typed: c.name })) return;
              act(b, msg, async () => { await api('DELETE', `${ctx.base}/sites/${enc(s.name)}/connectors/${enc(c.name)}`); announce(`Connector ${c.name} revoked`); await reload(); });
            },
          }) : '',
        ]))
        : empty('No connectors yet', 'Enroll one on a machine in this site that can reach your services.'));
    return blk;
  };

  const reload = await loader(body, ctx, 4, async () => {
    const sites = await api('GET', `${ctx.base}/sites`) || [];
    const conns = await Promise.all(sites.map((s) => api('GET', `${ctx.base}/sites/${enc(s.name)}/connectors`)));
    return sites.map((s, i) => [s, conns[i] || []]);
  }, (pairs) => {
    if (!pairs.length) return append(body, empty('No sites yet', 'Add a site for each network you want to reach, such as an office or a data center.'));
    append(body, pairs.map(([s, c]) => siteBlock(s, c)));
  });
}

// --- domains ---

async function domainsView(main, ctx) {
  const holder = h('div');
  const msg = h('div');
  const body = h('div');
  const dd = state.settings.default_domain;
  append(main, viewHead('Domains', (dd ? `Names under ${ctx.org}.${dd} work without this. ` : '') + 'Other hostnames need a domain you have proven with a DNS record.',
    can('operator') ? disclosure('Add domain', (close) => form({
      title: 'Add a domain',
      fields: [{ name: 'name', label: 'Domain', required: true, placeholder: 'example.com', help: 'Covers the domain and every name under it.' }],
      submit: 'Add domain', cancel: close,
      onSubmit: async (v) => { await api('POST', `${ctx.base}/domains`, { name: v.name }); close(); announce(`Domain ${v.name} added`); await reload(); },
    }), holder) : null), msg, holder, body);

  const reload = await loader(body, ctx, 4, () => api('GET', `${ctx.base}/domains`), (domains) => {
    if (!domains || !domains.length) return append(body, empty('No domains yet', 'Add one to publish resources under your own hostnames.'));
    append(body, table(['Domain', 'Status', 'DNS record', ''], domains.map((d) => [
      cell(h('span', { class: 'strong', text: d.name })),
      d.verified
        ? cell(h('span', {}, h('span', { class: 'is-ok', text: 'Verified' }), h('span', { class: 'sub' }, when(d.verified_at))))
        : cell(h('span', { class: 'is-warn', text: 'Waiting for the DNS record' })),
      d.verified ? cell(h('span', { class: 'is-muted', text: 'Can be removed now' })) : cell(h('span', {},
        h('span', { class: 'sub', text: 'TXT record at' }), mono(d.txt_name),
        h('span', { class: 'sub', text: 'with the value' }), h('span', { class: 'inline' }, mono(d.txt_value), copyButton(d.txt_value)))),
      h('span', {},
        can('operator') && !d.verified ? h('button', {
          type: 'button', class: 'btn btn-small', text: 'Check now', 'aria-label': `Check the DNS record for ${d.name}`,
          onclick: (e) => act(e.currentTarget, msg, async () => { await api('POST', `${ctx.base}/domains/${enc(d.name)}/verify`); announce(`${d.name} verified`); await reload(); }),
        }) : null,
        can('operator') ? h('button', {
          type: 'button', class: 'btn btn-small btn-danger', text: 'Remove', 'aria-label': `Remove ${d.name}`,
          onclick: async (e) => {
            const b = e.currentTarget;
            if (!await confirmAction({ title: `Remove ${d.name}?`, body: 'Resources can no longer use hostnames under it. A domain that resources still use cannot be removed.', ok: 'Remove domain' })) return;
            act(b, msg, async () => { await api('DELETE', `${ctx.base}/domains/${enc(d.name)}`); await reload(); });
          },
        }) : null),
    ])));
  });
}

// --- policies ---

const POLICY_EXAMPLE = '// Contractors may read, not write, anywhere.\nforbid (principal in Group::"contractors", action, resource)\nwhen { context.method != "GET" && context.method != "HEAD" };';

async function policiesView(main, ctx) {
  const msg = h('div');
  const body = h('div');
  const selected = ctx.extra;
  const link = (name) => `#/orgs/${enc(ctx.org)}/policies/${enc(name)}`;
  append(main, viewHead('Policies', 'Cedar rules on top of each resource\u2019s own rule. A request needs a permit and no forbid.',
    can('operator') ? h('a', { class: 'btn', href: link('+new'), text: 'New policy' }) : null), msg, body);

  await loader(body, ctx, 3, () => Promise.all([api('GET', `${ctx.base}/policies`), api('GET', `${ctx.base}/resources`)]), ([policies, resources]) => {
    policies = policies || [];
    const sso = (resources || []).filter((r) => r.type !== 'tcp' && r.access !== 'public');
    const nav = h('ul', { class: 'plist', 'aria-label': 'Policies' }, policies.map((p) => h('li', {},
      h('a', { href: link(p.name), 'aria-current': p.name === selected ? 'true' : null },
        h('span', { class: 'strong mono', text: p.name }),
        h('span', { class: 'sub', text: p.disabled ? 'Off' : (p.description || 'On') })))));
    const side = h('div', {}, policies.length ? nav : empty('No policies yet', 'Resources follow their own rules until you add one.'));
    const pane = h('div');
    const current = policies.find((p) => p.name === selected);
    if (selected === '+new' && can('operator')) append(pane, editor(null));
    else if (current) append(pane, editor(current));
    else append(pane, h('div', { class: 'empty' }, h('p', { class: 'strong', text: policies.length ? 'Pick a policy to read or change it' : 'Write your first policy' }),
      h('p', { text: 'Or try a request against the policies in force below.' })));
    append(pane, dryRun(sso, () => pane.querySelector('textarea.code'), current || (selected === '+new' ? { name: '' } : null)));
    append(pane, schemaBlock());
    append(body, h('div', { class: 'split' }, side, pane));
  });

  function editor(p) {
    const isNew = !p;
    const edit = can('operator');
    const f = form({
      title: isNew ? 'New policy' : p.name,
      fields: [
        isNew ? { name: 'name', label: 'Name', required: true, pattern: NAME, help: nameHelp, placeholder: 'contractors-read-only' } : null,
        { name: 'description', label: 'Description', value: p ? p.description : '', wide: true, readOnly: !edit },
        { name: 'text', label: 'Cedar', type: 'textarea', code: true, required: true, wide: true, value: p ? p.text : POLICY_EXAMPLE, readOnly: !edit },
        { name: 'disabled', label: 'Off (kept, but not applied)', type: 'checkbox', value: p ? p.disabled : false, wide: true, readOnly: !edit },
      ].filter(Boolean),
      submit: isNew ? 'Save policy' : 'Save changes',
      onSubmit: async (v) => {
        const name = isNew ? v.name : p.name;
        await api('PUT', `${ctx.base}/policies/${enc(name)}`, { text: v.text, description: v.description, disabled: v.disabled });
        announce(`Policy ${name} saved`);
        if (isNew) go(link(name)); else render();
      },
    });
    if (!edit) f.querySelector('.actions').remove();
    else if (!isNew) {
      append(f.querySelector('.actions'), h('button', {
        type: 'button', class: 'btn btn-danger', text: 'Delete',
        onclick: async (e) => {
          const b = e.currentTarget;
          if (!await confirmAction({ title: `Delete ${p.name}?`, body: 'Edges stop applying it within a second.', ok: 'Delete policy' })) return;
          act(b, msg, async () => { await api('DELETE', `${ctx.base}/policies/${enc(p.name)}`); go(`#/orgs/${enc(ctx.org)}/policies`); });
        },
      }));
    }
    return f;
  }

  function dryRun(sso, draftArea, draftOf) {
    const out = h('div', { 'aria-live': 'polite' });
    const blk = h('section', { class: 'block', 'aria-labelledby': 'dry-run' }, h('h3', { id: 'dry-run', text: 'Try a request' }));
    if (!sso.length) return append(blk, h('p', { class: 'note', text: 'Policies apply to resources with single sign-on. Add one to try requests here.' }));
    append(blk, form({
      fields: [
        { name: 'resource', label: 'Resource', type: 'select', options: sso.map((r) => [r.name, `${r.name} (${r.hostname})`]) },
        { name: 'email', label: 'User email', type: 'email', required: true, placeholder: 'ana@example.com' },
        { name: 'groups', label: 'Groups', placeholder: 'staff, contractors' },
        { name: 'method', label: 'Method', value: 'GET' },
        { name: 'path', label: 'Path', value: '/' },
        { name: 'ip', label: 'Client address', placeholder: '192.0.2.10' },
        draftOf && can('operator') ? { name: 'draft', label: 'Include the unsaved text above', type: 'checkbox', value: true, wide: true } : null,
      ].filter(Boolean),
      submit: 'Try it', primary: false,
      onSubmit: async (v) => {
        const req = { resource: v.resource, email: v.email, groups: list(v.groups), method: v.method || 'GET', path: v.path || '/', ip: v.ip || undefined };
        const area = draftArea();
        if (v.draft && area) {
          const nameInput = area.form.elements.namedItem('name');
          const name = draftOf.name || (nameInput && nameInput.value.trim()) || 'draft';
          req.with_policies = [{ name, text: area.value }];
        }
        const r = await api('POST', `${ctx.base}/policies/test`, req);
        clear(out).append(h('div', { class: 'result' },
          h('p', { class: 'verdict ' + (r.allowed ? 'is-ok' : 'is-bad'), text: r.allowed ? 'Allowed' : 'Denied' }),
          h('p', { class: 'note', text: r.policies && r.policies.length ? 'Decided by:' : (r.allowed ? '' : 'No permit matched.') }),
          r.policies && r.policies.length ? h('ul', {}, r.policies.map((p) => h('li', {}, mono(p)))) : null,
          r.errors && r.errors.length ? h('ul', { class: 'is-bad' }, r.errors.map((x) => h('li', { text: x }))) : null));
      },
    }), out);
    return blk;
  }

  function schemaBlock() {
    const pre = h('pre', { class: 'schema' });
    const det = h('details', { class: 'block' }, h('summary', { class: 'link', text: 'Show the Cedar schema' }), h('div', { class: 'graphite' }, pre));
    det.addEventListener('toggle', async () => {
      if (!det.open || pre.textContent) return;
      try { pre.textContent = await api('GET', '/policy-schema'); } catch (x) { pre.textContent = x.message; }
    });
    return det;
  }
}

// --- users ---

async function usersView(main, ctx) {
  const msg = h('div');
  const body = h('div');
  append(main, viewHead('Users', 'People who have signed in to this organization\u2019s resources.'), msg, body);
  const reload = await loader(body, ctx, 5, () => api('GET', `${ctx.base}/users`), (users) => {
    if (!users || !users.length) return append(body, empty('No one has signed in yet', 'Users appear here after their first sign-in to a resource with single sign-on.'));
    append(body, table(['User', 'Groups', 'First sign-in', 'Last sign-in', ''], users.map((u) => [
      cell(h('span', {}, h('span', { class: 'strong', text: u.email || u.subject }), u.name ? h('span', { class: 'sub', text: u.name }) : null)),
      u.groups && u.groups.length ? u.groups.join(', ') : h('span', { class: 'is-muted', text: 'None' }),
      ago(u.created_at),
      ago(u.last_login),
      can('operator') ? h('button', {
        type: 'button', class: 'btn btn-small', text: 'Sign out everywhere', 'aria-label': `Sign ${u.email || u.subject} out everywhere`,
        onclick: async (e) => {
          const b = e.currentTarget;
          if (!await confirmAction({ title: `Sign ${u.email || 'this user'} out?`, body: 'Their sessions on every resource end within a second. They can sign in again unless your identity provider stops them.', ok: 'Sign out everywhere' })) return;
          act(b, msg, async () => { await api('DELETE', `${ctx.base}/users/${enc(u.id)}/sessions`); announce('Signed out everywhere'); await reload(); });
        },
      }) : '',
    ])));
  });
}

// --- identity providers ---

function idpView(main, ctx, { path, title, line, uris, editNeed }) {
  const holder = h('div');
  const msg = h('div');
  const body = h('div');
  append(main, viewHead(title, line), msg, holder, body);
  const register = () => h('section', { class: 'block' },
    h('h3', { text: 'Redirect URIs to register' }),
    h('p', { class: 'note', text: 'Add these to the OIDC web application at your identity provider.' }),
    h('dl', { class: 'facts' }, uris().filter(([, v]) => v).map(([k, v]) => [h('dt', { text: k }), h('dd', { class: 'inline' }, mono(v), copyButton(v))])));
  const editForm = (cur, close) => form({
    title: cur ? 'Change the identity provider' : 'Set up an identity provider',
    fields: [
      { name: 'issuer', label: 'Issuer URL', type: 'url', required: true, value: cur ? cur.issuer : '', placeholder: 'https://login.microsoftonline.com/<tenant>/v2.0', wide: true },
      { name: 'client_id', label: 'Client ID', required: true, value: cur ? cur.client_id : '' },
      { name: 'client_secret', label: 'Client secret', type: 'password', autocomplete: 'new-password', help: cur && cur.client_secret_set ? 'Enter it again: saving replaces the stored secret.' : 'Leave empty for a public client.' },
      { name: 'scopes', label: 'Extra scopes', value: cur && cur.scopes ? cur.scopes.join(', ') : '', placeholder: 'groups' },
      { name: 'groups_claim', label: 'Groups claim', value: cur ? cur.groups_claim || '' : '', placeholder: 'groups' },
    ],
    submit: 'Check and save', cancel: close,
    onSubmit: async (v) => {
      const p = { issuer: v.issuer, client_id: v.client_id };
      if (v.client_secret) p.client_secret = v.client_secret;
      if (v.scopes) p.scopes = list(v.scopes);
      if (v.groups_claim) p.groups_claim = v.groups_claim;
      await api('PUT', path, p);
      announce('Identity provider saved');
      render();
    },
  });

  loader(body, ctx, 2, () => api('GET', path).catch((x) => { if (x.status === 404) return null; throw x; }), (p) => {
    const edit = can(editNeed);
    if (!p) {
      append(body, empty('No identity provider yet', title === 'Staff sign-in' ? 'Staff cannot sign in to the console until one is set up.' : 'Resources with single sign-on, and this organization\u2019s admins, need one.',
        edit ? disclosure('Set up', (close) => editForm(null, close), holder) : null));
      append(body, register());
      return;
    }
    append(body, h('section', { class: 'block' }, h('dl', { class: 'facts' },
      h('dt', { text: 'Issuer' }), h('dd', {}, mono(p.issuer)),
      h('dt', { text: 'Client ID' }), h('dd', {}, mono(p.client_id)),
      h('dt', { text: 'Client secret' }), h('dd', { text: p.client_secret_set ? 'Stored, never shown' : 'None (public client)' }),
      h('dt', { text: 'Extra scopes' }), h('dd', { text: p.scopes && p.scopes.length ? p.scopes.join(', ') : 'None' }),
      h('dt', { text: 'Groups claim' }), h('dd', { text: p.groups_claim || 'groups' }),
      h('dt', { text: 'Added' }), h('dd', {}, when(p.created_at))),
    edit ? h('div', { class: 'actions' },
      disclosure('Change', (close) => editForm(p, close), holder),
      h('button', {
        type: 'button', class: 'btn btn-danger', text: 'Remove',
        onclick: async (e) => {
          const b = e.currentTarget;
          if (!await confirmAction({ title: 'Remove the identity provider?', body: 'Nobody can sign in with it any more until one is set up again. Signed-in sessions stay until they expire.', ok: 'Remove' })) return;
          act(b, msg, async () => { await api('DELETE', path); render(); });
        },
      })) : null));
    append(body, register());
  });
}

function orgSignInView(main, ctx) {
  return idpView(main, ctx, {
    path: `${ctx.base}/identity-provider`, title: 'Sign-in',
    line: 'The identity provider this organization\u2019s users and admins sign in with.',
    uris: () => [['Resources', state.settings.redirect_uri], ['Console', state.settings.console_redirect_uri]],
    editNeed: 'admin',
  });
}

function providerSignInView(main, ctx) {
  return idpView(main, ctx, {
    path: '/provider/identity-provider', title: 'Staff sign-in',
    line: 'The provider\u2019s own identity provider. Staff sign in to the console with it; customers never can.',
    uris: () => [['Console', state.settings.console_redirect_uri]],
    editNeed: 'admin',
  });
}

// --- admins (organization admins, or provider staff) ---

async function adminsView(main, ctx) {
  const holder = h('div');
  const msg = h('div');
  const body = h('div');
  const path = ctx.kind === 'org' ? `${ctx.base}/admins` : '/admins';
  const staff = ctx.kind === 'provider';
  append(main, viewHead(staff ? 'Staff' : 'Admins',
    staff ? 'Staff sign in with the provider\u2019s identity provider and can act in every organization.' : 'They sign in to this console with the organization\u2019s identity provider.',
    disclosure(staff ? 'Add staff' : 'Add admin', (close) => form({
      title: staff ? 'Add staff' : 'Add an admin',
      fields: [
        { name: 'email', label: 'Email', type: 'email', required: true, autocomplete: 'off', placeholder: 'ana@example.com', help: 'Their first sign-in with this email binds the account to them.' },
        { name: 'role', label: 'Role', type: 'select', options: ROLES.map((r) => [r, roleLabel(r)]), value: 'viewer' },
      ],
      submit: staff ? 'Add staff' : 'Add admin', cancel: close,
      onSubmit: async (v) => { await api('POST', path, { email: v.email, role: v.role }); close(); announce(`${v.email} added`); await reload(); },
    }), holder)), msg, holder, body);

  const reload = await loader(body, ctx, 4, () => api('GET', path), (admins) => {
    if (!admins || !admins.length) return append(body, empty('Nobody yet', staff ? 'Add staff by email; they sign in with your identity provider.' : 'Add the customer\u2019s admins by email.'));
    append(body, table([staff ? 'Staff' : 'Admin', 'Role', 'Sign-in', ''], admins.map((a) => {
      const self = state.me.kind === 'admin' && a.email === state.me.email && (a.org || '') === (state.me.org || '');
      const sel = h('select', { 'aria-label': `Role for ${a.email}`, disabled: self, title: self ? 'You cannot change your own role.' : null },
        ROLES.map((r) => h('option', { value: r, text: roleLabel(r), selected: r === a.role })));
      sel.addEventListener('change', () => act(sel, msg, async () => {
        try {
          await api('PATCH', `${path}/${enc(a.id)}`, { role: sel.value });
          announce(`${a.email} is now ${sel.value}`);
        } catch (x) { sel.value = a.role; throw x; }
        a.role = sel.value;
      }));
      return [
        cell(h('span', {}, h('span', { class: 'strong', text: a.email }), a.name ? h('span', { class: 'sub', text: a.name }) : null, self ? h('span', { class: 'sub', text: 'You' }) : null)),
        cell(sel),
        a.signed_in_before ? cell(h('span', {}, 'Last ', ago(a.last_login))) : h('span', { class: 'is-muted', text: 'Has not signed in yet' }),
        self ? '' : h('button', {
          type: 'button', class: 'btn btn-small btn-danger', text: 'Remove', 'aria-label': `Remove ${a.email}`,
          onclick: async (e) => {
            const b = e.currentTarget;
            if (!await confirmAction({ title: `Remove ${a.email}?`, body: 'Their console sessions and personal tokens stop working at once.', ok: 'Remove' })) return;
            act(b, msg, async () => { await api('DELETE', `${path}/${enc(a.id)}`); announce(`${a.email} removed`); await reload(); });
          },
        }),
      ];
    })));
  });
}

const roleLabel = (r) => ({ viewer: 'Viewer', operator: 'Operator', admin: 'Admin' })[r] || r;

// --- API tokens ---

async function tokensView(main, ctx) {
  const holder = h('div');
  const msg = h('div');
  const body = h('div');
  const path = ctx.kind === 'org' ? `${ctx.base}/tokens` : '/tokens';
  const mine = ROLES.filter((r) => RANK[r] <= RANK[state.me.role]);
  append(main, viewHead('API tokens', ctx.kind === 'org' ? 'For scripts and tools that manage this organization.' : 'For automation across every organization.',
    disclosure('New token', (close) => form({
      title: 'New API token',
      fields: [
        { name: 'name', label: 'Name', required: true, placeholder: 'terraform', help: 'What uses it, so you know what breaks if you delete it.' },
        { name: 'role', label: 'Role', type: 'select', options: mine.map((r) => [r, roleLabel(r)]), value: 'viewer' },
        { name: 'ttl', label: 'Expires', type: 'select', options: [['720h', 'In 30 days'], ['2160h', 'In 90 days'], ['8760h', 'In a year'], ['', 'Never']], value: '2160h' },
      ],
      submit: 'Create token', cancel: close,
      onSubmit: async (v) => {
        const t = await api('POST', path, { name: v.name, role: v.role, ttl: v.ttl || undefined });
        close();
        holder.prepend(secret(`Token ${t.name}`, 'Copy it now: it is not shown again. Send it as a bearer token.', [t.token]));
        await reload();
      },
    }), holder)), msg, holder, body);

  const reload = await loader(body, ctx, 5, () => api('GET', path), (tokens) => {
    if (!tokens || !tokens.length) return append(body, empty('No tokens', 'Create one for each script or tool, with the least role it needs.'));
    append(body, table(['Token', 'Role', 'Expires', 'Last used', ''], tokens.map((t) => [
      cell(h('span', {}, h('span', { class: 'strong', text: t.name }), t.admin ? h('span', { class: 'sub', text: `Personal, acts as ${t.admin}` }) : null)),
      t.admin ? h('span', { class: 'is-muted', text: 'Their role' }) : roleLabel(t.role),
      never(t.expires_at) ? 'Never' : ago(t.expires_at),
      ago(t.last_used),
      h('button', {
        type: 'button', class: 'btn btn-small btn-danger', text: 'Delete', 'aria-label': `Delete token ${t.name}`,
        onclick: async (e) => {
          const b = e.currentTarget;
          if (!await confirmAction({ title: `Delete ${t.name}?`, body: 'Anything still using it gets refused from now on.', ok: 'Delete token' })) return;
          act(b, msg, async () => { await api('DELETE', `${path}/${enc(t.id)}`); announce(`Token ${t.name} deleted`); await reload(); });
        },
      }),
    ])));
  });
}

// --- audit ---

async function auditView(main, ctx) {
  const body = h('div');
  const path = ctx.kind === 'org' ? `${ctx.base}/audit` : '/audit';
  const limit = ['100', '500', '2000'].includes(ctx.q.get('limit')) ? ctx.q.get('limit') : '100';
  const filter = ctx.q.get('q') || '';
  const here = ctx.kind === 'org' ? `#/orgs/${enc(ctx.org)}/audit` : '#/provider/audit';
  const search = h('input', { type: 'search', id: 'audit-q', placeholder: 'admin.login, alice@example.com', autocomplete: 'off', spellcheck: 'false' });
  search.value = filter;
  const sel = h('select', { id: 'audit-limit' }, ['100', '500', '2000'].map((n) => h('option', { value: n, text: `Last ${n}`, selected: n === limit })));
  const setQ = () => {
    const q = new URLSearchParams();
    if (sel.value !== '100') q.set('limit', sel.value);
    if (search.value.trim()) q.set('q', search.value.trim());
    history.replaceState(null, '', here + (q.toString() ? '?' + q : ''));
  };
  const tools = h('form', { class: 'grid tools', role: 'search', onsubmit: (e) => e.preventDefault() },
    h('div', { class: 'field' }, h('label', { for: 'audit-q', text: 'Filter' }), search),
    h('div', { class: 'field' }, h('label', { for: 'audit-limit', text: 'Events' }), sel));
  append(main, viewHead('Audit log', ctx.kind === 'org' ? 'Every change in this organization, including what provider staff did.' : 'Every change on this instance, newest first.'), tools, body);

  let events = [];
  const draw = () => {
    clear(body);
    const f = search.value.trim().toLowerCase();
    const shown = f ? events.filter((e) => [e.actor, e.action, e.target, e.detail, e.org].join(' ').toLowerCase().includes(f)) : events;
    if (!shown.length) return append(body, empty(events.length ? 'Nothing matches the filter' : 'No events yet', events.length ? 'Clear the filter to see every event.' : 'Changes and sign-ins are recorded here.'));
    const head = ['Time', 'Who', 'Action', 'Target', 'Detail'];
    if (ctx.kind === 'provider') head.splice(1, 0, 'Organization');
    append(body, table(head, shown.map((e) => {
      const row = [ago(e.time), e.actor, mono(e.action), e.target ? mono(e.target) : '', e.detail ? h('span', { class: 'is-muted', text: e.detail }) : ''];
      if (ctx.kind === 'provider') row.splice(1, 0, e.org || h('span', { class: 'is-muted', text: 'Instance' }));
      return row;
    })));
  };
  search.addEventListener('input', () => { setQ(); if (events.length) draw(); });
  sel.addEventListener('change', () => { setQ(); fetchEvents(); });
  const fetchEvents = () => loader(body, ctx, 5, () => api('GET', `${path}?limit=${sel.value}`), (ev) => { events = ev || []; draw(); });
  await fetchEvents();
}

// --- edges ---

async function edgesView(main, ctx) {
  const holder = h('div');
  const msg = h('div');
  const body = h('div');
  append(main, viewHead('Edges', 'The public servers that terminate TLS, sign people in and carry traffic to connectors.',
    can('admin') ? disclosure('New edge', (close) => form({
      title: 'Enroll an edge',
      fields: [{ name: 'name', label: 'Edge name', required: true, pattern: NAME, help: nameHelp, placeholder: 'ams-1' }],
      submit: 'Create enrollment token', cancel: close,
      onSubmit: async (v) => {
        const tok = await api('POST', '/edges/enrollment-tokens', { name: v.name });
        close();
        holder.prepend(secret(`Enroll ${v.name}`,
          `Run the first command on the new server, then start it with state_dir: ${v.name}-state in edge.yaml. The token works once and expires ${dtf.format(new Date(tok.expires_at))}.`,
          enrollLines('edge', tok)));
      },
    }), holder) : null), msg, holder, body);

  const reload = await loader(body, ctx, 4, () => api('GET', '/edges'), (edges) => {
    if (!edges || !edges.length) return append(body, empty('No enrolled edges', 'The control plane\u2019s own edge does not appear here. Enroll more to add regions or capacity.'));
    append(body, table(['Edge', 'Status', 'Last contact', 'Enrolled', ''], edges.map((e) => [
      cell(h('span', { class: 'strong', text: e.name })),
      cell(h('span', { class: e.status === 'active' ? '' : 'is-bad', text: e.status === 'active' ? 'Active' : 'Revoked' })),
      ago(e.last_seen),
      ago(e.created_at),
      can('admin') && e.status === 'active' ? h('button', {
        type: 'button', class: 'btn btn-small btn-danger', text: 'Revoke', 'aria-label': `Revoke ${e.name}`,
        onclick: async (ev) => {
          const b = ev.currentTarget;
          if (!await confirmAction({ title: `Revoke ${e.name}?`, body: 'Its certificate stops working at once and connectors stop using it. Take it out of DNS first.', ok: 'Revoke edge', typed: e.name })) return;
          act(b, msg, async () => { await api('DELETE', `/edges/${enc(e.name)}`); await reload(); });
        },
      }) : '',
    ])));
  });
}

// --- start ---

function signedOut() {
  state.me = null;
  $('app').hidden = true;
  $('bar-user').hidden = true;
  clear($('bar-nav'));
  $('signin').hidden = false;
}

async function start() {
  try {
    const [me, settings] = await Promise.all([api('GET', '/me'), api('GET', '/settings').catch(() => ({}))]);
    state.me = me;
    state.settings = settings || {};
  } catch {
    signedOut();
    return;
  }
  $('signin').hidden = true;
  $('app').hidden = false;
  $('bar-user').hidden = false;
  const who = clear($('who'));
  append(who, h('b', { text: state.me.email || state.me.actor }), ` ${roleLabel(state.me.role).toLowerCase()}, `, state.me.org ? state.me.org : 'provider staff');
  window.addEventListener('hashchange', () => { render(); $('main').focus({ preventScroll: true }); });
  render();
}

start();
