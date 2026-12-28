'use strict';
// Everything shown here can come from an attacker's files, so text is only ever set as text, never as HTML.
const app = document.getElementById('app');
let base = null, view = null, tab = 'overview', caseId = null, timer = null, lastState = '', eventSearch = '', draft = '';

function h(tag, props, ...kids) {
  const [name, ...cls] = tag.split('.');
  const el = document.createElement(name);
  if (cls.length) el.className = cls.join(' ');
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(3)) if (kid !== null && kid !== undefined && kid !== false) el.append(kid);
  if (props && props.value !== undefined && name === 'select') el.value = props.value;
  return el;
}

async function api(method, path, body, headers) {
  const raw = body instanceof Blob;
  const r = await fetch('/api/' + path, {
    method, body: body === undefined ? undefined : raw ? body : JSON.stringify(body),
    headers: { 'X-Rhino': '1', 'X-Analyst': encodeURIComponent(localStorage.analyst || ''), ...headers },
  });
  const data = await r.json().catch(() => ({ error: 'Rhino did not answer properly' }));
  if (r.status === 401 && path !== 'login') { showLogin(); throw new Error('Please sign in'); }
  if (!r.ok) throw new Error(data.error || 'That did not work');
  return data;
}

let toastTimer;
function toast(text) {
  document.getElementById('toast').textContent = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { document.getElementById('toast').textContent = ''; }, 6000);
}
const attempt = fn => async (...a) => { try { await fn(...a); } catch (e) { toast(e.message); } };
const time = s => s ? s.replace('T', ' ').replace('Z', '') : 'No time';
const sev = s => h('span.sev.' + s, null, s);
const options = (list, value) => list.map(o => { const [v, t] = Array.isArray(o) ? o : [o, o]; return h('option', { value: v, selected: v === value }, t); });
const select = (list, value, change, label) => h('select', { value, 'aria-label': label, onchange: attempt(async e => { try { await change(e.target.value); } finally { await load(true); } }) }, options(list, value));
const table = (head, rows, empty) => rows.length
  ? h('div.scroll', null, h('table', null, h('thead', null, h('tr', null, head.map(x => h('th', { scope: 'col' }, x)))), h('tbody', null, rows)))
  : h('p.soft', null, empty);

function modal(title, big, ...kids) {
  const d = h(big ? 'dialog.big' : 'dialog', { onclose: () => d.remove() }, h('h2', null, title), kids);
  document.body.append(d);
  d.showModal();
  return d;
}
function form(fields, button, submit) {
  const f = h('form', { onsubmit: async e => {
    e.preventDefault();
    const b = f.querySelector('button.main');
    b.disabled = true;
    try { await submit(Object.fromEntries(new FormData(f)), f); } catch (err) { toast(err.message); } finally { b.disabled = false; }
  } }, fields, h('div.row', null, h('button.main', null, button), f_close()));
  return f;
}
const f_close = () => h('button', { type: 'button', onclick: e => e.target.closest('dialog').close() }, 'Cancel');

// ---- sign in ----
// The page opens on the question box, because people who need help should not have to look for it
function showLogin(mode) {
  clearInterval(timer); view = null; base = null;
  document.querySelectorAll('dialog').forEach(d => d.close());
  const typed = document.querySelector('.ask textarea, .login textarea');
  if (typed) draft = typed.value;
  const asking = typeof mode === 'string' ? mode === 'ask' : localStorage.start !== 'cases';
  const f = h('form', { onsubmit: attempt(async e => {
    e.preventDefault();
    const d = Object.fromEntries(new FormData(f)), b = f.querySelector('button.main');
    b.disabled = true;
    try {
      localStorage.analyst = d.analyst.trim();
      if (asking) draft = d.question;
      await api('POST', 'login', { password: d.password });
      localStorage.start = asking ? 'ask' : 'cases';
      if (!asking) return showHome();
      try {
        await refreshBase();
        const r = await api('POST', 'asks', { question: draft });
        draft = '';
        showAsk(r.id);
      } catch (err) { await showHome(); throw err; }  // the question is still in the box
    } finally { b.disabled = false; }
  }) },
  asking && h('label', null, 'What is happening? When did it start? What did you already try?', h('textarea', { name: 'question', required: true, maxlength: 8000, rows: 5, value: draft })),
  h('label', null, asking ? 'Your name' : 'Your name, as it should appear on documents', h('input', { name: 'analyst', required: true, maxlength: 60, value: localStorage.analyst || '', autocomplete: 'name' })),
  h('label', null, asking ? 'Rhino password (from your IT person)' : 'Password', h('input', { name: 'password', type: 'password', required: true, autocomplete: 'current-password' })),
  h('button.main', null, asking ? 'Ask Rhino' : 'Sign in'));
  const choice = (key, text) => h('button', { type: 'button', 'aria-pressed': String(asking === (key === 'ask')), onclick: () => showLogin(key) }, text);
  app.replaceChildren(h('div.login', null, h('img', { src: '/rhino.jpg', alt: 'Rhino, a rhinoceros with glasses and a laptop' }), h('h1', null, 'Rhino'),
    h('p.soft', null, asking ? 'Tell him what is wrong, in your own words.' : 'Your cybersecurity battle buddy'),
    h('div.choice', null, choice('ask', 'I need help'), choice('cases', 'I work on cases')), f));
}

function page(...kids) {
  const analyst = !base || base.role === 'analyst';
  const status = h('span.status.small.soft', null, h('span.dot'), 'Checking the model');
  app.replaceChildren(h('header', null, h('img', { src: '/rhino.jpg', alt: '' }), h('button.name', { onclick: showHome }, 'Rhino'), h('span.gap'), analyst && status,
    analyst && h('button', { onclick: showOrgs }, 'Organizations'), h('button', { onclick: attempt(async () => { await api('POST', 'logout', {}); draft = ''; showLogin(); }) }, 'Sign out')), h('main', null, kids));
  if (analyst) api('GET', 'brain').then(b => status.replaceChildren(h('span.dot.' + (b.ok ? 'ok' : 'bad')), `${b.text} (${b.model})`)).catch(() => {});
}

// ---- case list ----
async function refreshBase() { base = await api('GET', 'home'); }

function newsPanel() {
  const box = h('div');
  let topic = '', all = false, n = null;
  const draw = () => {
    if (!n.on) return box.replaceChildren();
    const items = n.items.filter(i => !topic || i.tags.includes(topic)), shown = all ? items : items.slice(0, 6);
    box.replaceChildren(h('div.row.between.newshead', null, h('h1', null, 'Threat news'),
      h('select', { 'aria-label': 'Topic', onchange: e => { topic = e.target.value; draw(); } }, options([['', 'All topics'], ...n.topics], topic))),
    h('div.panel', null, n.error && h('p.wrap', null, `${n.error}. ${n.items.length ? 'This is the last news he has. ' : ''}He tries again every 15 minutes.`),
      shown.length ? h('ul.news', null, shown.map(i => h('li.wrap', null, h('a', { href: i.link, target: '_blank', rel: 'noopener noreferrer' }, i.title),
        h('div.small.soft', null, [time(i.published).slice(0, 16) + ' UTC', ...i.tags].join(', ')), h('div', null, i.summary))))
        : !n.error && h('p.soft', null, n.items.length ? 'No recent news on this topic.' : 'Rhino is getting the news. Come back in a minute.'),
      items.length > 6 && h('button', { onclick: () => { all = !all; draw(); } }, all ? 'Show fewer' : `Show all ${items.length}`),
      h('p.small.soft.wrap', null, 'Headlines and summaries by ', h('a', { href: n.site, target: '_blank', rel: 'noopener noreferrer' }, n.source), `. ${n.checked ? `Checked ${time(n.checked).slice(0, 16)} UTC. ` : ''}Topics are picked by keyword.`)));
  };
  api('GET', 'news').then(r => { n = r; draw(); }).catch(() => box.replaceChildren(h('p.soft', null, 'The news could not be loaded.')));
  return box;
}

const showHome = attempt(async () => {
  clearInterval(timer); caseId = null; view = 'home';
  await refreshBase();
  if (base.role !== 'analyst') return page(askBox());
  const rows = base.cases.map(c => h('tr', null,
    h('td.fit', null, h('button.link', { onclick: () => showCase(c.id) }, c.id)),
    h('td.wrap', null, c.title, h('div.small.soft', null, c.org)), h('td', null, base.types[c.type]), h('td', null, sev(c.severity)),
    h('td', null, c.busy ? 'Rhino is working' : c.status), h('td', null, c.findings), h('td', null, c.todo), h('td.fit.small', null, time(c.created))));
  page(askBox(), h('div.row.between', null, h('h1', null, 'Cases'), h('button.main', { onclick: newCase }, 'New case')),
    h('div.panel', null, table(['Case', 'Title', 'Type', 'Severity', 'Status', 'Findings', 'Open steps', 'Opened (UTC)'], rows,
      base.orgs.length ? 'No cases yet. Open one when something looks wrong.' : 'Start by adding an organization. Each case belongs to one, and their data never mixes.')), newsPanel());
});

// ---- ask Rhino, for anyone ----
const EXAMPLES = ['My computer is very slow.', 'I am locked out of my account.', 'My email stopped after I changed my password.', 'The internet is not working.', 'I got a strange email.', 'I keep getting sign-in codes I did not ask for.'];
function askBox() {
  const f = h('form', { onsubmit: attempt(async e => {
    e.preventDefault();
    const b = f.querySelector('button.main');
    b.disabled = true;
    try { const r = await api('POST', 'asks', { question: box.value }); draft = ''; showAsk(r.id); } finally { b.disabled = false; }
  }) },
  h('label', null, 'What is happening? When did it start? What did you already try?', h('textarea', { name: 'question', required: true, maxlength: 8000, rows: 5, value: draft })),
  h('p.small.soft', null, 'Never type a password here.'),
  h('button.main', null, 'Ask Rhino'),
  h('div.row.starters', null, h('span.small.soft', null, 'Or start with:'), EXAMPLES.map(x => h('button.small', { type: 'button', onclick: () => { box.value = x + ' '; box.focus(); } }, x))));
  const box = f.querySelector('textarea');
  return h('section.panel.ask', null, h('div.row.intro', null, h('img', { src: '/rhino.jpg', alt: '' }), h('div', null, h('h1', null, 'Tell Rhino what is wrong'), h('p.soft', null, 'Use your own words. He tells you what is probably going on, what to do step by step, and when to call someone.'))), f,
    base.asks.length > 0 && h('details', null, h('summary.small', null, `Earlier questions (${base.asks.length})`), h('ul', null, base.asks.map(a => h('li.wrap', null, h('button.link', { onclick: () => showAsk(a.id) }, a.question), h('span.small.soft', null, ` ${a.analyst}, ${time(a.time)} UTC`))))));
}

const working = s => s.job && ['queued', 'running'].includes(s.job.status);
const showAsk = attempt(async id => {
  clearInterval(timer); caseId = null; view = 'ask' + id; let last = '';
  const draw = async force => {
    const s = await api('GET', 'asks/' + id);
    if (view !== 'ask' + id) return;
    clearInterval(timer);
    if (working(s)) timer = setInterval(() => { if (!document.hidden) draw().catch(() => {}); }, 2000);
    const text = JSON.stringify(s);
    if (!force && text === last) return;
    last = text;
    const old = document.getElementById('message'), kept = old && { value: old.value, focus: document.activeElement === old };
    drawAsk(s, () => draw(true));
    const box = document.getElementById('message');
    if (box && kept) { box.value = kept.value; if (kept.focus) box.focus(); }
  };
  await draw(true);
});

function drawAsk(s, redraw) {
  const a = s.answer, busy = working(s), analyst = base.role === 'analyst';
  const go = path => attempt(async () => { await api('POST', `asks/${s.id}/${path}`, {}); await redraw(); });
  const say = attempt(async text => { await api('POST', `asks/${s.id}/chat`, { message: text }); await redraw(); });
  const line = (label, text) => text && h('p.wrap', null, h('b', null, label + ': '), h('span.pre', null, text));
  const chat = h('form', { onsubmit: e => { e.preventDefault(); const text = box.value.trim(); if (text) { box.value = ''; say(text); } } },
    h('div.row.starters', null, ['That worked, thank you.', 'I did the steps and it did not help.', 'I do not understand the steps. Please explain them more simply.'].map(t => h('button.small', { type: 'button', disabled: busy, onclick: () => say(t) }, t))),
    h('label', null, 'Or tell Rhino what you see now', h('textarea', { id: 'message', required: true, maxlength: 4000 })), h('button.main', { disabled: busy }, 'Send'));
  const box = chat.querySelector('textarea');
  const scroll = window.scrollY;
  const answered = s.messages.length && s.messages.at(-1).role === 'analyst';
  page(h('div.row.between', null, h('button', { onclick: showHome }, 'Ask something else'), analyst && h('div.row', null,
      h('button', { disabled: busy, onclick: () => newCase({ title: s.question.split('\n')[0].slice(0, 120), description: s.question, ask: s.id }) }, 'Open a case from this'),
      h('button', { disabled: busy, onclick: () => addToCase(s.id) }, 'Add to a case'),
      h('button', { disabled: busy, onclick: attempt(async () => { if (confirm('Delete this question and its answers?')) { await api('DELETE', 'asks/' + s.id); showHome(); } }) }, 'Delete'))),
    s.emergency.length > 0 && h('section.panel.stop', { role: 'alert' }, h('h2', null, 'Do this first'), s.emergency.map(t => h('p', null, t))),
    h('section.panel', null, h('h2', null, `You asked (question ${s.id})`), h('div.pre', null, s.question)),
    busy && !answered && h('section.panel', { role: 'status' }, h('div.row.between', null, h('span', null, 'Rhino is thinking. This can take a few minutes, and you can leave this page open.'), h('button', { onclick: go('stop') }, 'Stop'))),
    !a && !busy && h('section.panel', null, h('p.wrap', null, 'Rhino could not answer this time. If it is urgent, call a person instead of waiting.'), h('p.small.soft.wrap', null, s.job && s.job.progress.length ? s.job.progress.at(-1).text : ''), h('button.main', { onclick: go('again') }, 'Ask again')),
    a && h('section.panel', null, h('h2', null, 'What Rhino thinks'), h('p.pre', null, a.opinion), s.guide && h('p.small.soft', null, `From Rhino's written guide: ${s.guide}. `, h('button.link', { type: 'button', disabled: busy, onclick: go('again') }, 'This is not my problem, think again')), h(a.urgency === 'Call someone now' ? 'p.sev.Critical' : 'p.sev', null, a.urgency),
      !s.guide && !s.emergency.length && h('p.wrap', null, 'If a stranger, money, a password or missing files are part of this, stop and call your IT person first.')),
    a && a.steps.length > 0 && h('section.panel', null, h('h2', null, 'What to do, in this order'), h('ol.steps', null, a.steps.map(x => h('li.wrap', null, h('b', null, x.do), x.expect && h('div.soft', null, x.expect))))),
    a && h('section.panel', null, h('h2', null, 'Stop and call your IT person if'), h('p.pre', null, a.stop_when || 'You are not sure about a step.'), h('p.small.soft', null, `Tell them it is question ${s.id} in Rhino.`)),
    a && !s.emergency.length && h('section.panel', null, h('h2', null, 'What could be causing it'), h('ul', null, a.causes.map(c => h('li.wrap', null, h('b', null, c.cause), ` (${c.likelihood.toLowerCase()}). `, c.why)))),
    a && h('section.panel', null, h('h2', null, 'Talk to Rhino about it'), a.questions.length > 0 && [h('p', null, 'It would help him to know:'), h('ul', null, a.questions.map(q => h('li.wrap', null, q)))],
      h('div.chat', null, s.messages.map(m => h('div.msg.' + m.role, null, m.role === 'rhino' && h('img', { src: '/rhino.jpg', alt: 'Rhino' }), h('div.pre', null, m.content))), busy && answered && h('div.msg.rhino', { role: 'status' }, h('img', { src: '/rhino.jpg', alt: '' }), h('div.row', null, h('span.soft', null, 'Rhino is thinking'), h('button', { onclick: go('stop') }, 'Stop')))), chat),
    a && h('details.panel', null, h('summary', null, 'Details for an IT person'), s.type && line('Closest incident type', s.type), a.for_it.length > 0 && line('Steps left to IT', a.for_it.join('\n')),
      a.causes.map(c => h('div.cause', null, h('h3.wrap', null, `${c.cause}${a.guide ? '' : " (Rhino's guess)"}`), line('Check', c.it_check || 'Rhino gave no check for this one.'), line('Fix', c.it_fix || 'Rhino gave no fix for this one.')))),
    h('p.small.soft.panel', null, 'Rhino is an AI. He knows only what you typed, has not looked at your computer, and can be wrong.'));
  window.scrollTo(0, scroll);
}

const addToCase = attempt(async ask => {
  await refreshBase();
  const open = base.cases.filter(c => c.status !== 'Closed');
  if (!open.length) return toast('There is no open case. Use "Open a case from this".');
  const d = modal('Add to a case', false, h('p.small.soft', null, 'The conversation is saved as a statement. Suspected causes become questions to prove or rule out. Check that the case belongs to the right organization.'),
    form([h('label', null, 'Case', h('select', { name: 'case' }, options(open.map(c => [c.id, `${c.id}, ${c.org}: ${c.title}`]))))],
      'Add', async v => { await api('POST', `asks/${ask}/case`, v); d.close(); tab = 'overview'; showCase(v.case); }));
});

function newCase(from) {
  from = from && from.title ? from : {};
  if (!base.orgs.length) return newOrg(() => newCase(from));
  const d = modal('New case', false, form([
    h('label', null, 'Organization', h('select', { name: 'org' }, options(base.orgs.map(o => [String(o.id), o.name])))),
    h('label', null, 'Title', h('input', { name: 'title', required: true, maxlength: 200, value: from.title || '', placeholder: 'Suspicious sign-ins for the finance mailbox' })),
    h('label', null, 'What was reported', h('textarea', { name: 'description', maxlength: 8000, value: from.description || '', placeholder: 'Who noticed it, when, and what they saw' })),
    h('label', null, 'Type', h('select', { name: 'type' }, options([['', 'Let Rhino decide'], ...Object.entries(base.types)])))],
  'Open case', async v => { const r = await api('POST', 'cases', { ...v, org: Number(v.org) }); d.close(); tab = 'evidence'; if (from.ask) { try { await api('POST', `asks/${from.ask}/case`, { case: r.id }); tab = 'overview'; } catch (e) { toast(`The case is open, but the conversation was not added. ${e.message}`); } } showCase(r.id); }));
}

// ---- organizations ----
function newOrg(then) {
  const d = modal('Add an organization', false, form([
    h('label', null, 'Name', h('input', { name: 'name', required: true, maxlength: 100 })),
    h('label', null, 'What is it to you?', h('select', { name: 'kind' }, options([['client', 'A client'], ['employer', 'My employer'], ['lab', 'My lab']]))),
    h('label', null, 'Branding on documents', h('select', { name: 'brand' }, options([['rhinopctec', 'RhinoPCTec logo'], ['neutral', 'Neutral, no logo']])))],
  'Add organization', async v => { await api('POST', 'orgs', v); await refreshBase(); d.close(); (then || showOrgs)(); }));
}

const showOrgs = attempt(async () => {
  clearInterval(timer); caseId = null; view = 'orgs';
  await refreshBase();
  page(h('div.row.between', null, h('h1', null, 'Organizations'), h('button.main', { onclick: () => newOrg() }, 'Add organization')),
    h('p.soft', null, 'Connections are read-only and belong to one organization. Rhino can never use them for another organization\'s case.'),
    base.orgs.map(o => h('section.panel', null, h('h2', null, o.name), h('p.small.soft', null, `${{ client: 'Client', employer: 'Employer', lab: 'Lab' }[o.kind]}, ${o.brand === 'neutral' ? 'neutral documents' : 'RhinoPCTec documents'}`),
      table(['Connection', 'Status', ''], Object.entries(base.connectors).map(([k, c]) => h('tr', null, h('td', null, c.label), h('td', null, o.connected[k] ? 'Connected' : h('span.soft', null, 'Not connected')),
        h('td', null, h('div.row', null, h('button', { onclick: () => connect(o, k) }, o.connected[k] ? 'Edit' : 'Connect'),
          o.connected[k] && base.search[k] && h('button', { onclick: attempt(async e => { e.target.disabled = true; try { toast((await api('POST', `orgs/${o.id}/connectors/${k}/test`, {})).text); } finally { e.target.disabled = false; } }) }, 'Test'),
          o.connected[k] && h('button', { onclick: attempt(async () => { if (confirm(`Remove the ${c.label} connection and its saved key?`)) { await api('DELETE', `orgs/${o.id}/connectors/${k}`); showOrgs(); } }) }, 'Remove')))))))));
});

const FIELD = { tenant: 'Directory (tenant) ID', client_id: 'Application (client) ID', workspace_id: 'Log Analytics workspace ID', url: 'Address', username: 'User name', index: 'Index pattern', ca_cert: 'CA certificate (PEM), if it uses its own', client_secret: 'Client secret value', password: 'Password', api_key: 'API key' };
const HELP = {
  defender: 'Use an Entra app registration with only the ThreatHunting.Read.All application permission, approved by an admin.',
  sentinel: 'Use an Entra app registration that has only the Log Analytics Reader role on the workspace.',
  wazuh: 'Use an indexer account that can only read the alert indices.', elastic: 'Use an API key that can only read the log indices.',
  virustotal: 'When you hunt, flagged addresses, domains, links and hashes are sent to VirusTotal. Files and case details are not. Check the terms: the free key is not for business use.',
  abuseipdb: 'When you hunt, flagged addresses are sent to AbuseIPDB. Case details are not.' };
function connect(o, k) {
  const c = base.connectors[k], old = o.connected[k] || {};
  const d = modal(`${c.label} for ${o.name}`, false, h('p.small.soft', null, HELP[k]), form([
    c.fields.map(f => h('label', null, FIELD[f], f === 'ca_cert' ? h('textarea', { name: f, value: old[f] || '' })
      : h('input', { name: f, required: true, autocomplete: 'off', value: old[f] || (f === 'index' ? (k === 'wazuh' ? 'wazuh-alerts-*' : 'logs-*') : ''), placeholder: f === 'url' ? 'https://name:9200' : '' }))),
    c.secrets.map(f => h('label', null, FIELD[f], h('input', { name: f, type: 'password', autocomplete: 'new-password', required: !o.connected[k], placeholder: o.connected[k] ? 'Leave blank to keep the saved one' : '' })))],
  'Save', async v => { await api('PUT', `orgs/${o.id}/connectors/${k}`, v); d.close(); toast('Saved'); showOrgs(); }));
}

// ---- one case ----
let state = null;
const showCase = attempt(async id => {
  clearInterval(timer); caseId = id; view = 'case'; lastState = ''; eventSearch = '';
  if (!base) await refreshBase();
  await load(true);
  timer = setInterval(() => { if (!document.hidden && state && state.job && ['queued', 'running'].includes(state.job.status)) load().catch(() => {}); }, 2000);
});

async function load(force) {
  const id = caseId;
  const s = await api('GET', 'cases/' + id);
  if (id !== caseId || view !== 'case') return;
  const text = JSON.stringify(s);
  if (!force && text === lastState) return;
  lastState = text; state = s;
  const draft = document.getElementById('message');
  const kept = draft && { value: draft.value, focus: document.activeElement === draft };
  if (!force && document.activeElement && ['SELECT', 'INPUT', 'TEXTAREA'].includes(document.activeElement.tagName) && document.activeElement.id !== 'message') { lastState = ''; return drawJob(); }
  drawCase();
  const box = document.getElementById('message');
  if (box && kept) { box.value = kept.value; if (kept.focus) box.focus(); }
}

const run = kind => attempt(async () => { await api('POST', `cases/${caseId}/run`, { kind }); await load(true); });
const busy = () => state.job && ['queued', 'running'].includes(state.job.status);

function jobBox() {
  const j = state.job;
  if (!j || j.kind === 'chat') return null;
  const names = { triage: 'Triage', hunt: 'Hunt', investigate: 'Investigation', postmortem: 'Post mortem', full: 'Full case' };
  const words = { queued: 'waiting for its turn', running: 'running', done: 'finished', failed: 'finished with problems', stopped: 'stopped' };
  const box = h('div.progress.small', { tabindex: 0, 'aria-label': 'Progress' }, j.progress.map(p => h('div.wrap', null, h('span.soft', null, p.time.slice(11, 19) + '  '), p.text)));
  setTimeout(() => { box.scrollTop = box.scrollHeight; });
  return h('section.panel', null, h('div.row.between', null, h('h2', null, `${names[j.kind]}: ${words[j.status]}`), busy() && h('button', { onclick: attempt(async () => { await api('POST', `cases/${caseId}/stop`, {}); toast('Rhino stops after the current step'); }) }, 'Stop')), box);
}
function drawJob() { const old = document.getElementById('job'); if (old) old.replaceChildren(...[jobBox()].filter(Boolean)); }

function drawCase() {
  const { case: c } = state, patch = b => api('PATCH', 'cases/' + c.id, b);
  const tabs = { overview: 'Overview', evidence: `Evidence (${state.evidence.length})`, findings: `Findings (${state.findings.filter(f => f.status !== 'False positive').length})`, events: 'Events', indicators: `Indicators (${state.iocs.length})`, hunts: 'Hunts', actions: 'Response steps', documents: `Documents (${state.documents.length})`, chat: 'Ask Rhino', log: 'Activity' };
  const scroll = window.scrollY;
  const steps = [['full', 'Work the full case'], ['triage', 'Triage'], ['hunt', 'Hunt'], ['investigate', 'Investigate'], ['postmortem', 'Post mortem']];
  page(h('div.small.soft', null, `${c.id}, ${c.org}`), h('h1.wrap', null, c.title),
    h('div.facts', null,
      h('label', null, 'Type', h('br'), select(Object.entries(base.types), c.type, v => patch({ type: v }))),
      h('label', null, 'Severity ', h('br'), select([...(c.severity === 'Unrated' || c.severity === 'Info' ? [c.severity] : []), 'Low', 'Medium', 'High', 'Critical'], c.severity, v => patch({ severity: v }))),
      h('label', null, 'Status', h('br'), select(base.statuses, c.status, v => patch({ status: v }))),
      h('label', null, 'Verdict', h('br'), select([...(c.review.verdict ? [] : [['', 'Not decided']]), ...Object.keys(base.verdicts)], c.review.verdict || '', v => patch({ verdict: v })))),
    state.stop.length > 0 && h('section.panel.stop', { role: 'alert' }, h('h2', null, 'Call the incident lead now if any of this is still happening'), h('ul', null, state.stop.map(s => h('li.wrap', null, s))), h('p.small.soft', null, 'This goes away when you mark the finding as a false positive or set the status to Contained.')),
    h('div.row.panel', null, steps.map(([k, t], i) => h(i ? 'button' : 'button.main', { disabled: busy() || !state.evidence.length && !state.connected.length, onclick: run(k) }, t)),
      !state.evidence.length && !state.connected.length && h('span.small.soft', null, 'Add evidence first')),
    h('div', { id: 'job' }, jobBox()),
    h('div.tabs', { role: 'tablist' }, Object.entries(tabs).map(([k, t]) => h('button', { role: 'tab', 'aria-selected': String(k === tab), onclick: () => { tab = k; drawCase(); } }, t))),
    TABS[tab](c));
  window.scrollTo(0, scroll);
  const log = document.querySelector('.chat');
  if (log) log.scrollTop = log.scrollHeight;
}

function edit(title, key, value) {
  const d = modal(title, true, form([h('label', null, title, h('textarea', { name: 'v', rows: 14, value: value || '' }))], 'Save', async v => { await api('PATCH', 'cases/' + caseId, { [key]: v.v }); d.close(); await load(true); }));
}
const refs = text => h('span.small', null, text.split(' ').filter(Boolean).map(r => r.startsWith('EV') ? h('button.link', { onclick: attempt(() => showEvent(r)) }, r) : ` ${r} `));
async function showEvent(id) {
  const r = await api('GET', `cases/${caseId}/events?text=${id}`);
  if (!r.events.length) return toast('That event is not in this case');
  const e = r.events[0];
  let raw = e.raw;
  try { raw = JSON.stringify(JSON.parse(e.raw), null, 2); } catch { /* plain text */ }
  modal(`EV${e.id} from ${e.ev_id}`, true, table(['Time (UTC)', 'Device', 'User', 'Address', 'Action'], [h('tr', null, [time(e.time), e.host, e.user, e.ip, e.meaning ? `${e.action} (${e.meaning})` : e.action].map(x => h('td.wrap', null, x)))]),
    h('pre.mono.pre', null, raw), h('button', { onclick: x => x.target.closest('dialog').close() }, 'Close'));
}

const TABS = {
  overview(c) {
    const r = c.review;
    const part = (title, key, value, empty) => h('section.panel', null, h('div.row.between', null, h('h2', null, title), h('button', { onclick: () => edit(title, key, value) }, 'Edit')), value ? h('div.pre', null, value) : h('p.soft', null, empty));
    const g = state.guide;
    return [part('Summary', 'summary', c.summary, 'Run Triage and Rhino will write this.'),
      part('Reason for the verdict', 'verdict_reason', r.verdict_reason, r.verdict ? base.verdicts[r.verdict] : 'Set the verdict above, then write the facts that prove it. A case needs a verdict before it can be closed.'),
      h('section.panel', null, h('h2', null, `Field guide: ${base.types[c.type]}`), h('ul', null, [['Check first', g.check], ['Signs it is real', g.real], ['First move', g.move]].map(([a, b]) => h('li', null, h('b', null, a + ': '), b)))),
      c.description && h('section.panel', null, h('h2', null, 'What was reported'), h('div.pre', null, c.description)),
      (r.statements || []).map(x => h('section.panel', null, h('h2', null, `What ${x.who} told Rhino`), h('p.small.soft', null, `A statement, not proof. The whole conversation is ${x.evidence} on the Evidence tab.`), h('div.pre', null, x.said))),
      r.to_check && r.to_check.length > 0 && h('section.panel', null, h('h2', null, 'Suspected causes to prove or rule out'), h('p.small.soft', null, 'These are Rhino\'s opinions from the conversation. Remove each one when the evidence settles it.'),
        h('ul', null, r.to_check.map(x => h('li.wrap', null, x, ' ', h('button.link', { onclick: attempt(async () => { await api('PATCH', 'cases/' + caseId, { drop_check: x }); await load(true); }) }, 'Settled'))))),
      part('What happened', 'narrative', r.narrative, 'Run Investigate and Rhino will write this.'),
      r.questions && r.questions.length && h('section.panel', null, h('h2', null, 'Questions to answer'), h('ul', null, r.questions.map(q => h('li', null, q)))),
      h('section.panel', null, h('h2', null, 'Timeline (UTC)'), table(['Time', 'Event', 'Evidence'], state.timeline.map(t => h('tr', null, h('td.fit.small', null, time(t.time)), h('td.wrap', null, t.event), h('td', null, refs(t.refs)))), 'Nothing on the timeline yet.')),
      r.root_cause && [part('Root cause', 'root_cause', r.root_cause), part('Impact', 'impact', r.impact), part('Summary for leaders', 'executive_summary', r.executive_summary)]];
  },
  evidence() {
    const input = h('input', { type: 'file', multiple: true, hidden: true, onchange: e => send(e.target.files) });
    const source = h('input', { placeholder: 'Where the files came from, such as "Entra sign-in export"', maxlength: 200, 'aria-label': 'Source' });
    const note = h('p.small.soft', null, 'IR Command Suite triage.json or zip, .eml, CSV, JSON, EVTX, .log and .txt. Other files are stored and hashed.');
    const send = async files => {
      let ok = 0; const bad = [];
      for (const f of files) {
        note.textContent = `Reading ${f.name}`;
        try { await api('POST', `cases/${caseId}/evidence`, f, { 'X-File-Name': encodeURIComponent(f.name), 'X-Source': encodeURIComponent(source.value) }); ok++; } catch (e) { bad.push(`${f.name}: ${e.message}`); }
      }
      toast(bad.length ? bad.join('. ') : `${ok} file${ok === 1 ? '' : 's'} added`);
      await load(true);
    };
    const drop = h('div.drop', { ondragover: e => { e.preventDefault(); drop.classList.add('over'); }, ondragleave: () => drop.classList.remove('over'), ondrop: e => { e.preventDefault(); drop.classList.remove('over'); send(e.dataTransfer.files); } },
      h('p', null, 'Drop evidence files here, or ', h('button', { onclick: () => input.click() }, 'Choose files')), note, input);
    return [h('section.panel', null, h('label', null, 'Source', source), drop),
      h('section.panel', null, h('div.row.between', null, h('h2', null, 'Evidence'), state.evidence.length > 0 && h('button', { onclick: attempt(async () => { toast((await api('POST', `cases/${caseId}/verify`, {})).text); await load(true); }) }, 'Verify hashes')),
        table(['ID', 'File', 'Kind', 'Events', 'Source'], state.evidence.map(e => h('tr', null, h('td.fit', null, e.id), h('td.wrap', null, h('a', { href: `/api/cases/${caseId}/evidence/${e.id}` }, e.name), h('div.mono.soft', null, e.sha256), e.note && h('div.small', null, e.note)), h('td', null, e.kind), h('td', null, e.parsed.toLocaleString()), h('td.wrap', null, e.source))), 'No evidence yet.'))];
  },
  findings() {
    return h('section.panel', null, state.findings.length ? state.findings.map(f => h(f.status === 'False positive' ? 'article.finding.dim' : 'article.finding', null,
      h('div.row.between', null, h('h3.wrap', null, sev(f.severity), ` ${f.title}`), select(['New', 'Confirmed', 'False positive'], f.status, v => api('PATCH', `cases/${caseId}/findings/${f.id}`, { status: v }), `Status of ${f.id}`)),
      h('p.wrap', null, f.detail), h('div.small.soft', null, `${f.id}, found by ${{ Rule: 'a detection', Rhino: 'Rhino', Evidence: 'the evidence file' }[f.source]}${f.mitre ? ', ATT&CK ' + f.mitre : ''}. Evidence: `, refs(f.refs)))) : h('p.soft', null, 'No findings yet. Run Triage or Hunt.'));
  },
  events() {
    const out = h('div');
    const box = h('input', { value: eventSearch, placeholder: 'Address, user, device, command or EV id', 'aria-label': 'Search events' });
    const go = attempt(async e => {
      if (e) e.preventDefault();
      eventSearch = box.value;
      const r = await api('GET', `cases/${caseId}/events?text=${encodeURIComponent(box.value)}`);
      out.replaceChildren(h('p.small.soft', null, `${r.total.toLocaleString()} events${r.total > r.events.length ? `, first ${r.events.length} shown` : ''}`),
        table(['ID', 'Time (UTC)', 'Device', 'User', 'Address', 'What'], r.events.map(e => h('tr', null, h('td.fit', null, h('button.link', { onclick: attempt(() => showEvent('EV' + e.id)) }, 'EV' + e.id)), h('td.fit.small', null, time(e.time)), h('td.wrap.small', null, e.host), h('td.wrap.small', null, e.user), h('td.small', null, e.ip), h('td.mono', null, e.meaning && h('b', null, e.meaning + ' '), `${e.action} ${e.detail}`.slice(0, 330)))), 'No matching events.'));
    });
    go();
    return h('section.panel', null, h('form.row', { onsubmit: go }, h('div.grow', null, box), h('button', null, 'Search')), out);
  },
  indicators() {
    const intel = state.connected.some(k => ['virustotal', 'abuseipdb'].includes(k));
    return h('section.panel', null, !intel && h('p.small.soft', null, 'Connect VirusTotal or AbuseIPDB under Organizations to check reputations.'),
      table(['Type', 'Value', 'Verdict', 'Context', ''], state.iocs.map(i => h('tr', null, h('td', null, i.type), h('td.mono', null, i.value), h('td', null, h('span.sev.' + i.verdict.replace(' ', '-'), null, i.verdict), !!i.flagged && h('div.small.soft', null, 'Flagged')), h('td.wrap.small', null, i.context, i.intel && h('div', null, i.intel)),
        h('td', null, intel && ['ip', 'domain', 'url', 'sha256'].includes(i.type) && h('button', { onclick: attempt(async e => { e.target.disabled = true; try { toast((await api('POST', `cases/${caseId}/iocs/${i.id}/check`, {})).text); await load(true); } finally { e.target.disabled = false; } }) }, 'Check')))), 'No indicators yet.'));
  },
  hunts() {
    const live = state.connected.filter(k => base.search[k]);
    return [live.length > 0 && h('section.panel', null, h('h2', null, 'Search a connected system'), (() => {
      const f = h('form', { onsubmit: attempt(async e => { e.preventDefault(); const b = f.querySelector('button'); b.disabled = true; try { toast((await api('POST', `cases/${caseId}/query`, Object.fromEntries(new FormData(f)))).text); await load(true); } finally { b.disabled = false; } }) },
        h('label', null, 'System', h('select', { name: 'source' }, options(live.map(k => [k, `${base.connectors[k].label}, ${base.search[k]}`])))), h('label', null, 'Query', h('textarea.mono', { name: 'query', required: true })), h('button', null, 'Search and save results'));
      return f; })()),
    h('section.panel', null, table(['Hunt', 'Where', 'Hits', 'Outcome'], state.hunts.map(x => h('tr', null, h('td.wrap', null, x.name, h('div.small.soft', null, x.hypothesis)), h('td', null, x.place), h('td', null, x.hits === null ? 'Failed' : x.hits), h('td.wrap', null, x.outcome))), 'No hunts yet. Run Hunt to check the evidence and every connected system.'))];
  },
  actions() {
    const names = { contain: 'Contain', eradicate: 'Eradicate', recover: 'Recover', improve: 'Improve' };
    const add = h('form.row', { onsubmit: attempt(async e => { e.preventDefault(); await api('POST', `cases/${caseId}/actions`, Object.fromEntries(new FormData(add))); await load(true); }) },
      h('select', { name: 'stage', 'aria-label': 'Stage' }, options(Object.entries(names))), h('div.grow', null, h('input', { name: 'text', required: true, maxlength: 600, placeholder: 'Add your own step', 'aria-label': 'Step' })), h('button', null, 'Add step'));
    return [h('p.soft.panel', null, 'Rhino recommends and you act. Mark steps as you finish them, since the reports use these times. The Response Runbook has the exact commands.'),
      Object.entries(names).map(([k, t]) => { const list = state.actions.filter(a => a.stage === k); return list.length > 0 && h('section.panel', null, h('h2', null, t), table(['ID', 'Step', 'Owner', 'Status'], list.map(a => h(a.status === 'Not needed' ? 'tr.dim' : 'tr', null, h('td.fit', null, a.id), h('td.wrap', null, a.text, a.why && h('div.small.soft', null, a.why)), h('td', null, a.owner || h('span.soft', null, 'Assign')), h('td', null, select(['To do', 'In progress', 'Done', 'Not needed'], a.status, v => api('PATCH', `cases/${caseId}/actions/${a.id}`, { status: v }), `Status of ${a.id}`)))))); }),
      h('section.panel', null, add)];
  },
  documents() {
    const make = (kind, final) => attempt(async e => {
      if (final && !confirm('Approve this document? It will be saved without the DRAFT mark, as reviewed by you.')) return;
      e.target.disabled = true;
      try { const r = await api('POST', `cases/${caseId}/documents`, { kind, final }); toast(r.files.length === 1 ? `Created ${r.files[0]}` : `${r.files.length} documents created`); await load(true); } finally { e.target.disabled = false; }
    });
    return h('section.panel', null, h('div.row.between', null, h('h2', null, 'Case documents'), h('div.row', null, h('button.main', { onclick: make('all', false) }, 'Create all'), h('a', { href: `/api/cases/${caseId}/export` }, 'Download the whole case (zip)'))),
      table(['Document', 'Latest version', ''], Object.entries(base.docs).map(([k, t]) => { const d = state.documents.find(x => x.kind === k); return h('tr', null, h('td', null, t), h('td.wrap', null, d ? [h('a', { href: `/api/cases/${caseId}/documents/${d.id}` }, d.file), h('div.small.soft', null, `${time(d.created)} UTC, ${d.final ? 'approved' : 'draft'}`)] : h('span.soft', null, 'Not created')), h('td', null, h('div.row', null, h('button', { onclick: make(k, false) }, d ? 'Update' : 'Create'), d && h('button', { onclick: make(k, true) }, 'Approve')))); }), ''));
  },
  chat() {
    const form = h('form', { onsubmit: attempt(async e => { e.preventDefault(); const text = box.value.trim(); if (!text) return; await api('POST', `cases/${caseId}/chat`, { message: text }); box.value = ''; await load(true); }) },
      h('label', null, 'Message', h('textarea', { id: 'message', required: true, maxlength: 4000, onkeydown: e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); form.requestSubmit(); } } })), h('button.main', { disabled: busy() }, 'Send'));
    const box = form.querySelector('textarea');
    const last = busy() && state.job.progress.at(-1);
    const starters = ['What is your opinion: the likely causes, how to check each one, and how to fix it?', 'What should I do first, and why?', 'Is there a harmless explanation for this?'];
    return h('section.panel', null, h('div.chat', null, state.messages.length ? state.messages.map(m => h('div.msg.' + m.role, null, m.role === 'rhino' && h('img', { src: '/rhino.jpg', alt: 'Rhino' }), h('div.pre', null, m.content))) : h('p.soft', null, 'Ask about this case, such as "What did this account do after the first bad sign-in?" Rhino searches the evidence and cites it.'),
      busy() && h('div.msg.rhino', { role: 'status' }, h('img', { src: '/rhino.jpg', alt: '' }), h('div.soft.wrap', null, last ? last.text : 'Rhino is reading the case'))), h('div.row.starters', null, starters.map(q => h('button.small', { type: 'button', onclick: () => { box.value = q; box.focus(); } }, q))), form);
  },
  log: () => h('section.panel', null, table(['Time (UTC)', 'Who', 'What'], state.log.map(l => h('tr', null, h('td.fit.small', null, time(l.time)), h('td', null, l.actor), h('td.wrap', null, l.text))), 'Nothing yet.')),
};

api('GET', 'home').then(() => showHome()).catch(() => showLogin());
