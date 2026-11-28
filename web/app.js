(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const PAGE = 200;
  const FAMILY = { apache_access: 'web', linux_auth: 'auth', linux_syslog: 'syslog' };
  const VERDICT = {
    'known-attack': { label: 'attack', cls: 'attack' },
    'scan-behaviour': { label: 'scan', cls: 'scan' },
    'novel-anomaly': { label: 'anomaly', cls: 'scan' },
    benign: { label: 'ok', cls: 'ok' },
  };
  const MODE_HELP = {
    balanced: 'Default thresholds (best F1 on validation data).',
    sensitive: 'Lower Linux thresholds: fewer missed attacks, more false alarms. Web is unchanged.',
  };
  const SIGNAL_TEXT = {
    payload_quote_count: 'quotes in the request', payload_angle_bracket_count: '< or > in the request',
    payload_sql_keyword_count: 'SQL keywords', payload_sql_tautology: 'SQL tautology (OR 1=1)', payload_sql_comment: 'SQL comment (-- or /*)',
    payload_traversal_count: 'path traversal (../)', payload_sensitive_file: 'sensitive file (/etc/passwd ...)',
    payload_script_tag: 'HTML script/img/svg tag', payload_js_event_or_call: 'JavaScript call or event handler',
    payload_shell_metachar_count: 'shell metacharacters', payload_shell_command: 'shell command names',
    payload_template_injection: 'template/OGNL expression', payload_java_reflection: 'Java Runtime/exec',
    payload_embedded_url: 'URL inside a parameter', payload_php_wrapper: 'PHP wrapper or code',
    payload_encoding_layers: 'URL-encoding layers', payload_percent_ratio: 'share of %-escapes',
    payload_special_ratio: 'share of special characters', payload_max_token_length: 'longest token (log)', payload_entropy: 'character entropy',
    prior_5m_ip_events: 'events from this IP, prev. 5 min (log)', prior_5m_ip_failures: 'failures from this IP, prev. 5 min (log)',
    prior_5m_username_events: 'events for this user, prev. 5 min (log)', prior_5m_username_failures: 'failures for this user, prev. 5 min (log)',
    prior_30m_ip_events: 'events from this IP, prev. 30 min (log)', prior_30m_username_events: 'events for this user, prev. 30 min (log)',
    success_after_prior_ip_failure: 'login success after failures from same IP',
    failure_keyword: 'failure keyword', denied_keyword: 'denied/refused', privilege_keyword: 'sudo/su/root mentioned',
    invalid_user: 'invalid user', username_is_root: 'user is root', target_user_is_root: 'runs as root',
    command_present: 'command logged', command_shell_syntax: 'shell syntax in command', command_download_tool: 'curl/wget in command',
    command_permission_tool: 'chmod/useradd in command', command_root_path: 'system path in command',
    dotdot_count: '".." in path', percent_escape_count: '%-escapes in URL',
  };
  // Parts of a line worth pointing at. Display only; the model never sees these regexes.
  const MARKS = {
    apache_access: /(%27|%22|'|"(?=[^ ]*\s*(?:or|and)\b)|\b(?:union|select|sleep|benchmark|information_schema)\b|(?:\bor\b|%20or%20)\s*(?:%20)?1(?:=|%3d)1|--(?=\s|%20|$)|\.\.\/|\.\.%2f|%2e%2e|etc(?:\/|%2f)passwd|win\.ini|<\s*script|%3cscript|%3c%2fscript|alert(?:\(|%28)|\$\{|%24%7b|#_memberaccess|java\.lang|getruntime|\bcmd=|\b(?:wget|curl|bash|whoami)\b|\/bin\/(?:ba)?sh)/gi,
    linux_auth: /(Failed password|Invalid user|authentication failure|Accepted password|COMMAND=\S+|\b(?:wget|curl|chmod|useradd|usermod|nc)\b|USER=root|\/tmp\/\S*)/g,
    linux_syslog: /(\/tmp\/\S*|\b(?:wget|curl|chmod|nc|base64)\b|CMD \(.*?\)|segfault|denied)/g,
  };

  let rows = [], view = [], page = 0, selected = null, documents = [], rejects = [], filter = 'all', summaryLoaded = false;

  const el = (tag, text, cls) => { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; };
  const pct = (x, d = 1) => x == null ? '—' : (x * 100).toFixed(d) + '%';
  const fmt = n => Number(n).toLocaleString();
  const mode = () => document.querySelector('input[name=mode]:checked').value;
  const status = (text, error = false) => { $('run-status').textContent = text; $('run-status').classList.toggle('error', error); };
  const cssVar = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

  async function api(path, data) {
    const r = await fetch(path, data ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) } : undefined);
    const value = await r.json();
    if (!r.ok) throw Error(value.error || 'Request failed');
    return value;
  }

  // ---------- tabs ----------
  function showTab(name) {
    for (const t of ['scan', 'model']) {
      $('tab-' + t).setAttribute('aria-selected', String(t === name));
      $('view-' + t).hidden = t !== name;
    }
    if (name === 'model' && !summaryLoaded) loadSummary();
  }
  $('tab-scan').addEventListener('click', () => showTab('scan'));
  $('tab-model').addEventListener('click', () => showTab('model'));

  // ---------- model tab ----------
  async function loadSummary() {
    try {
      const s = await api('/api/summary');
      summaryLoaded = true;
      const web = s.web_system.model_plus_rule;
      $('t-web-p').textContent = pct(web.precision);
      $('t-web-r').textContent = pct(web.recall);
      $('t-web-fpr').textContent = pct(web.false_positive_rate);
      $('t-web-fpr-n').textContent = `web false alarms (${web.false_alarms} of ${s.web_test.lines - s.web_test.attacks})`;
      const st = Object.values(s.attack_steps);
      $('t-steps').textContent = `${st.reduce((a, x) => a + x.detected, 0)}/${st.reduce((a, x) => a + x.steps, 0)}`;
      $('scope').textContent = `${s.model}, ${s.feature_count} features, trained ${new Date(s.trained_at).toLocaleDateString()}`;
      $('model-tag').textContent = s.model;
      const fam = [];
      for (const m of ['balanced', 'sensitive']) for (const [f, r] of Object.entries(s.operating_points[m])) {
        if (m === 'sensitive' && f === 'apache_access') continue;
        const tr = el('tr');
        tr.append(el('td', m), el('td', FAMILY[f]), el('td', r.threshold.toFixed(2)), el('td', pct(r.precision)), el('td', pct(r.recall)), el('td', pct(r.false_negative_rate)));
        fam.push(tr);
      }
      $('family-rows').replaceChildren(...fam);
      const key = { 'Random Forest': 'random_forest', 'Extra Trees': 'extra_trees', XGBoost: 'xgboost' };
      $('model-rows').replaceChildren(...s.models.map(m => {
        const tr = el('tr'), cv = s.cv && s.cv[key[m.label]];
        tr.append(el('td', m.label), el('td', m.validation_macro_f1.toFixed(3)), el('td', m.test_macro_f1.toFixed(3)), el('td', cv ? `${cv.mean.toFixed(3)} ± ${cv.std.toFixed(3)}` : 'run significance.py'));
        if (m.label === s.model) tr.className = 'chosen';
        return tr;
      }));
      if (s.full_day) {
        const t = s.full_day.total, k = s.full_day.unlabelled_flags.by_kind, codes = s.full_day.unlabelled_flags.no_marker_status_codes;
        $('full-day').hidden = false;
        $('fd-recall').textContent = pct(t.recall);
        $('fd-fpr').textContent = pct(t.false_positive_rate);
        $('fd-prec').textContent = pct(t.precision_vs_labels);
        $('fd-lines').textContent = fmt(t.lines);
        $('fd-lines-n').textContent = `lines, ${t.attacks} labelled attacks (${pct(t.attack_share)})`;
        const flagged = t.fp, notFound = codes['404'] || 0, normalReply = flagged - (k['clear marker'] || 0) - (k['scan rule'] || 0) - notFound;
        $('fd-note').textContent = `${Object.keys(s.full_day.days).length} held-out days, scored line by line. The dataset labels attacks with simple pattern rules. Of the ${fmt(flagged)} flags on lines those rules call normal, ${k['clear marker'] || 0} contain clear attack strings (../, /etc/passwd, SQL, shell commands), ${k['scan rule'] || 0} are 404 bursts from scanners, and ${notFound} requested pages that do not exist, mostly probes for known vulnerable software. ${normalReply} received a normal response. So most of these are unlabelled attacks, but precision is reported against the labels as they are.`;
      }
      $('tactic-note').textContent = `Tactic labels on flagged lines are hints: ${pct(s.tactic_accuracy)} correct over 11 tactics (about 4x a per-log-type baseline). One line rarely shows which attack stage it belongs to.`;
    } catch (e) { $('scope').textContent = 'Could not load results: ' + e.message; }
  }
  document.querySelectorAll('#figs img').forEach(img => img.addEventListener('error', () => { img.closest('figure').hidden = true; }));
  $('retrain').addEventListener('click', async () => {
    if (!confirm('Retrain the detector and rerun its experiments? Takes a few minutes.')) return;
    $('retrain').disabled = true; $('train-status').textContent = 'Training...';
    try {
      await api('/api/train', {});
      let s; do { await new Promise(r => setTimeout(r, 2000)); s = await api('/api/status'); } while (s.training);
      if (s.error) throw Error(s.error);
      summaryLoaded = false; await loadSummary(); $('train-status').textContent = 'Done.';
    } catch (e) { $('train-status').textContent = e.message; } finally { $('retrain').disabled = false; }
  });

  // ---------- input ----------
  function setDocuments(list) {
    documents = list;
    $('file-status').textContent = list.map(d => d.name).join(', ');
    $('clear').hidden = !list.length;
    $('drop').classList.toggle('has-files', list.length > 0);
  }
  async function readFiles(files) {
    try {
      files = Array.from(files);
      if (files.reduce((n, f) => n + f.size, 0) > 10 * 1024 * 1024) throw Error('Up to 10 MB of logs at a time.');
      const loaded = [];
      for (const f of files) { const text = await f.text(); if (text.includes('\u0000')) throw Error(f.name + ' is not a text file.'); loaded.push({ name: f.name, text }); }
      setDocuments(loaded); status(`${loaded.length} file(s) ready.`);
    } catch (e) { $('files').value = ''; setDocuments([]); status(e.message, true); }
  }
  $('files').addEventListener('change', () => readFiles($('files').files));
  const drop = $('drop');
  ['dragenter', 'dragover'].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', e => readFiles(e.dataTransfer.files));
  $('clear').addEventListener('click', () => { $('files').value = ''; setDocuments([]); status(''); });
  $('load-samples').addEventListener('click', async () => {
    try { $('files').value = ''; $('raw-input').value = ''; setDocuments(await api('/api/samples')); await scan(); } catch (e) { status(e.message, true); }
  });
  document.querySelectorAll('input[name=mode]').forEach(r => r.addEventListener('change', () => {
    $('mode-help').textContent = MODE_HELP[mode()];
    if (!$('results').hidden) scan();
  }));
  $('predict').addEventListener('click', scan);

  async function scan() {
    const docs = documents.map(d => ({ ...d }));
    if ($('raw-input').value.trim()) docs.push({ name: 'pasted', text: $('raw-input').value });
    if (!docs.length) { status('Add files, paste lines or load the samples first.', true); return; }
    $('predict').disabled = true; status('Scanning...');
    try {
      const result = await api('/api/predict', { documents: docs, mode: mode(), year: Number($('year').value), timezone_offset: $('timezone').value });
      show(result);
      status('');
    } catch (e) { status(e.message, true); } finally { $('predict').disabled = false; }
  }

  // ---------- results ----------
  function show(result) {
    rows = result.predictions.map((r, i) => ({ ...r, index: i }));
    rejects = result.diagnostics || [];
    filter = 'all'; page = 0; $('search').value = '';
    selected = rows.find(r => r.verdict !== 'benign') || rows[0] || null;
    $('results').hidden = false; // visible first, so the map canvas has a width to draw into
    renderCounts(); drawMap(); renderChips(); render();
    $('reject-panel').hidden = !rejects.length;
    $('reject-summary').textContent = `${rejects.length} line(s) not recognised`;
    $('rejects').textContent = JSON.stringify(rejects.slice(0, 100), null, 2);
    $('results').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function countBy() {
    const c = { 'known-attack': 0, 'scan-behaviour': 0, benign: 0, 'novel-anomaly': 0 };
    rows.forEach(r => { c[r.verdict]++; });
    return c;
  }

  function renderCounts() {
    const c = countBy(), files = new Set(rows.map(r => r.event.source_file)).size;
    const item = (n, label, cls) => { const d = el('div', null, 'count ' + (cls || '')); d.append(el('b', fmt(n)), el('span', label)); return d; };
    $('counts').replaceChildren(
      item(rows.length, `lines in ${files} file${files === 1 ? '' : 's'}`),
      item(c['known-attack'], 'attack', 'attack'), item(c['scan-behaviour'], 'scan', 'scan'), item(c.benign, 'ok', 'ok'),
      item(rejects.length, 'not recognised'),
      (() => { const d = el('div', null, 'count'); d.append(el('b', mode()), el('span', 'mode')); return d; })());
  }

  function drawMap() {
    const canvas = $('map'), ratio = window.devicePixelRatio || 1, w = canvas.clientWidth, h = 28;
    canvas.width = w * ratio; canvas.height = h * ratio;
    const ctx = canvas.getContext('2d'); ctx.scale(ratio, ratio);
    ctx.fillStyle = cssVar('--map-bg'); ctx.fillRect(0, 0, w, h);
    if (!rows.length) return;
    const colors = { attack: cssVar('--attack'), scan: cssVar('--scan'), ok: cssVar('--ok-map') };
    const rank = { ok: 0, scan: 1, attack: 2 };
    const cols = Math.max(1, Math.floor(w)), cell = new Array(cols).fill(-1);
    rows.forEach((r, i) => {
      const x = Math.min(cols - 1, Math.floor(i * cols / rows.length)), cls = VERDICT[r.verdict].cls;
      if (cell[x] < rank[cls]) cell[x] = rank[cls];
    });
    const names = ['ok', 'scan', 'attack'], width = Math.max(1, w / Math.min(cols, rows.length));
    cell.forEach((v, x) => { if (v >= 0) { ctx.fillStyle = colors[names[v]]; ctx.fillRect(x, v === 0 ? 10 : 2, Math.ceil(width), v === 0 ? 8 : 24); } });
  }
  $('map').addEventListener('click', e => {
    if (!rows.length) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const i = Math.min(rows.length - 1, Math.floor((e.clientX - rect.left) / rect.width * rows.length));
    filter = 'all'; $('search').value = ''; selected = rows[i]; page = Math.floor(i / PAGE);
    renderChips(); render(true);
  });
  window.addEventListener('resize', () => { if (rows.length) drawMap(); });
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { if (rows.length) drawMap(); });

  function renderChips() {
    const c = countBy();
    const order = [['all', 'all', rows.length], ['known-attack', 'attack', c['known-attack']], ['scan-behaviour', 'scan', c['scan-behaviour']], ['benign', 'ok', c.benign]];
    $('chips').replaceChildren(...order.filter(([k, , n]) => k === 'all' || n).map(([k, label, n]) => {
      const b = el('button', `${label} ${fmt(n)}`, 'chip' + (filter === k ? ' on' : ''));
      b.setAttribute('aria-pressed', String(filter === k));
      b.addEventListener('click', () => { filter = k; page = 0; selected = null; renderChips(); render(); });
      return b;
    }));
  }

  function highlighted(r) {
    const raw = r.event.raw_line, frag = document.createDocumentFragment();
    const re = r.verdict === 'scan-behaviour' ? /(" 404 )/g : (r.verdict === 'benign' ? null : MARKS[r.event.log_type]);
    if (!re) { frag.append(raw); return frag; }
    let last = 0; re.lastIndex = 0; let m;
    while ((m = re.exec(raw)) && m[0].length) {
      frag.append(raw.slice(last, m.index), el('mark', m[0]));
      last = m.index + m[0].length;
    }
    frag.append(raw.slice(last));
    return frag;
  }

  function render(scrollToSelected = false) {
    const q = $('search').value.toLowerCase();
    view = rows.filter(r => (filter === 'all' || r.verdict === filter) &&
      (!q || (r.event.raw_line + ' ' + (r.tactic || '') + ' ' + r.event.source_file).toLowerCase().includes(q)));
    page = Math.min(page, Math.max(0, Math.ceil(view.length / PAGE) - 1));
    const visible = view.slice(page * PAGE, (page + 1) * PAGE);
    if (!selected || !view.includes(selected)) selected = visible.find(r => r.verdict !== 'benign') || visible[0] || null;
    let selectedNode = null;
    $('lines').replaceChildren(...visible.map(r => {
      const v = VERDICT[r.verdict], row = el('div', null, 'line ' + v.cls);
      row.setAttribute('role', 'option'); row.tabIndex = 0;
      row.setAttribute('aria-selected', String(r === selected));
      const where = el('span', `${r.event.source_file}:${r.event.line_number}`, 'where');
      const verdict = el('span', v.label, 'verdict');
      const score = el('span', r.attack_score.toFixed(2), 'score');
      const text = el('span', null, 'text'); text.append(highlighted(r));
      row.append(where, verdict, score, text);
      if (r.tactic) row.append(el('span', r.tactic, 'tactic'));
      const choose = () => { selected = r; $('lines').querySelectorAll('.line').forEach(x => x.setAttribute('aria-selected', 'false')); row.setAttribute('aria-selected', 'true'); detail(r); };
      row.addEventListener('click', choose);
      row.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); choose(); }
        if (e.key === 'ArrowDown' && row.nextElementSibling) { e.preventDefault(); row.nextElementSibling.focus(); row.nextElementSibling.click(); }
        if (e.key === 'ArrowUp' && row.previousElementSibling) { e.preventDefault(); row.previousElementSibling.focus(); row.previousElementSibling.click(); }
      });
      if (r === selected) selectedNode = row;
      return row;
    }));
    if (!visible.length) $('lines').append(el('p', 'No lines match.', 'empty'));
    detail(selected);
    if (scrollToSelected && selectedNode) selectedNode.scrollIntoView({ block: 'center' });
    $('page-info').textContent = view.length > PAGE ? `${page * PAGE + 1}–${Math.min((page + 1) * PAGE, view.length)} of ${fmt(view.length)}` : `${fmt(view.length)} line${view.length === 1 ? '' : 's'}`;
    $('prev').hidden = $('next').hidden = view.length <= PAGE;
    $('prev').disabled = page === 0; $('next').disabled = (page + 1) * PAGE >= view.length;
  }

  function detail(r) {
    const box = $('detail');
    if (!r) { box.replaceChildren(el('p', 'Nothing selected.', 'muted')); return; }
    const v = VERDICT[r.verdict];
    const head = el('div', null, 'd-head');
    head.append(el('span', v.label, 'pill ' + v.cls), el('span', `${r.event.source_file} line ${r.event.line_number} · ${FAMILY[r.event.log_type] || r.event.log_type}`, 'muted small'));
    const bar = el('div', null, 'bar'), fill = el('i'), tick = el('b');
    fill.style.width = (r.attack_score * 100) + '%'; tick.style.left = (r.threshold * 100) + '%';
    bar.append(fill, tick);
    const scale = el('div', null, 'bar-scale'); scale.append(el('span', `score ${r.attack_score.toFixed(3)}`), el('span', `threshold ${r.threshold}`));
    let why;
    if (r.verdict === 'known-attack') why = `The model scored this line ${r.attack_score.toFixed(2)}, above the ${r.mode} threshold of ${r.threshold}.`;
    else if (r.verdict === 'scan-behaviour') why = `The model alone scored it ${r.attack_score.toFixed(2)} (below ${r.threshold}), but this IP got 10 or more 404 responses within 60 seconds, which is what a directory scan looks like.`;
    else why = `Score ${r.attack_score.toFixed(2)} is below the ${r.mode} threshold of ${r.threshold}, and the line is not part of a 404 burst.`;
    const nodes = [head, el('h3', 'Decision'), bar, scale, el('p', why)];
    if (r.tactic) nodes.push(el('p', `Likely tactic: ${r.tactic} (${pct(r.tactic_confidence, 0)} of tactic-model votes). Treat as a hint.`, 'muted small'));
    const raw = el('pre', null, 'raw'); raw.append(highlighted(r));
    nodes.push(el('h3', 'Line'), raw);
    const signals = Object.entries(r.signals || {});
    nodes.push(el('h3', 'What the model saw'));
    if (!signals.length) nodes.push(el('p', 'No readable signals fired. The score comes from the service, event type and word-pattern features.', 'muted small'));
    else {
      const ul = el('ul', null, 'signals');
      signals.forEach(([k, val]) => { const li = el('li'); li.append(el('span', SIGNAL_TEXT[k] || k), el('code', String(val))); ul.append(li); });
      nodes.push(ul);
    }
    const ev = { ...r.event }; delete ev.raw_line; delete ev.warnings;
    const d = el('details'); d.append(el('summary', 'Parsed fields'), el('pre', JSON.stringify(ev, null, 2)));
    nodes.push(d);
    box.replaceChildren(...nodes);
  }

  $('search').addEventListener('input', () => { page = 0; render(); });
  $('prev').addEventListener('click', () => { page--; selected = null; render(); });
  $('next').addEventListener('click', () => { page++; selected = null; render(); });
  $('export').addEventListener('click', () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify({ mode: mode(), predictions: rows, rejected_lines: rejects }, null, 2)], { type: 'application/json' }));
    const a = el('a'); a.href = url; a.download = 'scan_results.json'; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  // model name for the header
  api('/api/summary').then(s => { $('model-tag').textContent = s.model; }).catch(() => {});
  // http://127.0.0.1:8766/#samples opens straight into a scan of the sample logs (handy for demos)
  if (location.hash === '#samples') $('load-samples').click();
  if (location.hash === '#model') showTab('model');
})();
