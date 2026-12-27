/*
 * clock-v5 web client — app logic (browser)
 *
 * Flow (spec-referenced):
 *   unlock: password -> KEK(argon2id m=65536,t=3,p=1) -> unwrap AES1 (§3/§8.1)
 *           -> subkeys (HKDF) -> GET /config (check ep, §8.2) -> GET /rows (§9)
 *           -> GET /rows/{id} each -> decrypt (§6) -> render (§11-§13)
 *   ws:     GET /ws upgrade with Authorization header (§4/§10); binary frames;
 *           outgoing status {src:"ui",state:null} encrypted with K_c2u;
 *           incoming ring/silenced/snoozed/exit_proof decrypted -> event log;
 *           ping 300s±60 jitter; reconnect backoff 30->600s jittered (§16).
 *
 * Read-only by design for this milestone: row writes (PUT/DELETE, §9) are a
 * later milestone. Rows UI renders decrypted payloads + raw JSON view.
 */
(function () {
  'use strict';

  const C = window.clockCrypto;
  const $ = (id) => document.getElementById(id);
  const state = {
    keys: null,          // {aes1, K_data, K_c2u, AUTH_UI(hex64), AUTH_CLOCK}
    cfg: null,           // server /config JSON
    base: '',            // server base URL
    rows: [],            // decrypted rows: [{id, ver, ep, payload, text}]
    events: [],          // ws event log entries
    ws: null,
    wsAttempt: 0,
    wsOpen: false,
    pingTimer: null,
    backoffTimer: null,
    statusTimer: null,   // periodic ui status send while open
    lastConfigEp: null,
    locked: true,
  };

  // =================== tiny helpers ===================
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
  function show(el, yes) { el.hidden = !yes; }
  function setErr(el, msg) {
    if (!msg) { show(el, false); el.textContent = ''; }
    else { show(el, true); el.textContent = msg; }
  }
  function setConn(pill, cls, text) { pill.className = 'conn-pill ' + cls; pill.textContent = text; }
  const pad = (n) => String(n).padStart(2, '0');
  const hhmm = (h, m) => pad(h) + ':' + pad(m);

  // §11: client-enforced 05:00 floor — decrypted alarms with hh<5 are treated
  // as corrupted and ignored (spec rule). Rendered alarms respect this.
  const ALARM_FLOOR_HH = 5;

  // =================== server URL handling ===================
  function loadBase() {
    try {
      const stored = localStorage.getItem('clock.base');
      if (stored) $('server-url').value = stored;
      $('remember-url').checked = !!localStorage.getItem('clock.base.remember');
    } catch (_) { /* private mode: fine, just don't persist */ }
  }
  function normBase(u) {
    let s = (u || '').trim();
    if (!s) return '';
    if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
    s = s.replace(/\/+$/, '');
    return s;
  }
  function saveBase() {
    try {
      if ($('remember-url').checked) localStorage.setItem('clock.base', state.base);
      else localStorage.removeItem('clock.base');
      localStorage.setItem('clock.base.remember', $('remember-url').checked ? '1' : '0');
    } catch (_) {}
  }

  // =================== fetch with bearer (§4) ===================
  async function api(path, opts = {}) {
    const url = state.base + path;
    const headers = Object.assign({}, opts.headers || {});
    headers.Authorization = 'Bearer ' + state.keys.AUTH_UI; // hex64 on EVERY request
    const r = await fetch(url, Object.assign({}, opts, { headers }));
    return r;
  }

  // =================== unlock flow ===================
  // The salt circularity (salt lives in /config behind a bearer that is derived
  // from AES1 that needs the salt) is broken the way the CLI does it (§3):
  // the salt is cached locally. First unlock: the user pastes the salt once.
  // Salt is public by spec (§2: "random, stored clear in config").
  async function unlock2() {
    const pw = $('password').value;
    const base = normBase($('server-url').value);
    setErr($('gate-error'), null);
    if (!base) { setErr($('gate-error'), 'Set the server URL first (your Worker base URL).'); return; }
    if (pw.length < 40) { setErr($('gate-error'), 'Password must be ≥ 40 characters (§2).'); return; }

    state.base = base;
    saveBase();

    // salt: cached, or pasted on first unlock (salt is public, §2)
    let saltHex = '';
    try { saltHex = (localStorage.getItem('clock.salt') || '').trim(); } catch (_) {}
    if (!saltHex) {
      saltHex = prompt('First unlock on this device: paste the KDF salt (hex, 32 chars, 16 bytes — NOT a secret, §2).\nIt comes from the CLI bootstrap output / server config and will be cached here after this unlock.') || '';
      if (!saltHex) { setErr($('gate-error'), 'Salt is required for the first unlock on this device (see README).'); return; }
      if (!/^[0-9a-fA-F]{32}$/.test(saltHex)) { setErr($('gate-error'), 'Salt must be 32 hex chars (16 bytes).'); return; }
      try { localStorage.setItem('clock.salt', saltHex.toLowerCase()); } catch (_) {}
    }
    const salt = saltHex.match(/../g).map((h) => parseInt(h, 16));
    if (salt.length !== 16) { setErr($('gate-error'), 'Bad salt length.'); return; }

    $('unlock-btn').disabled = true;
    $('unlock-btn').textContent = 'deriving… argon2id 64 MiB, hold on';
    setConn($('gate-conn'), 'warn', 'deriving');

    let t0 = performance.now();
    let keys;
    try {
      keys = await deriveKeys(pw, new Uint8Array(salt));
    } catch (e) {
      restoreUnlock(e.message || String(e)); return;
    }
    const dt = ((performance.now() - t0) / 1000).toFixed(1);
    state.keys = keys;
    state.locked = false;

    // GET /config with real bearer; verify kdf params + wrapped + ep
    let cfg;
    try {
      const r = await api('/config');
      if (r.status === 404 && (r.headers.get('content-length') || '0') === '0') {
        throw new Error('empty 404 on /config — wrong password (AUTH_UI rejected) or no bootstrap');
      }
      if (!r.ok) throw new Error('HTTP ' + r.status + ' from /config');
      cfg = await r.json();
      if (!cfg.wrapped || !cfg.salt) throw new Error('/config missing wrapped/salt');
      if (cfg.kdf && cfg.kdf !== 'argon2id') throw new Error('unsupported kdf: ' + cfg.kdf);
      // re-derive against the server's authoritative salt if it differs from cached
      if (cfg.salt.toLowerCase() !== saltHex.toLowerCase()) {
        const salt2 = cfg.salt.match(/../g).map((h) => parseInt(h, 16));
        keys = await deriveKeys(pw, new Uint8Array(salt2));
        state.keys = keys;
        try { localStorage.setItem('clock.salt', cfg.salt.toLowerCase()); } catch (_) {}
      }
    } catch (e) {
      restoreUnlock(e.message || String(e));
      return;
    }
    state.cfg = cfg;
    state.lastConfigEp = cfg.ep;

    // unwrap AES1 from config.wrapped (60B), then re-derive subkeys
    try {
      const wrapped = C.b64decode(cfg.wrapped);
      if (wrapped.length !== 60) throw new Error('config.wrapped is not 60B');
      const aes1 = await C.unwrapAes1(keys.kek, wrapped);
      state.keys = await finalizeKeys(aes1);
    } catch (e) {
      restoreUnlock('unwrap failed — wrong password (bad GCM tag on AES1): ' + (e.message || e));
      return;
    }

    show($('gate'), false);
    show($('app'), true);
    $('gate-net').textContent = '';
    setConn($('conn'), 'ok', 'http');
    $('ep-line').textContent = 'ep ' + cfg.ep + ' · kdf argon2id m=' + (cfg.kdf_params ? cfg.kdf_params.m_kib : '?') + ' · KEK in ' + dt + 's';

    // fetch + render rows
    await loadRows();
    // connect WS
    connectWs();
    // §8.2: refetch /config at every sync-session start is done at unlock;
    // periodic re-check is unnecessary for a read-only viewer, but do it on reload:
  }

  // password -> KEK (argon2id) -> [subkeys need AES1, so KEK stage first]
  async function deriveKeys(pw, salt) {
    const kek = await C.deriveKekFromPassword(pw, salt);
    return { kek };
  }
  // AES1 -> subkeys + bearer hex
  async function finalizeKeys(aes1) {
    const subs = await C.deriveSubkeys(aes1);
    return {
      aes1,
      kek: state.keys ? state.keys.kek : null,
      K_data: subs.K_data,
      K_c2u: subs.K_c2u,
      AUTH_UI: C.enc.hex(subs.AUTH_UI),
      AUTH_CLOCK: C.enc.hex(subs.AUTH_CLOCK),
    };
  }

  function restoreUnlock(msg) {
    $('unlock-btn').disabled = false;
    $('unlock-btn').textContent = 'Unlock';
    setConn($('gate-conn'), 'bad', 'failed');
    setErr($('gate-error'), msg);
    state.keys = null; state.locked = true;
    try { localStorage.removeItem('clock.salt'); } catch (_) {}
  }

  // =================== rows: fetch, decrypt, render ===================
  async function loadRows() {
    const lists = { alarms: $('alarms-list'), calendar: $('calendar-list'), todos: $('todos-list') };
    for (const k in lists) lists[k].innerHTML = '<div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div>';
    try {
      // §9: GET /rows -> manifest {rows:[{id,ver,ep}]}
      const r = await api('/rows');
      if (!r.ok) throw new Error('HTTP ' + r.status + ' from /rows');
      const manifest = await r.json();
      const items = (manifest && manifest.rows) || [];
      // fetch each envelope
      const envelopes = await Promise.all(items.map(async (m) => {
        const rr = await api('/rows/' + encodeURIComponent(m.id));
        if (!rr.ok) return null;
        return await rr.json();
      }));
      // decrypt each (§6)
      const out = [];
      for (const env of envelopes) {
        if (!env || !env.id) continue;
        try {
          const { payload, text } = await C.decryptRow(state.keys.K_data, env);
          out.push({ id: env.id, ver: env.ver, ep: env.ep, payload, text });
        } catch (_) {
          out.push({ id: env.id, ver: env.ver, ep: env.ep, payload: null, text: null, undecryptable: true });
        }
      }
      state.rows = out;
      renderAll();
      setConn($('conn'), state.wsOpen ? 'ok' : 'warn', state.wsOpen ? 'live' : 'http');
    } catch (e) {
      setErr($('app-error'), 'rows: ' + (e.message || e));
      for (const k in lists) lists[k].innerHTML = '<div class="empty">could not load rows</div>';
    }
  }

  // -------- renderers (§11 alarms / §12 calendar / §13 todos) --------
  const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  function dayBits(days) {
    // §11: bit0=Mon .. bit6=Sun
    let out = '';
    for (let i = 0; i < 7; i++) {
      const on = (days >> i) & 1;
      out += on ? '<b>' + DAYS[i][0] + '</b>' : '<span>' + DAYS[i][0] + '</span>';
      if (i !== 6) out += ' ';
    }
    return out;
  }

  function renderAll() {
    renderAlarms(); renderCalendar(); renderTodos(); renderRaw(); renderEvents();
  }

  function renderAlarms() {
    const host = $('alarms-list');
    const alarms = state.rows.filter((r) => r.id.startsWith('alm:') && r.payload);
    const good = alarms.filter((r) => {
      const p = r.payload;
      const okShape = p && (p.kind === 'weekly' || p.kind === 'once') && Number.isInteger(p.hh) && Number.isInteger(p.mm);
      // §11: hh < 5 => corrupted, ignored
      return okShape && p.hh >= ALARM_FLOOR_HH;
    });
    const corrupted = alarms.length - good.length;
    $('count-alarms').textContent = good.length + (corrupted ? ' (+' + corrupted + ' bad)' : '');
    if (!good.length) { host.innerHTML = '<div class="empty">no alarms (or all undecryptable)</div>'; return; }
    host.innerHTML = good.map((r) => {
      const p = r.payload;
      const when = p.kind === 'weekly'
        ? '<span class="time">' + hhmm(p.hh, p.mm) + '</span> <span class="days">' + dayBits(p.days) + '</span>'
        : '<span class="time">' + hhmm(p.hh, p.mm) + '</span> <span class="badge once">' + esc(p.date || '') + '</span>';
      const flags = [
        p.enabled ? '<span class="badge enabled">on</span>' : '<span class="badge disabled">off</span>',
        p.require_exit ? '<span class="badge exit">require-exit</span>' : '',
        p.kind === 'once' ? '<span class="badge once">once</span>' : '<span class="badge">weekly</span>',
      ].join(' ');
      return '<div class="card' + (p.enabled ? '' : ' dimmed') + '">' +
        '<span class="title">' + esc(p.label || '(no label)') + '</span>' + when + flags +
        '<span class="meta">v' + r.ver + '</span></div>';
    }).join('');
  }

  function renderCalendar() {
    const host = $('calendar-list');
    // §12: render today + next 7 days from cal:{yyyymmdd} buckets
    const byDay = new Map();
    const today = new Date();
    const iso = (d) => d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
    const wanted = [];
    for (let i = 0; i < 8; i++) { const d = new Date(today); d.setDate(d.getDate() + i); wanted.push(iso(d)); }
    const bucketDate = (id) => id.slice(4); // cal:20261227 -> 20261227
    for (const r of state.rows) {
      if (!r.id.startsWith('cal:') || !r.payload || !Array.isArray(r.payload.events)) continue;
      for (const ev of r.payload.events) {
        if (!ev.date) continue;
        byDay.set(ev.date, (byDay.get(ev.date) || []).concat([ev]));
      }
    }
    let total = 0, html = '';
    const todayIso = iso(today);
    for (const day of wanted) {
      const evs = (byDay.get(day) || []).sort((a, b) => (a.hh - b.hh) || (a.mm - b.mm) || ((a.priority || 0) - (b.priority || 0)));
      if (!evs.length) continue;
      total += evs.length;
      html += '<div class="day-group"><div class="day-label' + (day === todayIso ? ' today' : '') + '">' +
        (day === todayIso ? 'TODAY ' : '') + esc(day) + '</div>' +
        evs.map((ev) => '<div class="card"><span class="time">' + hhmm(ev.hh, ev.mm) + '</span>' +
          '<span class="title">' + esc(ev.title || '(untitled)') + '</span>' +
          (ev.priority ? '<span class="badge pri">P' + esc(ev.priority) + '</span>' : '') +
          '<span class="meta">' + esc(String(ev.id || '').split(':')[0] === 'd' ? 'DAVx' : 'todo') + '</span></div>').join('') +
        '</div>';
    }
    $('count-calendar').textContent = total;
    if (!total) { host.innerHTML = '<div class="empty">no events in today+7d window</div>'; return; }
    host.innerHTML = html;
  }

  function renderTodos() {
    const host = $('todos-list');
    const todos = state.rows.filter((r) => r.id.startsWith('todo:') && r.payload);
    // §13 working set: done=false + done within 7 days
    const cutoff = Math.floor(Date.now() / 1000) - 7 * 86400;
    const visible = todos.filter((r) => {
      const p = r.payload;
      if (!p || typeof p.text !== 'string') return false;
      if (!p.done) return true;
      return Number.isFinite(p.done_at) && p.done_at >= cutoff;
    });
    $('count-todos').textContent = visible.length;
    if (!visible.length) { host.innerHTML = '<div class="empty">no todos in working set</div>'; return; }
    visible.sort((a, b) => ((a.payload.done ? 1 : 0) - (b.payload.done ? 1 : 0)) || ((a.payload.pri || 0) - (b.payload.pri || 0)));
    host.innerHTML = visible.map((r) => {
      const p = r.payload;
      return '<div class="card' + (p.done ? ' dimmed' : '') + '">' +
        (p.done ? '<span class="badge disabled">done</span>' : '<span class="badge enabled">open</span>') +
        '<span class="todo-text' + (p.done ? ' todo-done' : '') + '">' + esc(p.text) + '</span>' +
        (p.pri ? '<span class="badge pri">P' + esc(p.pri) + '</span>' : '') +
        '<span class="meta">v' + r.ver + '</span></div>';
    }).join('');
  }

  function renderEvents() {
    $('count-events').textContent = state.events.length;
    $('events-list').innerHTML = state.events.length
      ? state.events.slice(0, 100).map((e) => evLine(e)).join('')
      : '<div class="empty">no ws events yet — connect above</div>';
  }

  function evLine(e) {
    const t = new Date(e.recvAt).toLocaleTimeString();
    if (e.plaintext.event) {
      const name = e.plaintext.event;
      const alm = String(e.plaintext.alm || '').slice(0, 18) + '…';
      return '<div class="ev-line"><span class="k">' + esc(name) + '</span>' +
        '<span>' + esc(alm) + '</span>' +
        (e.plaintext.date ? '<span class="meta">' + esc(e.plaintext.date) + '</span>' : '') +
        (e.plaintext.occ ? '<span class="meta">occ ' + esc(e.plaintext.occ) + '</span>' : '') +
        '<span class="t">' + esc(t) + '</span></div>';
    }
    // status frame
    const p = e.plaintext;
    const bits = [p.src, p.state != null ? 'state=' + p.state : '', p.battery != null ? 'batt=' + p.battery + '%' : '',
      p.charging != null ? (p.charging ? 'charging' : 'discharging') : '',
      Array.isArray(p.missed) && p.missed.length ? 'missed=' + p.missed.length : ''].filter(Boolean).join(' ');
    return '<div class="ev-line status"><span class="k">status</span><span>' + esc(bits) + '</span><span class="t">' + esc(t) + '</span></div>';
  }

  function renderRaw() {
    const pretty = state.rows.map((r) => ({
      id: r.id, ver: r.ver, ep: r.ep,
      payload: r.undecryptable ? '<<DECRYPT FAILED>>' : JSON.parse(r.text),
    }));
    $('raw-json').textContent = JSON.stringify({ config: { ep: state.cfg && state.cfg.ep, ver: state.cfg && state.cfg.ver }, rows: pretty }, null, 2);
  }

  $('raw-copy') && $('raw-copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('raw-json').textContent); $('raw-copy').textContent = 'copied'; setTimeout(() => $('raw-copy').textContent = 'copy', 1200); }
    catch (_) { $('raw-copy').textContent = 'select & copy manually'; }
  });

  // =================== WebSocket radar (§10) ===================
  function wsUrl() {
    let u = state.base.replace(/^http/i, 'ws');
    if (!/^wss?:\/\//i.test(u)) u = 'wss://' + u.replace(/^\/+/, '');
    return u.replace(/\/+$/, '') + '/ws';
  }

  function connectWs() {
    if (state.locked || !state.keys) return;
    const url = wsUrl();
    setConn($('conn'), state.wsOpen ? 'ok' : 'warn', state.wsOpen ? 'live' : 'connecting');
    let ws;
    try {
      // §4: the WS upgrade carries the same bearer header. Browsers cannot set
      // Authorization on WebSocket(), so we pass it as the Sec-WebSocket-Protocol
      // sub-protocol token ("clock.v5.<hex64>") — a header the server can read
      // on the upgrade request and bind the connection class from (§10).
      // See README (WebSocket auth) for the exact convention.
      const proto = 'clock.v5.' + state.keys.AUTH_UI;
      ws = new WebSocket(url, [proto]);
    } catch (e) { scheduleReconnect(); return; }
    state.ws = ws;

    ws.binaryType = 'arraybuffer';
    ws.onopen = async () => {
      state.wsOpen = true;
      state.wsAttempt = 0;
      clearTimeout(state.backoffTimer);
      setConn($('conn'), 'ok', 'live');
      $('ws-line').textContent = 'ws open';
      // §10: send the UI status frame, encrypted under K_c2u, AAD binds kind+ts
      await sendStatus(null);
      // keepalive: ping every 300s ± 60s jitter
      schedulePing();
      // periodic status while connected (advisory)
      state.statusTimer = setInterval(() => sendStatus(null).catch(() => {}), 60000);
    };
    ws.onmessage = async (ev) => {
      if (!(ev.data instanceof ArrayBuffer)) return; // binary frames only (§10)
      try {
        const parsed = await C.parseWsFrame(state.keys.K_c2u, new Uint8Array(ev.data));
        state.events.unshift({ kind: parsed.kind, plaintext: parsed.plaintext, recvAt: Date.now() });
        if (state.events.length > 500) state.events.length = 500;
        renderEvents();
        // events update alarm state hints (e.g. ring)
      } catch (e) {
        if (e && e.replay) {
          state.events.unshift({ kind: 'replay', plaintext: { event: 'replay_rejected', detail: e.message }, recvAt: Date.now() });
          renderEvents();
        } // else: undecryptable frame — log nothing (server relayed junk); count only
      }
    };
    ws.onclose = () => {
      state.wsOpen = false;
      clearInterval(state.statusTimer);
      clearTimeout(state.pingTimer);
      setConn($('conn'), 'warn', 'down');
      $('ws-line').textContent = 'ws closed';
      if (!state.locked) scheduleReconnect();
    };
    ws.onerror = () => { /* handled by onclose */ };
  }

  async function sendStatus(stateVal) {
    if (!state.ws || state.ws.readyState !== 1) return;
    // §10 status plaintext: {src:"ui", state:...}; fields optional/null
    const frame = await C.buildWsFrame(state.keys.K_c2u, C.WS_KIND.STATUS, { src: 'ui', state: stateVal == null ? null : stateVal });
    state.ws.send(frame);
  }

  function schedulePing() {
    clearTimeout(state.pingTimer);
    const ms = C.pingIntervalMs(); // 300s ± 60s jitter (§10)
    state.pingTimer = setTimeout(() => {
      // ping: a status frame doubles as an application-level ping; also
      // ws.ping isn't available in browser WS, so we send a status frame.
      sendStatus(null).catch(() => {});
      if (state.wsOpen) schedulePing();
    }, ms);
  }

  function scheduleReconnect() {
    // §16: jittered exponential 30s -> 600s
    state.wsAttempt++;
    const ms = C.reconnectDelayMs(state.wsAttempt);
    clearTimeout(state.backoffTimer);
    $('ws-line').textContent = 'ws retry in ' + Math.round(ms / 1000) + 's (attempt ' + state.wsAttempt + ')';
    state.backoffTimer = setTimeout(() => { if (!state.locked) connectWs(); }, ms);
  }

  // =================== lock / ui events ===================
  function lock() {
    state.locked = true;
    // zero keys
    if (state.keys) {
      state.keys.aes1 && state.keys.aes1.fill(0);
      state.keys.K_data && state.keys.K_data.fill(0);
      state.keys.K_c2u && state.keys.K_c2u.fill(0);
    }
    state.keys = null; state.rows = []; state.events = []; state.cfg = null;
    clearTimeout(state.pingTimer); clearTimeout(state.backoffTimer); clearInterval(state.statusTimer);
    if (state.ws) { try { state.ws.close(); } catch (_) {} }
    state.ws = null; state.wsOpen = false;
    $('password').value = '';
    show($('app'), false); show($('gate'), true);
    setConn($('gate-conn'), '', '');
    $('gate-conn').hidden = true;
  }

  // gate interactions
  function refreshPwCount() {
    const n = $('password').value.length;
    const el = $('pw-count');
    el.textContent = n + ' chars — ' + (n >= 40 ? 'ok (≥ 40)' : 'need ≥ 40');
    el.className = n >= 40 ? 'muted good' : 'muted';
    $('unlock-btn').disabled = !(n >= 40 && normBase($('server-url').value));
  }
  $('password').addEventListener('input', refreshPwCount);
  $('server-url').addEventListener('input', refreshPwCount);
  $('unlock-btn').addEventListener('click', () => unlock2().catch((e) => restoreUnlock(e.message || String(e))));
  $('password').addEventListener('keydown', (e) => { if (e.key === 'Enter' && !$('unlock-btn').disabled) $('unlock-btn').click(); });
  $('lock-btn').addEventListener('click', lock);
  $('reload-btn').addEventListener('click', async () => {
    // §8.2: refetch /config at sync-session start -> check ep moved
    try {
      const r = await api('/config');
      if (r.ok) {
        const cfg = await r.json();
        if (cfg.ep !== state.lastConfigEp) {
          setErr($('app-error'), 'config ep moved ' + state.lastConfigEp + ' -> ' + cfg.ep + ' — re-unlock required (§15 Type B)');
          $('ep-line').textContent = 'ep ' + cfg.ep + ' (moved!)';
          return;
        }
      }
    } catch (_) {}
    setErr($('app-error'), null);
    await loadRows();
  });

  // tabs
  for (const tab of document.querySelectorAll('.tab')) {
    tab.addEventListener('click', () => {
      for (const t of document.querySelectorAll('.tab')) t.classList.toggle('active', t === tab);
      for (const v of document.querySelectorAll('.view')) v.classList.toggle('active', v.id === 'view-' + tab.dataset.tab);
    });
  }

  // init
  loadBase();
  refreshPwCount();
})();
