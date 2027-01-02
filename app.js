/*
 * clock-v5 web client — app logic (browser)
 *
 * Flow (spec-referenced):
 *   unlock: invite (§8.6) -> KEK(argon2id m=65536,t=3,p=1) -> unwrap AES1 (§3/§8.1)
 *           -> subkeys (HKDF) -> GET /config (invite ep vs config ep, §8.2/§8.6)
 *           -> GET /rows manifest (§9) -> syncRows (§9a reader obligations)
 *           -> decrypt (§6) -> render (§11-§13). The invite is destroyed after
 *           a successful unlock and NEVER persisted.
 *   ws:     GET /ws upgrade with the Sec-WebSocket-Protocol "clock.v5.<hex64>"
 *           convention (§4a/§10); binary frames; outgoing status {src:"ui"} and
 *           exit_proof (§10 ui->clock) encrypted with K_c2u; incoming
 *           ring/silenced/snoozed/exit_proof -> event log + ring banner;
 *           ping 300s±60 jitter; reconnect backoff 30->600s jittered (§16).
 *   writes: PUT/DELETE /rows/{id} via lib/sync.js (§9): ver = cached+1, silent
 *           rebase (adopt + re-apply intent + ver+1), deleted-floor rebase,
 *           400 stale_epoch -> refetch /config + re-derive + retry once,
 *           429 -> Retry-After backoff (GET paths too). Alarm editor (§11: cap
 *           12, 05:00 floor, eviction of the oldest disabled), todo editor
 *           (§13: cap 64, 7-day done working set with roll-off DELETEs).
 *           Calendar stays a READ-ONLY viewer (§12: the web client owns no
 *           entry prefix). Once-alarms self-suppress after a ring (§11).
 *
 * C5 key hygiene: AUTH_CLOCK is never derived (§3 ledger reserves it for the
 * clock); lock() zero-fills kek/aes1/K_data/K_c2u.
 *
 * License: GPL-3.0 (repo LICENSE).
 */
(function () {
  'use strict';

  const C = window.clockCrypto;
  const S = window.clockSync;
  const $ = (id) => document.getElementById(id);
  const state = {
    keys: null,          // {kek?, aes1, K_data, K_c2u, AUTH_UI(hex64), ep} — NO AUTH_CLOCK (C5)
    cfg: null,           // server /config JSON
    base: '',            // server base URL
    tz: 'UTC',           // home TZ for §10 occ derivation
    rows: [],            // decrypted cache: [{id, ver, ep, payload}]
    events: [],          // ws event log entries
    ringing: new Map(),  // alm id -> {date, at} — active rings (exit_proof targets)
    editAlarmId: null,   // alarm editor: null = creating
    ws: null,
    wsAttempt: 0,
    wsOpen: false,
    wsGen: 0,           // socket generation: ++undefined is NaN, and NaN !== NaN
    pingTimer: null,
    pongTimer: null,
    backoffTimer: null,
    statusTimer: null,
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
  const uuid4 = () => (crypto.randomUUID ? crypto.randomUUID()
    : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
      const r = Math.random() * 16 | 0;
      return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
    }));

  // =================== server URL + TZ ===================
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
    return s.replace(/\/+$/, '');
  }
  function saveBase() {
    try {
      if ($('remember-url').checked) localStorage.setItem('clock.base', state.base);
      else localStorage.removeItem('clock.base');
      localStorage.setItem('clock.base.remember', $('remember-url').checked ? '1' : '0');
    } catch (_) {}
  }
  function loadTz() {
    let tz = '';
    try { tz = localStorage.getItem('clock.tz') || ''; } catch (_) {}
    if (!tz) {
      try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; }
      catch (_) { tz = 'UTC'; }
    }
    state.tz = tz;
    $('tz-input').value = tz;
  }
  function saveTz(tz) {
    state.tz = tz;
    try { localStorage.setItem('clock.tz', tz); } catch (_) {}
  }
  function validTz(tz) {
    try { S.tzDateStr(tz); return true; } catch (_) { return false; }
  }

  // =================== API layer (§4 bearer, §5 429 backoff) ===================
  function authHeaders() { return { Authorization: 'Bearer ' + state.keys.AUTH_UI }; }

  // GET with §5 429 backoff — surfaces the backoff in the status line.
  async function apiGet(path) {
    return S.fetchJsonWithRetry(() => fetch(state.base + path, { headers: authHeaders() }), {
      sleep: async (ms) => {
        setConn($('conn'), 'warn', '429 backoff ' + Math.round(ms / 1000) + 's');
        await new Promise((r) => setTimeout(r, ms));
      },
    });
  }
  // single-shot PUT/DELETE (writeRow/deleteRow own their retry policy)
  async function apiPut(id, body) {
    const r = await fetch(state.base + '/rows/' + encodeURIComponent(id), {
      method: 'PUT',
      headers: Object.assign({ 'Content-Type': 'application/json' }, authHeaders()),
      body: JSON.stringify(body),
    });
    let jb = null; try { jb = await r.json(); } catch (_) {}
    return { status: r.status, body: jb, retryAfterMs: S.retryAfterMs((n) => r.headers.get(n)) };
  }
  async function apiDel(id, ver) {
    const r = await fetch(state.base + '/rows/' + encodeURIComponent(id) + '?ver=' + ver, {
      method: 'DELETE', headers: authHeaders(),
    });
    let jb = null; try { jb = await r.json(); } catch (_) {}
    return { status: r.status, body: jb };
  }

  // §9a R4: validate /config shape before acting on it.
  function checkConfigShape(cfg) {
    if (!cfg || typeof cfg !== 'object') return '/config body is not an object';
    if (!Number.isInteger(cfg.ep) || cfg.ep < 1) return '/config ep is invalid (§9a R4: ep=0 rejected)';
    if (!/^[0-9a-f]{32}$/.test(cfg.salt || '')) return '/config salt is not 32 hex chars';
    let w = null;
    try { w = C.b64decode(cfg.wrapped || ''); } catch (_) { return '/config wrapped is not base64'; }
    if (w.length !== 60) return '/config wrapped is not 60 bytes';
    if (cfg.kdf && cfg.kdf !== 'argon2id') return 'unsupported kdf: ' + cfg.kdf;
    return null;
  }

  // §9 stale_epoch hook for writeRow: refetch /config, re-derive what we can
  // from the existing KEK (password path only), retry once. Returns null when
  // the phone must re-unlock (§15 Type B: "phones re-derive at next unlock").
  async function refetchKeysAfterEpochMove() {
    const r = await apiGet('/config');
    if (r.status !== 200) throw new Error('could not refetch /config after stale_epoch (HTTP ' + r.status + ')');
    const shapeErr = checkConfigShape(r.body);
    if (shapeErr) throw new Error(shapeErr);
    if (!state.keys) return null; // locked mid-refetch -> re-unlock
    if (r.body.ep === state.keys.ep) return null; // race, not an epoch move -> surface
    if (!state.keys.kek) return null; // passwordless invite client: cannot re-derive -> re-unlock
    let aes1;
    try {
      aes1 = await C.unwrapAes1(state.keys.kek, C.b64decode(r.body.wrapped));
    } catch (_) { return null; } // wrap moved under a new password -> re-unlock
    const subs = await C.deriveSubkeys(aes1);
    if (C.enc.hex(subs.AUTH_UI) !== state.keys.AUTH_UI) return null; // tokens rotated -> re-unlock
    // adopt the re-derived keys + epoch
    state.keys.aes1 = aes1;
    state.keys.K_data = subs.K_data;
    state.keys.K_c2u = subs.K_c2u;
    state.keys.ep = r.body.ep;
    state.cfg = r.body;
    state.lastConfigEp = r.body.ep;
    $('ep-line').textContent = 'ep ' + r.body.ep + ' (re-derived after epoch move)';
    return { ep: r.body.ep, kData: subs.K_data };
  }

  // §9 write through lib/sync.js with this app's transport injected.
  async function doWriteRow(id, cachedVer, cachedPayload, intent) {
    if (!state.keys) throw new Error('locked'); // a lock() raced the call
    // kData is a COPY: lock() zero-fills the original array in place, and a
    // write resuming from a 429 backoff must not encrypt under zeroed keys.
    const r = await S.writeRow({
      id, ep: state.keys.ep, kData: state.keys.K_data.slice(),
      cachedVer, cachedPayload, intent,
      put: (b) => apiPut(id, b),
      refetchKeys: refetchKeysAfterEpochMove,
    });
    if (state.keys) {
      if (r.ep !== state.keys.ep) state.keys.ep = r.ep;
      if (r.kData && r.kData !== state.keys.K_data) state.keys.K_data = r.kData;
    } else if (r.kData) {
      r.kData.fill(0); // locked mid-write: don't leave the copy hot in the closure
    }
    return r;
  }
  async function doDeleteRow(id, ver) {
    return S.deleteRow({ id, ver, del: (v) => apiDel(id, v) });
  }

  // =================== unlock flow (§8.6 invite, first-unlock path) ===================
  async function unlock() {
    setErr($('gate-error'), null);
    const base = normBase($('server-url').value);
    if (!base) { setErr($('gate-error'), 'Set the server URL first (your Worker base URL).'); return; }

    const inviteText = $('invite-json').value.trim();
    if (!inviteText) {
      setErr($('gate-error'), 'Paste the invite JSON (or load the .json file) — §8.6.');
      return;
    }
    let invite;
    try { invite = S.parseInvite(inviteText); }
    catch (e) { setErr($('gate-error'), e.message || String(e)); return; }

    const pw = invite.passwordless ? null : $('password').value;
    if (!invite.passwordless && pw.length < C.PASSWORD_LEN_MIN) {
      setErr($('gate-error'), 'Password must be ≥ ' + C.PASSWORD_LEN_MIN + ' characters (§2).');
      return;
    }

    state.base = base;
    saveBase();

    $('unlock-btn').disabled = true;
    $('unlock-btn').textContent = invite.passwordless ? 'deriving subkeys…' : 'deriving… argon2id 64 MiB';
    setConn($('gate-conn'), 'warn', 'deriving');
    show($('gate-conn'), true);

    let keys;
    try {
      keys = await S.unlockWithInvite(invite, pw);
    } catch (e) {
      restoreUnlock(e.message || String(e));
      return;
    }
    state.keys = keys;
    state.locked = false;

    // GET /config with the derived bearer; compare ep against the invite (§8.6)
    let cfg;
    try {
      const r = await S.fetchJsonWithRetry(
        () => fetch(base + '/config', { headers: { Authorization: 'Bearer ' + keys.AUTH_UI } })
      );
      if (r.status === 404) {
        throw new Error('server returned an empty 404 for /config — the invite bearer was rejected (AUTH_UI rotated via §8.4, or wrong server URL)');
      }
      if (r.status !== 200) throw new Error('HTTP ' + r.status + ' from /config');
      cfg = r.body;
      const shapeErr = checkConfigShape(cfg);
      if (shapeErr) throw new Error(shapeErr);
      const stale = S.checkInviteEpoch(invite, cfg.ep);
      if (stale) throw new Error(stale);
    } catch (e) {
      S.zeroKeys(state.keys);
      state.keys = null; state.locked = true;
      restoreUnlock(e.message || String(e));
      return;
    }

    state.cfg = cfg;
    state.lastConfigEp = cfg.ep;
    state.keys.ep = cfg.ep;

    // §8.6: the invite is destroyed after first unlock — wipe every copy.
    $('invite-json').value = '';
    $('invite-file').value = '';
    $('invite-hint').textContent = 'invite consumed (destroyed)';

    show($('gate'), false);
    show($('app'), true);
    $('gate-net').textContent = '';
    setConn($('conn'), 'ok', 'http');
    $('ep-line').textContent = 'ep ' + cfg.ep + ' · kdf argon2id m=' + (cfg.kdf_params ? cfg.kdf_params.m_kib : '?') + ' · tz ' + state.tz;

    await loadRows();
    connectWs();
  }

  function restoreUnlock(msg) {
    $('unlock-btn').disabled = false;
    $('unlock-btn').textContent = 'Unlock';
    setConn($('gate-conn'), 'bad', 'failed');
    show($('gate-conn'), true);
    setErr($('gate-error'), msg);
    state.keys = null; state.locked = true;
  }

  // =================== rows: sync (§9a), render, write (§9) ===================
  async function loadRows() {
    const lists = { alarms: $('alarms-list'), calendar: $('calendar-list'), todos: $('todos-list') };
    for (const k in lists) lists[k].innerHTML = '<div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div>';
    try {
      const man = await apiGet('/rows');
      if (man.status !== 200 || !man.body || !Array.isArray(man.body.rows)) {
        throw new Error('HTTP ' + man.status + ' from /rows');
      }
      const res = await S.syncRows({
        cachedRows: state.rows,
        manifestRows: man.body.rows,
        fetchEnvelope: async (id) => {
          const r = await apiGet('/rows/' + encodeURIComponent(id));
          return r.status === 200 ? r.body : null;
        },
        kData: state.keys.K_data,
      });
      state.rows = res.rows;
      await todoRolloff(); // §13: roll done-and-old todos off via DELETE
      renderAll();
      setConn($('conn'), state.wsOpen ? 'ok' : 'warn', state.wsOpen ? 'live' : 'http');
    } catch (e) {
      setErr($('app-error'), 'rows: ' + (e.message || e));
      for (const k in lists) lists[k].innerHTML = '<div class="empty">could not load rows</div>';
    }
  }

  // §13 working set: done todos older than 7 days roll off via ver-conditioned DELETE.
  async function todoRolloff() {
    const todos = state.rows.filter((r) => r.id.startsWith('todo:'));
    const { keep, rolloff } = S.todoWorkingSet(todos);
    for (const r of rolloff) {
      try { await doDeleteRow(r.id, r.ver); } catch (_) { /* next sync retries */ }
    }
    if (rolloff.length) {
      state.rows = state.rows.filter((r) => !rolloff.some((x) => x.id === r.id));
    }
  }

  // -------- alarm editor (§11) --------
  function openAlarmEditor(row) {
    state.editAlarmId = row ? row.id : null;
    const p = row ? row.payload : null;
    $('al-kind').value = p ? p.kind : 'weekly';
    $('al-hh').value = p ? p.hh : '';
    $('al-mm').value = p ? p.mm : '';
    $('al-label').value = p ? (p.label || '') : '';
    $('al-enabled').checked = p ? !!p.enabled : true;
    $('al-require-exit').checked = p ? !!p.require_exit : false;
    $('al-date').value = p && p.date ? p.date : '';
    const days = p && Number.isInteger(p.days) ? p.days : 0;
    for (const cb of $('al-days').querySelectorAll('input[type=checkbox]')) {
      cb.checked = !!((days >> Number(cb.dataset.bit)) & 1);
    }
    syncEditorFields();
    setErr($('al-editor-error'), null);
    show($('alarm-editor'), true);
    $('al-kind').focus();
  }
  function syncEditorFields() {
    const weekly = $('al-kind').value === 'weekly';
    show($('al-days-field'), weekly);
    show($('al-date-field'), !weekly);
    $('al-hh').min = S.CAPS.ALARM_FLOOR_HH; // §11 05:00 floor enforced in the editor
  }
  function readAlarmForm() {
    let days = 0;
    for (const cb of $('al-days').querySelectorAll('input[type=checkbox]')) {
      if (cb.checked) days |= 1 << Number(cb.dataset.bit);
    }
    return {
      kind: $('al-kind').value,
      days,
      date: $('al-date').value || undefined,
      hh: Number($('al-hh').value),
      mm: Number($('al-mm').value),
      label: $('al-label').value,
      enabled: $('al-enabled').checked,
      require_exit: $('al-require-exit').checked,
    };
  }
  async function saveAlarm() {
    const p = readAlarmForm();
    const invalid = S.validateAlarm(p); // §11 shape + 05:00 floor
    if (invalid) { setErr($('al-editor-error'), invalid); return; }

    const isEdit = !!state.editAlarmId;
    const validAlarms = state.rows.filter((r) => r.id.startsWith('alm:') && r.payload && !S.validateAlarm(r.payload));
    if (!isEdit) {
      // §11 cap 12: over cap -> evict the oldest disabled alarm
      const cap = S.applyAlarmCap(validAlarms, 1);
      if (!cap.ok) { setErr($('al-editor-error'), cap.reason); return; }
      if (cap.evict) {
        try { await doDeleteRow(cap.evict.id, cap.evict.ver); }
        catch (e) { setErr($('al-editor-error'), 'eviction failed: ' + (e.message || e)); return; }
      }
    }
    const cached = isEdit ? state.rows.find((r) => r.id === state.editAlarmId) : null;
    const id = isEdit ? state.editAlarmId : 'alm:' + uuid4();
    try {
      await doWriteRow(id, cached ? cached.ver : 0, cached ? cached.payload : null, () => p);
    } catch (e) {
      setErr($('al-editor-error'), 'write failed: ' + (e.message || e));
      return;
    }
    closeAlarmEditor();
    await loadRows();
  }
  function closeAlarmEditor() {
    state.editAlarmId = null;
    show($('alarm-editor'), false);
  }
  async function deleteAlarm(id) {
    const row = state.rows.find((r) => r.id === id);
    if (!row) return;
    try { await doDeleteRow(id, row.ver); }
    catch (e) { setErr($('app-error'), 'delete failed: ' + (e.message || e)); return; }
    if (state.editAlarmId === id) closeAlarmEditor();
    await loadRows();
  }

  // -------- todo editor (§13) --------
  async function addTodo() {
    setErr($('todo-error'), null);
    const text = $('todo-text').value.trim();
    if (!text) { setErr($('todo-error'), 'Todo text is required.'); return; }
    const working = S.todoWorkingSet(state.rows.filter((r) => r.id.startsWith('todo:'))).keep;
    const cap = S.applyTodoCap(working);
    if (!cap.ok) { setErr($('todo-error'), cap.reason); return; }
    const payload = { text, done: false, done_at: null, pri: Number($('todo-pri').value) };
    try {
      await doWriteRow('todo:' + uuid4(), 0, null, () => payload);
    } catch (e) {
      setErr($('todo-error'), 'write failed: ' + (e.message || e));
      return;
    }
    $('todo-text').value = '';
    await loadRows();
  }
  async function toggleTodo(id) {
    const row = state.rows.find((r) => r.id === id);
    if (!row || !row.payload) return;
    const nowDone = !row.payload.done;
    try {
      await doWriteRow(id, row.ver, row.payload, (base) => ({
        ...base, done: nowDone, done_at: nowDone ? Math.floor(Date.now() / 1000) : null,
      }));
    } catch (e) { setErr($('app-error'), 'write failed: ' + (e.message || e)); return; }
    await loadRows();
  }
  async function deleteTodo(id) {
    const row = state.rows.find((r) => r.id === id);
    if (!row) return;
    try { await doDeleteRow(id, row.ver); }
    catch (e) { setErr($('app-error'), 'delete failed: ' + (e.message || e)); return; }
    await loadRows();
  }

  // -------- renderers (§11 alarms / §12 calendar / §13 todos) --------
  const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  function dayBits(days) {
    let out = '';
    for (let i = 0; i < 7; i++) {
      const on = (days >> i) & 1;
      out += on ? '<b>' + DAYS[i][0] + '</b>' : '<span>' + DAYS[i][0] + '</span>';
      if (i !== 6) out += ' ';
    }
    return out;
  }

  function renderAll() {
    renderAlarms(); renderCalendar(); renderTodos(); renderRaw(); renderEvents(); renderRingBanner();
  }

  function renderAlarms() {
    const host = $('alarms-list');
    const alarms = state.rows.filter((r) => r.id.startsWith('alm:') && r.payload);
    const good = alarms.filter((r) => !S.validateAlarm(r.payload));
    const corrupted = alarms.length - good.length;
    $('count-alarms').textContent = good.length + '/' + S.CAPS.ALARMS + (corrupted ? ' (+' + corrupted + ' bad)' : '');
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
        '<span class="meta">v' + r.ver + '</span>' +
        '<span class="card-actions">' +
        '<button class="btn tiny" data-act="alarm-edit" data-id="' + esc(r.id) + '">edit</button>' +
        '<button class="btn tiny danger" data-act="alarm-del" data-id="' + esc(r.id) + '">del</button>' +
        '</span></div>';
    }).join('');
  }

  function renderCalendar() {
    const host = $('calendar-list');
    // §12: render today + next 7 days from cal:{yyyymmdd} buckets (viewer only)
    const byDay = new Map();
    const today = new Date();
    const iso = (d) => d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
    const wanted = [];
    for (let i = 0; i < 8; i++) { const d = new Date(today); d.setDate(d.getDate() + i); wanted.push(iso(d)); }
    for (const r of state.rows) {
      if (!r.id.startsWith('cal:') || !r.payload || !Array.isArray(r.payload.events)) continue;
      for (const ev of r.payload.events) {
        if (!ev.date) continue;
        byDay.set(ev.date, (byDay.get(ev.date) || []).concat([ev]));
      }
    }
    let total = 0, html = '', dropped = 0;
    const todayIso = iso(today);
    /* §12 shape gate (S51 audit XSS fix): hh/mm/priority are
     * attacker-influenceable payload fields (any K_data holder writes
     * buckets) and were interpolated into innerHTML raw. The alarm
     * renderer validates via validateAlarm; the calendar renderer now
     * drops malformed events the same way — numbers stay numbers. */
    const calEvOk = (ev) => Number.isInteger(ev.hh) && ev.hh >= 0 && ev.hh <= 23 &&
      Number.isInteger(ev.mm) && ev.mm >= 0 && ev.mm <= 59 &&
      (ev.priority === undefined || (Number.isInteger(ev.priority) && ev.priority >= 0 && ev.priority <= 255)) &&
      typeof ev.title === 'string';
    for (const day of wanted) {
      const all = byDay.get(day) || [];
      dropped += all.length - all.filter(calEvOk).length;
      const evs = all.filter(calEvOk).sort((a, b) => (a.hh - b.hh) || (a.mm - b.mm) || ((a.priority || 0) - (b.priority || 0)));
      if (!evs.length) continue;
      total += evs.length;
      html += '<div class="day-group"><div class="day-label' + (day === todayIso ? ' today' : '') + '">' +
        (day === todayIso ? 'TODAY ' : '') + esc(day) + '</div>' +
        evs.map((ev) => '<div class="card"><span class="time">' + hhmm(ev.hh, ev.mm) + '</span>' +
          '<span class="title">' + esc(ev.title || '(untitled)') + '</span>' +
          (ev.priority ? '<span class="badge pri">P' + esc(ev.priority) + '</span>' : '') +
          '<span class="meta">' + esc(String(ev.id || '').split(':')[0] === 'd' ? 'DAVx' : 'trudido') + '</span></div>').join('') +
        '</div>';
    }
    $('count-calendar').textContent = total + (dropped ? ' (+' + dropped + ' bad)' : '');
    if (!total) { host.innerHTML = '<div class="empty">no events in today+7d window</div>'; return; }
    host.innerHTML = html;
  }

  function renderTodos() {
    const host = $('todos-list');
    const todos = state.rows.filter((r) => r.id.startsWith('todo:') && r.payload);
    // §13 working set: done=false + done within 7 days
    const { keep: visible } = S.todoWorkingSet(todos);
    $('count-todos').textContent = visible.length + '/' + S.CAPS.TODOS;
    if (!visible.length) { host.innerHTML = '<div class="empty">no todos in working set</div>'; return; }
    visible.sort((a, b) => ((a.payload.done ? 1 : 0) - (b.payload.done ? 1 : 0)) || ((a.payload.pri || 0) - (b.payload.pri || 0)));
    host.innerHTML = visible.map((r) => {
      const p = r.payload;
      return '<div class="card' + (p.done ? ' dimmed' : '') + '">' +
        (p.done ? '<span class="badge disabled">done</span>' : '<span class="badge enabled">open</span>') +
        '<span class="todo-text' + (p.done ? ' todo-done' : '') + '">' + esc(p.text) + '</span>' +
        (p.pri ? '<span class="badge pri">P' + esc(p.pri) + '</span>' : '') +
        '<span class="meta">v' + r.ver + '</span>' +
        '<span class="card-actions">' +
        '<button class="btn tiny" data-act="todo-toggle" data-id="' + esc(r.id) + '">' + (p.done ? 'reopen' : 'done') + '</button>' +
        '<button class="btn tiny danger" data-act="todo-del" data-id="' + esc(r.id) + '">del</button>' +
        '</span></div>';
    }).join('');
  }

  function renderEvents() {
    $('count-events').textContent = state.events.length;
    $('events-list').innerHTML = state.events.length
      ? state.events.slice(0, 100).map((e) => evLine(e)).join('')
      : '<div class="empty">no ws events yet</div>';
  }

  function evLine(e) {
    const t = new Date(e.recvAt).toLocaleTimeString();
    if (e.plaintext.event) {
      const name = e.plaintext.event;
      const alm = String(e.plaintext.alm || '').slice(0, 18) + '…';
      return '<div class="ev-line' + (e.local ? ' local' : '') + '"><span class="k">' + esc(name) + '</span>' +
        '<span>' + esc(alm) + '</span>' +
        (e.plaintext.date ? '<span class="meta">' + esc(e.plaintext.date) + '</span>' : '') +
        (e.plaintext.occ ? '<span class="meta">occ ' + esc(e.plaintext.occ) + '</span>' : '') +
        '<span class="t">' + esc(t) + '</span></div>';
    }
    const p = e.plaintext;
    const bits = [p.src, p.state != null ? 'state=' + p.state : '', p.battery != null ? 'batt=' + p.battery + '%' : '',
      p.charging != null ? (p.charging ? 'charging' : 'discharging') : '',
      Array.isArray(p.missed) && p.missed.length ? 'missed=' + p.missed.length : ''].filter(Boolean).join(' ');
    return '<div class="ev-line status"><span class="k">status</span><span>' + esc(bits) + '</span><span class="t">' + esc(t) + '</span></div>';
  }

  // -------- ring banner: §10 exit_proof targets --------
  function renderRingBanner() {
    const host = $('ring-banner');
    const cutoff = Date.now() - 15 * 60 * 1000; // show recent rings only
    const active = [...state.ringing.entries()].filter(([, v]) => v.at >= cutoff);
    if (!active.length) { show(host, false); host.innerHTML = ''; return; }
    show(host, true);
    host.innerHTML = active.map(([alm]) => {
      const row = state.rows.find((r) => r.id === alm);
      const label = row && row.payload ? (row.payload.label || alm) : alm;
      return '<div class="ring-card surface">' +
        '<span class="badge exit">RINGING</span> <span class="title">' + esc(label) + '</span>' +
        '<button class="btn filled" data-act="prove-exit" data-id="' + esc(alm) + '">prove exit</button>' +
        '</div>';
    }).join('');
  }

  async function proveExit(almId) {
    if (!state.ws || state.ws.readyState !== 1) {
      setErr($('app-error'), 'ws is not open — exit_proof cannot be sent (§10); retry when live');
      return;
    }
    const info = state.ringing.get(almId);
    const row = state.rows.find((r) => r.id === almId);
    // §10: derive occ for the alarm's occurrence TODAY in the home TZ; the
    // ring frame's date is authoritative when we have it.
    let date = info && info.date;
    if (!date && row && row.payload) date = S.alarmOccurrenceToday(row.payload, state.tz);
    if (!date) date = S.tzDateStr(state.tz);
    try {
      const frame = await S.buildExitProofFrame(state.keys.K_c2u, almId, date);
      state.ws.send(frame);
      state.events.unshift({ kind: 2, plaintext: { event: 'exit_proof_sent', alm: almId, date }, recvAt: Date.now(), local: true });
      if (state.events.length > 500) state.events.length = 500;
      renderEvents();
    } catch (e) {
      setErr($('app-error'), 'exit_proof failed: ' + (e.message || e));
    }
  }

  function renderRaw() {
    const pretty = state.rows.map((r) => ({
      id: r.id, ver: r.ver, ep: r.ep, payload: r.payload || '<<DECRYPT FAILED>>',
    }));
    $('raw-json').textContent = JSON.stringify({
      config: { ep: state.cfg && state.cfg.ep, ver: state.cfg && state.cfg.ver },
      rows: pretty,
    }, null, 2);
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
      // §4a (v5.1 A5): browsers cannot set Authorization on WebSocket(); the
      // bearer rides the sub-protocol "clock.v5.<hex64>" instead.
      const proto = 'clock.v5.' + state.keys.AUTH_UI;
      ws = new WebSocket(url, [proto]);
    } catch (e) { scheduleReconnect(); return; }
    state.ws = ws;

    ws.binaryType = 'arraybuffer';
    const gen = ++state.wsGen; // stale events from superseded sockets are ignored
    ws.onopen = async () => {
      if (gen !== state.wsGen) { try { ws.close(); } catch (_) {} return; }
      state.wsOpen = true;
      state.wsAttempt = 0;
      clearTimeout(state.backoffTimer);
      setConn($('conn'), 'ok', 'live');
      $('ws-line').textContent = 'ws open';
      await sendStatus(null);
      schedulePing();
      clearInterval(state.statusTimer); // a prior socket's interval may still be live
      state.statusTimer = setInterval(() => sendStatus(null).catch(() => {}), 60000);
    };
    ws.onmessage = async (ev) => {
      if (typeof ev.data === 'string') {
        if (ev.data === 'pong') clearTimeout(state.pongTimer); // liveness probe reply
        return;
      }
      if (!(ev.data instanceof ArrayBuffer)) return; // binary frames only (§10)
      try {
        const parsed = await C.parseWsFrame(state.keys.K_c2u, new Uint8Array(ev.data));
        state.events.unshift({ kind: parsed.kind, plaintext: parsed.plaintext, recvAt: Date.now() });
        if (state.events.length > 500) state.events.length = 500;
        if (parsed.plaintext && parsed.plaintext.event === 'ring') onRing(parsed.plaintext);
        renderEvents();
      } catch (e) {
        if (e && e.replay) {
          state.events.unshift({ kind: 'replay', plaintext: { event: 'replay_rejected', detail: e.message }, recvAt: Date.now() });
          renderEvents();
        } // else: undecryptable frame — log nothing (server relayed junk)
      }
    };
    ws.onclose = () => {
      if (gen !== state.wsGen) return; // superseded: leave the successor's state alone
      state.wsOpen = false;
      clearInterval(state.statusTimer);
      clearTimeout(state.pingTimer);
      clearTimeout(state.pongTimer);
      setConn($('conn'), 'warn', 'down');
      $('ws-line').textContent = 'ws closed';
      if (!state.locked) scheduleReconnect();
    };
    ws.onerror = () => { /* handled by onclose */ };
  }

  // §11 phone-side self-suppression: after a ring event for a once-alarm,
  // set enabled=false locally and PUT the update.
  function onRing(pt) {
    state.ringing.set(pt.alm, { date: pt.date || null, at: Date.now() });
    renderRingBanner();
    const row = state.rows.find((r) => r.id === pt.alm);
    if (row && row.payload && row.payload.kind === 'once' && row.payload.enabled) {
      doWriteRow(row.id, row.ver, row.payload, (base) => ({ ...base, enabled: false }))
        .then(() => loadRows())
        .catch(() => { /* next sync picks it up */ });
    }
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
      sendStatus(null).catch(() => {});
      livenessProbe();
      if (state.wsOpen) schedulePing();
    }, ms);
  }

  // Half-open sockets (dead TCP, no FIN) never fire onclose and send()
  // silently "succeeds". The DO runtime auto-answers a text "ping" with
  // "pong" — if nothing comes back in 20s the socket is dead: force-close
  // (onclose -> reconnect).
  function livenessProbe() {
    const ws = state.ws;
    if (!ws || ws.readyState !== 1) return;
    try { ws.send('ping'); } catch (_) { return; }
    clearTimeout(state.pongTimer);
    state.pongTimer = setTimeout(() => {
      if (state.ws === ws && ws.readyState === 1) {
        try { ws.close(); } catch (_) {}
      }
    }, 20000);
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
    state.wsGen++; // in-flight socket events are now stale
    // C5: zero-fill EVERY key buffer (kek, aes1, K_data, K_c2u); drop AUTH_UI
    S.zeroKeys(state.keys);
    state.keys = null; state.rows = []; state.events = []; state.cfg = null;
    state.ringing.clear();
    clearTimeout(state.pingTimer); clearTimeout(state.backoffTimer); clearInterval(state.statusTimer); clearTimeout(state.pongTimer);
    if (state.ws) { try { state.ws.close(); } catch (_) {} }
    state.ws = null; state.wsOpen = false;
    $('password').value = '';
    $('unlock-btn').textContent = 'Unlock'; // a successful unlock leaves it at "deriving…"
    $('unlock-btn').disabled = true;
    closeAlarmEditor();
    show($('app'), false); show($('gate'), true);
    setConn($('gate-conn'), '', '');
    $('gate-conn').hidden = true;
    $('invite-hint').textContent = 'paste or load the invite JSON';
    show($('ring-banner'), false);
  }

  // -------- gate interactions --------
  function refreshPwCount() {
    const n = $('password').value.length;
    const el = $('pw-count');
    el.textContent = n + ' chars — ' + (n >= 40 ? 'ok (≥ 40)' : 'need ≥ 40');
    el.className = n >= 40 ? 'muted good' : 'muted';
    refreshGateState();
  }
  function refreshGateState() {
    // live-parse the invite to enable/disable the password field + unlock btn
    let invite = null, inviteErr = null;
    const txt = $('invite-json').value.trim();
    if (txt) {
      try { invite = S.parseInvite(txt); } catch (e) { inviteErr = e.message || String(e); }
    }
    const hint = $('invite-hint');
    if (inviteErr) hint.textContent = 'invite: ' + inviteErr;
    else if (invite && invite.passwordless) hint.textContent = 'passwordless invite · ep ' + invite.ep;
    else if (invite) hint.textContent = 'invite ok · ep ' + invite.ep;
    else hint.textContent = 'paste or load the invite JSON';
    const pwOk = invite && invite.passwordless ? true : $('password').value.length >= 40;
    $('unlock-btn').disabled = !(pwOk && invite && normBase($('server-url').value));
  }
  $('invite-json').addEventListener('input', refreshGateState);
  $('invite-file').addEventListener('change', async () => {
    const f = $('invite-file').files && $('invite-file').files[0];
    if (!f) return;
    try {
      $('invite-json').value = await f.text();
      refreshGateState();
    } catch (_) { setErr($('gate-error'), 'could not read the invite file'); }
  });
  $('password').addEventListener('input', refreshPwCount);
  $('server-url').addEventListener('input', refreshGateState);
  $('unlock-btn').addEventListener('click', () => unlock().catch((e) => restoreUnlock(e.message || String(e))));
  $('password').addEventListener('keydown', (e) => { if (e.key === 'Enter' && !$('unlock-btn').disabled) $('unlock-btn').click(); });
  $('lock-btn').addEventListener('click', lock);
  $('reload-btn').addEventListener('click', async () => {
    // §8.2: refetch /config at sync-session start -> check ep moved (§9a R3:
    // keep the cache; a moved ep needs a re-unlock before any write)
    try {
      const r = await apiGet('/config');
      if (r.status === 200) {
        const cfg = r.body;
        const shapeErr = checkConfigShape(cfg);
        if (shapeErr) { setErr($('app-error'), shapeErr); return; }
        if (cfg.ep !== state.lastConfigEp) {
          setErr($('app-error'), 'config ep moved ' + state.lastConfigEp + ' -> ' + cfg.ep + ' — re-unlock required before writing (§15)');
          $('ep-line').textContent = 'ep ' + cfg.ep + ' (moved!)';
          return;
        }
        state.cfg = cfg;
      }
    } catch (_) {}
    setErr($('app-error'), null);
    await loadRows();
  });

  // -------- alarm editor interactions --------
  $('alarm-new-btn').addEventListener('click', () => openAlarmEditor(null));
  $('al-kind').addEventListener('change', syncEditorFields);
  $('al-save').addEventListener('click', () => saveAlarm().catch((e) => setErr($('al-editor-error'), e.message || String(e))));
  $('al-cancel').addEventListener('click', closeAlarmEditor);

  // -------- todo editor interactions --------
  $('todo-add-btn').addEventListener('click', () => addTodo().catch(() => {}));
  $('todo-text').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('todo-add-btn').click(); });

  // -------- delegated card + banner actions --------
  document.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-act]');
    if (!btn || state.locked) return;
    const id = btn.dataset.id;
    switch (btn.dataset.act) {
      case 'alarm-edit': {
        const row = state.rows.find((r) => r.id === id);
        if (row) openAlarmEditor(row);
        break;
      }
      case 'alarm-del': deleteAlarm(id).catch(() => {}); break;
      case 'todo-toggle': toggleTodo(id).catch(() => {}); break;
      case 'todo-del': deleteTodo(id).catch(() => {}); break;
      case 'prove-exit': proveExit(id).catch(() => {}); break;
    }
  });

  // -------- TZ setting (§10 home timezone) --------
  $('tz-input').addEventListener('change', () => {
    const tz = $('tz-input').value.trim();
    if (!validTz(tz)) {
      setErr($('app-error'), 'invalid timezone "' + tz + '" — keeping ' + state.tz);
      $('tz-input').value = state.tz;
      return;
    }
    setErr($('app-error'), null);
    saveTz(tz);
    $('ep-line').textContent = 'ep ' + (state.cfg ? state.cfg.ep : '—') + ' · kdf argon2id · tz ' + state.tz;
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
  loadTz();
  refreshPwCount();
})();
