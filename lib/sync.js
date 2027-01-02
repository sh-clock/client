/*
 * clock-v5 web client — sync logic: invite, writes, reader obligations, caps
 * (spec §8.6, §9, §9a, §10, §11-§13, §16)
 *
 * Environment: browser AND Node >= 19 (same UMD pattern as lib/crypto.js).
 * Everything here is transport-agnostic: HTTP calls are injected as functions
 * so tests drive the exact same code against a mock server.
 *
 * Implements (spec-referenced):
 *   - §8.6 phone invite: parse/validate {v:1, ep, kdf, kdf_params, salt,
 *     wrapped, auth_ui} and the passwordless {v:1, ep, aes1, auth_ui} variant;
 *     unlock = KEK(password, salt) -> unwrap AES1 (AAD "boot") -> subkeys ->
 *     derived AUTH_UI MUST equal the invite's auth_ui. The invite is consumed
 *     in memory only; callers must never persist it (destroy after unlock).
 *   - §9 write surface: writeRow = PUT with ver = cached+1, silent rebase
 *     (adopt returned envelope, re-apply intent, retry ver+1), deleted-floor
 *     rebase (adopt maxver, retry), 400 stale_epoch (refetch config, re-derive
 *     if possible, retry once), 429 Retry-After backoff.
 *     deleteRow = ver-conditioned DELETE with rebase re-delete.
 *   - §9a reader obligations: R1 ver floor on ingest (manifest + envelope),
 *     R2 manifest is the live set, R3 keep last decryptable cache on ep move.
 *   - §10 exit_proof frame (ui -> clock) with occ derived for the alarm's
 *     occurrence today in the home timezone.
 *   - §11-§13 client caps: 12 alarms (evict oldest disabled), 05:00 floor,
 *     16 events per calendar bucket-day (drop own lowest priority), 64 todos
 *     + 7-day done working set with roll-off.
 *   - §5/§16: Retry-After parsing + 429 backoff on GET paths.
 *
 * C5 key hygiene: unlockWithInvite never derives AUTH_CLOCK (§3 ledger
 * reserves it for the clock); zeroKeys() zero-fills every key it returns.
 *
 * License: GPL-3.0 (repo LICENSE).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory(require('./crypto.js'));
  else root.clockSync = factory(root.clockCrypto);
})(typeof self !== 'undefined' ? self : globalThis, function (C) {
  'use strict';

  // ---------- tiny utils ----------
  function err(code, msg) { const e = new Error(msg); e.code = code; return e; }
  const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));
  const hexBytes = (h) => new Uint8Array((h || '').match(/../g).map((x) => parseInt(x, 16)));
  const isHex = (n) => /^[0-9a-f]+$/.test(n || '');

  // =====================================================================
  // §8.6 PHONE INVITE — parse/validate + first-unlock derivation
  // =====================================================================

  const INVITE_V = 1;

  // §9a R4 discipline: validate shape before acting. Returns a normalized
  // invite or throws {code:'bad_invite'}.
  function parseInvite(x) {
    let inv;
    try { inv = typeof x === 'string' ? JSON.parse(x) : x; } catch (_) { throw err('bad_invite', 'invite is not valid JSON'); }
    if (!inv || typeof inv !== 'object' || Array.isArray(inv)) throw err('bad_invite', 'invite is not a JSON object');
    if (inv.v !== INVITE_V) throw err('bad_invite', 'invite version ' + JSON.stringify(inv.v) + ' unsupported (want ' + INVITE_V + ')');
    if (!Number.isInteger(inv.ep) || inv.ep < 1) throw err('bad_invite', 'invite ep must be a u32 >= 1 (§9a R4: ep=0 is invalid)');
    if (!isHex(inv.auth_ui) || inv.auth_ui.length !== 64) throw err('bad_invite', 'invite auth_ui must be 64 lowercase hex chars');

    if (inv.aes1 != null) {
      // passwordless variant: AES1 arrives directly; must NOT carry the wrap fields
      if (inv.kdf != null || inv.salt != null || inv.wrapped != null) {
        throw err('bad_invite', 'passwordless invite must not carry kdf/salt/wrapped (§8.6)');
      }
      if (C.b64decode(inv.aes1).length !== 32) throw err('bad_invite', 'invite aes1 must be base64 of exactly 32 bytes');
      return { v: INVITE_V, ep: inv.ep, aes1: inv.aes1, auth_ui: inv.auth_ui, passwordless: true };
    }

    if (inv.kdf !== 'argon2id') throw err('bad_invite', 'invite kdf must be "argon2id" (pbkdf2 is legacy read-compat only, §2)');
    const kp = inv.kdf_params || {};
    if (!Number.isInteger(kp.m_kib) || kp.m_kib < 8 || kp.m_kib > 1048576) throw err('bad_invite', 'invite kdf_params.m_kib must be an integer in [8, 1048576] KiB');
    if (!Number.isInteger(kp.t) || kp.t < 1 || kp.t > 16) throw err('bad_invite', 'invite kdf_params.t must be an integer in [1,16]');
    if (!Number.isInteger(kp.p) || kp.p < 1 || kp.p > 8) throw err('bad_invite', 'invite kdf_params.p must be an integer in [1,8]');
    if (!isHex(inv.salt) || inv.salt.length !== 32) throw err('bad_invite', 'invite salt must be 32 hex chars (16 bytes)');
    if (C.b64decode(inv.wrapped).length !== 60) throw err('bad_invite', 'invite wrapped must be base64 of exactly 60 bytes (12 nonce + 32 ct + 16 tag)');
    return {
      v: INVITE_V, ep: inv.ep, kdf: inv.kdf,
      kdf_params: { m_kib: kp.m_kib, t: kp.t, p: kp.p },
      salt: inv.salt, wrapped: inv.wrapped, auth_ui: inv.auth_ui,
      passwordless: false,
    };
  }

  // §8.6 flow: derive from the invite; cross-check derived AUTH_UI against the
  // invite's. Never derives AUTH_CLOCK (C5 / §3 ledger).
  async function unlockWithInvite(invite, password) {
    let kek = null, aes1;
    if (invite.passwordless) {
      aes1 = C.b64decode(invite.aes1);
      if (aes1.length !== 32) throw err('bad_invite', 'invite aes1 is not 32 bytes');
    } else {
      if (typeof password !== 'string' || password.length < C.PASSWORD_LEN_MIN) {
        throw err('bad_password', 'password must be >= ' + C.PASSWORD_LEN_MIN + ' characters (§2)');
      }
      kek = await C.deriveKekFromPassword(password, hexBytes(invite.salt), invite.kdf_params);
      try {
        aes1 = await C.unwrapAes1(kek, C.b64decode(invite.wrapped)); // AAD "boot" (§3/§8.1)
      } catch (e) {
        throw err('bad_password', 'unwrap failed — wrong password for this invite (bad GCM tag on AES1)');
      }
    }
    const subs = await C.deriveSubkeys(aes1); // K_data, K_c2u, AUTH_UI only (C5)
    const authHex = C.enc.hex(subs.AUTH_UI);
    if (authHex !== invite.auth_ui) {
      // wrong password that still unwrapped, or a bad/tampered invite
      zeroKeys({ kek, aes1, K_data: subs.K_data, K_c2u: subs.K_c2u });
      throw err('auth_mismatch', 'derived AUTH_UI does not match the invite — wrong password or a bad invite (§8.6)');
    }
    return { kek, aes1, K_data: subs.K_data, K_c2u: subs.K_c2u, AUTH_UI: authHex, ep: invite.ep };
  }

  // C5: zero-fill every key buffer on lock (kek included when present).
  function zeroKeys(keys) {
    if (!keys) return;
    for (const f of ['kek', 'aes1', 'K_data', 'K_c2u']) {
      if (keys[f] && keys[f].fill) { try { keys[f].fill(0); } catch (_) {} }
    }
    keys.AUTH_UI = null; // hex string: drop the reference
  }

  // invite ep vs config ep (§8.6): mismatch = invite stale, re-issue.
  function checkInviteEpoch(invite, cfgEp) {
    if (!Number.isInteger(cfgEp) || cfgEp < 1) return 'server config ep is invalid (§9a R4)';
    if (cfgEp !== invite.ep) {
      return 'stale invite: server ep is ' + cfgEp + ' but the invite was issued at ep ' + invite.ep +
        ' — ask for a fresh invite (§8.6, re-issue; §15 Type B)';
    }
    return null;
  }

  // =====================================================================
  // §5/§16: Retry-After + 429 backoff
  // =====================================================================

  const RETRY_AFTER_MAX_S = 60; // clamp: never sleep absurd server values

  function retryAfterMs(getHeader, fallbackMs = 1000) {
    let v = null;
    try { v = typeof getHeader === 'function' ? getHeader('Retry-After') : null; } catch (_) {}
    const n = Number(v);
    if (v != null && Number.isFinite(n) && n >= 0) return Math.min(n, RETRY_AFTER_MAX_S) * 1000;
    return fallbackMs;
  }

  // Generic JSON fetch with §5 429 backoff (GET paths included).
  // doFetch: () => Response-like {status, headers.get, json()}. Returns
  // {status, body, retryAfterMs, gaveUp429}.
  async function fetchJsonWithRetry(doFetch, opts = {}) {
    const maxRetries = opts.maxRetries == null ? 3 : opts.maxRetries;
    const sleep = opts.sleep || sleepMs;
    for (let i = 0; ; i++) {
      const r = await doFetch();
      const ra = () => retryAfterMs((n) => (r.headers && r.headers.get ? r.headers.get(n) : null));
      if (r.status !== 429 || i >= maxRetries) {
        let body = null;
        try { body = await r.json(); } catch (_) {}
        return { status: r.status, body, retryAfterMs: ra(), gaveUp429: r.status === 429 };
      }
      await sleep(ra());
    }
  }

  // =====================================================================
  // §9a READER OBLIGATIONS (R1 ver floor, R2 live set, R3 ep-move keep)
  // =====================================================================

  // cachedRows: [{id, ver, ep, payload?}]; manifestRows: [{id, ver, ep}].
  // fetchEnvelope: async (id) => full envelope {id, ver, ep, nonce, ct} | null.
  // Returns {rows, stats}. Undecryptable envelopes keep the cached copy (R3).
  async function syncRows(o) {
    const cache = new Map(o.cachedRows.map((r) => [r.id, r]));
    const stats = { fetched: 0, skippedStale: 0, rejectedStale: 0, droppedAbsent: [], undecryptable: [] };
    const floorFor = (id) => { const c = cache.get(id); return c ? c.ver : 0; };

    // R2: the manifest is the live set — ids absent from it are deleted.
    for (const id of [...cache.keys()]) {
      if (!o.manifestRows.some((m) => m.id === id)) { cache.delete(id); stats.droppedAbsent.push(id); }
    }

    for (const m of o.manifestRows) {
      // R1 (manifest leg): skip the GET when the manifest ver is not newer.
      if (m.ver <= floorFor(m.id)) { stats.skippedStale++; continue; }
      let env = await o.fetchEnvelope(m.id);
      // R1 (envelope leg): a served envelope at or below the cached ver is a
      // stale replay — drop it and re-fetch ONCE; still stale -> keep cache.
      if (env && typeof env.ver === 'number' && env.ver <= floorFor(m.id)) {
        stats.rejectedStale++;
        env = await o.fetchEnvelope(m.id);
        if (env && typeof env.ver === 'number' && env.ver <= floorFor(m.id)) continue; // inconsistent server: keep cache
      }
      if (!env || typeof env.ver !== 'number' || !env.id) continue;
      try {
        const { payload } = await C.decryptRow(o.kData, env);
        cache.set(env.id, { id: env.id, ver: env.ver, ep: env.ep, payload });
        stats.fetched++;
      } catch (_) {
        // R3: decrypt failure (ep move window) — keep the last decryptable cache.
        stats.undecryptable.push(env.id);
      }
    }
    return { rows: [...cache.values()], stats };
  }

  // =====================================================================
  // §9 WRITE SURFACE — PUT with rebase, DELETE ver-conditioned
  // =====================================================================

  // put: async (body{ver, ep, nonce, ct}) => {status, body(parsed json), retryAfterMs}
  // intent: (basePayload|null) => payload  — the user's change, re-applied on
  //         every rebase onto the adopted server state.
  // refetchKeys: async () => ({ep, kData}) | null — on 400 stale_epoch; return
  //         fresh ep/kData (e.g. re-unwrapped from a refetched /config) or
  //         null/throw to surface "re-unlock required".
  async function writeRow(o) {
    let ep = o.ep, kData = o.kData;
    let baseVer = o.cachedVer || 0, basePayload = o.cachedPayload || null;
    let rebases = 0, epochRetries = 0, rateRetries = 0;
    const sleep = o.sleep || sleepMs;
    const maxRebase = o.maxRebase == null ? 3 : o.maxRebase;

    for (;;) {
      const ver = baseVer + 1;
      const payload = o.intent(basePayload);
      const env = await C.encryptRow(kData, o.id, ver, ep, payload); // fresh nonce per write (§6)
      const r = await o.put({ ver: env.ver, ep: env.ep, nonce: env.nonce, ct: env.ct });

      if (r.status === 429) {
        // §5: 429 is backoff, never failure
        if (rateRetries++ >= (o.maxRateRetries == null ? 3 : o.maxRateRetries)) {
          throw err('rate', 'PUT still rate-limited (429) after backoff — try again later');
        }
        await sleep(Math.max(1, r.retryAfterMs || 1000));
        continue;
      }

      if (r.status === 400 && r.body && r.body.error === 'stale_epoch') {
        if (!o.refetchKeys || epochRetries++ >= 1) throw err('stale_epoch', 'PUT rejected: stale_epoch (§9) — refetch /config and re-unlock');
        const nk = await o.refetchKeys(); // may throw 'stale_epoch_relock'
        if (!nk || !nk.ep || !nk.kData) throw err('stale_epoch_relock', 'epoch moved — re-unlock required (§15 Type B)');
        ep = nk.ep; kData = nk.kData;
        continue; // same ver, fresh nonce, new ep
      }

      if (r.status === 200) {
        const b = r.body;
        if (b && b.deleted === true) {
          // silent rebase onto the maxver floor (row deleted server-side)
          if (rebases++ >= maxRebase) throw err('rebase', 'PUT rebase (deleted floor) did not converge');
          baseVer = b.ver; basePayload = null;
          continue;
        }
        if (b && typeof b.ver === 'number' && b.ver === ver &&
            b.nonce === env.nonce && b.ct === env.ct) {
          // our envelope stored verbatim (idempotent re-PUT)
          return { ok: true, id: o.id, ver, payload, ep, kData };
        }
        if (b && typeof b.ver === 'number' && b.nonce) {
          // rebase onto the live server row — a higher ver, or the SAME ver
          // carrying a DIFFERENT envelope (another writer won this ver:
          // equal ver alone is ambiguous). Adopt, re-apply intent, ver+1.
          if (rebases++ >= maxRebase) throw err('rebase', 'PUT rebase (live row) did not converge');
          let dec;
          try { dec = await C.decryptRow(kData, b); }
          catch (e) { throw err('rebase', 'rebase envelope does not decrypt under K_data: ' + (e.message || e)); }
          baseVer = b.ver; basePayload = dec.payload;
          continue;
        }
        throw err('bad_response', 'PUT 200 with unrecognized body');
      }

      throw err('http', 'PUT /rows/' + o.id + ' -> HTTP ' + r.status + (r.body && r.body.error ? ' (' + r.body.error + ')' : ''));
    }
  }

  // del: async (ver) => {status, body}. §9 semantics:
  //   200 {} -> done; 200 {id, ver, deleted:true} -> already gone (floor kept);
  //   200 {envelope} -> stored.ver != N -> rebase: re-decide, re-delete with
  //   the returned ver.
  async function deleteRow(o) {
    let v = o.ver;
    const maxRebase = o.maxRebase == null ? 2 : o.maxRebase;
    for (let i = 0; i <= maxRebase; i++) {
      const r = await o.del(v);
      if (r.status !== 200) throw err('http', 'DELETE /rows/' + o.id + ' -> HTTP ' + r.status);
      const b = r.body;
      // S52 audit F2.1: strict §9 shape — legal 200 bodies are exactly
      // {} (idempotent delete), {deleted:true, ver} (absent, floor), or
      // a full envelope {ver}. Arrays, error objects, string vers and
      // any other garbage are bad_response (writeRow parity).
      const isObj = b !== null && typeof b === 'object' && !Array.isArray(b);
      if (!isObj) throw err('bad_response', 'DELETE /rows/' + o.id + ': unrecognized body');
      if (b.ver === undefined && Object.keys(b).length === 0) {
        return { ok: true, id: o.id }; // 200 {} idempotent
      }
      if (typeof b.ver !== 'number' || !Number.isInteger(b.ver)) {
        throw err('bad_response', 'DELETE /rows/' + o.id + ': bad ver in body');
      }
      if (b.deleted === true) return { ok: true, id: o.id, floor: b.ver }; // absent, maxver floor recorded
      v = b.ver; // writer's new last-seen ver; still want it gone -> re-delete
    }
    throw err('rebase', 'DELETE rebase did not converge');
  }

  // =====================================================================
  // §10 exit_proof (ui -> clock) + home-TZ occurrence helpers
  // =====================================================================

  const DOW = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']; // §11 bit0=Mon

  function tzDateStr(tz, date = new Date()) {
    // YYYY-MM-DD in tz (en-CA formats ISO-like); throws RangeError on bad tz.
    return new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit' }).format(date);
  }

  function tzDowBit(tz, date = new Date()) {
    const wd = new Intl.DateTimeFormat('en-US', { timeZone: tz, weekday: 'short' }).format(date);
    const i = DOW.indexOf(wd);
    if (i < 0) throw new Error('could not resolve weekday in tz ' + tz);
    return 1 << i; // §11 bit0=Mon .. bit6=Sun
  }

  // The alarm's occurrence TODAY in the home TZ (§10: the UI derives occ from
  // the alarm row + its home-TZ date even if it never received the ring
  // frame). Returns the date string, or null when the alarm has no occurrence
  // today (weekly bit off / once date not today).
  function alarmOccurrenceToday(p, tz, nowMs = Date.now()) {
    if (!p) return null;
    const now = new Date(nowMs);
    const today = tzDateStr(tz, now);
    if (p.kind === 'once') return p.date === today ? today : null;
    if (p.kind === 'weekly' && Number.isInteger(p.days)) return (p.days & tzDowBit(tz, now)) ? today : null;
    return null;
  }

  // §10 ui->clock exit_proof frame: event kind, occ folded with the date.
  async function buildExitProofFrame(kC2u, almId, dateStr, tsSec) {
    const occ = await C.deriveOcc(kC2u, almId, dateStr);
    return C.buildWsFrame(kC2u, C.WS_KIND.EVENT, {
      event: 'exit_proof', alm: almId, date: dateStr, occ,
    }, tsSec);
  }

  // =====================================================================
  // §11-§13 CLIENT CAPS
  // =====================================================================

  const CAPS = {
    ALARMS: 12,                 // §11
    ALARM_FLOOR_HH: 5,          // §11 (05:00 floor, client-enforced)
    CAL_EVENTS_PER_DAY: 16,     // §12
    TODOS: 64,                  // §13
    TODO_DONE_WINDOW_S: 7 * 86400, // §13 working set
  };

  // §11 payload validation for the editor; returns null when valid, else a
  // short error string. Enforces the 05:00 floor.
  function validateAlarm(p) {
    if (!p || typeof p !== 'object') return 'alarm payload missing';
    if (p.kind !== 'weekly' && p.kind !== 'once') return 'kind must be "weekly" or "once"';
    if (p.kind === 'weekly') {
      if (!Number.isInteger(p.days) || p.days < 1 || p.days > 127) return 'weekly alarm needs a days mask 1..127 (bit0=Mon)';
    } else if (!/^\d{4}-\d{2}-\d{2}$/.test(String(p.date || ''))) {
      return 'once alarm needs a date (YYYY-MM-DD)';
    }
    if (!Number.isInteger(p.hh) || p.hh < 0 || p.hh > 23) return 'hh must be 0..23';
    if (p.hh < CAPS.ALARM_FLOOR_HH) return '05:00 floor (§11): alarms before 05:00 are not allowed';
    if (!Number.isInteger(p.mm) || p.mm < 0 || p.mm > 59) return 'mm must be 0..59';
    if (typeof p.label !== 'string' || p.label.length > 200) return 'label must be a string of at most 200 chars';
    if (typeof p.enabled !== 'boolean') return 'enabled must be a boolean';
    if (typeof p.require_exit !== 'boolean') return 'require_exit must be a boolean';
    return null;
  }

  // §11 cap 12: adding `adding` more alarms to `rows` (valid decrypted alarm
  // rows). Over cap -> evict the OLDEST DISABLED alarm (lowest ver = earliest
  // written). No disabled alarm -> refuse.
  function applyAlarmCap(rows, adding = 1) {
    if (rows.length + adding <= CAPS.ALARMS) return { ok: true, evict: null };
    const disabled = rows.filter((r) => r.payload && r.payload.enabled === false);
    if (!disabled.length) {
      return { ok: false, evict: null, reason: 'alarm cap is ' + CAPS.ALARMS + ' (§11) and there is no disabled alarm to evict' };
    }
    disabled.sort((a, b) => a.ver - b.ver);
    return { ok: true, evict: disabled[0] };
  }

  // §12 cap 16 events per bucket-day: a writer over cap drops ITS OWN
  // lowest-priority entries (priority u8, 0 = highest -> largest number is the
  // lowest priority; ties drop the latest). ownPrefix ('d:'/'t:') restricts
  // drop candidates to the writer's own entries; without it (tests), all
  // entries are candidates. The WEB client owns no prefix and does not write
  // calendar rows — this helper exists for forks/tests (§12 note in app).
  function applyCalDayCap(events, ownPrefix) {
    const cap = CAPS.CAL_EVENTS_PER_DAY;
    if (!Array.isArray(events) || events.length <= cap) {
      return { events: Array.isArray(events) ? events.slice() : [], dropped: [] };
    }
    const pri = (e) => (Number.isInteger(e.priority) ? e.priority : 255);
    const cand = events.map((e, i) => ({ e, i }))
      .filter((x) => !ownPrefix || String(x.e.id || '').startsWith(ownPrefix));
    // drop order: own entries, lowest priority first (largest priority number),
    // then latest position
    cand.sort((a, b) => (pri(b.e) - pri(a.e)) || (b.i - a.i));
    const nDrop = events.length - cap;
    const dropped = cand.slice(0, nDrop).map((x) => x.e);
    const dropIdx = new Set(cand.slice(0, nDrop).map((x) => x.i));
    return { events: events.filter((_, i) => !dropIdx.has(i)), dropped };
  }

  // §13 working set: keep open todos + done within the last 7 days; older
  // done todos roll off (the caller DELETEs them, ver-conditioned §9).
  function todoWorkingSet(rows, nowSec = Math.floor(Date.now() / 1000)) {
    const cutoff = nowSec - CAPS.TODO_DONE_WINDOW_S;
    const keep = [], rolloff = [];
    for (const r of rows) {
      const p = r.payload || {};
      if (!p.done) keep.push(r);
      else if (Number.isFinite(p.done_at) && p.done_at >= cutoff) keep.push(r);
      else rolloff.push(r);
    }
    return { keep, rolloff };
  }

  // §13 cap 64: refuse a new todo when the working set is full.
  function applyTodoCap(workingSetRows) {
    if (workingSetRows.length < CAPS.TODOS) return { ok: true };
    return { ok: false, reason: 'todo cap is ' + CAPS.TODOS + ' (§13) — complete or delete some first' };
  }

  return {
    // §8.6 invite
    INVITE_V, parseInvite, unlockWithInvite, zeroKeys, checkInviteEpoch,
    // §5/§16 backoff
    retryAfterMs, fetchJsonWithRetry, RETRY_AFTER_MAX_S,
    // §9a readers
    syncRows,
    // §9 writers
    writeRow, deleteRow,
    // §10 exit proof + TZ helpers
    buildExitProofFrame, tzDateStr, tzDowBit, alarmOccurrenceToday, DOW,
    // §11-§13 caps
    CAPS, validateAlarm, applyAlarmCap, applyCalDayCap, todoWorkingSet, applyTodoCap,
    // test seams
    _sleepMs: sleepMs,
  };
});
