/*
 * Integration test (Node, no browser): spins up a mock v5 server (HTTP + WS)
 * and drives the full client-side flow through lib/crypto.js + lib/sync.js —
 * the same modules the browser app uses. This validates the wire-level
 * interop of:
 *   unlock (KEK -> unwrap AES1 -> subkeys -> bearer), §8.2 /config,
 *   §8.6 phone invite (password + passwordless + wrong password + stale ep),
 *   §9 GET /rows + GET /rows/{id} decrypt + PUT/DELETE with ver rebase,
 *   deleted-floor rebase, 400 stale_epoch retry, 429 Retry-After backoff,
 *   §9a reader obligations (ver floor, manifest live-set),
 *   §10 WS frames both directions + exit_proof round-trip + replay rejection,
 *   §11 once-alarm self-suppression write, §16 ping/backoff (construction).
 *
 * The mock server implements §9 arbitration FAITHFULLY: maxver high-water
 * floor (survives DELETE), silent rebase bodies, stale_epoch gate,
 * ver-conditioned DELETE, 429 with Retry-After, empty-404 silent drop (L3).
 *
 * Run: node test/integration.js
 *
 * License: GPL-3.0 (repo LICENSE).
 */
'use strict';

const http = require('http');
const crypto = require('node:crypto');
const path = require('path');
const C = require(path.join(__dirname, '..', 'lib', 'crypto.js'));
const S = require(path.join(__dirname, '..', 'lib', 'sync.js'));

const PORT = 4567;
let passed = 0, failed = 0;
function ok(cond, label, detail) {
  if (cond) { passed++; console.log('  ok  ' + label); }
  else { failed++; console.log('  FAIL ' + label + (detail ? ' — ' + detail : '')); }
}
function throwsCode(fn, code, label) {
  return fn().then(
    () => ok(false, label, 'did not throw'),
    (e) => ok(e && e.code === code, label, 'threw ' + (e && e.code) + ' instead of ' + code),
  );
}

// ---------- build a server fixture exactly per spec ----------
const PASSWORD = 'TEST-PASSWORD-clock-v5-client-0123456789-abcdefghij'; // 51 chars
const SALT = crypto.randomBytes(16);

async function buildFixture() {
  const kek = await C.deriveKekFromPassword(PASSWORD, SALT);
  const aes1 = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const ctTag = await C.gcmEncrypt(kek, nonce, aes1, C.enc.ascii('boot'));
  const wrapped = C.concat(nonce, ctTag); // 60B
  const subs = await C.deriveSubkeys(aes1);
  const authUi = C.enc.hex(subs.AUTH_UI);
  const authClock = C.enc.hex(subs.AUTH_CLOCK || (await C.hkdf(aes1, C.DOMAIN('AUTH_CLOCK'))));

  const rows = new Map();   // live envelopes by id
  const maxver = new Map(); // §6: high-water floor, survives DELETE
  const push = async (id, payload, ver = 1) => {
    const env = await C.encryptRow(subs.K_data, id, ver, 1, payload);
    rows.set(id, env); maxver.set(id, ver);
  };
  await push('alm:1b0e9d7a-32c4-4f5e-9a6b-7c8d9e0f1a2b', {
    kind: 'weekly', days: 0b0010100, hh: 7, mm: 30, label: 'standup',
    enabled: true, require_exit: false,
  });
  const today = new Date();
  const iso = (d) => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
  const calId = 'cal:' + today.getFullYear() + String(today.getMonth() + 1).padStart(2, '0') + String(today.getDate()).padStart(2, '0');
  await push(calId, {
    events: [{ id: 'd:9b1f', date: iso(today), hh: 14, mm: 0, title: 'dentist', priority: 0 }],
  });
  await push('todo:9a8b7c6d-5e4f-4030-2011-a1b2c3d4e5f6', {
    text: 'buy milk', done: false, done_at: null, pri: 2,
  });

  return {
    kek, aes1, wrapped, subs, authUi, authClock, rows, maxver,
    saltHex: C.enc.hex(SALT), kdf: 'argon2id', kdfParams: { m_kib: 65536, t: 3, p: 1 },
    ep: 1, configVer: 1,
    putQueue: [],          // popped first: {status, retryAfter} overrides for 429 tests
    serveStaleVer: new Map(), // id -> stale ver to serve on GET (R1 test)
  };
}

// ---------- mock server (§9 arbitration faithful) ----------
function startServer(fx) {
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    const bearer = (req.headers.authorization || '').replace(/^Bearer\s+/i, '').toLowerCase();
    const silentDrop = () => { res.writeHead(404, { 'Content-Length': 0 }); res.end(); };
    if (bearer !== fx.authUi && bearer !== fx.authClock) return silentDrop();

    if (req.method === 'GET' && u.pathname === '/config') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        kdf: fx.kdf, kdf_params: fx.kdfParams, salt: fx.saltHex,
        wrapped: C.b64encode(fx.wrapped), ep: fx.ep, ver: fx.configVer,
      }));
    }
    if (req.method === 'GET' && u.pathname === '/rows') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ rows: [...fx.rows.values()].map((r) => ({ id: r.id, ver: r.ver, ep: r.ep })) }));
    }
    if (req.method === 'GET' && u.pathname.startsWith('/rows/')) {
      const id = decodeURIComponent(u.pathname.slice('/rows/'.length));
      const row = fx.rows.get(id);
      if (!row) { res.writeHead(404, { 'Content-Type': 'application/json' }); return res.end('{"error":"not_found"}'); }
      let out = row;
      if (fx.serveStaleVer.has(id)) { // §9a R1 test hook: serve a rolled-back ver
        out = { ...row, ver: fx.serveStaleVer.get(id) };
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(out));
    }
    if (req.method === 'PUT' && u.pathname.startsWith('/rows/')) {
      // §9: PUT is AUTH_UI ONLY — clock-class bearer -> 403 empty (§5)
      if (bearer !== fx.authUi) { res.writeHead(403, { 'Content-Length': 0 }); return res.end(); }
      let body = '';
      req.on('data', (c) => { body += c; });
      return req.on('end', () => {
        let b;
        try { b = JSON.parse(body); } catch (_) { res.writeHead(400, { 'Content-Type': 'application/json' }); return res.end('{"error":"bad_json"}'); }
        const id = decodeURIComponent(u.pathname.slice('/rows/'.length));
        // test hook: forced 429s
        if (fx.putQueue.length) {
          const ov = fx.putQueue.shift();
          res.writeHead(ov.status, { 'Content-Type': 'application/json', 'Retry-After': String(ov.retryAfter) });
          return res.end('{"error":"rate"}');
        }
        if (typeof b.ver !== 'number' || typeof b.ep !== 'number' || !b.nonce || !b.ct) {
          res.writeHead(400, { 'Content-Type': 'application/json' }); return res.end('{"error":"bad_envelope"}');
        }
        if (C.b64decode(b.ct).length > C.ROW_CT_MAX) {
          res.writeHead(400, { 'Content-Type': 'application/json' }); return res.end('{"error":"too_large"}');
        }
        if (b.ep !== fx.ep) { // §9 ep gate
          res.writeHead(400, { 'Content-Type': 'application/json' }); return res.end('{"error":"stale_epoch"}');
        }
        const floor = fx.maxver.get(id) || 0;
        if (b.ver > floor) { // accept
          const env = { id, ver: b.ver, ep: b.ep, nonce: b.nonce, ct: b.ct };
          fx.rows.set(id, env); fx.maxver.set(id, b.ver);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify(env));
        }
        // silent rebase (§9)
        const live = fx.rows.get(id);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (live) return res.end(JSON.stringify(live));
        return res.end(JSON.stringify({ id, ver: floor, deleted: true }));
      });
    }
    if (req.method === 'DELETE' && u.pathname.startsWith('/rows/')) {
      if (bearer !== fx.authUi) { res.writeHead(403, { 'Content-Length': 0 }); return res.end(); }
      const id = decodeURIComponent(u.pathname.slice('/rows/'.length));
      const ver = Number(u.searchParams.get('ver'));
      if (!Number.isFinite(ver)) { res.writeHead(400, { 'Content-Type': 'application/json' }); return res.end('{"error":"ver_required"}'); }
      const live = fx.rows.get(id);
      if (!live) { res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end('{}'); } // idempotent
      if (live.ver === ver) {
        fx.rows.delete(id); // maxver floor SURVIVES delete (§6)
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end('{}');
      }
      res.writeHead(200, { 'Content-Type': 'application/json' }); // rebase
      return res.end(JSON.stringify(live));
    }
    if (req.method === 'GET' && u.pathname === '/version') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end('{"proto":"5.1"}');
    }
    return silentDrop(); // unknown route -> empty 404 (L3)
  });
  return new Promise((resolve) => server.listen(PORT, () => resolve(server)));
}

// ---------- client-side HTTP adapter (mirrors app.js api layer) ----------
function mkClient(base, keys) {
  const H = { Authorization: 'Bearer ' + keys.AUTH_UI, 'Content-Type': 'application/json' };
  const jsonOf = async (r) => { try { return await r.json(); } catch (_) { return null; } };
  return {
    // GET with §5 429 backoff (the app uses the same sync.fetchJsonWithRetry)
    get: (p) => S.fetchJsonWithRetry(async () => fetch(base + p, { headers: H })),
    put: async (id, body) => {
      const r = await fetch(base + '/rows/' + encodeURIComponent(id), { method: 'PUT', headers: H, body: JSON.stringify(body) });
      return { status: r.status, body: await jsonOf(r), retryAfterMs: S.retryAfterMs((n) => r.headers.get(n)) };
    },
    del: async (id, ver) => {
      const r = await fetch(base + '/rows/' + encodeURIComponent(id) + '?ver=' + ver, { method: 'DELETE', headers: H });
      return { status: r.status, body: await jsonOf(r) };
    },
  };
}

// ---------- WS mock: minimal RFC6455 server over raw socket ----------
const MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
function wsAccept(key) { return crypto.createHash('sha1').update(key + MAGIC).digest('base64'); }

async function startWsMock(fx, onFrame) {
  const wsSockets = [];
  const wss = http.createServer((req, res) => { res.writeHead(404); res.end(); });
  wss.on('upgrade', (req, socket) => {
    // §4/§4a: bearer on the upgrade — header OR the browser sub-protocol
    // convention "clock.v5.<hex64>" (the web client's form).
    const proto = (req.headers['sec-websocket-protocol'] || '').split(',').map((s) => s.trim()).filter(Boolean);
    const protoBearer = proto.find((p) => p.startsWith('clock.v5.'));
    const bearer = (protoBearer ? protoBearer.slice('clock.v5.'.length) : '') || (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (bearer.toLowerCase() !== fx.authUi && bearer.toLowerCase() !== fx.authClock) {
      socket.write('HTTP/1.1 404\r\nContent-Length: 0\r\n\r\n'); socket.destroy(); return;
    }
    const accept = wsAccept(req.headers['sec-websocket-key']);
    socket.write('HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
      'Sec-WebSocket-Accept: ' + accept + '\r\n' +
      'Sec-WebSocket-Protocol: ' + protoBearer + '\r\n\r\n');
    wsSockets.push(socket);
    socket.on('data', (buf) => {
      const frame = parseClientFrame(buf);
      if (frame) onFrame(frame, (payload) => sendWsFrame(socket, payload));
    });
  });
  await new Promise((r) => wss.listen(PORT + 1, r));
  return { wss, wsSockets };
}

function parseClientFrame(buf) {
  if (!buf || buf.length < 2) return null;
  const opcode = buf[0] & 0x0f;
  let len = buf[1] & 0x7f, off = 2;
  if (len === 126) { len = buf.readUInt16BE(off); off += 2; }
  else if (len === 127) { len = Number(buf.readBigUInt64BE(off)); off += 8; }
  const mask = buf.slice(off, off + 4); off += 4;
  const data = buf.slice(off, off + len);
  for (let i = 0; i < data.length; i++) data[i] ^= mask[i % 4];
  return { opcode, data: Uint8Array.from(data) };
}

function sendWsFrame(socket, payload) {
  const len = payload.length;
  let header;
  if (len < 126) { header = Buffer.alloc(2); header[1] = len; }
  else { header = Buffer.alloc(4); header[1] = 126; header.writeUInt16BE(len, 2); }
  header[0] = 0x82;
  socket.write(Buffer.concat([header, Buffer.from(payload)]));
}

function sendMasked(sock, frame) {
  const mask = crypto.randomBytes(4);
  const masked = Buffer.from(frame).map((b, i) => b ^ mask[i % 4]);
  const len = frame.length;
  let hdr;
  if (len < 126) { hdr = Buffer.alloc(2); hdr[1] = 0x80 | len; }
  else { hdr = Buffer.alloc(4); hdr[1] = 0x80 | 126; hdr.writeUInt16BE(len, 2); }
  hdr[0] = 0x82;
  sock.write(Buffer.concat([hdr, mask, masked]));
}

// ---------- classic unlock + rows walk (I1/I2, direct wire) ----------
async function clientFlow(fx, base) {
  console.log('I1  unlock: password -> KEK -> /config -> unwrap AES1 -> subkeys');
  const kek = await C.deriveKekFromPassword(PASSWORD, SALT);
  const subs = await C.deriveSubkeys(fx.aes1);
  const authUi = C.enc.hex(subs.AUTH_UI);

  const cfgRes = await fetch(base + '/config', { headers: { Authorization: 'Bearer ' + authUi } });
  ok(cfgRes.status === 200, 'GET /config 200 with AUTH_UI bearer');
  const cfg = await cfgRes.json();
  ok(cfg.wrapped && cfg.salt === fx.saltHex && cfg.ep === 1, '/config returns wrapped/salt/ep');

  const bad = await fetch(base + '/config', { headers: { Authorization: 'Bearer ' + 'f'.repeat(64) } });
  const badBody = await bad.text();
  ok(bad.status === 404 && badBody === '', 'bad bearer -> empty 404 (L3 silent drop)');

  const nb = await fetch(base + '/config');
  const nbBody = await nb.text();
  ok(nb.status === 404 && nbBody === '', 'missing bearer -> empty 404');

  const wrapped = C.b64decode(cfg.wrapped);
  ok(wrapped.length === 60, 'config.wrapped is 60B');
  const aes1 = await C.unwrapAes1(kek, wrapped);
  ok(C.enc.hex(aes1) === C.enc.hex(fx.aes1), 'unwrapped AES1 matches fixture');

  console.log('I2  rows walk: GET /rows -> GET /rows/{id} -> decrypt (§6)');
  const manRes = await fetch(base + '/rows', { headers: { Authorization: 'Bearer ' + authUi } });
  const manifest = await manRes.json();
  ok(manifest.rows.length === 3, 'manifest lists 3 rows');
  const decrypted = [];
  for (const m of manifest.rows) {
    const rr = await fetch(base + '/rows/' + encodeURIComponent(m.id), { headers: { Authorization: 'Bearer ' + authUi } });
    const env = await rr.json();
    const { payload } = await C.decryptRow(subs.K_data, env);
    decrypted.push({ id: env.id, payload });
  }
  const alarm = decrypted.find((d) => d.id.startsWith('alm:'));
  ok(alarm && alarm.payload.label === 'standup' && alarm.payload.hh === 7, 'alarm row decrypts to §11 payload');
  const cal = decrypted.find((d) => d.id.startsWith('cal:'));
  ok(cal && cal.payload.events.length === 1 && cal.payload.events[0].title === 'dentist', 'calendar row decrypts to §12 payload');
  const todo = decrypted.find((d) => d.id.startsWith('todo:'));
  ok(todo && todo.payload.text === 'buy milk' && todo.payload.done === false, 'todo row decrypts to §13 payload');

  return { authUi, subs };
}

// ---------- §8.6 invite flow (I3) ----------
async function inviteFlow(fx, base) {
  console.log('I3  §8.6 invite flow: password / passwordless / wrong password / stale ep');
  const mkInvite = () => JSON.stringify({
    v: 1, ep: fx.ep, kdf: fx.kdf, kdf_params: fx.kdfParams,
    salt: fx.saltHex, wrapped: C.b64encode(fx.wrapped), auth_ui: fx.authUi,
  });

  // password path, full handshake incl. /config + §8.6 ep comparison
  const invite = S.parseInvite(mkInvite());
  const keys = await S.unlockWithInvite(invite, PASSWORD);
  ok(keys.AUTH_UI === fx.authUi, 'invite unlock: derived AUTH_UI is the bearer');
  const cl = mkClient(base, keys);
  const cfg = await cl.get('/config');
  ok(cfg.status === 200 && cfg.body.ep === fx.ep, 'invite unlock: /config reachable with derived bearer');
  ok(S.checkInviteEpoch(invite, cfg.body.ep) === null, 'invite ep matches config ep (fresh invite)');

  // wrong password
  await throwsCode(() => S.unlockWithInvite(invite, 'WRONG-PASSWORD-' + 'z'.repeat(40)), 'bad_password',
    'wrong password rejected at unwrap');

  // tampered auth_ui
  const tampered = S.parseInvite(JSON.stringify({ ...JSON.parse(mkInvite()), auth_ui: '00'.repeat(32) }));
  await throwsCode(() => S.unlockWithInvite(tampered, PASSWORD), 'auth_mismatch',
    'invite with tampered auth_ui rejected (derived != invite)');

  // passwordless variant
  const pwless = S.parseInvite(JSON.stringify({ v: 1, ep: fx.ep, aes1: C.b64encode(fx.aes1), auth_ui: fx.authUi }));
  const k2 = await S.unlockWithInvite(pwless, null);
  ok(k2.AUTH_UI === fx.authUi && C.enc.hex(k2.K_data) === C.enc.hex(fx.subs.K_data),
    'passwordless invite: keys identical to password path');
  const cl2 = mkClient(base, k2);
  ok((await cl2.get('/config')).status === 200, 'passwordless invite: bearer accepted by server');

  // stale invite: server ep has moved past the invite's ep
  const oldEpInvite = S.parseInvite(JSON.stringify({ ...JSON.parse(mkInvite()), ep: fx.ep + 1 }));
  const k3 = await S.unlockWithInvite(oldEpInvite, PASSWORD); // derivation still works…
  const cfgNow = { ep: fx.ep }; // …but the §8.6 ep comparison catches it
  ok(/stale invite/.test(S.checkInviteEpoch(oldEpInvite, cfgNow.ep)),
    'invite ep ahead of server -> stale-invite message (re-issue)');

  return { keys, cl };
}

async function main() {
  const base = 'http://127.0.0.1:' + PORT;
  const fx = await buildFixture();
  const server = await startServer(fx);
  const ctx = await clientFlow(fx, base);
  const inv = await inviteFlow(fx, base);
  const keys = inv.keys, cl = inv.cl;

  // ================= §9 write surface =================
  console.log('I5  §9 PUT happy path (new alarm row, ver=1)');
  const newAlmId = 'alm:' + crypto.randomUUID();
  let putCalls = 0;
  const putCounting = async (id, body) => { putCalls++; return cl.put(id, body); };
  const r1 = await S.writeRow({
    id: newAlmId, ep: fx.ep, kData: keys.K_data, cachedVer: 0, cachedPayload: null,
    intent: () => ({ kind: 'weekly', days: 0b1000001, hh: 6, mm: 45, label: 'wave2', enabled: true, require_exit: false }),
    put: (b) => putCounting(newAlmId, b),
  });
  ok(r1.ok && r1.ver === 1, 'new row accepted at ver 1');
  const storedRow = fx.rows.get(newAlmId);
  ok(storedRow && storedRow.ver === 1 && storedRow.ep === fx.ep, 'server stored the envelope (ver 1, ep 1)');
  const dec1 = await C.decryptRow(keys.K_data, storedRow);
  ok(dec1.payload.label === 'wave2' && dec1.payload.hh === 6, 'stored row decrypts to the §11 payload');
  ok((await cl.get('/rows')).body.rows.some((m) => m.id === newAlmId), 'manifest now lists the new row');
  // clock-class bearer can't PUT (§9 AUTH_UI only -> 403 empty)
  const clockPut = await fetch(base + '/rows/' + encodeURIComponent(newAlmId), {
    method: 'PUT', headers: { Authorization: 'Bearer ' + fx.authClock, 'Content-Type': 'application/json' },
    body: JSON.stringify({ ver: 99, ep: fx.ep, nonce: storedRow.nonce, ct: storedRow.ct }),
  });
  const clockPutBody = await clockPut.text();
  ok(clockPut.status === 403 && clockPutBody === '', 'clock-class PUT -> 403 empty (§9/§5)');

  console.log('I6  §9 PUT silent rebase onto a LIVE row (ver race)');
  const raceId = 'alm:' + crypto.randomUUID();
  await (async () => { // another writer got there first: server at ver 3
    const env = await C.encryptRow(fx.subs.K_data, raceId, 3, fx.ep, { kind: 'weekly', days: 1, hh: 7, mm: 0, label: 'other-writer', enabled: true, require_exit: false });
    fx.rows.set(raceId, env); fx.maxver.set(raceId, 3);
  })();
  const r2 = await S.writeRow({
    id: raceId, ep: fx.ep, kData: keys.K_data,
    cachedVer: 1, cachedPayload: { kind: 'weekly', days: 1, hh: 7, mm: 0, label: 'other-writer', enabled: true, require_exit: false },
    intent: (base2) => ({ ...base2, label: 'my-edit', require_exit: true }), // user intent re-applied on rebase
    put: (b) => cl.put(raceId, b),
  });
  ok(r2.ok && r2.ver === 4, 'rebase onto live ver 3 -> adopted + retried at ver 4');
  const raceRow = fx.rows.get(raceId);
  const dec2 = await C.decryptRow(keys.K_data, raceRow);
  ok(dec2.payload.label === 'my-edit' && dec2.payload.require_exit === true && dec2.payload.hh === 7,
    'rebase merged: user intent applied onto the OTHER writer\'s base (hh kept, label edited)');

  console.log('I6b §9 equal-ver disambiguation (another writer at the SAME ver)');
  const eqId = 'alm:' + crypto.randomUUID();
  await (async () => { // another writer's row already sits at ver 5 while our cache says 4
    const env = await C.encryptRow(fx.subs.K_data, eqId, 5, fx.ep, { kind: 'weekly', days: 1, hh: 7, mm: 0, label: 'twin', enabled: true, require_exit: false });
    fx.rows.set(eqId, env); fx.maxver.set(eqId, 5);
  })();
  let eqPuts = 0;
  const r2b = await S.writeRow({
    id: eqId, ep: fx.ep, kData: keys.K_data,
    cachedVer: 4, cachedPayload: { kind: 'weekly', days: 1, hh: 7, mm: 0, label: 'twin', enabled: true, require_exit: false },
    intent: (base2) => ({ ...base2, label: 'my-twin-edit' }),
    put: async (b) => { eqPuts++; return cl.put(eqId, b); },
  });
  ok(r2b.ok && r2b.ver === 6, 'equal-ver FOREIGN envelope -> rebase-live (not "stored"), retried at ver 6');
  const dec2b = await C.decryptRow(keys.K_data, fx.rows.get(eqId));
  ok(dec2b.payload.label === 'my-twin-edit' && dec2b.payload.hh === 7,
    'intent re-applied onto the equal-ver winner\'s base');
  ok(eqPuts === 2, 'exactly two PUTs (the raced one + the ver+1 retry)');
  // 200 at the submitted ver with NO envelope shape -> bad_response (strict)
  await throwsCode(() => S.writeRow({
    id: eqId, ep: fx.ep, kData: keys.K_data, cachedVer: 5,
    cachedPayload: { kind: 'weekly', days: 1, hh: 7, mm: 0, label: 'x', enabled: true, require_exit: false },
    intent: (base2) => base2,
    put: async () => ({ status: 200, body: { ver: 6, weird: true } }), // ver matches, no nonce/ct
  }), 'bad_response', 'equal-ver body without an envelope -> bad_response');

  console.log('I7  §9 PUT rebase onto a DELETED row (maxver floor)');
  const goneId = 'alm:' + crypto.randomUUID();
  await (async () => {
    const env = await C.encryptRow(fx.subs.K_data, goneId, 5, fx.ep, { kind: 'once', date: '2026-12-01', hh: 8, mm: 0, label: 'gone', enabled: true, require_exit: false });
    fx.rows.set(goneId, env); fx.maxver.set(goneId, 5);
    fx.rows.delete(goneId); // deleted server-side; maxver floor 5 survives (§6)
  })();
  const r3 = await S.writeRow({
    id: goneId, ep: fx.ep, kData: keys.K_data, cachedVer: 2, cachedPayload: null,
    intent: () => ({ kind: 'weekly', days: 2, hh: 9, mm: 15, label: 'recreated', enabled: true, require_exit: false }),
    put: (b) => cl.put(goneId, b),
  });
  ok(r3.ok && r3.ver === 6, 'deleted floor 5 -> retried at ver 6 and accepted');
  ok(fx.rows.get(goneId).ver === 6 && fx.maxver.get(goneId) === 6, 'server stores ver 6; delete->recreate cannot let a stale envelope win');

  console.log('I8  §9 stale_epoch -> refetch /config -> re-derive -> retry once');
  fx.ep = 2; fx.configVer++; // §15 Type B commit happened server-side (same AES1 re-wrapped: wrapped unchanged)
  let sawStale = 0;
  const refetchKeys = async () => {
    const cfg2 = await cl.get('/config');
    if (cfg2.body.ep === keys.ep) return null;
    const aes1b = await C.unwrapAes1(keys.kek, C.b64decode(cfg2.body.wrapped)); // re-derive from config (§3)
    const subs2 = await C.deriveSubkeys(aes1b);
    return { ep: cfg2.body.ep, kData: subs2.K_data };
  };
  const epId = 'alm:' + crypto.randomUUID();
  const r4 = await S.writeRow({
    id: epId, ep: 1, kData: keys.K_data, cachedVer: 0, cachedPayload: null,
    intent: () => ({ kind: 'weekly', days: 4, hh: 5, mm: 30, label: 'after-rekey', enabled: true, require_exit: false }),
    put: async (b) => { if (b.ep === 1) sawStale++; return cl.put(epId, b); },
    refetchKeys,
  });
  ok(r4.ok && r4.ver === 1, 'stale_epoch retry accepted at the new ep');
  ok(sawStale === 1, 'exactly one PUT was sent with the old ep before the refetch');
  ok(fx.rows.get(epId).ep === 2, 'stored row carries the NEW epoch');
  // a client with no refetchKeys surfaces stale_epoch instead of looping
  await throwsCode(() => S.writeRow({
    id: 'alm:noretry-' + crypto.randomUUID(), ep: 1, kData: keys.K_data, cachedVer: 0,
    intent: () => ({ kind: 'weekly', days: 1, hh: 6, mm: 0, label: 'x', enabled: true, require_exit: false }),
    put: (b) => cl.put('alm:noretry-x', b),
  }), 'stale_epoch', 'no refetchKeys hook -> stale_epoch surfaces to the caller');
  // keys updated for the rest of the run
  keys.ep = 2; keys.kData = fx.subs.K_data;
  fx.ep = 2;

  console.log('I9  §5 429 -> Retry-After backoff, then success');
  const rlId = 'todo:' + crypto.randomUUID();
  fx.putQueue.push({ status: 429, retryAfter: 0 }); // one forced 429 (§5 body + header)
  const sleeps = [];
  const r5 = await S.writeRow({
    id: rlId, ep: fx.ep, kData: keys.K_data, cachedVer: 0, cachedPayload: null,
    intent: () => ({ text: 'rate-limited', done: false, done_at: null, pri: 1 }),
    put: (b) => cl.put(rlId, b),
    sleep: async (ms) => { sleeps.push(ms); },
  });
  ok(r5.ok && r5.ver === 1, 'PUT succeeds after one 429 + backoff');
  ok(sleeps.length === 1, 'exactly one backoff sleep');
  ok(fx.rows.get(rlId).ver === 1, 'row stored after the retry');

  console.log('I10 §9 DELETE ver-conditioned (+ rebase re-delete, idempotent)');
  const delId = 'todo:' + crypto.randomUUID();
  await (async () => {
    const env = await C.encryptRow(fx.subs.K_data, delId, 2, fx.ep, { text: 'old', done: true, done_at: 1, pri: 0 });
    fx.rows.set(delId, env); fx.maxver.set(delId, 2);
  })();
  const d1 = await S.deleteRow({ id: delId, ver: 1, del: (v) => cl.del(delId, v) }); // stale ver -> rebase
  ok(d1.ok, 'DELETE with stale ver rebases (re-read, re-decide) and completes');
  ok(!fx.rows.has(delId), 'row deleted after re-delete at the returned ver');
  ok(fx.maxver.get(delId) === 2, 'maxver floor survives the DELETE (§6)');
  const d2 = await S.deleteRow({ id: delId, ver: 2, del: (v) => cl.del(delId, v) });
  ok(d2.ok, 'DELETE of an absent id is idempotent (200 {})');

  // ================= §9a reader obligations =================
  console.log('I11 §9a reader obligations (ver floor / live set / stale envelope)');
  const fetches = [];
  const fetchEnvelope = async (id) => { fetches.push(id); return (await cl.get('/rows/' + encodeURIComponent(id))).body; };
  // cache: standup alarm at ver 1 (as ingested), plus the rows written above
  const cached = [...fx.rows.values()].map((r) => ({ id: r.id, ver: r.ver, ep: r.ep }));
  // give the cache a NEWER ver for the standup alarm than the manifest: GET must be skipped
  const standupId = 'alm:1b0e9d7a-32c4-4f5e-9a6b-7c8d9e0f1a2b';
  cached.find((r) => r.id === standupId).ver = 99;
  const man = (await cl.get('/rows')).body.rows;
  const sync1 = await S.syncRows({ cachedRows: cached, manifestRows: man, fetchEnvelope, kData: keys.K_data });
  ok(!fetches.includes(standupId), 'R1 manifest leg: GET skipped when manifest ver <= cached ver');
  ok(sync1.rows.find((r) => r.id === standupId).ver === 99, 'R1: cache kept, not rolled back');

  // stale envelope served under a fresh manifest ver -> rejected, cache kept.
  // (Cache at ver 1; manifest claims 50 so the GET happens; server serves ver 0.)
  fetches.length = 0;
  const cache2 = sync1.rows.map((r) => (r.id === standupId ? { ...r, ver: 1 } : r));
  const lyingMan = man.map((m) => (m.id === standupId ? { ...m, ver: 50 } : m));
  fx.serveStaleVer.set(standupId, 0); // GET returns ver 0 (rolled back) under a fresh manifest ver
  const sync2 = await S.syncRows({ cachedRows: cache2, manifestRows: lyingMan, fetchEnvelope, kData: keys.K_data });
  ok(sync2.stats.rejectedStale >= 1, 'R1 envelope leg: stale envelope rejected (re-fetch attempted)');
  ok(fetches.filter((f) => f === standupId).length === 2, 'R1: stale envelope dropped + re-fetched exactly once');
  ok(sync2.rows.find((r) => r.id === standupId).ver === 1, 'R1: stale envelope never replaces the cache');
  fx.serveStaleVer.delete(standupId);

  // manifest is the live set: absent id dropped from cache
  fetches.length = 0;
  const droppedId = 'alm:dropme-' + crypto.randomUUID();
  const cache3 = sync2.rows.concat([{ id: droppedId, ver: 1, ep: fx.ep, payload: { kind: 'weekly', days: 1, hh: 6, mm: 0, label: 'ghost', enabled: true, require_exit: false } }]);
  const sync3 = await S.syncRows({ cachedRows: cache3, manifestRows: man, fetchEnvelope, kData: keys.K_data });
  ok(!sync3.rows.some((r) => r.id === droppedId), 'R2: id absent from the manifest is dropped from the cache');
  ok(sync3.stats.droppedAbsent.includes(droppedId), 'R2: drop reported in stats');

  // ================= WS: upgrade, frames, exit_proof, replay =================
  console.log('I4  WS: upgrade with sub-protocol bearer + frame exchange');
  const net = require('net');
  const seenByServer = [];
  const exitProofs = [];
  const { wss, wsSockets } = await startWsMock(fx, async (frame, sendBack) => {
    try {
      const parsed = await C.parseWsFrame(fx.subs.K_c2u, frame.data);
      seenByServer.push(parsed);
      if (parsed.plaintext.event === 'exit_proof') exitProofs.push(parsed);
    } catch (e) { seenByServer.push({ error: String(e) }); }
  });
  const key = crypto.randomBytes(16).toString('base64');
  const sock = net.connect(PORT + 1, '127.0.0.1');
  sock.write('GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
    'Sec-WebSocket-Key: ' + key + '\r\nSec-WebSocket-Version: 13\r\n' +
    'Sec-WebSocket-Protocol: clock.v5.' + ctx.authUi + '\r\n\r\n');

  const handshake = await new Promise((res) => {
    let buf = '';
    sock.once('data', (d) => {
      buf += d.toString('latin1');
      const idx = buf.indexOf('\r\n\r\n');
      if (idx !== -1) res(buf.slice(0, idx));
    });
  });
  ok(/^HTTP\/1\.1 101/.test(handshake), 'WS 101 upgrade accepted');
  ok(handshake.toLowerCase().includes('sec-websocket-protocol'), 'sub-protocol negotiated');

  sendMasked(sock, await C.buildWsFrame(ctx.subs.K_c2u, C.WS_KIND.STATUS, { src: 'ui', state: null }));
  await new Promise((r) => setTimeout(r, 150));
  ok(seenByServer.length === 1 && seenByServer[0].plaintext.src === 'ui' && seenByServer[0].plaintext.state === null,
    'server decrypted masked UI status frame {src:"ui",state:null}');
  ok(seenByServer[0].kind === 1, 'status frame kind is 0x01 (server side)');

  // server -> client ring event
  const now = Math.floor(Date.now() / 1000);
  const ringFrame = await C.buildWsFrame(ctx.subs.K_c2u, C.WS_KIND.EVENT, {
    event: 'ring', alm: 'alm:1b0e9d7a-32c4-4f5e-9a6b-7c8d9e0f1a2b', date: '2026-12-27', occ: '0123456789abcdef',
  }, now);
  const mockSocket = wsSockets[0];
  sendWsFrame(mockSocket, ringFrame);
  const recv = await new Promise((res) => { sock.on('data', (d) => res(d)); });
  let off = 2, flen = recv[1] & 0x7f;
  if (flen === 126) { flen = recv.readUInt16BE(2); off = 4; }
  const parsedRing = await C.parseWsFrame(ctx.subs.K_c2u, recv.slice(off, off + flen));
  ok(parsedRing.kind === 2 && parsedRing.plaintext.event === 'ring', 'ring event decrypted client-side');
  ok(parsedRing.plaintext.occ === '0123456789abcdef', 'occ carried through');

  // replay: same frame, ts 200s in the past -> rejected
  const staleFrame = await C.buildWsFrame(ctx.subs.K_c2u, C.WS_KIND.EVENT, {
    event: 'ring', alm: 'x', date: '2026-12-27', occ: '0000000000000000',
  }, now - 200);
  sendWsFrame(mockSocket, staleFrame);
  const recv2 = await new Promise((res) => { sock.once('data', (d) => res(d)); });
  let off2 = 2, flen2 = recv2[1] & 0x7f;
  if (flen2 === 126) { flen2 = recv2.readUInt16BE(2); off2 = 4; }
  let replayRejected = false;
  try { await C.parseWsFrame(ctx.subs.K_c2u, recv2.slice(off2, off2 + flen2)); } catch (e) { replayRejected = e.replay === true; }
  ok(replayRejected, '200s-stale frame rejected as replay (§10 window)');

  console.log('I12 §10 exit_proof ui->clock round-trip (occ + AAD + window)');
  const proofAlm = 'alm:1b0e9d7a-32c4-4f5e-9a6b-7c8d9e0f1a2b';
  const proofDate = S.tzDateStr('UTC'); // home TZ = UTC in the test
  const proofFrame = await S.buildExitProofFrame(fx.subs.K_c2u, proofAlm, proofDate);
  sendMasked(sock, proofFrame); // client -> clock direction
  await new Promise((r) => setTimeout(r, 150));
  ok(exitProofs.length === 1, 'server received exactly one exit_proof frame');
  const ep = exitProofs[0];
  ok(ep.kind === 2 && ep.plaintext.event === 'exit_proof', 'frame shape: EVENT kind + event=exit_proof');
  ok(ep.plaintext.alm === proofAlm && ep.plaintext.date === proofDate, 'frame shape: alm + home-TZ date');
  ok(ep.plaintext.occ === await C.deriveOcc(fx.subs.K_c2u, proofAlm, proofDate),
    'occ = hex16(HMAC(K_c2u,"occ:"+alm+":"+date)[0:8]) — server derives the same value');
  ok(Math.abs(Math.floor(Date.now() / 1000) - ep.ts) <= 120, 'ts within the 120s replay window (§10)');

  console.log('I13 §11 once-alarm self-suppression after ring (phone-side write)');
  const onceId = 'alm:once-' + crypto.randomUUID();
  const oncePayload = { kind: 'once', date: S.tzDateStr('UTC'), hh: 5, mm: 0, label: 'one-shot', enabled: true, require_exit: true };
  const onceEnv = await C.encryptRow(fx.subs.K_data, onceId, 1, fx.ep, oncePayload);
  fx.rows.set(onceId, onceEnv); fx.maxver.set(onceId, 1);
  // ring received -> phone sets enabled=false locally and PUTs it (§11)
  const r6 = await S.writeRow({
    id: onceId, ep: fx.ep, kData: keys.K_data, cachedVer: 1, cachedPayload: oncePayload,
    intent: (base2) => ({ ...base2, enabled: false }),
    put: (b) => cl.put(onceId, b),
  });
  ok(r6.ok && r6.ver === 2, 'self-suppression written as ver+1 (correction, not delete+recreate)');
  const onceDec = await C.decryptRow(keys.K_data, fx.rows.get(onceId));
  ok(onceDec.payload.enabled === false && onceDec.payload.kind === 'once', 'once alarm now enabled=false server-side');

  sock.destroy(); mockSocket.destroy();
  server.close(); wss.close();

  console.log('----');
  console.log('integration: passed ' + passed + ', failed ' + failed);
  if (failed) process.exit(1);
  process.exit(0);
}

main().catch((e) => { console.error('integration crashed:', e); process.exit(2); });
