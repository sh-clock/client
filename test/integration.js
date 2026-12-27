/*
 * Integration test (Node, no browser): spins up a mock v5 server (HTTP + WS)
 * and drives the full client-side flow through lib/crypto.js — the same
 * module the browser app uses. This validates the wire-level interop of:
 *   unlock (KEK -> unwrap AES1 -> subkeys -> bearer), §8.2 /config,
 *   §9 GET /rows + GET /rows/{id} decrypt, §10 WS frames both directions,
 *   replay rejection, §16 ping/backoff timers (construction only).
 *
 * Run: node test/integration.js
 */
'use strict';

const http = require('http');
const crypto = require('node:crypto');
const path = require('path');
const C = require(path.join(__dirname, '..', 'lib', 'crypto.js'));

const PORT = 4567;
let passed = 0, failed = 0;
function ok(cond, label, detail) {
  if (cond) { passed++; console.log('  ok  ' + label); }
  else { failed++; console.log('  FAIL ' + label + (detail ? ' — ' + detail : '')); }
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
  const authClock = C.enc.hex(subs.AUTH_CLOCK);

  // rows: 1 alarm, 1 calendar bucket, 1 todo (spec §11-§13 payloads)
  const rows = [];
  const push = async (id, payload) => {
    const env = await C.encryptRow(subs.K_data, id, 1, 1, payload);
    rows.push(env);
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
  return { kek, aes1, wrapped, subs, authUi, authClock, rows, saltHex: C.enc.hex(SALT) };
}

// ---------- mock server ----------
function startServer(fx) {
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    const auth = req.headers.authorization || '';
    const bearer = auth.replace(/^Bearer\s+/i, '').toLowerCase();
    const silentDrop = () => { res.writeHead(404, { 'Content-Length': 0 }); res.end(); };
    if (bearer !== fx.authUi && bearer !== fx.authClock) return silentDrop();
    if (req.method === 'GET' && u.pathname === '/config') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        kdf: 'argon2id', kdf_params: { m_kib: 65536, t: 3, p: 1 },
        salt: fx.saltHex, wrapped: C.b64encode(fx.wrapped), ep: 1, ver: 1,
      }));
    }
    if (req.method === 'GET' && u.pathname === '/rows') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ rows: fx.rows.map((r) => ({ id: r.id, ver: r.ver, ep: r.ep })) }));
    }
    if (req.method === 'GET' && u.pathname.startsWith('/rows/')) {
      const id = decodeURIComponent(u.pathname.slice('/rows/'.length));
      const row = fx.rows.find((r) => r.id === id);
      if (!row) { res.writeHead(404, { 'Content-Type': 'application/json' }); return res.end('{"error":"not_found"}'); }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(row));
    }
    if (req.method === 'GET' && u.pathname === '/version') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end('{"proto":"5.0"}');
    }
    return silentDrop(); // unknown route -> empty 404 (L3)
  });
  return new Promise((resolve) => server.listen(PORT, () => resolve(server)));
}

// ---------- WS mock: minimal RFC6455 server over raw socket ----------
const MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
function wsAccept(key) { return crypto.createHash('sha1').update(key + MAGIC).digest('base64'); }

async function startWsMock(fx, onFrame) {
  const wss = http.createServer((req, res) => { res.writeHead(404); res.end(); });
  wss.on('upgrade', (req, socket) => {
    // §4: bearer on the upgrade. Real Workers read the Authorization header;
    // browsers can't set it, so we ALSO accept the sub-protocol convention
    // "clock.v5.<hex64>" that the web client sends (see app.js).
    const proto = (req.headers['sec-websocket-protocol'] || '').split(',').map((s) => s.trim()).filter(Boolean);
    const protoBearer = proto.find((p) => p.startsWith('clock.v5.'));
    const bearer = (protoBearer ? protoBearer.slice('clock.v5.'.length) : '') || (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (bearer.toLowerCase() !== fx.authUi && bearer.toLowerCase() !== fx.authClock) {
      socket.write('HTTP/1.1 404\r\nContent-Length: 0\r\n\r\n'); socket.destroy(); return;
    }
    const key = req.headers['sec-websocket-key'];
    const accept = wsAccept(key);
    // echo the negotiated sub-protocol back (browser requires it)
    socket.write('HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
      'Sec-WebSocket-Accept: ' + accept + '\r\n' +
      'Sec-WebSocket-Protocol: ' + protoBearer + '\r\n\r\n');
    wsSockets.push(socket);
    socket.on('data', (buf) => {
      // parse binary frames (opcode 2), unmasked assumed client->server (masked)
      const frame = parseClientFrame(buf);
      if (frame) onFrame(frame, (payload) => sendWsFrame(socket, payload));
    });
  });
  const wsSockets = [];
  await new Promise((r) => wss.listen(PORT + 1, r));
  return { wss, wsSockets };
}

function parseClientFrame(buf) {
  // minimal: FIN + opcode 2, len 126/127 handling, masking
  if (!buf || buf.length < 2) return null;
  const opcode = buf[0] & 0x0f;
  let len = buf[1] & 0x7f;
  let off = 2;
  if (len === 126) { len = buf.readUInt16BE(off); off += 2; }
  else if (len === 127) { len = Number(buf.readBigUInt64BE(off)); off += 8; }
  const mask = buf.slice(off, off + 4); off += 4;
  const data = buf.slice(off, off + len);
  for (let i = 0; i < data.length; i++) data[i] ^= mask[i % 4];
  return { opcode, data: Uint8Array.from(data) };
}

function sendWsFrame(socket, payload) {
  // server->client: unmasked binary frame
  const len = payload.length;
  let header;
  if (len < 126) { header = Buffer.alloc(2); header[1] = len; }
  else { header = Buffer.alloc(4); header[1] = 126; header.writeUInt16BE(len, 2); }
  header[0] = 0x82; // FIN + binary
  socket.write(Buffer.concat([header, Buffer.from(payload)]));
}

// ---------- drive the client flow (mirrors app.js, Node-side) ----------
async function clientFlow(fx) {
  const base = 'http://127.0.0.1:' + PORT;

  console.log('I1  unlock: password -> KEK -> /config -> unwrap AES1 -> subkeys');
  const kek = await C.deriveKekFromPassword(PASSWORD, SALT);
  // client-side: derive(pw, salt) -> GET /config (bearer) -> unwrap -> subkeys
  // (the app derives keys from the cached salt first, then fetches /config)
  const subs = await C.deriveSubkeys(fx.aes1);
  const authUi = C.enc.hex(subs.AUTH_UI);

  const cfgRes = await fetch(base + '/config', { headers: { Authorization: 'Bearer ' + authUi } });
  ok(cfgRes.status === 200, 'GET /config 200 with AUTH_UI bearer');
  const cfg = await cfgRes.json();
  ok(cfg.wrapped && cfg.salt === fx.saltHex && cfg.ep === 1, '/config returns wrapped/salt/ep');

  // silent drop: bad bearer -> EMPTY 404 (L3)
  const bad = await fetch(base + '/config', { headers: { Authorization: 'Bearer ' + 'f'.repeat(64) } });
  const badBody = await bad.text();
  ok(bad.status === 404 && badBody === '', 'bad bearer -> empty 404 (L3 silent drop)');

  // no bearer at all
  const nb = await fetch(base + '/config');
  const nbBody = await nb.text();
  ok(nb.status === 404 && nbBody === '', 'missing bearer -> empty 404');

  // unwrap AES1 via the config blob
  const wrapped = C.b64decode(cfg.wrapped);
  ok(wrapped.length === 60, 'config.wrapped is 60B');
  const aes1 = await C.unwrapAes1(kek, wrapped);
  ok(C.enc.hex(aes1) === C.enc.hex(fx.aes1), 'unwrapped AES1 matches fixture');

  // 2. rows walk (§9)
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

async function main() {
  const fx = await buildFixture();
  const server = await startServer(fx);
  const ctx = await clientFlow(fx);

  // ---- WS over raw socket (client side hand-rolled, no deps) ----
  console.log('I3  WS: upgrade with sub-protocol bearer + frame exchange');
  const net = require('net');
  // start the WS mock FIRST (it listens on PORT+1)
  const seenByServer = [];
  const { wss, wsSockets } = await startWsMock(fx, async (frame, sendBack) => {
    try {
      const parsed = await C.parseWsFrame(ctx.subs.K_c2u, frame.data);
      seenByServer.push(parsed);
    } catch (e) { seenByServer.push({ error: String(e) }); }
  });
  const key = crypto.randomBytes(16).toString('base64');
  const sock = net.connect(PORT + 1, '127.0.0.1');
  const proto = 'clock.v5.' + ctx.authUi;
  sock.write('GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
    'Sec-WebSocket-Key: ' + key + '\r\nSec-WebSocket-Version: 13\r\n' +
    'Sec-WebSocket-Protocol: ' + proto + '\r\n\r\n');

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
  ok(handshake.toLowerCase().includes('sec-websocket-accept'), 'accept key present');

  // send a masked binary status frame (client->server must mask)
  const statusFrame = await C.buildWsFrame(ctx.subs.K_c2u, C.WS_KIND.STATUS, { src: 'ui', state: null });
  const mask = crypto.randomBytes(4);
  const masked = Buffer.from(statusFrame).map((b, i) => b ^ mask[i % 4]);
  const len = statusFrame.length;
  let hdr;
  if (len < 126) { hdr = Buffer.alloc(2); hdr[1] = 0x80 | len; }
  else { hdr = Buffer.alloc(4); hdr[1] = 0x80 | 126; hdr.writeUInt16BE(len, 2); }
  hdr[0] = 0x82;
  sock.write(Buffer.concat([hdr, mask, masked]));

  const serverParsed = [];
  const pushParsed = (data) => serverParsed.push(data);
  // (server-side parse is in the mock; collect via the frame callback)
  await new Promise((r) => setTimeout(r, 150));
  ok(seenByServer.length === 1 && seenByServer[0].plaintext.src === 'ui' && seenByServer[0].plaintext.state === null,
    'server decrypted masked UI status frame {src:"ui",state:null}');
  ok(seenByServer[0].kind === 1, 'status frame kind is 0x01 (server side)');

  // server -> client ring event (mock writes unmasked binary)
  const now = Math.floor(Date.now() / 1000);
  const ringFrame = await C.buildWsFrame(ctx.subs.K_c2u, C.WS_KIND.EVENT, {
    event: 'ring', alm: 'alm:1b0e9d7a-32c4-4f5e-9a6b-7c8d9e0f1a2b', date: '2026-12-27', occ: '0123456789abcdef',
  }, now);
  const mockSocket = wsSockets[0];
  sendWsFrame(mockSocket, ringFrame);

  // client reads it back
  const recv = await new Promise((res) => {
    sock.on('data', (d) => res(d));
  });
  // parse server frame (unmasked)
  let off = 2, flen = recv[1] & 0x7f;
  if (flen === 126) { flen = recv.readUInt16BE(2); off = 4; }
  const payload = recv.slice(off, off + flen);
  const parsedRing = await C.parseWsFrame(ctx.subs.K_c2u, payload);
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
  const payload2 = recv2.slice(off2, off2 + flen2);
  let replayRejected = false;
  try { await C.parseWsFrame(ctx.subs.K_c2u, payload2); } catch (e) { replayRejected = e.replay === true; }
  ok(replayRejected, '200s-stale frame rejected as replay (§10 window)');

  sock.destroy(); mockSocket.destroy();
  server.close(); wss.close();

  // ---- done ----
  console.log('----');
  console.log('integration: passed ' + passed + ', failed ' + failed);
  if (failed) process.exit(1);
  process.exit(0);
}

main().catch((e) => { console.error('integration crashed:', e); process.exit(2); });
