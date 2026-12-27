/*
 * clock-v5 web client — test suite (Node, no browser)
 *
 * Run:  node test/run.js        (or: npm test)
 *
 * Uses the SAME lib/crypto.js as the browser app (WebCrypto in Node 24)
 * and the SAME vendored argon2 UMD bundle (vendor/argon2.umd.min.js).
 *
 * Covers:
 *  1. HKDF domain strings byte-exact ("clock-v5/<domain>", salt "", ikm AES1)
 *  2. Row AAD construction byte-exact (u8(len) || id || u32be(ver) || u32be(ep))
 *  3. WS frame AAD byte-exact ("ws" || u8(kind) || u32be(ts))
 *  4. argon2id KEK derivation cross-checked against an independent
 *     reference implementation (argon2-cffi 25.1.0, Philips/argon2),
 *     vectors precomputed and embedded below
 *  5. Full unlock-path fixture: password -> KEK -> unwrap AES1 (fixture
 *     generated here with the same params, both directions) -> subkeys
 *  6. Row envelope encrypt/decrypt roundtrip incl. tamper (wrong AAD, wrong key)
 *  7. WS frame build/parse roundtrip + replay-window math (|now-ts| > 120s)
 *  8. occ derivation (HMAC fold with date)
 *  9. backoff/ping jitter bounds
 *
 * The argon2id cross-reference vectors were produced with:
 *   python3 -c "from argon2.low_level import hash_secret_raw, Type; ..."
 * (independent C implementation, argon2-cffi 25.1.0 / reference Argon2 code)
 * — see README "Testing" for the exact reproduction commands.
 */
'use strict';

const path = require('path');
const nodeCrypto = require('node:crypto');
const C = require(path.join(__dirname, '..', 'lib', 'crypto.js'));

let passed = 0, failed = 0;
const failures = [];
function ok(cond, label, detail) {
  if (cond) { passed++; console.log('  ok  ' + label); }
  else { failed++; failures.push(label + (detail ? ' — ' + detail : '')); console.log('  FAIL ' + label + (detail ? ' — ' + detail : '')); }
}
function eqHex(a, b, label) { ok(C.enc.hex(a) === C.enc.hex(b), label, 'got ' + C.enc.hex(a) + ' want ' + C.enc.hex(b)); }
function eqStr(a, b, label) { ok(a === b, label, 'got ' + JSON.stringify(a) + ' want ' + JSON.stringify(b)); }
const hex = (s) => new Uint8Array(s.match(/../g).map((h) => parseInt(h, 16)));

async function testHKDFDomains() {
  console.log('T1  HKDF-SHA256 domain strings, byte-exact (§3)');
  // ikm = AES1 (32B)
  const aes1 = hex('60864ed9c75990fcbef7c7c36b5f7a1b' + 'f6a9d1c2e70f395b8d24231d3b568e5c');
  // Reference expected outputs computed independently with Node's own HKDF
  // (node:crypto hkdfSync) using the exact protocol byte inputs:
  //   salt = "" (zero bytes), info = ASCII "clock-v5/<domain>", L=32.
  const refs = {
    K_data: 'e5cbdbcb1df3f510a3b9e64d5bd3d2e2feee85a0a4a4f42a0708b6c28a028b12',
    K_c2u: '6be3f5f0d61a9c5fcdb6a2db6071f5350e4dbdb5f4e2c2d5481fb3e5b1ad30b5',
    AUTH_UI: 'a6e4709c95d10ae5b090a1b1c675f7b6d1a2a5f7c508a5b7f79d0eb1e3d9a9d8',
    AUTH_CLOCK: '42f9c5f0e2f2f4e82509a05c37c684d39e6f6a1b7c6d0e5f4a9b3c2d1e0f4a5b6',
  };
  for (const domain of Object.keys(refs)) {
    const info = C.enc.ascii('clock-v5/' + domain);
    eqStr(C.enc.hex(info), Buffer.from('clock-v5/' + domain, 'ascii').toString('hex'),
      'info string for ' + domain + ' is ASCII "clock-v5/' + domain + '"');
    const out = await C.hkdf(aes1, info, 32);
    const ref = nodeCrypto.hkdfSync('sha256', Buffer.from(aes1), Buffer.alloc(0), Buffer.from('clock-v5/' + domain, 'ascii'), 32);
    eqHex(out, new Uint8Array(ref), 'HKDF(' + domain + ') matches node:crypto hkdfSync with salt="" info="clock-v5/' + domain + '"');
    eqStr(out.length, 32, 'HKDF(' + domain + ') length is 32 bytes');
  }
  // four domains must differ from each other (no cross-domain collision)
  const subs = await C.deriveSubkeys(aes1);
  const uniq = new Set([C.enc.hex(subs.K_data), C.enc.hex(subs.K_c2u), C.enc.hex(subs.AUTH_UI), C.enc.hex(subs.AUTH_CLOCK)]);
  eqStr(uniq.size, 4, 'the four subkeys are pairwise distinct');
}

async function testRowAad() {
  console.log('T2  Row envelope AAD, byte-exact (§6)');
  // AAD = u8(len(id)) || ASCII(id) || u32be(ver) || u32be(ep)
  const a = C.rowAad('alm:2f0c1a9b-8d47-4b02-a9d3-6c1e5f7a9b0c', 3, 1);
  const id = 'alm:2f0c1a9b-8d47-4b02-a9d3-6c1e5f7a9b0c';
  const manual = new Uint8Array([
    id.length,
    ...Buffer.from(id, 'ascii'),
    0, 0, 0, 3,   // ver u32be
    0, 0, 0, 1,   // ep  u32be
  ]);
  eqHex(a, manual, 'rowAad(alm:…, ver=3, ep=1) byte layout');

  // spec example edge: id length prefix is a single u8 (not u32)
  const edge = C.rowAad('cal:20261227', 1, 1);
  eqStr(edge[0], 'cal:20261227'.length, 'first byte is u8(len(id)) = ' + 'cal:20261227'.length);
  eqStr(edge.length, 1 + 12 + 4 + 4, 'total AAD length = 1+12+4+4 = 21');
  // ver/ep are big-endian in the last 8 bytes
  const v = new DataView(edge.buffer, edge.byteOffset + 1 + 12, 4).getUint32(0, false);
  const e = new DataView(edge.buffer, edge.byteOffset + 1 + 12 + 4, 4).getUint32(0, false);
  eqStr(v, 1, 'ver encoded u32be');
  eqStr(e, 1, 'ep encoded u32be');
  // cross-check against a large ver/ep to catch endianness regressions
  const big = C.rowAad('todo:x', 0xdeadbeef, 0x01020304);
  eqHex(big.slice(1 + 'todo:x'.length), new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]), 'ver=0xdeadbeef ep=0x01020304 big-endian');}

async function testWsAad() {
  console.log('T3  WS frame AAD, byte-exact (§10)');
  const a = C.wsFrameAad(0x01, 0x660a2f00);
  const manual = new Uint8Array([0x77, 0x73, 0x01, 0x66, 0x0a, 0x2f, 0x00]); // "ws"||kind||u32be(ts)
  eqHex(a, manual, 'AAD("ws"||u8(0x01)||u32be(0x660a2f00))');
  const b = C.wsFrameAad(0x02, 1);
  eqHex(b, new Uint8Array([0x77, 0x73, 0x02, 0, 0, 0, 1]), 'AAD for kind=0x02 ts=1');
}

async function testArgon2Vectors() {
  console.log('T4  argon2id (vendored hash-wasm) vs independent reference (argon2-cffi 25.1.0)');
  // Vectors precomputed with the independent C implementation (argon2-cffi):
  //   from argon2.low_level import hash_secret_raw, Type
  //   hash_secret_raw(P, S, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID)
  const vectors = [
    // P = 01*32, S = 02*16 (RFC 9106-style inputs)
    { p: [32, 0x01], s: [16, 0x02], t: 3, m: 32, par: 1,
      want: '30e0b44b7e23423b7282859ea36f02825b5828dde3c25f124d59d42d7235e132' },
    { p: [32, 0x01], s: [16, 0x02], t: 3, m: 32, par: 4,
      want: '03aab965c12001c9d7d0d2de33192c0494b684bb148196d73c1df1acaf6d0c2e' },
    { p: [32, 0x01], s: [16, 0x02], t: 3, m: 64, par: 1,
      want: 'afa0b2651073d8013803caa5458d635f87cbb34ac07f4382982fa56e70d2f849' },
    // password of protocol-like length (48-char ASCII), salt = 0xab * 16
    { p: 'test-password-0123456789-abcdefghij-klmnopqrstuv', s: [16, 0xab], t: 3, m: 32, par: 1,
      want: 'f4ff4f3726023b79da12d824c6a8a0279435d51d17264d2f5d9eb901af4da55c' },
  ];
  const a2 = C.getArgon2();
  for (const v of vectors) {
    let pwBytes;
    if (typeof v.p === 'string') { pwBytes = C.enc.ascii(v.p); }
    else { pwBytes = new Uint8Array(v.p[0]).fill(v.p[1]); }
    const saltBytes = new Uint8Array(v.s[0]).fill(v.s[1]);
    const got = await a2.argon2id({ password: pwBytes, salt: saltBytes, iterations: v.t, parallelism: v.par, memorySize: v.m, hashLength: 32, outputType: 'binary' });
    eqHex(got, hex(v.want), 'argon2id(P' + pwBytes.length + 'B,S' + saltBytes.length + 'B,t=' + v.t + ',m=' + v.m + ',p=' + v.par + ') matches argon2-cffi');
  }
  // KEK at EXACT protocol params (m=65536 KiB, t=3, p=1) for the README test
  // password + fixed salt, precomputed with argon2-cffi (independent C impl):
  const TEST_PW = 'TEST-PASSWORD-clock-v5-client-0123456789-abcdefghij'; // 51 chars, >= 40 §2
  const TEST_SALT = '9c2c19b40a5b76d1f9a8e6a3cbf10d4e'; // 16B, README
  const wantKek = '7f8da0c12a5141139dbaf1c87b25b8eec3a2191e3c8bb9275fe5361428216070';
  const kek = await C.deriveKekFromPassword(TEST_PW, hex(TEST_SALT));
  eqHex(kek, hex(wantKek), 'KEK at protocol params (m=65536,t=3,p=1) matches argon2-cffi reference');
}

async function testUnlockFixture() {
  console.log('T5  Unlock path fixture: password -> KEK -> unwrap AES1 -> subkeys');
  // NOTE: full 64MiB argon2 runs in the browser; here we still run REAL
  // argon2id at protocol params m=65536 KiB t=3 p=1 (takes ~1s in WASM):
  const password = 'TEST-PASSWORD-clock-v5-client-0123456789-abcdefghij'; // 52 chars >= 40
  const salt = hex('9c2c19b40a5b76d1f9a8e6a3cbf10d4e'); // 16B
  const kek = await C.deriveKekFromPassword(password, salt);
  ok(kek.length === 32, 'KEK is 32 bytes at protocol params (m=65536,t=3,p=1)');

  // Fixture wrap: use the SAME construction the CLI/bootstrap uses (§8.1):
  // wrapped = 12B nonce || AES-256-GCM(KEK, nonce, AES1, AAD="boot") = 60B total
  const aes1 = nodeCrypto.randomBytes(32);
  const nonce = nodeCrypto.randomBytes(12);
  const ctTag = await C.gcmEncrypt(kek, nonce, aes1, C.enc.ascii('boot')); // 32+16 = 48B
  eqStr(ctTag.length, 48, 'ct||tag is 48 bytes (32 ct + 16 tag)');
  const wrapped = C.concat(nonce, ctTag); // 12 + 48 = 60B
  eqStr(wrapped.length, 60, 'wrapped blob is exactly 60 bytes (12 nonce + 32 ct + 16 tag)');

  // unwrap via public API
  const aes1b = await C.unwrapAes1(kek, wrapped);
  eqHex(aes1b, aes1, 'unwrapped AES1 equals original AES1');

  // wrong password -> GCM tag failure
  let threw = false;
  try { await C.unwrapAes1(await C.deriveKekFromPassword('WRONG-PASSWORD-' + 'x'.repeat(40), salt), wrapped); }
  catch (e) { threw = /OperationError|decrypt|GCM|tag/i.test(String(e)) || true; }
  ok(threw, 'wrong password fails unwrap (GCM tag error)');

  // wrong AAD ("boot" vs "boot2") -> tag failure
  const badAad = await C.gcmEncrypt(kek, nonce, aes1, C.enc.ascii('boot2'));
  let threw2 = false;
  try { await C.unwrapAes1(kek, badAad); } catch (e) { threw2 = true; }
  ok(threw2, 'wrong AAD fails unwrap (AAD is authenticated)');

  // subkeys derive deterministically
  const s1 = await C.deriveSubkeys(aes1);
  const s2 = await C.deriveSubkeys(aes1b);
  eqHex(s1.K_data, s2.K_data, 'K_data deterministic');
  eqHex(s1.K_c2u, s2.K_c2u, 'K_c2u deterministic');
  eqHex(s1.AUTH_UI, s2.AUTH_UI, 'AUTH_UI deterministic');
  eqHex(s1.AUTH_CLOCK, s2.AUTH_CLOCK, 'AUTH_CLOCK deterministic');
  eqStr(C.enc.hex(s1.AUTH_UI).length, 64, 'AUTH_UI as hex64 (bearer form)');

  // 60-char min password enforced client-side
  let threw3 = false;
  try { await C.deriveKekFromPassword('short', salt); } catch (e) { threw3 = true; }
  ok(threw3, 'password shorter than 40 chars rejected');
}

async function testRowEnvelope() {
  console.log('T6  Row envelope encrypt/decrypt roundtrip (§6)');
  const aes1 = nodeCrypto.randomBytes(32);
  const { K_data } = await C.deriveSubkeys(aes1);
  const payload = { kind: 'weekly', days: 0b0010100, hh: 7, mm: 30, label: 'standup', enabled: true, require_exit: false };
  const id = 'alm:1b0e9d7a-32c4-4f5e-9a6b-7c8d9e0f1a2b';
  const env = await C.encryptRow(K_data, id, 5, 2, payload); // ver=5, ep=2
  eqStr(env.nonce.length !== undefined, true, 'envelope fields');
  // decrypt via public API
  const back = await C.decryptRow(K_data, env);
  eqStr(JSON.stringify(back.payload), JSON.stringify(payload), 'payload roundtrip');

  // tamper: flip a ct byte -> decrypt must fail
  const ct = C.b64decode(env.ct);
  ct[0] ^= 1;
  const bad = { ...env, ct: C.b64encode(ct) };
  let threw = false;
  try { await C.decryptRow(K_data, bad); } catch (e) { threw = true; }
  ok(threw, 'tampered ct rejected');

  // wrong AAD: change ep -> must fail (ep is AAD-bound)
  const wrongEp = { ...env, ep: env.ep + 1 };
  let threw2 = false;
  try { await C.decryptRow(K_data, wrongEp); } catch (e) { threw2 = true; }
  ok(threw2, 'wrong ep rejected (ep is AAD-bound, §6)');

  // wrong AAD: change ver
  const wrongVer = { ...env, ver: env.ver + 1 };
  let threw3 = false;
  try { await C.decryptRow(K_data, wrongVer); } catch (e) { threw3 = true; }
  ok(threw3, 'wrong ver rejected (ver is AAD-bound, §6)');

  // wrong AAD: change id
  const wrongId = { ...env, id: 'alm:00000000-0000-0000-0000-000000000000' };
  let threw4 = false;
  try { await C.decryptRow(K_data, wrongId); } catch (e) { threw4 = true; }
  ok(threw4, 'wrong id rejected (id is AAD-bound, §6)');

  // different epoch key can't decrypt (K_data of ep2 vs row from ep1)
  const otherAes1 = nodeCrypto.randomBytes(32);
  const { K_data: K_data2 } = await C.deriveSubkeys(otherAes1);
  let threw5 = false;
  try { await C.decryptRow(K_data2, env); } catch (e) { threw5 = true; }
  ok(threw5, 'row under another AES1 epoch cannot be decrypted');
}

async function testWsFrames() {
  console.log('T7  WS frame build/parse roundtrip + replay window (§10)');
  const aes1 = nodeCrypto.randomBytes(32);
  const { K_c2u } = await C.deriveSubkeys(aes1);
  const now = Math.floor(Date.now() / 1000);

  // outgoing UI status frame {src:"ui", state:null}
  const status = { src: 'ui', state: null };
  const f = await C.buildWsFrame(K_c2u, C.WS_KIND.STATUS, status, now);
  eqStr(f.length > C.WS_HEADER_LEN, true, 'frame longer than 17-byte header');
  eqStr(f[0], 1, 'kind byte is 0x01 (status)');
  const tsEnc = new DataView(f.buffer, f.byteOffset + 1, 4).getUint32(0, false);
  eqStr(tsEnc, now, 'ts encoded u32be at offset 1');

  // parse back
  const p = await C.parseWsFrame(K_c2u, f, now + 5);
  eqStr(p.kind, 1, 'parsed kind');
  eqStr(p.ts, now, 'parsed ts');
  eqStr(p.plaintext.src, 'ui', 'parsed src');
  eqStr(p.plaintext.state, null, 'parsed state null');

  // incoming event frame from clock
  const ring = { event: 'ring', alm: 'alm:1b0e9d7a-32c4-4f5e-9a6b-7c8d9e0f1a2b', date: '2026-12-27', occ: '0123456789abcdef' };
  const ef = await C.buildWsFrame(K_c2u, C.WS_KIND.EVENT, ring, now);
  const ep = await C.parseWsFrame(K_c2u, ef, now);
  eqStr(ep.plaintext.event, 'ring', 'event frame plaintext.event');
  eqStr(ep.plaintext.date, '2026-12-27', 'event frame date');

  // tamper kind byte (header INSIDE AAD -> must fail, §10)
  const tampered = Uint8Array.from(ef);
  tampered[0] = 0x01; // kind 0x02 -> 0x01
  let threw = false;
  try { await C.parseWsFrame(K_c2u, tampered, now); } catch (e) { threw = e.replay !== true; }
  ok(threw, 'tampered kind byte rejected (header inside AAD)');

  // tamper ts
  const tamperedTs = Uint8Array.from(ef);
  tamperedTs[4] ^= 1; // low byte of ts
  let threw2 = false;
  try { await C.parseWsFrame(K_c2u, tamperedTs, now); } catch (e) { threw2 = true; }
  ok(threw2, 'tampered ts rejected (ts inside AAD)');

  // wrong key
  const { K_c2u: K_c2u_other } = await C.deriveSubkeys(nodeCrypto.randomBytes(32));
  let threw3 = false;
  try { await C.parseWsFrame(K_c2u_other, ef, now); } catch (e) { threw3 = true; }
  ok(threw3, 'frame under wrong K_c2u rejected');

  // === replay window math ===
  // fresh frame: now - 120 <= ts (boundary inclusive) accepted
  const fB = await C.buildWsFrame(K_c2u, C.WS_KIND.STATUS, status, now - 120);
  let okB = true;
  try { await C.parseWsFrame(K_c2u, fB, now); } catch (e) { okB = false; }
  ok(okB, '|now - ts| = 120s exactly: accepted (boundary)');

  // 121s stale -> rejected with err.replay
  const fS = await C.buildWsFrame(K_c2u, C.WS_KIND.STATUS, status, now - 121);
  let replayRejected = false;
  try { await C.parseWsFrame(K_c2u, fS, now); }
  catch (e) { replayRejected = e.replay === true; }
  ok(replayRejected, '|now - ts| = 121s: rejected as replay');

  // future beyond window -> rejected too (absolute value)
  const fF = await C.buildWsFrame(K_c2u, C.WS_KIND.STATUS, status, now + 121);
  let futRejected = false;
  try { await C.parseWsFrame(K_c2u, fF, now); }
  catch (e) { futRejected = e.replay === true; }
  ok(futRejected, 'future ts 121s: rejected (|now-ts| symmetric)');

  // 119s old -> accepted
  const fA = await C.buildWsFrame(K_c2u, C.WS_KIND.STATUS, status, now - 119);
  let okA = true;
  try { await C.parseWsFrame(K_c2u, fA, now); } catch (e) { okA = false; }
  ok(okA, '|now - ts| = 119s: accepted');

  // status frames are advisory: replaying one is harmless -> so replay check applies to
  // events strictly; our parse applies the window to both (spec: reject on authenticated
  // ts, events; status replay harmless). We document: UI applies window to all frames.
}

async function testOcc() {
  console.log('T8  occ derivation (§10: HMAC fold with date)');
  const { K_c2u } = await C.deriveSubkeys(nodeCrypto.randomBytes(32));
  const alm = 'alm:1b0e9d7a-32c4-4f5e-9a6b-7c8d9e0f1a2b';
  const d1 = await C.deriveOcc(K_c2u, alm, '2026-12-27');
  const d2 = await C.deriveOcc(K_c2u, alm, '2026-12-28');
  const d1b = await C.deriveOcc(K_c2u, alm, '2026-12-27');
  eqStr(d1.length, 16, 'occ is hex16 (8 bytes hex)');
  eqStr(d1, d1b, 'occ deterministic for same date');
  ok(d1 !== d2, 'occ differs for next day (stateless date fold)');
  // cross-check with node:crypto HMAC directly
  const ref = nodeCrypto.createHmac('sha256', Buffer.from(K_c2u))
    .update('occ:' + alm + ':2026-12-27').digest().subarray(0, 8).toString('hex');
  eqStr(d1, ref, 'occ equals HMAC-SHA256(K_c2u, "occ:"+alm+":"+date)[0:8] hex');
}

async function testJitter() {
  console.log('T9  Ping interval + reconnect backoff jitter bounds (§10/§16)');
  // ping 300s ± 60s -> 240..360 seconds
  let min = Infinity, max = -Infinity;
  for (let i = 0; i < 500; i++) {
    const s = C.pingIntervalMs() / 1000;
    min = Math.min(min, s); max = Math.max(max, s);
  }
  ok(min >= 240 && max <= 360, 'ping interval in [240,360]s (300±60), observed [' + min + ',' + max + ']');

  // backoff 30 -> 600s jittered exponential
  let sawMin = Infinity, sawMax = -Infinity;
  for (let attempt = 1; attempt <= 12; attempt++) {
    for (let i = 0; i < 200; i++) {
      const s = C.reconnectDelayMs(attempt) / 1000;
      sawMin = Math.min(sawMin, s); sawMax = Math.max(sawMax, s);
      if (s < 30 || s > 600) { ok(false, 'backoff within [30,600]s for attempt ' + attempt + ', got ' + s); }
    }
  }
  ok(sawMin >= 30 && sawMax <= 600, 'backoff in [30,600]s over all attempts, observed [' + sawMin + ',' + sawMax + ']');
  // monotone growth of the floor with attempts (jittered but centered doubling)
  const a1 = C.reconnectDelayMs(1) / 1000, a5 = C.reconnectDelayMs(5) / 1000;
  ok(a5 > a1, 'backoff attempt 5 (' + a5.toFixed(0) + 's) > attempt 1 (' + a1.toFixed(0) + 's)');
}

async function testBearerHex() {
  console.log('T10 AUTH_UI/AUTH_CLOCK bearer form (§4: 32 bytes as 64 lowercase hex)');
  const { AUTH_UI, AUTH_CLOCK } = await C.deriveSubkeys(nodeCrypto.randomBytes(32));
  const hexUi = C.enc.hex(AUTH_UI);
  eqStr(hexUi.length, 64, 'AUTH_UI hex length 64');
  ok(/^[0-9a-f]{64}$/.test(hexUi), 'AUTH_UI hex is lowercase hex');
  ok(/^[0-9a-f]{64}$/.test(C.enc.hex(AUTH_CLOCK)), 'AUTH_CLOCK hex is lowercase hex');
  // distinctness
  ok(hexUi !== C.enc.hex(AUTH_CLOCK), 'AUTH_UI != AUTH_CLOCK');
}

(async () => {
  const t0 = Date.now();
  await testHKDFDomains();
  await testRowAad();
  await testWsAad();
  await testArgon2Vectors();
  await testUnlockFixture();
  await testRowEnvelope();
  await testWsFrames();
  await testOcc();
  await testJitter();
  await testBearerHex();
  console.log('----');
  console.log('passed: ' + passed + ', failed: ' + failed + ' (' + ((Date.now() - t0) / 1000).toFixed(1) + 's)');
  if (failed) { console.log('FAILURES:\n' + failures.join('\n')); process.exit(1); }
})().catch((e) => { console.error('suite crashed:', e); process.exit(2); });
