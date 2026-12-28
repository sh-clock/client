/*
 * clock-v5 web client — shared crypto (spec §2, §3, §6, §10)
 *
 * Environment: works in the browser (WebCrypto global `crypto.subtle`)
 * AND under Node >= 19 (global `crypto` from node:webcrypto, globalThis.crypto).
 *
 * Nothing here is browser-only: test/ runs the exact same code under Node.
 *
 * Spec-fixed byte layouts implemented here (byte-exact, tested in test/):
 *   - KEK  = argon2id(password, salt, m=65536 KiB, t=3, p=1, len=32)      §2/§3
 *   - AES1 = AES-256-GCM-open(KEK, wrapped) where wrapped is 60B =
 *            12B nonce || 32B ct || 16B tag, AAD = ASCII("boot")          §3/§8.1
 *   - subkeys = HKDF-SHA256(ikm=AES1, salt="", info="clock-v5/<domain>")  §3
 *     domains derived here (phone class, §3 ledger): K_data, K_c2u, AUTH_UI
 *     (AUTH_CLOCK is clock-only and is deliberately NOT derived — C5)
 *   - row AAD = u8(len(id)) || ASCII(id) || u32be(ver) || u32be(ep)        §6
 *   - ws frame: kind u8 || ts u32 || nonce 12B || ct
 *     frame AAD = ASCII("ws") || u8(kind) || u32be(ts)                      §10
 *   - occ = hex16( HMAC-SHA256(K_c2u, "occ:"+alm_id+":"+date)[0:8] )        §10
 *
 * License: GPL-3.0 (repo LICENSE). Vendored argon2: MIT, see vendor/.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.clockCrypto = factory();
})(typeof self !== 'undefined' ? self : globalThis, function () {
  'use strict';

  // vendored hash-wasm (argon2) UMD bundle — WASM bytes are inlined in the
  // JS, works with no build step in both browser and Node
  let argon2mod = null;
  function getArgon2() {
    if (argon2mod) return argon2mod;
    if (typeof module === 'object' && module.exports && typeof require === 'function') {
      argon2mod = require('../vendor/argon2.umd.min.js'); // Node (tests, CLI-ish use)
    } else {
      argon2mod = self.hashwasm; // browser: <script src="vendor/argon2.umd.min.js"> sets window.hashwasm
    }
    if (!argon2mod || typeof argon2mod.argon2id !== 'function') {
      throw new Error('argon2 module not loaded (vendor/argon2.umd.min.js)');
    }
    return argon2mod;
  }

  const subtle = globalThis.crypto.subtle;
  const te = new TextEncoder();
  const td = new TextDecoder();

  // ---------- encoding helpers ----------
  function b64decode(s) {
    const bin = typeof atob === 'function' ? atob(s) : Buffer.from(s, 'base64').toString('binary');
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    return u8;
  }
  function b64encode(u8) {
    if (typeof btoa === 'function') {
      let s = '';
      for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
      return btoa(s);
    }
    return Buffer.from(u8).toString('base64');
  }
  const enc = {
    ascii: (s) => te.encode(s), // ASCII domain strings: 1 byte per char
    hex: (u8) => Array.prototype.map.call(u8, (b) => b.toString(16).padStart(2, '0')).join(''),
    b64: b64encode,
    b64d: b64decode,
  };

  // ---------- concat / endian ----------
  function concat(...arrays) {
    const total = arrays.reduce((n, a) => n + a.length, 0);
    const out = new Uint8Array(total);
    let o = 0;
    for (const a of arrays) { out.set(a, o); o += a.length; }
    return out;
  }
  const u32be = (n) => {
    const u8 = new Uint8Array(4);
    (new DataView(u8.buffer)).setUint32(0, n >>> 0, false); // big-endian
    return u8;
  };
  const u8be = (n) => new Uint8Array([n & 0xff]);

  // ---------- AES-GCM core ----------
  async function importAesGcmKey(raw) {
    if (raw.length !== 32) throw new Error('AES-256 key must be 32 bytes');
    return subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  }

  async function gcmEncrypt(keyBytes, nonce, plaintext, aad) {
    const key = await importAesGcmKey(keyBytes);
    const pt = typeof plaintext === 'string' ? enc.ascii(plaintext) : plaintext;
    const out = await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
      key, pt
    );
    return new Uint8Array(out); // ct || tag
  }

  async function gcmDecrypt(keyBytes, nonce, ctAndTag, aad) {
    const key = await importAesGcmKey(keyBytes);
    const out = await subtle.decrypt(
      { name: 'AES-GCM', iv: nonce, ctAndTag, additionalData: aad, tagLength: 128 },
      key, ctAndTag
    );
    return new Uint8Array(out);
  }

  // ---------- HKDF-SHA256 (WebCrypto, browser + Node ≥ 20) ----------
  async function hkdf(ikm, info, len = 32) {
    const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const bits = await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: info },
      key, len * 8
    );
    return new Uint8Array(bits);
  }

  // ---------- HMAC-SHA256 (for occ derivation, §10) ----------
  async function hmacSha256(keyBytes, msgBytes) {
    const key = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const sig = await subtle.sign('HMAC', key, msgBytes);
    return new Uint8Array(sig);
  }

  // ---------- u32 helpers on DataViews ----------
  function readU32be(u8, off) {
    return (new DataView(u8.buffer, u8.byteOffset + off, 4)).getUint32(0, false);
  }

  // =====================================================================
  // PROTOCOL §3: password -> KEK -> AES1 -> subkeys
  // =====================================================================

  const KDF_PARAMS = { m_kib: 65536, t: 3, p: 1 }; // §2 KDF_DEFAULT
  const DOMAIN = (d) => enc.ascii('clock-v5/' + d); // §3 info strings

  async function deriveKekFromPassword(password, salt, params = KDF_PARAMS) {
    if (typeof password !== 'string' || password.length < 40) {
      // §2 PASSWORD_LEN_MIN (soft-check here; server enforces nothing about pw)
      throw new Error('password must be a string of >= 40 characters');
    }
    if (salt.length < 16) throw new Error('kdf salt must be >= 16 bytes');
    const a2 = getArgon2();
    return a2.argon2id({
      password: enc.ascii(password),
      salt,
      iterations: params.t,
      parallelism: params.p,
      memorySize: params.m_kib, // hash-wasm takes KiB
      hashLength: 32,
      outputType: 'binary',
    });
  }

  async function unwrapAes1(kek, wrapped) {
    // wrapped: 60B = 12B nonce || 32B ct || 16B tag; AAD = ASCII("boot") §8.1
    if (!(wrapped instanceof Uint8Array)) wrapped = b64decode(wrapped);
    if (wrapped.length !== 60) throw new Error('wrapped must be 60 bytes (12 nonce + 32 ct + 16 tag)');
    const nonce = wrapped.slice(0, 12);
    const ctTag = wrapped.slice(12);
    const aad = enc.ascii('boot');
    const aes1 = await gcmDecrypt(kek, nonce, ctTag, aad); // throws OperationError on bad tag
    if (aes1.length !== 32) throw new Error('unwrapped AES1 is not 32 bytes');
    return aes1;
  }

  async function deriveSubkeys(aes1) {
    // C5 key hygiene (audit wave 1): this client derives ONLY the phone-class
    // subkeys. AUTH_CLOCK ("clock-v5/AUTH_CLOCK") is reserved for the clock
    // engine (§3 key ledger); a phone/web client must never derive or hold it.
    // (Tests exercise the AUTH_CLOCK *domain string* via raw hkdf, never here.)
    return {
      K_data: await hkdf(aes1, DOMAIN('K_data')),
      K_c2u: await hkdf(aes1, DOMAIN('K_c2u')),
      AUTH_UI: await hkdf(aes1, DOMAIN('AUTH_UI')),
    };
  }

  // =====================================================================
  // PROTOCOL §6: row envelope decrypt
  // =====================================================================

  function rowAad(id, ver, ep) {
    if (typeof id !== 'string' || !id.length || id.length > 255) throw new Error('bad id');
    return concat(u8be(id.length), enc.ascii(id), u32be(ver), u32be(ep));
  }

  async function decryptRow(kData, row) {
    // row: {id, ver, ep, nonce(b64), ct(b64)} -> payload object
    const nonce = b64decode(row.nonce);
    const ct = b64decode(row.ct);
    if (nonce.length !== 12) throw new Error('row nonce must be 12B');
    const aad = rowAad(row.id, row.ver, row.ep);
    const pt = await gcmDecrypt(kData, nonce, ct, aad);
    const text = td.decode(pt);
    return { payload: JSON.parse(text), text };
  }

  // (write-side helper kept for future row writes; NOT used by the read-only UI)
  async function encryptRow(kData, id, ver, ep, payloadObj) {
    const nonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const pt = enc.ascii(JSON.stringify(payloadObj));
    const aad = rowAad(id, ver, ep);
    const ct = await gcmEncrypt(kData, nonce, pt, aad);
    return { id, ver, ep, nonce: b64encode(nonce), ct: b64encode(ct) };
  }

  // =====================================================================
  // PROTOCOL §10: WS frame (binary) build/parse + occ + replay window
  // =====================================================================

  const WS_KIND = { STATUS: 0x01, EVENT: 0x02 };
  const WS_HEADER_LEN = 1 + 4 + 12; // kind u8 || ts u32 || nonce 12B
  const EVENT_REPLAY_WINDOW = 120; // §2, seconds
  const WS_IDLE_CLOSE = 600;
  const WS_PING_INTERVAL = 300; // ±60s jitter, §10 keepalive
  const BACKOFF_MIN = 30, BACKOFF_MAX = 600; // §16 client reconnect

  function wsFrameAad(kind, ts) {
    // ASCII("ws") || u8(kind) || u32be(ts)
    return concat(enc.ascii('ws'), u8be(kind), u32be(ts));
  }

  async function buildWsFrame(kC2u, kind, plaintextObj, tsSec) {
    const ts = tsSec !== undefined ? tsSec : Math.floor(Date.now() / 1000);
    const nonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const pt = enc.ascii(JSON.stringify(plaintextObj));
    const ct = await gcmEncrypt(kC2u, nonce, pt, wsFrameAad(kind, ts));
    return concat(u8be(kind), u32be(ts), nonce, ct);
  }

  async function parseWsFrame(kC2u, frame, nowSec) {
    // returns {kind, ts, plaintext} or throws Error('replay') / Error('format')
    if (!(frame instanceof Uint8Array) && !(frame instanceof ArrayBuffer) && !ArrayBuffer.isView(frame)) {
      throw new Error('ws frame must be binary');
    }
    const u8 = frame instanceof Uint8Array ? frame : new Uint8Array(frame);
    if (u8.length < WS_HEADER_LEN + 16) throw new Error('ws frame too short');
    const kind = u8[0];
    if (kind !== WS_KIND.STATUS && kind !== WS_KIND.EVENT) throw new Error('unknown ws kind ' + kind);
    const ts = readU32be(u8, 1);
    const nonce = u8.slice(5, 17);
    const ct = u8.slice(17);
    const aad = wsFrameAad(kind, ts);
    const pt = await gcmDecrypt(kC2u, nonce, ct, aad);
    const plaintext = JSON.parse(td.decode(pt));
    // §10 replay: reject |now - ts| > 120s on the AUTHENTICATED ts
    const now = nowSec !== undefined ? nowSec : Math.floor(Date.now() / 1000);
    const age = Math.abs(now - ts);
    if (age > EVENT_REPLAY_WINDOW) {
      const err = new Error('replay: |now - ts| = ' + age + 's > ' + EVENT_REPLAY_WINDOW + 's');
      err.replay = true;
      throw err;
    }
    return { kind, ts, plaintext };
  }

  async function deriveOcc(kC2u, almId, dateStr) {
    // occ = hex16( HMAC-SHA256(K_c2u, "occ:"+alm_id+":"+date)[0:8] )
    const mac = await hmacSha256(kC2u, enc.ascii('occ:' + almId + ':' + dateStr));
    return enc.hex(mac.slice(0, 8));
  }

  // §10 status plaintext the UI sends after unlock (state set by caller)
  const STATUS_FRAME_SRC = 'ui';

  // backoff with jitter, §16: floor 30s, doubling, capped 600s; jitter = ±1/3 of the base
  function reconnectDelayMs(attempt) {
    const a = Math.max(1, attempt);
    const base = Math.min(BACKOFF_MAX, BACKOFF_MIN * Math.pow(2, a - 1));
    const lo = Math.min(BACKOFF_MAX, Math.max(BACKOFF_MIN, Math.floor(base * 2 / 3)));
    const hi = Math.min(BACKOFF_MAX, base);
    return Math.floor(lo + Math.random() * (hi - lo + 1)) * 1000;
  }

  // ping interval with ±60s jitter (§10)
  function pingIntervalMs() {
    return (WS_PING_INTERVAL + Math.floor(Math.random() * 121) - 60) * 1000;
  }

  return {
    // constants (spec §2)
    KDF_PARAMS, DOMAIN,
    PASSWORD_LEN_MIN: 40,
    ROW_CT_MAX: 65536,
    EVENT_REPLAY_WINDOW,
    WS_KIND, WS_HEADER_LEN, WS_IDLE_CLOSE, WS_PING_INTERVAL,
    BACKOFF_MIN, BACKOFF_MAX,
    // helpers (used by tests)
    enc, concat, u32be, u8be, readU32be, b64encode, b64decode,
    hkdf, hmacSha256, gcmEncrypt, gcmDecrypt,
    // protocol
    deriveKekFromPassword, unwrapAes1, deriveSubkeys,
    rowAad, decryptRow, encryptRow,
    wsFrameAad, buildWsFrame, parseWsFrame, deriveOcc,
    reconnectDelayMs, pingIntervalMs,
    getArgon2,
  };
});
