# clock — E2EE web client (phone-class UI)

Password-gated web UI for the **clock v5.1** encrypted-sync system (see the
protocol spec: `PROTOCOL v5.1 — ENCRYPTED CLOCK WIRE SPECIFICATION`). The gate
**is** the protocol key: credentials arrive out of channel via an **invite**
(§8.6), nothing but the derived bearer + ≥40-char password gets you from
`GET /config` to plaintext rows. The server never sees any key.

All code in this repo is **public** (GPL-3.0, see LICENSE). The password below
is a **test gate for the public demo deployment — it is not a secret**; anyone
who knows it can unlock the demo and read its (fake) rows.

## TEST PASSWORD (public demo gate, NOT a secret)

```
TEST-PASSWORD-clock-v5-client-0123456789-abcdefghij
```

(51 chars ≥ the 40-char spec minimum, §2.) The demo server it unlocks is
bootstrapped with this password; its rows are throwaway fixtures.

## What this client implements

| Spec area | Status |
| --- | --- |
| §2 constants (password ≥ 40, argon2id m=65536,t=3,p=1, 16B salt, 60B wrap, hex64 bearer, 64KiB ct cap, 120s replay window, 300s±60 ping, 30→600s backoff) | done — `lib/crypto.js` |
| §3 KEK = argon2id(password, salt); AES1 unwrapped from the 60B wrap (AAD `ASCII "boot"`); subkeys HKDF-SHA256(ikm=AES1, salt="", info=`clock-v5/<domain>`) for K_data / K_c2u / AUTH_UI | done — vendored `hash-wasm` argon2id + WebCrypto. **C5: AUTH_CLOCK is never derived** (§3 key ledger reserves it for the clock); `lock()` zero-fills kek/aes1/K_data/K_c2u |
| §4/§4a bearer law: `Authorization: Bearer <hex64>` on every request; WS via the `Sec-WebSocket-Protocol: clock.v5.<hex64>` sub-protocol convention; unauthenticated → empty 404 (silent drop) | done |
| §5 error policy: empty-404 vs body-404 distinction; **429 → Retry-After backoff on GET and PUT paths** (status line shows the backoff) | done |
| §6 row envelope: AAD = `u8(len(id))‖id‖u32be(ver)‖u32be(ep)`; decrypt AND encrypt (fresh nonce per write) | done, byte-exact, tested |
| §8.2 `GET /config` at every unlock + reload; §9a R4 shape validation (hex32 salt, 60B wrap, ep ≥ 1) | done |
| **§8.6 phone invite (first-unlock path, fixes the v5.0 P0 deadlock)** — paste invite JSON or upload the `.json` file: password form `{v:1, ep, kdf, kdf_params, salt, wrapped, auth_ui}` (derive KEK from the ≥40-char password + invite salt → unwrap AES1 from the invite wrap → subkeys → derived AUTH_UI MUST equal the invite's) or passwordless `{v:1, ep, aes1, auth_ui}` (AES1 direct). Then `GET /config` with the bearer; **config ep vs invite ep compared** (mismatch = stale invite, clear message). Invite destroyed after success, never persisted anywhere | done — `lib/sync.js` |
| §9 row walk: `GET /rows` manifest → `GET /rows/{id}` each → decrypt → render | done |
| **§9 writes**: `PUT /rows/{id}` with ver = cached+1; silent rebase onto a live row (adopt returned envelope, re-apply user intent, retry ver+1); rebase onto a deleted row (adopt maxver floor, retry); `400 stale_epoch` → refetch `/config`, re-derive from the existing KEK when possible, retry once (else re-unlock); `DELETE /rows/{id}?ver=N` ver-conditioned with rebase re-delete | done — `lib/sync.js writeRow/deleteRow`, wired into the alarm/todo editors |
| **§9a reader obligations**: R1 ver floor on ingest (manifest leg skips stale GETs; envelope leg drops + re-fetches once a rolled-back envelope, keeps the cache); R2 manifest is the live set (absent id → row dropped on the next sync); R3 ep move keeps the last decryptable cache; R4 config shape validation | done — `lib/sync.js syncRows` |
| §10 WS radar: binary frames `kind‖ts‖nonce‖ct`, AAD = `"ws"‖u8(kind)‖u32be(ts)`; status + ring/silenced/snoozed/exit_proof decrypt → event log; replay window 120s; ping 300s±60; reconnect 30→600s jittered | done |
| **§10 exit_proof send (ui→clock)**: ringing alarm → "prove exit" button → occ derived for the alarm's occurrence **today in the home TZ** (TZ setting field, default from `Intl`) → encrypted EVENT frame sent on the WS | done |
| §11 alarms: render + **editor** (create/edit/delete; weekly days mask or once date; hh:mm with the 05:00 floor enforced; label; enabled; require_exit); cap 12 with eviction of the oldest disabled; **once-alarm self-suppression after a ring** (phone sets enabled=false and PUTs it) | done |
| §12 calendar: render today + 7 days from `cal:{yyyymmdd}` buckets — **read-only VIEWER by design**: the web client owns no entry prefix (`d:` is DAVx5, `t:` is trudido), so it never writes calendar rows. The 16-events/day cap + drop-own-lowest-priority logic exists in `lib/sync.js applyCalDayCap` for forks/tests | done (viewer) |
| §13 todos: render + **editor** (add text/priority, done toggle, delete); cap 64; 7-day done working set with roll-off `DELETE`s | done |
| §16 client caps honored (ping/backoff jitter bounds) | done |
| §8 bootstrap / token rotation / rewrap / rekey (CLI-side, ADMIN_SECRET routes) | NOT implemented (CLI's job, §8.1/§8.3/§8.4/§8.7) |

## Layout

```
index.html        phone-first dark UI (M3-minimal), no build step
style.css         design tokens + responsive layout (375px-safe)
app.js            invite unlock, §9a sync, §9 writes, editors, WS radar, lock
lib/crypto.js     ALL wire crypto — SAME module runs under Node in tests
lib/sync.js       invite flow, write/rebase engine, reader obligations, caps
vendor/argon2.umd.min.js   vendored hash-wasm 4.13.0 argon2id (MIT; WASM
                           inlined as base64 in the JS — no extra files,
                           works in browser and Node identically)
test/run.js       unit suite
test/integration.js  mock v5 server (HTTP+WS, §9-faithful) end-to-end
```

No build step, no npm runtime dependencies (`npm test` runs Node directly).

## Run tests (Node 24+, no browser needed)

```
npm test                   # = node test/run.js && node test/integration.js
```

Test highlights:
- HKDF domain strings byte-exact, cross-checked against `node:crypto
  hkdfSync` with `salt=""`, `info="clock-v5/<domain>"`.
- Row AAD / WS AAD / occ layouts asserted byte-for-byte against hand-built arrays.
- argon2id (vendored hash-wasm) cross-checked against an **independent**
  implementation, `argon2-cffi 25.1.0` (reference Argon2 C code), including
  one KEK at exact protocol params for the TEST PASSWORD + salt
  `9c2c19b40a5b76d1f9a8e6a3cbf10d4e`:
  ```
  python3 -c "from argon2.low_level import hash_secret_raw, Type; \
    print(hash_secret_raw(b'TEST-PASSWORD-clock-v5-client-0123456789-abcdefghij', \
    bytes.fromhex('9c2c19b40a5b76d1f9a8e6a3cbf10d4e'), time_cost=3, \
    memory_cost=65536, parallelism=1, hash_len=32, type=Type.ID).hex())"
  ```
- Envelope fixture encrypt→decrypt roundtrip, wrong-key/wrong-AAD/tamper rejection.
- WS frame build/parse roundtrip; header (kind, ts) tampering rejected because
  the header is inside the AAD; replay window math: 119s ok, 120s boundary ok,
  121s rejected (both directions).
- **Invite flow (§8.6)**: parse/validate both variants, password + passwordless
  unlock, wrong password (unwrap failure), tampered auth_ui (mismatch),
  stale-invite ep check, key zero-fill on lock (C5).
- **Write surface (§9)** against a §9-faithful mock: PUT happy path, silent
  rebase onto a live row, rebase onto a deleted row (maxver floor),
  stale_epoch → refetch → re-derive → retry, 429 → Retry-After backoff,
  ver-conditioned DELETE + rebase re-delete + idempotence, clock-class PUT →
  403 empty.
- **Reader obligations (§9a)**: manifest ver floor (stale GET skipped), stale
  envelope rejected + re-fetched once (cache kept), manifest live-set drop.
- **exit_proof (§10)**: occ + frame round-trip over the WS mock — the mock
  server asserts frame shape, AAD, replay window and derives the same occ.
- **Caps (§11-§13)**: 13th alarm evicts the oldest disabled, hh<5 rejected,
  17th calendar event drops the own lowest priority, todo cap 64 + 7-day
  working set roll-off.

## Deploy (any static host / GitHub Pages)

The whole app is static (`index.html`, `style.css`, `app.js`, `lib/`,
`vendor/`). No build step, no server-side component.

- GitHub Pages: push this repo, enable Pages → deploy from branch `main`,
  root. The UI asks for the Worker **base URL** on first unlock (stored in
  `localStorage` — the URL is not a secret; §4 bearer is what authenticates).
- CORS: the Worker must send `Access-Control-Allow-Origin` for the host you
  serve the UI from, and expose `Authorization` on the WS upgrade. Static file
  hosts set no cookies, so the browser does a plain CORS GET with the bearer
  header — make sure the Worker answers the OPTIONS preflight for
  `Authorization`-carrying requests.

### WebSocket auth (browser constraint)

Browsers cannot set the `Authorization` header on a `WebSocket()` upgrade.
The client therefore offers the bearer as the **sub-protocol** token:

```
new WebSocket(url, ["clock.v5.<hex64 AUTH_UI>"])
```

i.e. `Sec-WebSocket-Protocol: clock.v5.<hex64>` on the upgrade request. Since
v5.1 (§4a, amendment A5) the spec accepts this as EXACTLY equivalent to the
§4 header form; the server must echo the negotiated protocol on `101`. The
mock in `test/integration.js` accepts both.

### First unlock: the invite (§8.6)

v5.0 had a P0 deadlock: the first `/config` fetch needed a bearer that could
only be derived from `/config`. v5.1 fixes it out of channel — the phone's
credentials arrive via an **invite** rendered by the CLI (or the clock, from
its NVS) as a QR / JSON:

```json
{"v":1,"ep":1,"kdf":"argon2id","kdf_params":{"m_kib":65536,"t":3,"p":1},
 "salt":"<hex32>","wrapped":"<b64 60B>","auth_ui":"<hex64>"}
```

or the passwordless variant `{"v":1,"ep":1,"aes1":"<b64 32B>","auth_ui":"<hex64>"}`.

Paste it into the unlock screen (or load the `.json` file). The client
derives KEK → AES1 → subkeys in the browser, cross-checks the derived AUTH_UI
against the invite's, then fetches `/config` and compares epochs (a mismatch
means the invite is stale — re-issue). After a successful unlock the invite
is **destroyed** (wiped from the form; it is never written to localStorage —
losing an unused invite = rotate AUTH_UI via §8.4). The old salt-paste flow
is superseded: the invite carries the salt.

## SECURITY (public repo)

- Everything here is public — including the TEST PASSWORD. That is the
  threat model working as intended: the server is honest-but-curious, the
  password is the only secret, and no content is recoverable without it.
- No secrets, tokens, or PATs are committed. The repo contains only public
  protocol code, the vendored argon2 (MIT), and public test vectors.
- Keys exist only in JS memory; `lock()` zero-fills kek/aes1/K_data/K_c2u
  (C5); AUTH_CLOCK is never derived at all; localStorage holds only the
  public server URL and the home TZ — never the password, keys, or invite.
- The vendored `hash-wasm` bundle is pinned as-downloaded (v4.13.0, MIT —
  see `vendor/LICENSE.hash-wasm`); its argon2id output is cross-verified
  against argon2-cffi in the test suite on every run.

## Not implemented / honest blockers

- **Calendar writes: intentionally NOT implemented.** §12 assigns entry
  ownership by prefix (`d:` DAVx5, `t:` trudido); the web client owns no
  prefix, so it renders calendar buckets read-only. The cap logic
  (`applyCalDayCap`) is available in `lib/sync.js` for those forks.
- **Camera QR scanning of invites: not implemented** — paste/upload only
  (QR is "optional/later" per the milestone note; the JSON is the payload a
  QR would carry).
- **§15 Type B (AES1 rotation) beyond the retry path:** on an ep move the
  client retries writes once after re-deriving from the existing KEK; when
  the wrap no longer opens (new password) or tokens rotated, it surfaces
  "re-unlock required" instead of guessing (§9a R3).
- pbkdf2 legacy read-compat (§2 KDF_LEGACY): not implemented; only argon2id
  is accepted (new bootstraps emit argon2id only anyway).
- No service worker / offline cache: page needs the network for every unlock.
