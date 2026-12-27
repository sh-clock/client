# clock — E2EE web client (phone-class UI)

Password-gated read-only web UI for the **clock v5.0** encrypted-sync system
(see the protocol spec: `PROTOCOL v5.0 — ENCRYPTED CLOCK WIRE SPECIFICATION`).
The gate **is** the protocol password: nothing but a ≥40-char password gets
you from `GET /config` to plaintext rows. The server never sees any key.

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
| §3 KEK = argon2id(password, salt); AES1 unwrapped from `config.wrapped` (60B = 12 nonce ‖ 32 ct ‖ 16 tag, AES-256-GCM, AAD = ASCII `"boot"`); subkeys HKDF-SHA256(ikm=AES1, salt="", info=`clock-v5/<domain>`) for K_data / K_c2u / AUTH_UI / AUTH_CLOCK | done — vendored `hash-wasm` argon2id + WebCrypto |
| §4 bearer law: `Authorization: Bearer <hex64>` on every request; unauthenticated → empty 404 (silent drop) | done (fetch helper; WS via sub-protocol — below) |
| §5 error policy (empty-404 vs body-404 distinction, 429 → backoff) | done — 429 not yet reachable (read-only), noted |
| §6 row envelope decrypt: AAD = `u8(len(id))‖id‖u32be(ver)‖u32be(ep)`, ct = AES-256-GCM(K_data, nonce, payload, AAD) | done, byte-exact, tested |
| §8.2 `GET /config` at every unlock; ep check | done (unlock + reload button) |
| §9 row walk: `GET /rows` manifest → `GET /rows/{id}` each → decrypt → render | done (read-only) |
| §10 WS radar: binary frames `kind‖ts‖nonce‖ct`, AAD = `"ws"‖u8(kind)‖u32be(ts)`; UI sends encrypted status `{src:"ui",state:null}`; decrypts clock ring/silenced/snoozed/exit_proof into an event log; replay window 120s; ping 300s±60; reconnect 30→600s jittered | done |
| §11 alarms render (weekly days-bitmap / once date, hh:mm, label, enabled, require_exit; 05:00 floor → corrupted rows ignored) | done |
| §12 calendar render (today + 7 days from `cal:{yyyymmdd}` buckets) | done |
| §13 todos render (text/done/pri, 7-day working set) | done |
| §16 client caps honored (ping/backoff jitter bounds) | done |
| §9 row **writes** (PUT/DELETE + rebase) | **NOT implemented** — read-only milestone by instruction |
| §8 bootstrap / token rotation / rewrap (CLI-side) | **NOT implemented** (CLI's job, §8.1) |

## Layout

```
index.html        phone-first dark UI (M3-minimal), no build step
style.css         design tokens + responsive layout (375px-safe)
app.js            unlock flow, row walk, renderers, WS radar, lock
lib/crypto.js     ALL wire crypto — SAME module runs under Node in tests
vendor/argon2.umd.min.js   vendored hash-wasm 4.13.0 argon2id (MIT; WASM
                           inlined as base64 in the JS — no extra files,
                           works in browser and Node identically)
test/run.js       unit suite (72 assertions)
test/integration.js  mock v5 server (HTTP+WS) end-to-end (18 assertions)
```

## Run tests (Node 20+, no browser needed)

```
node test/run.js          # 72/72 pass
node test/integration.js  # 18/18 pass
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

## Deploy (any static host / GitHub Pages)

The whole app is 4 static files (`index.html`, `style.css`, `app.js`,
`lib/crypto.js`, plus `vendor/`). No build step, no server-side component.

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

i.e. `Sec-WebSocket-Protocol: clock.v5.<hex64>` on the upgrade request. The
server (Worker) must accept this convention as equivalent to the §4 bearer —
read the token from the sub-protocol header, validate constant-time, and echo
the negotiated protocol on `101`. The spec's §4 law ("WS upgrade carries the
same header") is honored in spirit; the exact transport of the token is this
sub-protocol convention (documented here because the spec was written for
native clients). A native CLI/clock client sends the literal
`Authorization: Bearer <hex64>` header; both are accepted by the mock in
`test/integration.js`.

### First-unlock salt paste

The KDF salt is public (§2: "random, stored clear in config") but `/config`
itself sits behind the bearer — which is derived from AES1 — which needs the
salt: a bootstrap-order circularity every client resolves by caching the
salt locally (the CLI stores it at bootstrap, §3 "phones derive at unlock").
This web client does the same: on the **first** unlock on a device it prompts
for the 16-byte salt as 32 hex chars (copy from `cli bootstrap` output or
`GET /config` via the CLI), then caches it in `localStorage`. Wrong-salt
attempts fail closed (GCM tag error on the wrap), and the cached salt is
dropped on a failed unlock.

## SECURITY (public repo)

- Everything here is public — including the TEST PASSWORD. That is the
  threat model working as intended: the server is honest-but-curious, the
  password is the only secret, and no content is recoverable without it.
- No secrets, tokens, or PATs are committed. The repo contains only public
  protocol code, the vendored argon2 (MIT), and public test vectors.
- Keys exist only in JS memory; `lock()` zero-fills them; localStorage holds
  only the public salt and the (public) server URL — never the password.
- The vendored `hash-wasm` bundle is pinned as-downloaded (v4.13.0, MIT —
  see `vendor/LICENSE.hash-wasm`); its argon2id output is cross-verified
  against argon2-cffi in the test suite on every run.

## Not implemented / honest blockers

- **Row writes (PUT/DELETE + ver rebase, §9): intentionally out of scope for
  this milestone** per the task ("writes come later"). The UI is read-only;
  `lib/crypto.js` already exports an `encryptRow` helper (tests cover it) so
  the write path lands on tested primitives.
- **exit_proof sending (§10 ui→clock direction): NOT wired.** The client
  derives `occ` (`lib/crypto.deriveOcc`, tested) and renders received
  exit_proof events, but there is no send button yet — it belongs with the
  alarm-write milestone since it acts on an alarm occurrence.
- pbkdf2 legacy read-compat (§2 KDF_LEGACY): not implemented; only argon2id
  is accepted (new bootstraps emit argon2id only anyway).
- No service worker / offline cache: page needs the network for every unlock.
