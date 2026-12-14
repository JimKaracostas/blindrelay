# blindrelay

Ephemeral end-to-end encrypted stranger chat and one-time private drop links. Built with vanilla browser Web Crypto and a single Node.js file using `ws` as its only dependency.

**Live relay:** https://blindrelay.onrender.com

## Architecture & Threat Model

- **RAM-only relay, zero disk writes:** No database, Redis, KV store, or log files. `public/index.html` is read into memory once at process boot, and matchmaking lives in ephemeral `Map` and `WeakMap` structures.
- **Directional HKDF + AES-256-GCM:** Each match generates a fresh non-extractable `ECDH` (`P-256`) key pair in browser memory. Raw shared bits pass through `HKDF-SHA-256` (salted with both ordered public keys) to derive two separate directional `AES-256-GCM` keys—one strictly for sending, one strictly for receiving—preventing ciphertext reflection.
- **256-byte traffic-analysis padding:** Plaintext messages, reply quotes, delivery acknowledgments, and typing pulses are packed into fixed 256-byte multiples filled with `crypto.getRandomValues` padding before encryption. A typing pulse and a 200-character sentence have identical wire length.
- **Monotonic replay protection:** Every encrypted frame binds a 32-bit big-endian sequence counter as AES-GCM `additionalData` (`AAD`), rejecting replayed, duplicated, or reordered packets.
- **Blinded topic channels:** Channel tags (`#music`, `#tech`, `#late-night`, or custom tags) are hashed client-side with `SHA-256` before matchmaking so the server never sees plaintext interests, then verified end-to-end inside the encrypted tunnel. Automatically widens to general random matching after 6 seconds if a channel is quiet.
- **Zero-trust `#drop` private links:** Clicking **Create private link** generates a 128-bit secret in the URL `#fragment` (which browsers never transmit in HTTP requests). The client sends only a `SHA-256` rendezvous hash to find the peer, while mixing a separate `SHA-256` derivation of the fragment secret into the `HKDF` salt—preventing even an active relay MITM from intercepting private link sessions.
- **Zero client persistence & strict CSP:** No `localStorage`, `sessionStorage`, `IndexedDB`, or cookies. All user content renders strictly through `textContent`, locked down with a startup-computed `sha256` script `Content-Security-Policy` hash (`default-src 'none'`).

## Run Locally

```bash
npm install
npm start
```

Open `http://127.0.0.1:3000` in two browser tabs.

## Self-Hosting

Keep instance count at `1` so all connected browsers share the same in-memory matchmaking pool, and terminate TLS (`https://` / `wss://`) in front of Node so browsers enable `crypto.subtle`:

```caddyfile
chat.example.com {
    log {
        output discard
    }
    reverse_proxy 127.0.0.1:3000
}
```
