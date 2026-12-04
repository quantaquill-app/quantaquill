# Changelog

## 0.1.0 — 2026-12-04

First public release. Live at https://quantaquill.com.

- **Keys**: one random 32-byte seed derives an X-Wing (ML-KEM-768 + X25519) key pair and an ML-DSA-65 key pair. Locked on the device with scrypt (N=2^17) and AES-256-GCM. Recovery code to restore.
- **Private AI**: Qwen2.5 runs in the browser (WebGPU or WebAssembly). A live meter counts network requests from Send to the last word. Answers about the app's cryptography are checked against its own FAQ before they are shown.
- **Journal**: notes encrypted at rest. On-device summarise, title, tidy and ask-your-notes.
- **Whisper**: messages sealed to every member and signed, sent as a link fragment that never reaches a web server.
- **Capsule**: sealed letters with an open date in the signed header.
- **Seal lab, envelope check, passphrase test, live connections, build check, benchmark**.
- **Reproducible build**: `dist/build.json` lists the SHA-256 of every file; the Proof page checks the running code against it.
