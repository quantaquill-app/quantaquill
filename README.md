# Quantaquill

[![ci](https://github.com/quantaquill-app/quantaquill/actions/workflows/ci.yml/badge.svg)](https://github.com/quantaquill-app/quantaquill/actions/workflows/ci.yml) [![pages](https://github.com/quantaquill-app/quantaquill/actions/workflows/pages.yml/badge.svg)](https://github.com/quantaquill-app/quantaquill/actions/workflows/pages.yml) [![license: MIT](https://img.shields.io/badge/license-MIT-151412)](LICENSE)

**Private AI. Quantum-safe.** Live at **[quantaquill.com](https://quantaquill.com)**.

A notebook, sealed rooms and time capsules with an AI that runs on your own device. Everything you save or send is sealed with post-quantum encryption. There are no accounts and no server that stores your notes or messages.


## What works today

| Part | What it does | Where in the code |
|---|---|---|
| Keys | 32 random bytes → X-Wing (ML-KEM-768 + X25519) and ML-DSA-65 key pairs. Locked on the device with scrypt + AES-256-GCM. Recovery code to restore. | `src/crypto.js` (`identity`, `lockSeed`) |
| Private AI | Chat with Qwen2.5 running in the browser (WebGPU or WebAssembly). A live meter counts network requests from Send to the last word, read from the Performance API. Save a chat to the Journal, encrypted. | `src/app.js`, `src/ai-worker.js` |
| Quantum Memory | The on-device AI remembers what you tell it ("Remember that …") and, if you turn it on, keeps your chats. Stored only in this browser inside your encrypted data (AES-256-GCM under a key from your Quantaquill key). Forget one thing, one chat or everything (0.33). | `src/memory.js`, `src/app.js` |
| Quantum Lens | One question across your Journal, Quantum Memory and text files you add (sealed `.qqf` files included, opened with your key). BM25 search in the browser; every answer cites its source, and the on-device AI answer is checked sentence by sentence against the sources it cites (0.34). | `src/lens.js`, `src/app.js` |
| Journal | Notes encrypted at rest (AES-256-GCM, key from HKDF-SHA3-256). On-device AI: summarise, title, tidy. Questions go to Quantum Lens. Share a note sealed to a contact. | `src/app.js`, `src/ai-worker.js` |
| Whisper | Each message sealed to every member and signed. Sent as a link; the part after `#` never reaches a web server. | `src/crypto.js` (`seal`, `open`) |
| Capsule | Sealed letter with an open date inside the signed header. | `src/app.js` |
| Sealed tips | Send QUILL with a sealed note. The transfer is simulated, then signed in your wallet; the note and the transaction proof are sealed to your contact, and opening it checks the transfer on chain. | `src/tips.js`, `src/app.js` |
| ZK holder pass | Prove you hold 1,000,000 QUILL without revealing your wallet (Groth16, Poseidon Merkle tree of registered holders rebuilt from chain data). | `src/pass.js`, `circuits/quillpass.circom`, `zk/` |
| Post-quantum tools | Check whether a wallet's public key is revealed on chain; link a wallet to your ML-DSA-65 key with an on-chain claim (`QQC1` record). | `src/quantum.js` |
| Quantum Vault | Seal any file, or many files at once (up to 200 MB in total), to your key, your contacts' keys or any 0x address that published its key in QuillBook. Photos, PDFs and text can be viewed in the page after opening (0.29). Vault Guardians (0.30): a file can also open only with k of n guardian shares. Quantum Will (0.31): guardians may release only after the owner goes a set number of days without a check-in on chain. Signed with ML-DSA-65 and, by default, the hash-based SLH-DSA (FIPS 205). Saved as a `.qqf` file you keep anywhere; opening it checks the ML-DSA-65 signature first. Nothing is uploaded. | `src/files.js`, `src/app.js` |
| Quantum Safe Check | Paste up to 10 addresses (0x or Bitcoin) and see if each wallet's public key is already on chain: Ethereum, Base, Arbitrum, Optimism, Robinhood Chain and Bitcoin. Read-only, with the reason per chain and what to do. Since 0.10, **Quantum Value at Risk**: the native ETH and BTC behind exposed vs hidden keys, and what to move first. Since 0.11, **Move to a fresh address**: the fresh address is checked on all five chains, the ETH transfer is simulated, and you sign in your own wallet (Bitcoin: a guide and a check of the new address). | `src/safecheck.js`, `src/move.js`, `src/app.js` |
| Quantum Signer | Sign any file without encrypting it, with ML-DSA-65 and SLH-DSA. You get a `.qqs` file (about 25 KB) to send with the original. Anyone can check it on the Sign page with no key: both signatures, the file hash and the signer's fingerprint. | `src/sign.js`, `src/app.js` |
| Notary | Hash a file in the browser and record only its SHA-256 on Robinhood Chain (since 0.12 a 0 ETH QuillBook `Note` record of kind `QQN1`; before, a transaction to yourself). Check any file later with the file and the transaction hash. | `src/notary.js`, `src/app.js` |
| QuillBook | An event-only contract on Robinhood Chain: no funds, no storage, no owner. Records keys, notes and sealed messages. Deployed with CREATE2 at a fixed address. | `contracts/QuillBook.sol`, `src/book.js` |
| Quantum Lookup | Look up a 0x address, file hash or transaction: published key, notary and claim records, messages in and out, read from the public RPC. | `src/book.js`, `src/app.js` |
| Quantum Messages | Publish your key once, then anyone can write to your address. Sealed with X-Wing and signed with ML-DSA-65 in the browser; only ciphertext goes on chain. | `src/messages.js`, `src/app.js` |
| Quantum Key Rotation | Replace your key on the Keys page: the old key signs the new one over (a `QQR1` QuillBook record, ML-DSA-65), then the new key is published. Revoke a key signed by it, or by the wallet alone if it is lost (`QQX1`). Lookup shows the key history; messages are checked against it. Earlier keys stay on the device so old messages and files still open. | `src/book.js`, `src/messages.js`, `src/app.js` |
| Quantum Co-sign | One file, many signers: each signer sends a `QQS1` record (ML-DSA-65 over the file’s SHA-256, bound to their address) to an address derived from the file hash, so all co-signs of a file are one query away. Checked against each signer’s key history. | `src/cosign.js`, `src/app.js` |
| Quantum Agreements | Name who must sign a file: the creator sends a `QQA1` record (file SHA-256, up to 32 signer addresses, ML-DSA-65 over both) to the file address; signers co-sign as usual. Status reads *2 of 3 signed* until every listed address has a co-sign that counts, then *Complete*; others are shown apart. | `src/agreements.js`, `src/app.js` |
| Quantum Vouch | Sign a short public statement (up to 280 bytes) about another address: a `QQV1` record sent to that address, ML-DSA-65 over both addresses and the text. Shown in Lookup, checked against the writer's key history, withdrawable by the writer. | `src/vouch.js`, `src/app.js` |
| Quantum Witness | Take a photo and it is signed on the device at once, with SLH-DSA and ML-DSA-65 (which also covers the SLH-DSA signature). A `.qqw` proof checks offline; a `QQW1` record (hash, time, ML-DSA-65 signature) goes to the file's address on QuillBook. Proves the file is unchanged since signing, not what the scene was. | `src/witness.js`, `src/app.js` |
| Quantum Release | Sign a software release: the files' SHA-256 go in `QUILLSUMS` (sha256sum format), signed twice on your device (SLH-DSA, then ML-DSA-65 over it) into `QUILLSUMS.qqw`. Check it on the Sign page, with `quill release verify --key <fingerprint>`, or in GitHub Actions with the release check action (checks only, no key in CI). Can be recorded on QuillBook with the Witness record. | `src/release.js`, `action.yml`, `src/app.js` |
| Quantum Seal | Seal an answer to a topic now and open it later: SHA3-256 commitment on QuillBook, signed with ML-DSA-65 or sealed as an anonymous QUILL holder (ZK pass). Openings before the time are marked early and not counted. `quill timeseal show "<topic>"`. | `src/timeseal.js`, `src/app.js` |
| Quantum Security | How quantum-safe are you: one score from 0 to 100 from eleven read-only checks (wallet key revealed, funds on a revealed key, claim, key on this device and published, key history, backup key, Quantum Guard, secure connection, storage kept, key locked), each with a fix. `quill security <0x…>`. | `src/security.js`, `src/app.js` |
| Backup Key | A second, hash-based key (SLH-DSA-SHA2-128s) from the same recovery code, recorded next to your published key (`QQE1` + `QQB1`). Key changes are also signed by the old backup key (`QQR2`), so the key history still checks out if ML-DSA is ever broken. `quill history --hash-only`. | `src/book.js`, `src/messages.js`, `src/app.js` |
| Quantum Guard | Opt-in (`QQG1`). A new key waits 3 days, must prove it holds itself (`QQA1`), an old key can't come back, and the key in force or its backup key can cancel (`QQC1`). | `src/book.js`, `src/messages.js`, `src/app.js` |
| Status | Live checks from your browser at /status: Robinhood Chain RPC, QuillBook code matched byte for byte with its source, the QUILL token, and a self-test of the post-quantum code on this device. Every contract address in one place. `quill status`. | `src/status.js`, `src/app.js` |
| Quantum Receipts | After opening a message, the recipient can send a signed `QQK1` receipt (opened or agreed) naming that message and its ciphertext hash. The sender sees it under Sent, checked against the recipient’s key history. Public by design, sent only by choice. | `src/messages.js`, `src/app.js` |
| Quantum CLI | `quill.mjs` for Node.js 20+: keys, sign, verify, seal, open, lookup, history, cosigners, agreement, vouches, witness, release, timeseal, security, status, inbox, notary. Read-only on chain. | `cli/quill.mjs` |
| Quantum Agent | Register an AI agent under the address that published your key (one 0 ETH `QQI1` record), then sign every answer it gives into a quantum-safe receipt (ML-DSA-65, optional SLH-DSA), with no transaction. Agent Key (0.28): give the agent its own expiring, revocable key, signed over by yours, so your own key never leaves your device. Anyone checks a receipt on the Agent page, with `quill receipt verify` or through Quill MCP. | `src/agent.js` |
| Quantum Relay (0.32, preview) | Other projects build an AI agent on Quantaquill with a form, no code and no server: instructions, model (bring your own provider key), read-only Quill tools and limits. The owner's key signs the config, the agent gets its own Agent Key on chain, a chat page and an OpenAI-style API, and every answer comes with an ML-DSA-65 receipt. Not private: questions pass through the relay and the AI provider. | `src/relay.js`, `src/relay-server.js`, `relay/` |
| Quill MCP | `quill mcp`: a Model Context Protocol server over stdio, so AI assistants can read QuillBook: keys, history and Quantum Guard, Quantum Security, notary, co-signers, agreements, vouches, seals, agents and receipts, status. Read-only: no key is loaded, nothing is signed or sent. | `src/mcp.js` |
| Quill API | The same read-only tools as static JSON at `quantaquill.com/api/`, rebuilt every hour, for agents that can only read web pages. | `scripts/api-snapshot.mjs` |
| Holder perks | Link a wallet by signing a plain message (no transaction). The QUILL balance is read from Robinhood Chain; 1,000,000 QUILL unlocks unlimited rooms and capsules, the Qwen3 1.7B model on supported GPUs and a Holder badge. | `src/holder.js`, `src/app.js` |
| Seal lab | Make keys, seal, attack with a wrong key, flip one bit, watch it fail. | `src/tools.js` |
| Envelope check, passphrase test, live connections, build check, benchmark | Working tools on the Proof and Speed pages. | `src/tools.js` |


### Browser extension

`extension/` holds the extension (Manifest V3): `manifest.json`, the right-click menus (`background.js`), the toolbar
menu (`popup.*`) and `shim.js`, which maps the app's clean paths (/vault) to the extension's files (vault.html).
`npm run build && npm run ext` builds `dist-ext/` from `dist/`: the same app.js, with share links set to
quantaquill.com and no service worker. Load `dist-ext/` with "Load unpacked" on the browser's extensions page.
Wallets don't connect inside extension pages, so on-chain writes are done on quantaquill.com.

## Built in the open

The live site is built from this repository by GitHub Actions (`.github/workflows/pages.yml`) and published to GitHub Pages. The build is reproducible: `npm ci && npm run build` writes `dist/build.json` with the SHA-256 of every file, and the **Proof** page on the live site hashes the code your browser is running and compares it with that manifest.

## Token

QUILL is the official Quantaquill token on Robinhood Chain.

- Contract: `0x311b566423288605b008b82f6c307bb3e57d7537`
- Launch page: [Pons](https://ponsfamily.com/launchpad/0x311b566423288605b008b82f6c307bb3e57d7537)
- Used in the app for [holder perks](https://quantaquill.com/holders). The same address is shown on [quantaquill.com](https://quantaquill.com) and hard-coded in `src/holder.js`.

Encryption keys are never derived from a wallet. The app works fully without the token.

## Cryptography

| Job | Algorithm | Standard |
|---|---|---|
| Key exchange | X-Wing: ML-KEM-768 + X25519 | FIPS 203 + RFC 7748 |
| Signatures | ML-DSA-65 | FIPS 204 |
| Content | AES-256-GCM | NIST SP 800-38D |
| Key derivation | HKDF-SHA3-256 | RFC 5869, FIPS 202 |
| Passphrase | scrypt N=2^17, r=8, p=1 | RFC 7914 |

Implementations come from [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), [`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers) and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes).

### Envelope layout

```
"QS1" | header length (4 B) | header JSON (signer key, time, open date, kind)
      | one slot per recipient: X-Wing ciphertext (1120 B) + wrapped content key (60 B)
      | AES-256-GCM body
      | ML-DSA-65 signature over everything above (3309 B)
```

Sealed files (`.qqf`, Quantum Vault):

```
"QQF1" | header length (4 B) | header JSON (name, type, size, chunk size, recipients, signer key, time)
       | one slot per recipient: X-Wing ciphertext (1120 B) + nonce (12 B) + wrapped file key (48 B)
       | 1 MiB chunks: nonce (12 B) + AES-256-GCM (AAD = header | chunk index | last flag)
       | ML-DSA-65 signature over SHA3-256 of everything above (3309 B)
       | version 2 (0.7+): SLH-DSA-SHA2-128f signature over the same digest (17088 B)
```

Many files (0.29+): the files are packed into one plain ZIP (stored, no compression, UTF-8 names, folders kept,
no ".." paths) and that ZIP is sealed as above, named `<folder or "N files">.zip`, with `"files": N` in the header.
Older versions open it as an ordinary `.zip`.

Vault Guardians (0.30+): the header adds `"g": { k, n, ids, id }` (ids are SHA3 fingerprints of each guardian's
ML-KEM key; id is 16 random bytes). The file key is split with Shamir's secret sharing over GF(256) into n shares,
any k of which rebuild it. After the direct slots come n guardian slots: X-Wing ciphertext (1120 B) + nonce (12 B)
+ AES-256-GCM of the 33-byte share (x, then 32 bytes), with the header and the guardian's position as associated
data. A guardian releases a share as an ordinary signed envelope sealed to one person (`.qqg`, payload
`{ k: "qqg1", file, share }`, where `file` is the first 16 hex of SHA3-256(header)). Fewer than k shares say
nothing about the file key.

Quantum Will (0.31+): `g` can also hold `"will": { a, d }`, the owner's 0x address and a number of days (7 to 3650).
A check-in is a QuillBook `note(kind, hash)` from that address with kind `"QQH1"` and hash
SHA3-256("quantaquill.will.checkin\n" + address in lower case). A guardian may release a share once the owner has
gone `d` days without a check-in, counted from the newest check-in or, if there is none after it, from the time in
the header. The rule sits in the signed header; the app and CLI read the check-ins from Robinhood Chain and refuse
to release earlier. It is a rule the guardians' software follows, not a lock in the math: guardians are still
people you trust.

Signatures (`.qqs`, Quantum Signer, 0.8+):

```
"QQS1" | header length (4 B) | header JSON (v, name, size, sha3 of the file, signer key card, time)
       | ML-DSA-65 signature over SHA3-256("quantaquill.sign/v1\n" | header) (3309 B)
       | SLH-DSA-SHA2-128f signature over the same digest (17088 B)
```

## On-device AI

[transformers.js](https://github.com/huggingface/transformers.js) runs Qwen2.5 in a Web Worker. Devices with a 16-bit WebGPU get the 1.5B model; everything else gets 0.5B. Model weights are downloaded once from Hugging Face and cached. Prompts and answers never leave the device. Every AI answer is checked against your own text (numbers and wording) before it is shown.

## Verify it yourself

```bash
npm ci --onnxruntime-node-install-cuda=skip
npm test          # crypto tests
npm run build     # writes dist/ and dist/build.json (SHA-256 of every file)
```

The Security page hashes the code your browser is running and compares it with `build.json`.

## Honest limits

- The open date of a time capsule is enforced by the app, not by cryptography.
- The app that carries a link can see that you sent something, and to whom.
- A lost recovery code cannot be recovered. There is no server.
- Sealed files are opened in memory, so very large files need a device with enough RAM. The file name and size are visible in a sealed file's header.
- Not yet independently audited.

## Docs

- [Formats](docs/format.md): key derivation, key cards, envelope layout byte by byte
- [Threat model](docs/threat-model.md): what it protects and what it does not
- [Verify the live site](docs/verify.md)
- [Sign and check releases](docs/release.md): QUILLSUMS, the CLI and the GitHub Action
- [Quantum Agent](docs/agent.md): agent identity, agent keys and signed answer receipts
- [Quantum Relay](docs/relay.md): build an agent on Quantaquill, its API, and what the relay can see
- [Quill MCP](docs/mcp.md): read-only tools for AI assistants
- [Quill API](docs/api.md): read-only JSON for agents that read web pages
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## License

MIT
